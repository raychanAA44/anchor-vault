//! 30 步同代次一致快照与冷块全根集收集。
//!
//! 快照创建刻意拆成两步（`create_snapshot_artifacts` + `repo::snapshots::
//! insert_and_prune_snapshots`），因为 `PreMigration` 预快照必须在 `0006`
//! 迁移之前落盘，此时 `snapshot_records` 表尚不存在。
//!
//! 严禁 `VACUUM INTO` / SQLite Online Backup API：WAL 静默截断后直接复制
//! `vault.db`，并用 `SqlCipherDb::verify_encrypted_sqlite_file` 做四重取证。

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::core::crypto::{self, VaultMasterKeys, KEY_LEN, SALT_LEN};
use crate::core::storage::cold::ColdStore;
use crate::core::storage::envelope::{self, base64_encode, VaultEnvelope};
use crate::core::storage::sqlcipher::repo;
use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::SnapshotKind;

pub const SNAPSHOTS_DIR: &str = "snapshots";
pub const SNAPSHOT_DB_FILE: &str = "vault.db";
pub const SNAPSHOT_ENVELOPE_FILE: &str = "vault.envelope";
pub const SNAPSHOT_MANIFEST_FILE: &str = "manifest.json";
pub const SNAPSHOT_MANIFEST_SEAL_FILE: &str = "manifest.seal";
pub const SNAPSHOT_REFERENCED_BLOBS_FILE: &str = "referenced_blobs.json";
pub const SNAPSHOT_MANIFEST_FORMAT_VERSION: u32 = 1;
/// 滚动保留 30 份同代次一致快照。
pub const DEFAULT_MAX_RETAINED: u32 = repo::snapshots::DEFAULT_MAX_RETAINED;

static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotManifest {
    pub format_version: u32,
    pub id: String,
    pub kind: SnapshotKind,
    pub generation: u64,
    pub schema_version: i64,
    pub db_sha256: String,
    pub referenced_blobs_sha256: String,
    pub referenced_blobs: Vec<String>,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// 由备份密钥额外封装的快照数据库密钥；支持同 `cold_root_key` 血统回滚。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub db_key_sealed_b64: String,
}

pub fn snapshots_root(data_dir: &Path) -> PathBuf {
    data_dir.join(SNAPSHOTS_DIR)
}

pub fn snapshot_dir(data_dir: &Path, snapshot_id: &str) -> PathBuf {
    snapshots_root(data_dir).join(snapshot_id)
}

fn manifest_aad(manifest: &SnapshotManifest) -> Vec<u8> {
    manifest_aad_parts(
        &manifest.id,
        manifest.generation,
        manifest.schema_version,
        &manifest.db_sha256,
        &manifest.referenced_blobs_sha256,
    )
}

fn manifest_aad_parts(
    id: &str,
    generation: u64,
    schema_version: i64,
    db_sha256: &str,
    blobs_sha256: &str,
) -> Vec<u8> {
    format!(
        "anchor-vault-snapshot-manifest:v1\n{id}\n{generation}\n{schema_version}\n{db_sha256}\n{blobs_sha256}"
    )
    .into_bytes()
}

fn copy_db_with_sha256(src: &Path, tmp: &Path) -> Result<String, String> {
    let mut reader = fs::File::open(src)
        .map_err(|err| format!("打开待快照数据库 {} 失败: {err}", src.display()))?;
    let mut writer = fs::File::create(tmp)
        .map_err(|err| format!("创建快照临时文件 {} 失败: {err}", tmp.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|err| format!("读取数据库失败: {err}"))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        writer
            .write_all(&buffer[..read])
            .map_err(|err| format!("写入快照临时文件失败: {err}"))?;
    }
    writer
        .sync_all()
        .map_err(|err| format!("刷盘快照临时文件失败: {err}"))?;
    Ok(crypto::hex_encode(&hasher.finalize()))
}

fn schema_version(db: &SqlCipherDb) -> Result<i64, String> {
    db.query_i64(
        "SELECT COALESCE(MAX(CAST(value AS INTEGER)), 0) FROM _meta WHERE key = 'schema_version';",
    )
    .map_err(|err| format!("读取 schema_version 失败: {err}"))
}

/// 创建一份同代次一致快照的全部磁盘产物（**不写** `snapshot_records`）。
#[allow(clippy::too_many_arguments)]
pub fn create_snapshot_artifacts(
    db: &SqlCipherDb,
    cold: &ColdStore,
    data_dir: &Path,
    keys: &VaultMasterKeys,
    hkdf_salt: &[u8; SALT_LEN],
    source_envelope: Option<&VaultEnvelope>,
    kind: SnapshotKind,
    label: Option<&str>,
    now_ms: i64,
) -> Result<repo::snapshots::SnapshotRecord, String> {
    // 1. WAL 必须已静默截断；该方法内部已强制 (0,0,0)。
    db.checkpoint_truncate_quiesced()
        .map_err(|err| format!("WAL 未静默，拒绝发布快照: {err}"))?;

    let schema_version = schema_version(db)?;
    let generation = source_envelope.map(|item| item.generation).unwrap_or(0);

    // 2. 收集当前活跃库全部引用冷块，逐一校验磁盘存在；缺任一块拒发。
    let mut referenced_blobs: Vec<String> = repo::snapshots::collect_live_cold_blob_ids(db)?
        .into_iter()
        .collect();
    referenced_blobs.sort();
    for blob_id in &referenced_blobs {
        cold.stat(blob_id).map_err(|err| {
            format!("快照拒绝发布：引用冷块 {blob_id} 缺失或损坏（{err}）")
        })?;
    }

    // 3. 目标目录与稳定 ID。
    let sequence = SNAPSHOT_SEQ.fetch_add(1, Ordering::SeqCst);
    let snapshot_id = format!("snap_{now_ms}_{sequence:04}");
    let dir = snapshot_dir(data_dir, &snapshot_id);
    if dir.exists() {
        return Err(format!("快照目录已存在: {}", dir.display()));
    }
    fs::create_dir_all(&dir)
        .map_err(|err| format!("创建快照目录 {} 失败: {err}", dir.display()))?;

    let result = (|| -> Result<repo::snapshots::SnapshotRecord, String> {
        // 4. 复制 vault.db（临时文件 + fsync + 原子改名）。
        let db_path = data_dir.join("vault.db");
        let snap_db_path = dir.join(SNAPSHOT_DB_FILE);
        let tmp_db_path = dir.join(".vault.db.tmp");
        let db_sha256 = copy_db_with_sha256(&db_path, &tmp_db_path)?;
        fs::rename(&tmp_db_path, &snap_db_path)
            .map_err(|err| format!("原子落盘快照数据库失败: {err}"))?;

        // 5. 复制同代信封。
        let snap_envelope_path = dir.join(SNAPSHOT_ENVELOPE_FILE);
        match source_envelope {
            Some(source) => source
                .save_atomic_locked(&snap_envelope_path)
                .map_err(|err| format!("写入快照信封失败: {err}"))?,
            None => {
                let primary = data_dir.join(envelope::ENVELOPE_FILE);
                if primary.is_file() {
                    let bytes = fs::read(&primary)
                        .map_err(|err| format!("读取主信封失败: {err}"))?;
                    envelope::write_atomic_synced(&snap_envelope_path, &bytes)
                        .map_err(|err| format!("写入快照信封失败: {err}"))?;
                }
            }
        }

        // 6. 引用冷块清单与 AEAD 封签。
        let blobs_bytes = serde_json::to_vec(&referenced_blobs)
            .map_err(|err| format!("序列化引用冷块清单失败: {err}"))?;
        envelope::write_atomic_synced(
            &dir.join(SNAPSHOT_REFERENCED_BLOBS_FILE),
            &blobs_bytes,
        )
        .map_err(|err| format!("写入引用冷块清单失败: {err}"))?;

        let manifest = SnapshotManifest {
            format_version: SNAPSHOT_MANIFEST_FORMAT_VERSION,
            id: snapshot_id.clone(),
            kind,
            generation,
            schema_version,
            db_sha256: db_sha256.clone(),
            referenced_blobs_sha256: crypto::sha256_hex(&blobs_bytes),
            referenced_blobs: referenced_blobs.clone(),
            created_at: now_ms,
            label: label.map(|value| value.to_string()),
            db_key_sealed_b64: String::new(),
        };
        let backup_key = keys
            .derive_backup_key(hkdf_salt)
            .map_err(|err| format!("派生快照封签密钥失败: {err}"))?;
        let aad = manifest_aad(&manifest);
        let sealed_db_key = crypto::seal(&backup_key, &aad, &keys.db_key[..])
            .map_err(|err| format!("封装快照数据库密钥失败: {err}"))?;
        let manifest = SnapshotManifest {
            db_key_sealed_b64: base64_encode(&sealed_db_key),
            ..manifest
        };
        let manifest_bytes = serde_json::to_vec(&manifest)
            .map_err(|err| format!("序列化快照清单失败: {err}"))?;
        envelope::write_atomic_synced(&dir.join(SNAPSHOT_MANIFEST_FILE), &manifest_bytes)
            .map_err(|err| format!("写入快照清单失败: {err}"))?;

        let seal = crypto::seal(
            &backup_key,
            &manifest_aad(&manifest),
            &manifest_bytes,
        )
        .map_err(|err| format!("加密快照清单失败: {err}"))?;
        envelope::write_atomic_synced(&dir.join(SNAPSHOT_MANIFEST_SEAL_FILE), &seal)
            .map_err(|err| format!("写入快照清单封签失败: {err}"))?;

        // 7. 发布前四重取证：非明文头 / 无钥拒 / 错钥拒 / integrity_check ok。
        SqlCipherDb::verify_encrypted_sqlite_file(&snap_db_path, keys.db_key.as_ref())
            .map_err(|err| format!("快照数据库验密失败，拒绝发布: {err}"))?;

        let size_bytes = fs::metadata(&snap_db_path)
            .map_err(|err| format!("读取快照数据库大小失败: {err}"))?
            .len();

        Ok(repo::snapshots::SnapshotRecord {
            id: snapshot_id.clone(),
            generation,
            kind,
            schema_version,
            file_name: SNAPSHOT_DB_FILE.to_string(),
            db_sha256,
            referenced_blobs,
            envelope_path: format!("{SNAPSHOTS_DIR}/{snapshot_id}/{SNAPSHOT_ENVELOPE_FILE}"),
            size_bytes,
            created_at: now_ms,
        })
    })();

    if result.is_err() {
        let _ = fs::remove_dir_all(&dir);
    }
    result
}

/// 写入 `snapshot_records` 并按 30 份滚动保留；返回 `(pruned_ids, retained_count)`。
///
/// 权威实现位于 `repo::snapshots`（契约要求的路径），此处保留同名转发。
pub use crate::core::storage::sqlcipher::repo::snapshots::insert_and_prune_snapshots;

/// 校验单个快照目录的清单与 AEAD 封签。
pub fn verify_snapshot_dir(
    dir: &Path,
    backup_key: &[u8; KEY_LEN],
) -> Result<SnapshotManifest, String> {
    let manifest_path = dir.join(SNAPSHOT_MANIFEST_FILE);
    let seal_path = dir.join(SNAPSHOT_MANIFEST_SEAL_FILE);
    let manifest_bytes = fs::read(&manifest_path)
        .map_err(|err| format!("读取快照清单 {} 失败: {err}", manifest_path.display()))?;
    let manifest: SnapshotManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|err| format!("解析快照清单 {} 失败: {err}", manifest_path.display()))?;
    let seal = fs::read(&seal_path)
        .map_err(|err| format!("读取快照封签 {} 失败: {err}", seal_path.display()))?;
    let opened = crypto::open(backup_key, &manifest_aad(&manifest), &seal)
        .map_err(|err| format!("快照清单验密失败（已中止 GC）: {err}"))?;
    if opened != manifest_bytes {
        return Err("快照清单与 AEAD 封签内容不一致（已中止 GC）".to_string());
    }
    let blobs_bytes = serde_json::to_vec(&manifest.referenced_blobs)
        .map_err(|err| format!("序列化快照引用冷块失败: {err}"))?;
    if crypto::sha256_hex(&blobs_bytes) != manifest.referenced_blobs_sha256 {
        return Err("快照引用冷块清单 SHA-256 不一致（已中止 GC）".to_string());
    }
    Ok(manifest)
}

/// 同一 `cold_root_key` 血统回滚：用备份密钥解封快照数据库密钥。
pub fn unwrap_snapshot_db_key(
    manifest: &SnapshotManifest,
    backup_key: &[u8; KEY_LEN],
) -> Result<[u8; KEY_LEN], String> {
    if manifest.db_key_sealed_b64.is_empty() {
        return Err("该快照未封装备份数据库密钥，请使用快照同代口令回滚".to_string());
    }
    let sealed = envelope::base64_decode(&manifest.db_key_sealed_b64)
        .map_err(|err| format!("快照数据库密钥封签解码失败: {err}"))?;
    let opened = crypto::open(backup_key, &manifest_aad(manifest), &sealed)
        .map_err(|err| format!("快照数据库密钥验密失败: {err}"))?;
    if opened.len() != KEY_LEN {
        return Err("快照数据库密钥长度非法".to_string());
    }
    let mut out = [0u8; KEY_LEN];
    out.copy_from_slice(&opened);
    Ok(out)
}

fn read_manifest_unverified(dir: &Path) -> Option<SnapshotManifest> {
    let bytes = fs::read(dir.join(SNAPSHOT_MANIFEST_FILE)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// 汇总磁盘全部存活快照引用的冷块。
///
/// * 任一快照目录清单损坏 / 封签验密失败 → `Err`（GC fail-closed）。
/// * 提供 `db` 时额外核对 `snapshot_records` 与磁盘清单一致，缺失即错。
pub fn collect_snapshot_cold_blob_ids(
    data_dir: &Path,
    backup_key: Option<&[u8; KEY_LEN]>,
    db: Option<&SqlCipherDb>,
) -> Result<HashSet<String>, String> {
    let root = snapshots_root(data_dir);
    let mut roots = HashSet::new();
    let mut disk_ids: HashSet<String> = HashSet::new();
    if root.is_dir() {
        let mut entries: Vec<PathBuf> = fs::read_dir(&root)
            .map_err(|err| format!("读取快照根目录 {} 失败: {err}", root.display()))?
            .filter_map(|entry| entry.ok().map(|item| item.path()))
            .collect();
        entries.sort();
        for dir in entries {
            let file_name = dir
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            if file_name.starts_with('.') {
                continue;
            }
            if !dir.is_dir() {
                continue;
            }
            if !dir.join(SNAPSHOT_MANIFEST_FILE).is_file() {
                return Err(format!(
                    "存活快照目录 {} 缺少 manifest.json，已中止 GC",
                    dir.display()
                ));
            }
            let manifest = match backup_key {
                Some(key) => verify_snapshot_dir(&dir, key)?,
                None => {
                    let manifest = read_manifest_unverified(&dir).ok_or_else(|| {
                        format!("快照清单 {} 解析失败，已中止 GC", dir.display())
                    })?;
                    let blobs_bytes = serde_json::to_vec(&manifest.referenced_blobs)
                        .map_err(|err| format!("序列化快照引用冷块失败: {err}"))?;
                    if crypto::sha256_hex(&blobs_bytes)
                        != manifest.referenced_blobs_sha256
                    {
                        return Err(format!(
                            "快照引用冷块清单 SHA-256 不一致: {}",
                            dir.display()
                        ));
                    }
                    manifest
                }
            };
            disk_ids.insert(manifest.id.clone());
            roots.extend(manifest.referenced_blobs.iter().cloned());
        }
    }

    if let Some(db) = db {
        if db
            .query_i64(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'snapshot_records';",
            )
            .unwrap_or(0)
            > 0
        {
            for record in repo::snapshots::list_snapshot_records(db)? {
                if !disk_ids.contains(&record.id) {
                    return Err(format!(
                        "snapshot_records 引用的快照 {} 在磁盘缺失，已中止 GC",
                        record.id
                    ));
                }
                // 记录与磁盘清单双源合并，宁可多保留也绝不误删。
                roots.extend(record.referenced_blobs);
            }
        }
    }

    Ok(roots)
}

/// 3 参数契约入口：用于无需备份密钥的只读场景（清单结构 + SHA 校验）。
#[allow(dead_code)]
pub fn collect_full_cold_root_set(
    db: &SqlCipherDb,
    cold: &ColdStore,
    data_dir: &Path,
) -> Result<HashSet<String>, String> {
    let _ = cold;
    let mut roots = repo::snapshots::collect_live_cold_blob_ids(db)?;
    roots.extend(collect_snapshot_cold_blob_ids(data_dir, None, Some(db))?);
    Ok(roots)
}

/// 生产入口：额外对每份快照清单做 AEAD 验密（任何篡改立即中止 GC）。
pub fn collect_full_cold_root_set_verified(
    db: &SqlCipherDb,
    cold: &ColdStore,
    data_dir: &Path,
    backup_key: &[u8; KEY_LEN],
) -> Result<HashSet<String>, String> {
    let _ = cold;
    let mut roots = repo::snapshots::collect_live_cold_blob_ids(db)?;
    roots.extend(collect_snapshot_cold_blob_ids(
        data_dir,
        Some(backup_key),
        Some(db),
    )?);
    Ok(roots)
}

/// 解锁自愈探查：按创建时间倒序返回指定类型快照内的 `vault.envelope`。
///
/// 快照损坏只影响候选顺序，绝不让解锁失败（解锁失败宁可报错也不删任何候选）。
pub fn latest_snapshot_envelopes(data_dir: &Path, kind: SnapshotKind) -> Vec<PathBuf> {
    let root = snapshots_root(data_dir);
    let Ok(entries) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut candidates: Vec<(i64, PathBuf)> = Vec::new();
    for dir in entries.filter_map(|entry| entry.ok().map(|item| item.path())) {
        if !dir.is_dir() {
            continue;
        }
        let Some(manifest) = read_manifest_unverified(&dir) else {
            continue;
        };
        if manifest.kind != kind {
            continue;
        }
        let envelope_path = dir.join(SNAPSHOT_ENVELOPE_FILE);
        if envelope_path.is_file() {
            candidates.push((manifest.created_at, envelope_path));
        }
    }
    candidates.sort_by(|left, right| right.0.cmp(&left.0));
    candidates.into_iter().map(|(_, path)| path).collect()
}
