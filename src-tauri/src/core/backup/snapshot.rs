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
use zeroize::Zeroizing;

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
    /// A-B2：快照目录内 `vault.envelope` 的 SHA-256，纳入 `manifest.seal` 认证。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub envelope_sha256: String,
}

pub fn snapshots_root(data_dir: &Path) -> PathBuf {
    data_dir.join(SNAPSHOTS_DIR)
}

pub fn snapshot_dir(data_dir: &Path, snapshot_id: &str) -> PathBuf {
    snapshots_root(data_dir).join(snapshot_id)
}

fn manifest_aad(manifest: &SnapshotManifest) -> Vec<u8> {
    if manifest.envelope_sha256.is_empty() {
        // 旧快照（无 envelope 绑定）使用历史 AAD，保持可读。
        return format!(
            "anchor-vault-snapshot-manifest:v1\n{}\n{}\n{}\n{}\n{}",
            manifest.id,
            manifest.generation,
            manifest.schema_version,
            manifest.db_sha256,
            manifest.referenced_blobs_sha256
        )
        .into_bytes();
    }
    format!(
        "anchor-vault-snapshot-manifest:v1\n{}\n{}\n{}\n{}\n{}\n{}",
        manifest.id,
        manifest.generation,
        manifest.schema_version,
        manifest.db_sha256,
        manifest.referenced_blobs_sha256,
        manifest.envelope_sha256
    )
    .into_bytes()
}

#[allow(dead_code)]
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

fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let mut file = fs::File::open(path)
        .map_err(|err| format!("读取 {} 失败: {err}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|err| format!("读取 {} 失败: {err}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(crypto::hex_encode(&hasher.finalize()))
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

    // 3. 目标目录与稳定 ID：先在 `.staging-<id>` 完整构建，四重验密通过后
    //    再原子重命名发布，任何中途失败都不会暴露半成品快照目录。
    let sequence = SNAPSHOT_SEQ.fetch_add(1, Ordering::SeqCst);
    let snapshot_id = format!("snap_{now_ms}_{sequence:04}");
    let dir = snapshot_dir(data_dir, &snapshot_id);
    if dir.exists() {
        return Err(format!("快照目录已存在: {}", dir.display()));
    }
    let root = snapshots_root(data_dir);
    fs::create_dir_all(&root)
        .map_err(|err| format!("创建快照根目录 {} 失败: {err}", root.display()))?;
    let staging = root.join(format!(".staging-{snapshot_id}"));
    if staging.exists() {
        return Err(format!("快照暂存目录已存在: {}", staging.display()));
    }
    fs::create_dir_all(&staging)
        .map_err(|err| format!("创建快照暂存目录 {} 失败: {err}", staging.display()))?;

    let result = (|| -> Result<repo::snapshots::SnapshotRecord, String> {
        // 4. 复制 vault.db（临时文件 + fsync + 原子改名）。
        let db_path = data_dir.join("vault.db");
        let snap_db_path = staging.join(SNAPSHOT_DB_FILE);
        let tmp_db_path = staging.join(".vault.db.tmp");
        let db_sha256 = copy_db_with_sha256(&db_path, &tmp_db_path)?;
        fs::rename(&tmp_db_path, &snap_db_path)
            .map_err(|err| format!("原子落盘快照数据库失败: {err}"))?;

        // 5. 复制同代信封，并把其 SHA-256 纳入 manifest 认证。
        let snap_envelope_path = staging.join(SNAPSHOT_ENVELOPE_FILE);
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
        let envelope_bytes = fs::read(&snap_envelope_path)
            .map_err(|err| format!("读取快照信封失败: {err}"))?;
        let envelope_sha256 = crypto::sha256_hex(&envelope_bytes);

        // 6. 引用冷块清单与 AEAD 封签。
        let blobs_bytes = serde_json::to_vec(&referenced_blobs)
            .map_err(|err| format!("序列化引用冷块清单失败: {err}"))?;
        envelope::write_atomic_synced(
            &staging.join(SNAPSHOT_REFERENCED_BLOBS_FILE),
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
            envelope_sha256: envelope_sha256.clone(),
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
        envelope::write_atomic_synced(&staging.join(SNAPSHOT_MANIFEST_FILE), &manifest_bytes)
            .map_err(|err| format!("写入快照清单失败: {err}"))?;

        let seal = crypto::seal(
            &backup_key,
            &manifest_aad(&manifest),
            &manifest_bytes,
        )
        .map_err(|err| format!("加密快照清单失败: {err}"))?;
        envelope::write_atomic_synced(&staging.join(SNAPSHOT_MANIFEST_SEAL_FILE), &seal)
            .map_err(|err| format!("写入快照清单封签失败: {err}"))?;

        // 7. 发布前四重取证：非明文头 / 无钥拒 / 错钥拒 / integrity_check ok。
        SqlCipherDb::verify_encrypted_sqlite_file(&snap_db_path, keys.db_key.as_ref())
            .map_err(|err| format!("快照数据库验密失败，拒绝发布: {err}"))?;

        let size_bytes = fs::metadata(&snap_db_path)
            .map_err(|err| format!("读取快照数据库大小失败: {err}"))?
            .len();

        // 8. 发布前再次对全部引用冷块做真验密（头完整但密文损坏也拒绝）。
        for blob_id in &referenced_blobs {
            cold.verify_blob_integrity(blob_id).map_err(|err| {
                format!("快照拒绝发布：引用冷块 {blob_id} 验真失败（{err}）")
            })?;
        }

        // 9. 原子发布整个快照目录。
        fs::rename(&staging, &dir)
            .map_err(|err| format!("原子发布快照目录 {} 失败: {err}", dir.display()))?;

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
        if let Err(cleanup_err) = fs::remove_dir_all(&staging) {
            if cleanup_err.kind() != std::io::ErrorKind::NotFound {
                return Err(format!(
                    "快照构建失败且清理暂存目录 {} 失败: {cleanup_err}",
                    staging.display()
                ));
            }
        }
    }
    result
}

/// 写入 `snapshot_records` 并按 30 份滚动保留；返回 `(pruned_ids, retained_count)`。
///
/// 权威实现位于 `repo::snapshots`（契约要求的路径），此处保留同名转发。
pub use crate::core::storage::sqlcipher::repo::snapshots::insert_and_prune_snapshots;

/// 校验单个快照目录的清单与 AEAD 封签。
///
/// fail-closed：目录名必须与清单 `id` 一致，`vault.db` / `vault.envelope` /
/// `referenced_blobs.json` / `manifest.seal` 必须齐全；清单绑定的
/// `envelope_sha256` 与 `referenced_blobs.json` 内容必须逐字匹配。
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
    let dir_name = dir
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    if dir_name != manifest.id {
        return Err(format!(
            "快照目录名 {dir_name} 与清单 ID {} 不一致（已中止）",
            manifest.id
        ));
    }
    for required in [
        SNAPSHOT_DB_FILE,
        SNAPSHOT_ENVELOPE_FILE,
        SNAPSHOT_REFERENCED_BLOBS_FILE,
        SNAPSHOT_MANIFEST_SEAL_FILE,
    ] {
        let path = dir.join(required);
        if !path.is_file() {
            return Err(format!(
                "快照目录 {} 缺少 {required}（已中止）",
                dir.display()
            ));
        }
    }
    let seal = fs::read(&seal_path)
        .map_err(|err| format!("读取快照封签 {} 失败: {err}", seal_path.display()))?;
    let opened = crypto::open(backup_key, &manifest_aad(&manifest), &seal)
        .map_err(|err| format!("快照清单验密失败（已中止 GC）: {err}"))?;
    if opened != manifest_bytes {
        return Err("快照清单与 AEAD 封签内容不一致（已中止 GC）".to_string());
    }
    let refs_bytes = fs::read(dir.join(SNAPSHOT_REFERENCED_BLOBS_FILE))
        .map_err(|err| format!("读取快照引用冷块清单失败: {err}"))?;
    let refs_expected = serde_json::to_vec(&manifest.referenced_blobs)
        .map_err(|err| format!("序列化快照引用冷块失败: {err}"))?;
    if crypto::sha256_hex(&refs_bytes) != manifest.referenced_blobs_sha256
        || refs_bytes != refs_expected
    {
        return Err("快照引用冷块清单 SHA-256 不一致（已中止 GC）".to_string());
    }
    if !manifest.envelope_sha256.is_empty() {
        let envelope_bytes = fs::read(dir.join(SNAPSHOT_ENVELOPE_FILE))
            .map_err(|err| format!("读取快照信封失败: {err}"))?;
        if crypto::sha256_hex(&envelope_bytes) != manifest.envelope_sha256 {
            return Err("快照 vault.envelope 与清单封签 SHA-256 不一致（已中止）".to_string());
        }
    }
    let db_bytes_sha = sha256_file_hex(&dir.join(SNAPSHOT_DB_FILE))?;
    if db_bytes_sha != manifest.db_sha256 {
        return Err("快照 vault.db SHA-256 与清单不一致（已中止）".to_string());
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
    let opened = Zeroizing::new(
        crypto::open(backup_key, &manifest_aad(manifest), &sealed)
            .map_err(|err| format!("快照数据库密钥验密失败: {err}"))?,
    );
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
        let mut entries: Vec<PathBuf> = Vec::new();
        for entry in fs::read_dir(&root)
            .map_err(|err| format!("读取快照根目录 {} 失败: {err}", root.display()))?
        {
            let entry = entry
                .map_err(|err| format!("读取快照根目录 {} 目录项失败: {err}", root.display()))?;
            entries.push(entry.path());
        }
        entries.sort();
        for dir in entries {
            let file_name = dir
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            if file_name.starts_with('.') {
                return Err(format!(
                    "快照根目录存在隐藏/暂存项 {file_name}（未清理，已中止 GC）"
                ));
            }
            if !dir.is_dir() {
                return Err(format!(
                    "快照根目录存在非目录项 {}（已中止 GC）",
                    dir.display()
                ));
            }
            for required in [
                SNAPSHOT_DB_FILE,
                SNAPSHOT_ENVELOPE_FILE,
                SNAPSHOT_REFERENCED_BLOBS_FILE,
                SNAPSHOT_MANIFEST_SEAL_FILE,
            ] {
                if !dir.join(required).is_file() {
                    return Err(format!(
                        "存活快照目录 {} 缺少 {required}，已中止 GC",
                        dir.display()
                    ));
                }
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
                    if manifest.id != file_name {
                        return Err(format!(
                            "快照目录名 {file_name} 与清单 ID {} 不一致，已中止 GC",
                            manifest.id
                        ));
                    }
                    let refs_bytes = fs::read(dir.join(SNAPSHOT_REFERENCED_BLOBS_FILE))
                        .map_err(|err| format!("读取快照引用冷块清单失败: {err}"))?;
                    let blobs_bytes = serde_json::to_vec(&manifest.referenced_blobs)
                        .map_err(|err| format!("序列化快照引用冷块失败: {err}"))?;
                    if crypto::sha256_hex(&refs_bytes) != manifest.referenced_blobs_sha256
                        || refs_bytes != blobs_bytes
                    {
                        return Err(format!(
                            "快照引用冷块清单 SHA-256 不一致: {}",
                            dir.display()
                        ));
                    }
                    if !manifest.envelope_sha256.is_empty() {
                        let envelope_bytes = fs::read(dir.join(SNAPSHOT_ENVELOPE_FILE))
                            .map_err(|err| format!("读取快照信封失败: {err}"))?;
                        if crypto::sha256_hex(&envelope_bytes) != manifest.envelope_sha256 {
                            return Err(format!(
                                "快照 vault.envelope SHA-256 与清单不一致: {}",
                                dir.display()
                            ));
                        }
                    }
                    manifest
                }
            };
            if !disk_ids.insert(manifest.id.clone()) {
                return Err(format!(
                    "快照清单 ID {} 在磁盘重复出现（同 ID 错路径），已中止 GC",
                    manifest.id
                ));
            }
            roots.extend(manifest.referenced_blobs.iter().cloned());
        }
    }

    if let Some(db) = db {
        if db
            .query_i64(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'snapshot_records';",
            )
            .map_err(|err| format!("探测 snapshot_records 失败: {err}"))?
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

/// 启动/打开会话时清理残留 `.staging-*` 目录；清理失败必须向上返回 `Err`。
pub fn cleanup_staging_dirs(data_dir: &Path) -> Result<u64, String> {
    let root = snapshots_root(data_dir);
    if !root.is_dir() {
        return Ok(0);
    }
    let mut removed = 0u64;
    for entry in fs::read_dir(&root)
        .map_err(|err| format!("读取快照根目录 {} 失败: {err}", root.display()))?
    {
        let entry =
            entry.map_err(|err| format!("读取快照暂存目录项失败: {err}"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(".staging-") {
            continue;
        }
        let path = entry.path();
        fs::remove_dir_all(&path).map_err(|err| {
            format!("清理快照暂存目录 {} 失败: {err}", path.display())
        })?;
        removed += 1;
    }
    Ok(removed)
}

/// A-B13：以磁盘已验真快照为唯一真源重建 `snapshot_records`。
///
/// 恢复历史库 / `.avbackup` 后调用：删除记录表中磁盘已不存在或不属于本
/// `vault_id` 的条目，补齐磁盘上仍存活且验真通过的快照，并维持 30 份上限。
pub fn resync_snapshot_records(
    db: &SqlCipherDb,
    data_dir: &Path,
    backup_key: &[u8; KEY_LEN],
    vault_id: &str,
    max_retained: u32,
) -> Result<u64, String> {
    if db
        .query_i64(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'snapshot_records';",
        )
        .map_err(|err| format!("探测 snapshot_records 失败: {err}"))?
        == 0
    {
        return Ok(0);
    }
    let root = snapshots_root(data_dir);
    let mut records = Vec::new();
    if root.is_dir() {
        let mut entries: Vec<PathBuf> = Vec::new();
        for entry in fs::read_dir(&root)
            .map_err(|err| format!("读取快照根目录 {} 失败: {err}", root.display()))?
        {
            let entry = entry
                .map_err(|err| format!("读取快照根目录项失败: {err}"))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(".staging-") {
                return Err(format!(
                    "存在未清理的快照暂存目录 {name}，拒绝重建目录表"
                ));
            }
            entries.push(entry.path());
        }
        entries.sort();
        for dir in entries {
            if !dir.is_dir() {
                return Err(format!(
                    "快照根目录存在非目录项 {}，拒绝重建目录表",
                    dir.display()
                ));
            }
            read_manifest_unverified(&dir)
                .ok_or_else(|| format!("快照清单 {} 解析失败，拒绝重建目录表", dir.display()))?;
            let envelope = VaultEnvelope::load(&dir.join(SNAPSHOT_ENVELOPE_FILE))
                .map_err(|err| format!("读取快照信封失败: {err}"))?;
            let belongs = envelope.version == envelope::ENVELOPE_VERSION_V2
                && envelope.vault_id.as_deref() == Some(vault_id);
            if !belongs {
                fs::remove_dir_all(&dir).map_err(|err| {
                    format!("清理不属于当前金库的快照目录 {} 失败: {err}", dir.display())
                })?;
                continue;
            }
            let manifest = verify_snapshot_dir(&dir, backup_key)?;
            let size_bytes = fs::metadata(dir.join(SNAPSHOT_DB_FILE))
                .map_err(|err| format!("读取快照数据库大小失败: {err}"))?
                .len();
            records.push(repo::snapshots::SnapshotRecord {
                id: manifest.id.clone(),
                generation: manifest.generation,
                kind: manifest.kind,
                schema_version: manifest.schema_version,
                file_name: SNAPSHOT_DB_FILE.to_string(),
                db_sha256: manifest.db_sha256.clone(),
                referenced_blobs: manifest.referenced_blobs.clone(),
                envelope_path: format!(
                    "{SNAPSHOTS_DIR}/{}/{SNAPSHOT_ENVELOPE_FILE}",
                    manifest.id
                ),
                size_bytes,
                created_at: manifest.created_at,
            });
        }
    }

    db.execute_batch("DELETE FROM snapshot_records;")
        .map_err(|err| format!("清空 snapshot_records 失败: {err}"))?;
    for record in &records {
        repo::snapshots::insert_snapshot_record(db, record)?;
    }
    let (pruned, retained) =
        repo::snapshots::prune_snapshot_records(db, max_retained)?;
    for item in pruned {
        let dir = root.join(&item.id);
        if dir.exists() {
            fs::remove_dir_all(&dir).map_err(|err| {
                format!("裁剪快照目录 {} 失败: {err}", dir.display())
            })?;
        }
    }
    Ok(retained)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::crypto::KEY_LEN;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-snapshot-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_fake_snapshot(
        data_dir: &Path,
        id: &str,
        backup_key: &[u8; KEY_LEN],
    ) -> PathBuf {
        let dir = snapshot_dir(data_dir, id);
        fs::create_dir_all(&dir).unwrap();
        let db_bytes = b"encrypted-sqlcipher-database";
        fs::write(dir.join(SNAPSHOT_DB_FILE), db_bytes).unwrap();
        let envelope_bytes = b"{\"version\":2}";
        fs::write(dir.join(SNAPSHOT_ENVELOPE_FILE), envelope_bytes).unwrap();
        let blobs_bytes = serde_json::to_vec(&Vec::<String>::new()).unwrap();
        fs::write(dir.join(SNAPSHOT_REFERENCED_BLOBS_FILE), &blobs_bytes).unwrap();
        let manifest = SnapshotManifest {
            format_version: 1,
            id: id.to_string(),
            kind: SnapshotKind::Manual,
            generation: 1,
            schema_version: 6,
            db_sha256: crypto::sha256_hex(db_bytes),
            referenced_blobs_sha256: crypto::sha256_hex(&blobs_bytes),
            referenced_blobs: Vec::new(),
            created_at: 1,
            label: None,
            db_key_sealed_b64: String::new(),
            envelope_sha256: crypto::sha256_hex(envelope_bytes),
        };
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        fs::write(dir.join(SNAPSHOT_MANIFEST_FILE), &manifest_bytes).unwrap();
        let seal = crypto::seal(backup_key, &manifest_aad(&manifest), &manifest_bytes).unwrap();
        fs::write(dir.join(SNAPSHOT_MANIFEST_SEAL_FILE), &seal).unwrap();
        dir
    }

    #[test]
    fn verify_snapshot_dir_rejects_envelope_tamper_and_missing_files() {
        let data_dir = temp_dir("verify");
        let backup_key = [42u8; KEY_LEN];
        let id = "snap_1_0001";
        let dir = write_fake_snapshot(&data_dir, id, &backup_key);
        let manifest = verify_snapshot_dir(&dir, &backup_key).unwrap();
        assert_eq!(manifest.id, id);
        assert_eq!(manifest.schema_version, 6);

        fs::write(dir.join(SNAPSHOT_ENVELOPE_FILE), b"tampered-envelope").unwrap();
        assert!(
            verify_snapshot_dir(&dir, &backup_key).is_err(),
            "篡改快照 vault.envelope 必须被 SHA-256 硬拒"
        );

        let dir2 = write_fake_snapshot(&data_dir, "snap_2_0002", &backup_key);
        fs::remove_file(dir2.join(SNAPSHOT_DB_FILE)).unwrap();
        assert!(verify_snapshot_dir(&dir2, &backup_key).is_err(), "缺少 vault.db 必须拒绝");

        let wrong_name = snapshot_dir(&data_dir, "snap_3_0003");
        let source = write_fake_snapshot(&data_dir, "snap_4_0004", &backup_key);
        fs::rename(&source, &wrong_name).unwrap();
        assert!(
            verify_snapshot_dir(&wrong_name, &backup_key).is_err(),
            "目录名与清单 ID 不一致必须拒绝"
        );
        let _ = fs::remove_dir_all(&data_dir);
    }

    #[test]
    fn staging_cleanup_and_gc_fail_closed_on_hidden_residue() {
        let data_dir = temp_dir("staging");
        let root = snapshots_root(&data_dir);
        fs::create_dir_all(root.join(".staging-snap_9")).unwrap();
        assert_eq!(cleanup_staging_dirs(&data_dir).unwrap(), 1);
        assert!(!root.join(".staging-snap_9").exists());

        fs::create_dir_all(root.join(".staging-leftover")).unwrap();
        assert!(
            collect_snapshot_cold_blob_ids(&data_dir, None, None).is_err(),
            "残留 .staging 目录必须让 GC fail-closed"
        );
        let _ = fs::remove_dir_all(&data_dir);
    }
}
