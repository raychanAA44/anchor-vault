//! 便携 `.avbackup` 导出与 24 词异机恢复。
//!
//! 导出使用 SQLCipher 显式独立密钥 `ATTACH ... KEY` + `sqlcipher_export`，
//! **严禁** `VACUUM INTO` 或 SQLite Online Backup API。恢复侧对所有 ZIP 条目
//! 做路径穿越与解压炸弹双重防护。

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::core::crypto::{self, VaultMasterKeys, KEY_LEN, SALT_LEN};
use crate::core::storage::cold::ColdStore;
use crate::core::storage::envelope::{self, VaultEnvelope};
use crate::core::storage::sqlcipher::repo;
use crate::core::storage::sqlcipher::SqlCipherDb;

pub const AVBACKUP_FORMAT_VERSION: u32 = 1;
pub const AVBACKUP_ENTRY_DB: &str = "vault.db";
pub const AVBACKUP_ENTRY_ENVELOPE: &str = "envelope.json";
pub const AVBACKUP_ENTRY_MANIFEST: &str = "manifest.json";
pub const AVBACKUP_ENTRY_MANIFEST_SEAL: &str = "manifest.seal";
pub const AVBACKUP_BLOBS_PREFIX: &str = "blobs/";
pub const AVBACKUP_SINGLE_ENTRY_LIMIT: u64 = 256 * 1024 * 1024;
pub const AVBACKUP_TOTAL_LIMIT: u64 = 512 * 1024 * 1024;

static STAGING_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AvBackupBlobEntry {
    pub blob_id: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AvBackupManifest {
    pub format_version: u32,
    pub generation: u64,
    pub schema_version: i64,
    pub db_sha256: String,
    pub created_at: i64,
    pub blobs: Vec<AvBackupBlobEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportAvBackupOutcome {
    pub output_path: String,
    pub generation: u64,
    pub schema_version: i64,
    pub db_sha256: String,
    pub blob_count: u64,
    pub total_bytes: u64,
    pub cipher_integrity_ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreAvBackupOutcome {
    pub generation: u64,
    pub schema_version: i64,
    pub restored_blob_count: u64,
    pub recast_device_id: Option<String>,
    pub cipher_integrity_ok: bool,
}

fn manifest_aad(manifest: &AvBackupManifest) -> Vec<u8> {
    format!(
        "anchor-vault-avbackup-manifest:v1\n{}\n{}\n{}",
        manifest.generation, manifest.schema_version, manifest.db_sha256
    )
    .into_bytes()
}

fn staging_dir(data_dir: &Path, label: &str) -> Result<PathBuf, String> {
    let seq = STAGING_SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = data_dir.join(format!(".avb-{label}-{}-{seq}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir)
            .map_err(|err| format!("清理残留暂存目录失败: {err}"))?;
    }
    fs::create_dir_all(&dir)
        .map_err(|err| format!("创建暂存目录 {} 失败: {err}", dir.display()))?;
    Ok(dir)
}

fn replace_file_atomic(source: &Path, dest: &Path) -> Result<(), String> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("创建目标目录 {} 失败: {err}", parent.display()))?;
    }
    let previous = dest.with_file_name(format!(
        ".{}.prev",
        dest.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "avbackup".to_string())
    ));
    let _ = fs::remove_file(&previous);
    let had_previous = dest.exists();
    if had_previous {
        fs::rename(dest, &previous)
            .map_err(|err| format!("暂存旧目标文件失败: {err}"))?;
    }
    match fs::rename(source, dest) {
        Ok(()) => {
            let _ = fs::remove_file(&previous);
            Ok(())
        }
        Err(err) => {
            if had_previous {
                let _ = fs::rename(&previous, dest);
            }
            Err(format!("原子替换 {} 失败: {err}", dest.display()))
        }
    }
}

fn sha256_file(path: &Path) -> Result<String, String> {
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

fn schema_version(db: &SqlCipherDb) -> Result<i64, String> {
    db.query_i64(
        "SELECT COALESCE(MAX(CAST(value AS INTEGER)), 0) FROM _meta WHERE key = 'schema_version';",
    )
    .map_err(|err| format!("读取 schema_version 失败: {err}"))
}

fn sql_string_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// 使用 SQLCipher 独立密钥将当前库导出到临时 `.db`。
fn export_database_with_backup_key(
    db: &SqlCipherDb,
    target: &Path,
    backup_key: &[u8; KEY_LEN],
) -> Result<(), String> {
    if target.exists() {
        let _ = fs::remove_file(target);
    }
    let key_hex = Zeroizing::new(crypto::hex_encode(backup_key));
    let attach = Zeroizing::new(format!(
        "ATTACH DATABASE {} AS avb KEY \"x'{}'\";",
        sql_string_literal(&target.to_string_lossy()),
        key_hex.as_str()
    ));
    db.execute_batch(attach.as_str())
        .map_err(|err| format!("ATTACH 导出库失败: {err}"))?;
    let exported = (|| -> Result<(), String> {
        db.execute_batch("SELECT sqlcipher_export('avb');")
            .map_err(|err| format!("sqlcipher_export 失败: {err}"))?;
        Ok(())
    })();
    let detached = db
        .execute_batch("DETACH DATABASE avb;")
        .map_err(|err| format!("DETACH 导出库失败: {err}"));
    exported.and(detached)
}

#[allow(clippy::too_many_arguments)]
pub fn export_avbackup(
    data_dir: &Path,
    db: &SqlCipherDb,
    cold: &ColdStore,
    keys: &VaultMasterKeys,
    hkdf_salt: &[u8; SALT_LEN],
    source_envelope: &VaultEnvelope,
    output_path: &Path,
    include_cold_blobs: bool,
    now_ms: i64,
) -> Result<ExportAvBackupOutcome, String> {
    db.checkpoint_truncate_quiesced()
        .map_err(|err| format!("WAL 未静默，拒绝导出备份: {err}"))?;
    let schema_version = schema_version(db)?;
    let generation = source_envelope.generation;

    let mut referenced: Vec<String> = repo::snapshots::collect_live_cold_blob_ids(db)?
        .into_iter()
        .collect();
    referenced.sort();
    for blob_id in &referenced {
        cold.stat(blob_id)
            .map_err(|err| format!("导出备份失败：引用冷块 {blob_id} 缺失（{err}）"))?;
    }

    let backup_key = keys
        .derive_backup_key(hkdf_salt)
        .map_err(|err| format!("派生备份密钥失败: {err}"))?;
    let staging = staging_dir(data_dir, "export")?;
    let result = (|| -> Result<ExportAvBackupOutcome, String> {
        let exported_db = staging.join("export.db");
        export_database_with_backup_key(db, &exported_db, &backup_key)?;
        SqlCipherDb::verify_encrypted_sqlite_file(&exported_db, &backup_key[..])
            .map_err(|err| format!("导出库验密失败: {err}"))?;
        let db_sha256 = sha256_file(&exported_db)?;

        let envelope_bytes = serde_json::to_vec(source_envelope)
            .map_err(|err| format!("序列化信封失败: {err}"))?;

        let mut blob_entries = Vec::new();
        if include_cold_blobs {
            for blob_id in &referenced {
                let source = cold.path_for(blob_id);
                let sha256 = sha256_file(&source)?;
                blob_entries.push(AvBackupBlobEntry {
                    blob_id: blob_id.clone(),
                    sha256,
                });
            }
        }

        let manifest = AvBackupManifest {
            format_version: AVBACKUP_FORMAT_VERSION,
            generation,
            schema_version,
            db_sha256: db_sha256.clone(),
            created_at: now_ms,
            blobs: blob_entries.clone(),
        };
        let manifest_bytes = serde_json::to_vec(&manifest)
            .map_err(|err| format!("序列化备份清单失败: {err}"))?;
        let seal = crypto::seal(&backup_key, &manifest_aad(&manifest), &manifest_bytes)
            .map_err(|err| format!("加密备份清单失败: {err}"))?;

        let parent = output_path
            .parent()
            .ok_or_else(|| "输出路径缺少父目录".to_string())?;
        fs::create_dir_all(parent)
            .map_err(|err| format!("创建输出目录失败: {err}"))?;
        let tmp_zip = output_path.with_file_name(format!(
            ".{}.{}.tmp",
            output_path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| "avbackup".to_string()),
            std::process::id()
        ));
        {
            let file = fs::File::create(&tmp_zip)
                .map_err(|err| format!("创建临时备份包失败: {err}"))?;
            let mut zip = ZipWriter::new(file);
            let options = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated);
            let write_file = |name: &str, path: &Path, zip: &mut ZipWriter<fs::File>| {
                zip.start_file(name, options)
                    .map_err(|err| format!("写入 ZIP 条目 {name} 失败: {err}"))?;
                let mut input = fs::File::open(path)
                    .map_err(|err| format!("读取 {} 失败: {err}", path.display()))?;
                std::io::copy(&mut input, zip)
                    .map_err(|err| format!("压缩 {name} 失败: {err}"))?;
                Ok::<(), String>(())
            };
            write_file(AVBACKUP_ENTRY_DB, &exported_db, &mut zip)?;
            if include_cold_blobs {
                for blob_id in &referenced {
                    let name = format!("{AVBACKUP_BLOBS_PREFIX}{blob_id}.blob");
                    write_file(&name, &cold.path_for(blob_id), &mut zip)?;
                }
            }
            let write_bytes = |name: &str, bytes: &[u8], zip: &mut ZipWriter<fs::File>| {
                zip.start_file(name, options)
                    .map_err(|err| format!("写入 ZIP 条目 {name} 失败: {err}"))?;
                zip.write_all(bytes)
                    .map_err(|err| format!("写入 ZIP 条目 {name} 失败: {err}"))
            };
            write_bytes(AVBACKUP_ENTRY_ENVELOPE, &envelope_bytes, &mut zip)?;
            write_bytes(AVBACKUP_ENTRY_MANIFEST, &manifest_bytes, &mut zip)?;
            write_bytes(AVBACKUP_ENTRY_MANIFEST_SEAL, &seal, &mut zip)?;
            let file = zip.finish()
                .map_err(|err| format!("完成 ZIP 打包失败: {err}"))?;
            file.sync_all()
                .map_err(|err| format!("刷盘备份包失败: {err}"))?;
        }

        let total_bytes = fs::metadata(&tmp_zip)
            .map_err(|err| format!("读取备份包大小失败: {err}"))?
            .len();
        replace_file_atomic(&tmp_zip, output_path)?;
        Ok(ExportAvBackupOutcome {
            output_path: output_path.to_string_lossy().into_owned(),
            generation,
            schema_version,
            db_sha256,
            blob_count: blob_entries.len() as u64,
            total_bytes,
            cipher_integrity_ok: true,
        })
    })();
    let _ = fs::remove_dir_all(&staging);
    result
}

fn is_safe_entry_name(name: &str) -> bool {
    if name.is_empty() || name.contains('\0') || name.contains('\\') {
        return false;
    }
    if name.starts_with('/') {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("blobs/") {
        let rest = &name["blobs/".len()..];
        let Some(stem) = rest.strip_suffix(".blob") else {
            return false;
        };
        return stem.len() == 64
            && stem
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    }
    matches!(
        name,
        AVBACKUP_ENTRY_DB
            | AVBACKUP_ENTRY_ENVELOPE
            | AVBACKUP_ENTRY_MANIFEST
            | AVBACKUP_ENTRY_MANIFEST_SEAL
    )
}

fn read_entry_limited<R: Read>(
    reader: &mut R,
    label: &str,
    declared: u64,
    declared_total: &mut u64,
    actual_total: &mut u64,
) -> Result<Vec<u8>, String> {
    if declared > AVBACKUP_SINGLE_ENTRY_LIMIT {
        return Err(format!(
            "ZIP 条目 {label} 声明大小 {declared} 超过单条目上限"
        ));
    }
    *declared_total = declared_total
        .checked_add(declared)
        .ok_or_else(|| "ZIP 总解压体积溢出".to_string())?;
    if *declared_total > AVBACKUP_TOTAL_LIMIT {
        return Err("ZIP 总解压体积超过上限，已拒绝恢复".to_string());
    }
    let mut buffer = Vec::new();
    let read = reader
        .take(AVBACKUP_SINGLE_ENTRY_LIMIT + 1)
        .read_to_end(&mut buffer)
        .map_err(|err| format!("解压 ZIP 条目 {label} 失败: {err}"))?;
    if read as u64 > AVBACKUP_SINGLE_ENTRY_LIMIT {
        return Err(format!("ZIP 条目 {label} 实际解压超过单条目上限"));
    }
    *actual_total = actual_total
        .checked_add(read as u64)
        .ok_or_else(|| "ZIP 总解压体积溢出".to_string())?;
    if *actual_total > AVBACKUP_TOTAL_LIMIT {
        return Err("ZIP 实际总解压体积超过上限，已拒绝恢复".to_string());
    }
    Ok(buffer)
}

fn generate_uuid_v4() -> Result<String, String> {
    let mut bytes = crypto::random_bytes::<16>()
        .map_err(|err| format!("随机源不可用: {err}"))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = crypto::hex_encode(&bytes);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

fn recast_device_id(db: &SqlCipherDb, device_id: &str) -> Result<(), String> {
    db.conn()
        .execute(
            "INSERT INTO _meta (key, value) VALUES ('device_id', ?1)\
             ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
            [device_id],
        )
        .map_err(|err| format!("重铸 device_id 失败: {err}"))?;
    Ok(())
}

pub fn restore_avbackup(
    target_data_dir: &Path,
    backup_path: &Path,
    passphrase: Option<&str>,
    recovery_phrase: Option<&str>,
    confirm_replace: bool,
    _now_ms: i64,
) -> Result<RestoreAvBackupOutcome, String> {
    let db_path = target_data_dir.join("vault.db");
    let envelope_path = target_data_dir.join(envelope::ENVELOPE_FILE);
    if (db_path.exists() || envelope_path.exists()) && !confirm_replace {
        return Err("目标目录已存在金库；必须显式 confirm_replace 才能覆盖".to_string());
    }

    let file = fs::File::open(backup_path)
        .map_err(|err| format!("打开备份包 {} 失败: {err}", backup_path.display()))?;
    let mut archive = ZipArchive::new(file)
        .map_err(|err| format!("解析 ZIP 备份包失败: {err}"))?;

    let staging = staging_dir(target_data_dir, "restore")?;
    let result = (|| -> Result<RestoreAvBackupOutcome, String> {
        let mut seen = HashSet::new();
        let mut extracted: std::collections::HashMap<String, Vec<u8>> =
            std::collections::HashMap::new();
        let mut declared_total = 0u64;
        let mut actual_total = 0u64;
        for index in 0..archive.len() {
            let mut entry = archive
                .by_index(index)
                .map_err(|err| format!("读取 ZIP 条目 {index} 失败: {err}"))?;
            let name = entry.name().to_string();
            if entry.is_dir() {
                return Err(format!("ZIP 备份包禁止目录条目: {name}"));
            }
            if !is_safe_entry_name(&name) {
                return Err(format!("ZIP 条目名称不安全（疑似路径穿越）: {name}"));
            }
            if !seen.insert(name.clone()) {
                return Err(format!("ZIP 备份包含重复条目: {name}"));
            }
            let declared = entry.size();
            let bytes = read_entry_limited(
                &mut entry,
                &name,
                declared,
                &mut declared_total,
                &mut actual_total,
            )?;
            extracted.insert(name, bytes);
        }

        let manifest_bytes = extracted
            .remove(AVBACKUP_ENTRY_MANIFEST)
            .ok_or_else(|| "备份包缺少 manifest.json".to_string())?;
        let seal = extracted
            .remove(AVBACKUP_ENTRY_MANIFEST_SEAL)
            .ok_or_else(|| "备份包缺少 manifest.seal".to_string())?;
        let envelope_bytes = extracted
            .remove(AVBACKUP_ENTRY_ENVELOPE)
            .ok_or_else(|| "备份包缺少 envelope.json".to_string())?;
        let db_bytes = extracted
            .remove(AVBACKUP_ENTRY_DB)
            .ok_or_else(|| "备份包缺少 vault.db".to_string())?;

        let manifest: AvBackupManifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|err| format!("解析备份清单失败: {err}"))?;
        if manifest.format_version != AVBACKUP_FORMAT_VERSION {
            return Err(format!(
                "不支持的备份格式版本: {}",
                manifest.format_version
            ));
        }
        let source_envelope: VaultEnvelope = serde_json::from_slice(&envelope_bytes)
            .map_err(|err| format!("解析备份信封失败: {err}"))?;

        let keys: VaultMasterKeys = if let Some(phrase) = recovery_phrase {
            let words: Vec<&str> = phrase.split_whitespace().collect();
            source_envelope
                .open_master_keys_with_recovery(&words)
                .map_err(|err| format!("24 词恢复解锁失败: {err}"))?
        } else if let Some(password) = passphrase {
            source_envelope
                .open_master_keys_with_passphrase(password.as_bytes())
                .map_err(|err| format!("备份口令解锁失败: {err}"))?
        } else {
            return Err("必须提供 passphrase 或 recovery_phrase".to_string());
        };
        let hkdf_salt = source_envelope
            .hkdf_salt()
            .map_err(|err| format!("读取备份信封 hkdf_salt 失败: {err}"))?;
        let backup_key = keys
            .derive_backup_key(&hkdf_salt)
            .map_err(|err| format!("派生备份密钥失败: {err}"))?;

        let opened = crypto::open(&backup_key, &manifest_aad(&manifest), &seal)
            .map_err(|err| format!("备份清单验密失败: {err}"))?;
        if opened != manifest_bytes {
            return Err("备份清单与 AEAD 封签不一致".to_string());
        }
        if crypto::sha256_hex(&db_bytes) != manifest.db_sha256 {
            return Err("备份数据库 SHA-256 与清单不一致".to_string());
        }

        let staged_db = staging.join("restore.db");
        fs::write(&staged_db, &db_bytes)
            .map_err(|err| format!("写入暂存数据库失败: {err}"))?;
        SqlCipherDb::verify_encrypted_sqlite_file(&staged_db, &backup_key[..])
            .map_err(|err| format!("备份数据库验密失败: {err}"))?;

        // 冷块：先校验文件 SHA-256，再用冷块密钥解封验证明文寻址。
        let staged_cold_dir = staging.join("cold");
        fs::create_dir_all(&staged_cold_dir)
            .map_err(|err| format!("创建暂存冷块目录失败: {err}"))?;
        let cold_key = {
            let subkeys = keys
                .derive_subkeys(&hkdf_salt)
                .map_err(|err| format!("派生冷块密钥失败: {err}"))?;
            *subkeys.cold()
        };
        let probe_store = ColdStore::new(&staging, cold_key)
            .map_err(|err| format!("初始化暂存冷块存储失败: {err}"))?;
        for blob in &manifest.blobs {
            let name = format!("{AVBACKUP_BLOBS_PREFIX}{}.blob", blob.blob_id);
            let bytes = extracted
                .remove(&name)
                .ok_or_else(|| format!("备份包声明冷块 {name} 缺失"))?;
            if crypto::sha256_hex(&bytes) != blob.sha256 {
                return Err(format!("冷块 {} 文件 SHA-256 不匹配", blob.blob_id));
            }
            let dest = staged_cold_dir.join(format!("{}.blob", blob.blob_id));
            fs::write(&dest, &bytes)
                .map_err(|err| format!("写入暂存冷块失败: {err}"))?;
            probe_store
                .get(&blob.blob_id)
                .map_err(|err| format!("冷块 {} 解封校验失败: {err}", blob.blob_id))?;
        }
        if !extracted.is_empty() {
            return Err(format!(
                "备份包含 {} 个未声明条目，已拒绝恢复",
                extracted.len()
            ));
        }

        // 用备份密钥打开后重加密为主信封 db_key。
        {
            let opened_db = SqlCipherDb::open(&staged_db, &backup_key[..])
                .map_err(|err| format!("打开暂存数据库失败: {err}"))?;
            let db_key_hex = Zeroizing::new(crypto::hex_encode(&keys.db_key[..]));
            opened_db
                .exit_wal_and_rekey(db_key_hex.as_str())
                .map_err(|err| format!("重加密暂存数据库失败: {err}"))?;
        }
        let (schema_version_value, new_device_id) = {
            let reopened = SqlCipherDb::open_existing_no_create(&staged_db, &keys.db_key[..])
                .map_err(|err| format!("重加密后复验失败: {err}"))?;
            reopened
                .restore_wal_mode()
                .map_err(|err| format!("恢复 WAL 模式失败: {err}"))?;
            let schema_version = schema_version(&reopened)?;
            let new_device_id = generate_uuid_v4()?;
            recast_device_id(&reopened, &new_device_id)?;
            // 复制前必须把 WAL 完全落回主文件，否则 device_id 重铸会丢失。
            reopened
                .checkpoint_truncate_quiesced()
                .map_err(|err| format!("重铸 device_id 后 WAL 落盘失败: {err}"))?;
            (schema_version, new_device_id)
        };

        // 原子替换目标文件。
        fs::create_dir_all(target_data_dir)
            .map_err(|err| format!("创建目标目录失败: {err}"))?;
        for suffix in ["-wal", "-shm"] {
            let _ = fs::remove_file(format!("{}{}", db_path.display(), suffix));
        }
        let staged_target = target_data_dir.join(".vault.db.restore");
        fs::copy(&staged_db, &staged_target)
            .map_err(|err| format!("复制暂存数据库到目标失败: {err}"))?;
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&staged_target)
            .map_err(|err| format!("打开目标数据库失败: {err}"))?;
        file.sync_all()
            .map_err(|err| format!("刷盘目标数据库失败: {err}"))?;
        SqlCipherDb::verify_encrypted_sqlite_file(&staged_target, &keys.db_key[..])
            .map_err(|err| format!("目标数据库落盘后验密失败: {err}"))?;
        replace_file_atomic(&staged_target, &db_path)?;

        {
            let envelope_path = target_data_dir.join(envelope::ENVELOPE_FILE);
            let envelope_tmp = target_data_dir.join(".vault.envelope.restore");
            fs::write(&envelope_tmp, &envelope_bytes)
                .map_err(|err| format!("写入暂存信封失败: {err}"))?;
            replace_file_atomic(&envelope_tmp, &envelope_path)?;
            let _ = fs::remove_file(target_data_dir.join(envelope::ENVELOPE_PENDING_FILE));
            let backup_path = envelope::envelope_backup_path(target_data_dir);
            let _ = fs::remove_file(&backup_path);
            envelope::write_atomic_synced(&backup_path, &envelope_bytes)
                .map_err(|err| format!("写入备份信封失败: {err}"))?;
        }

        let cold_dir = target_data_dir.join("cold");
        fs::create_dir_all(&cold_dir)
            .map_err(|err| format!("创建目标冷块目录失败: {err}"))?;
        for blob in &manifest.blobs {
            let dest = cold_dir.join(format!("{}.blob", blob.blob_id));
            if dest.exists() {
                if sha256_file(&dest)? != blob.sha256 {
                    return Err(format!(
                        "目标冷块 {} 已存在但内容与备份不一致",
                        blob.blob_id
                    ));
                }
                continue;
            }
            let source = staged_cold_dir.join(format!("{}.blob", blob.blob_id));
            let tmp = cold_dir.join(format!(".{}.restore", blob.blob_id));
            fs::copy(&source, &tmp)
                .map_err(|err| format!("复制冷块失败: {err}"))?;
            replace_file_atomic(&tmp, &dest)?;
        }

        return Ok(RestoreAvBackupOutcome {
            generation: source_envelope.generation,
            schema_version: schema_version_value,
            restored_blob_count: manifest.blobs.len() as u64,
            recast_device_id: Some(new_device_id),
            cipher_integrity_ok: true,
        });
    })();
    let _ = fs::remove_dir_all(&staging);
    result
}
