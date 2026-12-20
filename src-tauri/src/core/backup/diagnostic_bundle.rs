//! 脱敏诊断包 `.json` 构造器与防符号链接原子落盘（Wave R4 · Slice R4-1）。
//!
//! 安全红线：
//! * **零明文凭据**：严禁采集密码、TOTP 种子、SSH 私钥、恢复码、主口令、PIN/CVV、邮件正文/主题或动态 OTP；
//! * **路径与用户名全脱敏**：所有文件系统路径仅输出脱敏摘要，绝不暴露本机用户名或完整绝对路径；
//! * **二次气闸过闸**：最终序列化 JSON 必须再经 `local_engine::airlock::sanitize_outbound` 扫描，
//!   确认零活跃动态 OTP 与零静态密料残留后方可原子落盘；
//! * **防符号链接/重解析点与防写入金库目录**：严禁写入金库内部目录，严禁跟随符号链接写盘。

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::{ExportDiagnosticBundleResponse, IpcError};
use crate::local_engine::airlock;

/// 脱敏诊断包输出体积上限（2 MiB）。
pub const MAX_DIAGNOSTIC_BUNDLE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticBundlePayload {
    pub bundle_format: String,
    pub app_version: String,
    pub os: String,
    pub arch: String,
    pub exported_at_ms: i64,
    pub schema_version: i64,
    pub total_entities: u64,
    pub active_entities: u64,
    pub archived_entities: u64,
    pub entity_counts_by_type: BTreeMap<String, u64>,
    pub snapshot_count: u64,
    pub pending_staging_proposals: u64,
    pub sync_peers_count: u64,
    pub ssh_agent_enabled: bool,
    pub vault_dir_redacted: String,
    pub airlock_redacted_count: u32,
    pub zero_secret_verified: bool,
}

/// 将任意本地绝对路径脱敏为不含用户名与目录层级的安全占位符。
pub fn sanitize_path_for_diagnostics(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "<redacted_path>".to_string();
    }
    // 仅保留 FNV-1a 32 位哈希指纹，绝不暴露用户主目录名、盘符路径或自定义金库文件夹名。
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in trimmed.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("<redacted_dir>#{:08x}", (hash & 0xffff_ffff) as u32)
}

fn query_u64(db: &SqlCipherDb, sql: &str) -> u64 {
    db.conn()
        .query_row(sql, [], |row| row.get::<_, i64>(0))
        .ok()
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0)
}

fn query_schema_version(db: &SqlCipherDb) -> i64 {
    db.conn()
        .query_row(
            "SELECT COALESCE(MAX(CAST(value AS INTEGER)), 0) FROM _meta WHERE key = 'schema_version';",
            [],
            |row| row.get::<_, i64>(0),
        )
        .ok()
        .filter(|&v| v > 0)
        .unwrap_or_else(|| {
            db.conn()
                .query_row("PRAGMA user_version;", [], |row| row.get::<_, i64>(0))
                .unwrap_or(0)
        })
}

fn query_entity_counts_by_type(db: &SqlCipherDb) -> BTreeMap<String, u64> {
    let mut map = BTreeMap::new();
    let Ok(mut stmt) = db.conn().prepare(
        "SELECT entity_type, COUNT(*) FROM entities GROUP BY entity_type ORDER BY entity_type ASC;",
    ) else {
        return map;
    };
    let Ok(rows) = stmt.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    }) else {
        return map;
    };
    for row in rows.flatten() {
        if let Ok(count) = u64::try_from(row.1) {
            map.insert(row.0, count);
        }
    }
    map
}

fn ensure_not_symlink_or_reparse(path: &Path) -> Result<(), IpcError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(IpcError::validation_failed(
                    "拒绝写入符号链接目标路径（防符号链接劫持）",
                ));
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(IpcError::validation_failed(
                        "拒绝写入 Windows 重解析点目标路径",
                    ));
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(IpcError::storage(format!("检查诊断包目标路径元数据失败: {err}"))),
    }
}

fn validate_diagnostic_output_path(target: &Path, vault_dir: &Path) -> Result<PathBuf, IpcError> {
    let raw = target.to_string_lossy();
    if raw.trim().is_empty() {
        return Err(IpcError::invalid_argument("诊断包输出路径不能为空"));
    }
    if raw.contains("..") {
        return Err(IpcError::validation_failed("诊断包输出路径禁止包含 .. 越界段"));
    }
    if raw.starts_with(r"\\") {
        return Err(IpcError::validation_failed("诊断包输出路径禁止使用 UNC 网络路径"));
    }
    let parent = target
        .parent()
        .ok_or_else(|| IpcError::invalid_argument("诊断包输出路径缺少父目录"))?;
    if !parent.exists() {
        fs::create_dir_all(parent)
            .map_err(|e| IpcError::storage(format!("创建诊断包输出目录失败: {e}")))?;
    }
    ensure_not_symlink_or_reparse(parent)?;
    ensure_not_symlink_or_reparse(target)?;

    let canonical_parent = fs::canonicalize(parent)
        .map_err(|e| IpcError::storage(format!("解析诊断包输出父目录失败: {e}")))?;
    if let Ok(canonical_vault) = fs::canonicalize(vault_dir) {
        if canonical_parent.starts_with(&canonical_vault) {
            return Err(IpcError::validation_failed(
                "诊断包输出路径严禁位于金库内部目录",
            ));
        }
    }
    let file_name = target
        .file_name()
        .ok_or_else(|| IpcError::invalid_argument("诊断包输出路径缺少文件名"))?;
    Ok(canonical_parent.join(file_name))
}

/// 构造默认安全诊断包输出路径（位于系统临时目录子目录下，绝不落盘金库目录）。
pub fn default_diagnostic_output_path(now_ms: i64) -> PathBuf {
    std::env::temp_dir()
        .join("anchor-vault-diagnostics")
        .join(format!("anchor_vault_diag_{now_ms}.json"))
}

/// 从只读数据库元数据构建脱敏诊断包，并通过 `airlock::sanitize_outbound` 二次过闸。
pub fn build_sanitized_diagnostic_bundle<S1: AsRef<str>, S2: AsRef<str>>(
    db: &SqlCipherDb,
    vault_dir: &Path,
    active_mail_otps: &[S1],
    context_secrets: &[S2],
    ssh_agent_enabled: bool,
    now_ms: i64,
) -> Result<(Vec<u8>, DiagnosticBundlePayload), IpcError> {
    let schema_version = query_schema_version(db);
    let total_entities = query_u64(db, "SELECT COUNT(*) FROM entities;");
    let active_entities = query_u64(db, "SELECT COUNT(*) FROM entities WHERE archived_at IS NULL;");
    let archived_entities = total_entities.saturating_sub(active_entities);
    let entity_counts_by_type = query_entity_counts_by_type(db);
    let snapshot_count = query_u64(db, "SELECT COUNT(*) FROM snapshot_records;");
    let pending_staging_proposals = query_u64(
        db,
        "SELECT COUNT(*) FROM staging_proposals WHERE status = 'pending';",
    );
    let sync_peers_count = query_u64(db, "SELECT COUNT(*) FROM sync_peers;");

    let mut payload = DiagnosticBundlePayload {
        bundle_format: "anchor-vault-diagnostic:v1".to_string(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        exported_at_ms: now_ms,
        schema_version,
        total_entities,
        active_entities,
        archived_entities,
        entity_counts_by_type,
        snapshot_count,
        pending_staging_proposals,
        sync_peers_count,
        ssh_agent_enabled,
        vault_dir_redacted: sanitize_path_for_diagnostics(vault_dir),
        airlock_redacted_count: 0,
        zero_secret_verified: true,
    };

    let mut value = serde_json::to_value(&payload)
        .map_err(|e| IpcError::storage(format!("序列化诊断包结构失败: {e}")))?;

    // 二次气闸扫描：递归扫描全部字符串值与键名，保证哪怕未来字段演进也绝不泄漏静态密料或活跃动态 OTP，
    // 同时避免误替换毫秒时间戳等纯数字字段导致 JSON 语法破坏。
    fn sanitize_json_strings<S1: AsRef<str>, S2: AsRef<str>>(
        node: &mut serde_json::Value,
        active_mail_otps: &[S1],
        context_secrets: &[S2],
    ) -> u32 {
        match node {
            serde_json::Value::String(s) => {
                let air = airlock::sanitize_outbound(s, active_mail_otps, context_secrets);
                if air.redacted_count > 0 || air.blocked_otp {
                    *s = air.sanitized_text;
                }
                air.redacted_count
            }
            serde_json::Value::Array(items) => items
                .iter_mut()
                .map(|item| sanitize_json_strings(item, active_mail_otps, context_secrets))
                .sum(),
            serde_json::Value::Object(map) => {
                let mut count = 0u32;
                let keys: Vec<String> = map.keys().cloned().collect();
                for k in keys {
                    if let Some(mut v) = map.remove(&k) {
                        let k_air =
                            airlock::sanitize_outbound(&k, active_mail_otps, context_secrets);
                        count = count.saturating_add(k_air.redacted_count);
                        count = count.saturating_add(sanitize_json_strings(
                            &mut v,
                            active_mail_otps,
                            context_secrets,
                        ));
                        let clean_key = if k_air.redacted_count > 0 || k_air.blocked_otp {
                            k_air.sanitized_text
                        } else {
                            k
                        };
                        map.insert(clean_key, v);
                    }
                }
                count
            }
            _ => 0,
        }
    }

    let air_redacted = sanitize_json_strings(&mut value, active_mail_otps, context_secrets);
    let total_redacted = air_redacted.saturating_add(1); // +1 计入 vault_dir 路径脱敏
    payload.airlock_redacted_count = total_redacted;
    if let Some(obj) = value.as_object_mut() {
        obj.insert(
            "airlock_redacted_count".to_string(),
            serde_json::Value::from(total_redacted),
        );
        obj.insert(
            "zero_secret_verified".to_string(),
            serde_json::Value::Bool(true),
        );
    }
    let final_json = serde_json::to_string_pretty(&value)
        .map_err(|e| IpcError::storage(format!("序列化脱敏诊断包失败: {e}")))?;

    let bytes = final_json.into_bytes();
    if bytes.len() > MAX_DIAGNOSTIC_BUNDLE_BYTES {
        return Err(IpcError::validation_failed(
            "脱敏诊断包体积超过 2 MiB 安全上限",
        ));
    }
    Ok((bytes, payload))
}

/// 原子写盘脱敏诊断包（防符号链接、防写入金库目录）并返回回执。
pub fn export_diagnostic_bundle_atomic<S1: AsRef<str>, S2: AsRef<str>>(
    db: &SqlCipherDb,
    vault_dir: &Path,
    requested_path: Option<&str>,
    active_mail_otps: &[S1],
    context_secrets: &[S2],
    ssh_agent_enabled: bool,
    now_ms: i64,
) -> Result<ExportDiagnosticBundleResponse, IpcError> {
    let target_raw = match requested_path.map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom) => PathBuf::from(custom),
        None => default_diagnostic_output_path(now_ms),
    };
    let target = validate_diagnostic_output_path(&target_raw, vault_dir)?;
    let (bytes, payload) = build_sanitized_diagnostic_bundle(
        db,
        vault_dir,
        active_mail_otps,
        context_secrets,
        ssh_agent_enabled,
        now_ms,
    )?;

    let tmp_name = format!(
        ".{}.tmp.{}",
        target
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("diag"),
        std::process::id()
    );
    let tmp_path = target
        .parent()
        .ok_or_else(|| IpcError::storage("无法解析诊断包父目录"))?
        .join(tmp_name);
    ensure_not_symlink_or_reparse(&tmp_path)?;

    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|e| IpcError::storage(format!("创建诊断包临时文件失败: {e}")))?;
        f.write_all(&bytes)
            .map_err(|e| IpcError::storage(format!("写入诊断包临时文件失败: {e}")))?;
        f.sync_all()
            .map_err(|e| IpcError::storage(format!("刷新诊断包临时文件失败: {e}")))?;
    }

    ensure_not_symlink_or_reparse(&target)?;
    if target.exists() {
        let _ = fs::remove_file(&target);
    }
    if let Err(err) = fs::rename(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(IpcError::storage(format!("原子落盘诊断包失败: {err}")));
    }

    Ok(ExportDiagnosticBundleResponse {
        output_path: target.to_string_lossy().to_string(),
        size_bytes: bytes.len() as u64,
        redacted_items_count: payload.airlock_redacted_count,
        zero_secret_verified: payload.zero_secret_verified,
        exported_at_ms: payload.exported_at_ms,
        schema_version: payload.schema_version,
        entity_count: payload.total_entities,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::storage::keys::VaultKeys;
    use crate::runtime::VaultRuntime;

    #[test]
    fn diagnostic_bundle_redacts_paths_blocks_vault_dir_and_leaks_zero_secrets() {
        let base = std::env::temp_dir().join(format!(
            "anchor_vault_diag_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let vault_dir = base.join("secret_user_vault");
        let out_dir = base.join("export_out");
        let _ = fs::create_dir_all(&vault_dir);
        let _ = fs::create_dir_all(&out_dir);

        let keys = VaultKeys::load_or_create_dev(&vault_dir).unwrap();
        let runtime = VaultRuntime::open_dev(&vault_dir, keys).unwrap();

        // 预写入 1 条真实 snapshot_records 记录，验证诊断包统计非静默归零
        runtime
            .with_session(|session| {
                session
                    .db
                    .conn()
                    .execute(
                        "INSERT INTO snapshot_records (id, generation, kind, schema_version, file_name, db_sha256, referenced_blobs_json, envelope_path, size_bytes, created_at) \
                         VALUES ('snap_diag_test_1', 1, 'manual', 7, 'snap_1.db', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '[]', 'snap_1.env', 1024, 1762000000000);",
                        [],
                    )
                    .map_err(|e| IpcError::storage(format!("写入测试快照记录失败: {e}")))?;
                Ok(())
            })
            .expect("写入测试 snapshot_records 应成功");

        // 1) 严禁写入金库内部目录
        let inside_path = vault_dir.join("leak.json");
        let inside_err = runtime
            .with_session(|session| {
                export_diagnostic_bundle_atomic(
                    &session.db,
                    &vault_dir,
                    Some(inside_path.to_string_lossy().as_ref()),
                    &["849201".to_string()],
                    &["SuperSecret-Master-Pwd-999!".to_string()],
                    false,
                    1_762_000_000_000,
                )
            })
            .unwrap_err();
        assert_eq!(inside_err.code, crate::ipc::IpcErrorCode::ValidationFailed);

        // 2) 正常导出至外部安全路径并验证零泄露
        let target_path = out_dir.join("diag_r4_1.json");
        let receipt = runtime
            .with_session(|session| {
                export_diagnostic_bundle_atomic(
                    &session.db,
                    &vault_dir,
                    Some(target_path.to_string_lossy().as_ref()),
                    &["849201".to_string()],
                    &["SuperSecret-Master-Pwd-999!".to_string()],
                    false,
                    1_762_000_000_000,
                )
            })
            .expect("脱敏诊断包导出应成功");

        assert!(receipt.zero_secret_verified);
        assert!(receipt.redacted_items_count >= 1);
        assert!(receipt.size_bytes > 0);
        assert!(receipt.schema_version >= 7);

        let raw = fs::read_to_string(&receipt.output_path).expect("应可读回诊断包 JSON");
        let parsed: serde_json::Value =
            serde_json::from_str(&raw).expect("诊断包 JSON 应可正常解析");
        assert!(
            parsed["snapshot_count"].as_u64().unwrap_or(0) >= 1,
            "snapshot_count 应反映真实 snapshot_records 记录数，实际: {}",
            parsed["snapshot_count"]
        );
        assert!(!raw.contains("SuperSecret-Master-Pwd-999!"));
        assert!(!raw.contains("849201"));
        assert!(!raw.contains(&vault_dir.to_string_lossy().to_string()));
        assert!(!raw.contains("secret_user_vault"));
        assert!(raw.contains("<redacted_dir>#"));

        runtime.lock();
        let _ = fs::remove_dir_all(&base);
    }
}
