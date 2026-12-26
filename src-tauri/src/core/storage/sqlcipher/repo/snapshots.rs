//! Phase 3A · 快照记录与冷块全根集仓储。
//!
//! 本模块只读/写关系表，不触碰磁盘快照目录（由 `core::backup::snapshot` 负责），
//! 但冷块全根集收集是 GC 的 fail-closed 唯一权威入口：任何一张表查询失败或
//! JSON 解析失败都必须返回 `Err`，绝不允许 GC 在根集不完整时删除任何块。

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use rusqlite::OptionalExtension;
use serde_json::Value;

use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::SnapshotKind;

/// 默认滚动保留快照数（30 步同代次一致快照）。
pub const DEFAULT_MAX_RETAINED: u32 = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRecord {
    pub id: String,
    pub generation: u64,
    pub kind: SnapshotKind,
    pub schema_version: i64,
    pub file_name: String,
    pub db_sha256: String,
    pub referenced_blobs: Vec<String>,
    pub envelope_path: String,
    pub size_bytes: u64,
    pub created_at: i64,
}

pub fn kind_to_db(kind: SnapshotKind) -> &'static str {
    match kind {
        SnapshotKind::Manual => "manual",
        SnapshotKind::Auto => "auto",
        SnapshotKind::PreMigration => "pre_migration",
        SnapshotKind::PreRekey => "pre_rekey",
    }
}

pub fn kind_from_db(value: &str) -> Result<SnapshotKind, String> {
    match value {
        "manual" => Ok(SnapshotKind::Manual),
        "auto" => Ok(SnapshotKind::Auto),
        "pre_migration" => Ok(SnapshotKind::PreMigration),
        "pre_rekey" => Ok(SnapshotKind::PreRekey),
        other => Err(format!("未知快照类型: {other}")),
    }
}

fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn collect_json_roots(value: &Value, out: &mut HashSet<String>) -> Result<(), String> {
    match value {
        Value::String(text) => {
            if is_lower_hex_64(text) {
                out.insert(text.clone());
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_json_roots(item, out)?;
            }
        }
        Value::Object(map) => {
            for (key, child) in map {
                if matches!(key.as_str(), "blob_id" | "cold_blob_id") {
                    match child {
                        Value::String(text) if is_lower_hex_64(text) => {
                            out.insert(text.clone());
                        }
                        _ => {
                            return Err(format!(
                                "冷块指针字段 {key} 非法（必须为 64 位小写 hex）"
                            ));
                        }
                    }
                } else {
                    collect_json_roots(child, out)?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn table_exists(db: &SqlCipherDb, table: &str) -> Result<bool, String> {
    let count = db
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1;",
            [table],
            |row| row.get::<_, i64>(0),
        )
        .map_err(|err| format!("探测表 {table} 失败: {err}"))?;
    Ok(count > 0)
}

fn meta_schema_version(db: &SqlCipherDb) -> Result<i64, String> {
    if !table_exists(db, "_meta")? {
        return Ok(0);
    }
    let value: Option<String> = db
        .conn()
        .query_row(
            "SELECT value FROM _meta WHERE key = 'schema_version';",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| format!("读取 _meta.schema_version 失败: {err}"))?;
    match value {
        None => Ok(0),
        Some(text) => text
            .trim()
            .parse::<i64>()
            .map_err(|err| format!("_meta.schema_version 非法: {err}")),
    }
}

/// A-B12：`sync_pending_queue.referenced_blob_hashes_json` 的每个字符串元素
/// 必须严格是 64 位小写 hex；任何非法元素直接 `Err`，禁止静默丢弃。
fn collect_strict_hash_array(
    db: &SqlCipherDb,
    table: &str,
    column: &str,
    out: &mut HashSet<String>,
) -> Result<(), String> {
    let sql = format!("SELECT {column} FROM {table};");
    let mut stmt = db
        .conn()
        .prepare(&sql)
        .map_err(|err| format!("准备 {table} 根集查询失败: {err}"))?;
    let mut rows = stmt
        .query([])
        .map_err(|err| format!("执行 {table} 根集查询失败: {err}"))?;
    while let Some(row) = rows
        .next()
        .map_err(|err| format!("遍历 {table} 根集失败: {err}"))?
    {
        let raw: Option<String> = row
            .get(0)
            .map_err(|err| format!("读取 {table}.{column} 失败: {err}"))?;
        let Some(text) = raw else { continue };
        let value: Value = serde_json::from_str(&text)
            .map_err(|err| format!("{table}.{column} JSON 解析失败: {err}"))?;
        let Value::Array(items) = value else {
            return Err(format!("{table}.{column} 必须是 JSON 数组"));
        };
        for item in items {
            let Value::String(hash) = item else {
                return Err(format!("{table}.{column} 含非字符串元素"));
            };
            if !is_lower_hex_64(&hash) {
                return Err(format!("{table}.{column} 含非法冷块哈希: {hash}"));
            }
            out.insert(hash);
        }
    }
    Ok(())
}

fn collect_columns(
    db: &SqlCipherDb,
    table: &str,
    columns: &[&str],
    direct_ids: bool,
    out: &mut HashSet<String>,
) -> Result<(), String> {
    let sql = format!("SELECT {} FROM {table};", columns.join(", "));
    let mut stmt = db
        .conn()
        .prepare(&sql)
        .map_err(|err| format!("准备 {table} 根集查询失败: {err}"))?;
    let mut rows = stmt
        .query([])
        .map_err(|err| format!("执行 {table} 根集查询失败: {err}"))?;
    while let Some(row) = rows
        .next()
        .map_err(|err| format!("遍历 {table} 根集失败: {err}"))?
    {
        for index in 0..columns.len() {
            let raw: Option<String> = row
                .get(index)
                .map_err(|err| format!("读取 {table}.{} 失败: {err}", columns[index]))?;
            let Some(text) = raw else { continue };
            if text.trim().is_empty() {
                continue;
            }
            if direct_ids {
                if !is_lower_hex_64(text.trim()) {
                    return Err(format!(
                        "{table}.{} 含非法冷块 ID: {text}",
                        columns[index]
                    ));
                }
                out.insert(text.trim().to_string());
            } else {
                let value: Value = serde_json::from_str(&text).map_err(|err| {
                    format!("{table}.{} JSON 解析失败: {err}", columns[index])
                })?;
                collect_json_roots(&value, out)?;
            }
        }
    }
    Ok(())
}

/// 当前活跃库的全引用冷块集合（12 张表逐一显式枚举）。
///
/// 任一表查询失败或 JSON 解析失败立即 `Err`，供 GC fail-closed 中止。
pub fn collect_live_cold_blob_ids(db: &SqlCipherDb) -> Result<HashSet<String>, String> {
    let schema_version = meta_schema_version(db)?;
    if schema_version == 0 && table_exists(db, "entities")? {
        return Err(
            "全根集收集失败：_meta.schema_version 缺失但库已含业务表，拒绝在未知版本上清理"
                .to_string(),
        );
    }
    let mut roots = HashSet::new();

    struct TableSpec {
        table: &'static str,
        min_schema: i64,
        columns: &'static [&'static str],
        direct_ids: bool,
    }

    const SPECS: &[TableSpec] = &[
        TableSpec {
            table: "entities",
            min_schema: 1,
            columns: &["attributes_json"],
            direct_ids: false,
        },
        TableSpec {
            table: "field_history",
            min_schema: 1,
            columns: &["old_value_ref_json", "new_value_ref_json"],
            direct_ids: false,
        },
        TableSpec {
            table: "mail_messages",
            min_schema: 1,
            columns: &[
                "verification_code_ref_json",
                "raw_eml_ref_json",
                "body_text_ref_json",
                "sanitized_html_ref_json",
                "attachments_json",
            ],
            direct_ids: false,
        },
        TableSpec {
            table: "mail_channels",
            min_schema: 4,
            columns: &["credential_ref_json"],
            direct_ids: false,
        },
        TableSpec {
            table: "appeal_logs",
            min_schema: 1,
            columns: &["timeline_json", "template_json"],
            direct_ids: false,
        },
        TableSpec {
            table: "registration_drafts",
            min_schema: 1,
            columns: &["temp_assets_json", "fields_json", "receipt_json"],
            direct_ids: false,
        },
        TableSpec {
            table: "password_patterns",
            min_schema: 4,
            columns: &["template_ref_json"],
            direct_ids: false,
        },
        TableSpec {
            table: "password_fingerprints",
            min_schema: 4,
            columns: &["cold_blob_id"],
            direct_ids: true,
        },
        TableSpec {
            table: "staging_proposals",
            min_schema: 2,
            columns: &["payload_json"],
            direct_ids: false,
        },
        TableSpec {
            table: "shred_receipts",
            min_schema: 5,
            columns: &["cold_blob_id"],
            direct_ids: true,
        },
        TableSpec {
            table: "import_batches",
            min_schema: 6,
            columns: &["pre_images_json"],
            direct_ids: false,
        },
        TableSpec {
            table: "sync_pending_queue",
            min_schema: 6,
            columns: &["referenced_blob_hashes_json"],
            direct_ids: false,
        },
    ];

    for spec in SPECS {
        let present = table_exists(db, spec.table)?;
        if !present {
            if schema_version >= spec.min_schema {
                return Err(format!(
                    "全根集收集失败：schema v{schema_version} 缺少表 {}",
                    spec.table
                ));
            }
            continue;
        }
        // `sanitized_html_ref_json` 由 0004 引入；更早版本必须退化为 4 列查询。
        if spec.table == "mail_messages" && schema_version < 4 {
            collect_columns(
                db,
                "mail_messages",
                &[
                    "verification_code_ref_json",
                    "raw_eml_ref_json",
                    "body_text_ref_json",
                    "attachments_json",
                ],
                false,
                &mut roots,
            )?;
            continue;
        }
        if spec.table == "sync_pending_queue" {
            collect_strict_hash_array(db, spec.table, spec.columns[0], &mut roots)?;
            continue;
        }
        collect_columns(db, spec.table, spec.columns, spec.direct_ids, &mut roots)?;
    }

    // 同步设备 Ed25519 私钥冷块指针存于 `_meta`，必须纳入 GC 根集保护。
    // 日用凭据冷块指针存于 `essentials.secret_value_enc`（`cold:<64-hex>`），
    // 必须纳入 GC 根集保护；历史 `avess1:` AEAD 密文安全跳过不报错。
    if table_exists(db, "essentials")? {
        let mut stmt = db
            .conn()
            .prepare("SELECT secret_value_enc FROM essentials WHERE secret_value_enc IS NOT NULL;")
            .map_err(|err| format!("查询 essentials.secret_value_enc 失败: {err}"))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|err| format!("遍历 essentials.secret_value_enc 失败: {err}"))?;
        for row in rows {
            let raw = row.map_err(|err| format!("读取 essentials.secret_value_enc 失败: {err}"))?;
            if let Some(blob_id) = raw.strip_prefix("cold:") {
                let trimmed = blob_id.trim();
                if !trimmed.is_empty() {
                    roots.insert(trimmed.to_string());
                }
            }
        }
    }

    if table_exists(db, "_meta")? {
        let sync_key_blob: Option<String> = db
            .conn()
            .query_row(
                "SELECT value FROM _meta WHERE key = 'sync_ed25519_key_blob_id';",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| format!("读取 _meta.sync_ed25519_key_blob_id 失败: {err}"))?;
        if let Some(blob_id) = sync_key_blob {
            let trimmed = blob_id.trim();
            if !trimmed.is_empty() {
                if !is_lower_hex_64(trimmed) {
                    return Err(format!(
                        "_meta.sync_ed25519_key_blob_id 含非法冷块 ID: {trimmed}"
                    ));
                }
                roots.insert(trimmed.to_string());
            }
        }

        // 编码护盾与配置接管加密备份冷块指针存于 `_meta`，纳入 GC 根集保护。
        let mut stmt = db
            .conn()
            .prepare("SELECT value FROM _meta WHERE key LIKE 'coding_shield_backup:%';")
            .map_err(|err| format!("查询 _meta.coding_shield_backup 失败: {err}"))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|err| format!("遍历 _meta.coding_shield_backup 失败: {err}"))?;
        for row in rows {
            let raw = row.map_err(|err| format!("读取 _meta.coding_shield_backup 失败: {err}"))?;
            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                if let Some(blob_id) = val.get("cold_blob_id").and_then(|v| v.as_str()) {
                    let trimmed = blob_id.trim();
                    if !trimmed.is_empty() && is_lower_hex_64(trimmed) {
                        roots.insert(trimmed.to_string());
                    }
                }
            }
        }
    }

    Ok(roots)
}

fn parse_blob_array(raw: &str, context: &str) -> Result<Vec<String>, String> {
    let value: Value = serde_json::from_str(raw)
        .map_err(|err| format!("{context} 引用冷块 JSON 损坏: {err}"))?;
    let Value::Array(items) = value else {
        return Err(format!("{context} 引用冷块必须是 JSON 数组"));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Value::String(text) = item else {
            return Err(format!("{context} 引用冷块数组含非字符串元素"));
        };
        if !is_lower_hex_64(&text) {
            return Err(format!("{context} 引用冷块 ID 非法: {text}"));
        }
        out.push(text);
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn row_to_record(row: &rusqlite::Row<'_>) -> Result<SnapshotRecord, String> {
    let kind_text: String = row.get(2).map_err(|err| err.to_string())?;
    let kind = kind_from_db(&kind_text)?;
    let blobs_text: String = row.get(6).map_err(|err| err.to_string())?;
    let referenced_blobs =
        parse_blob_array(&blobs_text, "snapshot_records.referenced_blobs_json")?;
    let generation: i64 = row.get(1).map_err(|err| err.to_string())?;
    let size_bytes: i64 = row.get(8).map_err(|err| err.to_string())?;
    Ok(SnapshotRecord {
        id: row.get(0).map_err(|err| err.to_string())?,
        generation: generation.max(0) as u64,
        kind,
        schema_version: row.get(3).map_err(|err| err.to_string())?,
        file_name: row.get(4).map_err(|err| err.to_string())?,
        db_sha256: row.get(5).map_err(|err| err.to_string())?,
        referenced_blobs,
        envelope_path: row.get(7).map_err(|err| err.to_string())?,
        size_bytes: size_bytes.max(0) as u64,
        created_at: row.get(9).map_err(|err| err.to_string())?,
    })
}

pub fn insert_snapshot_record(db: &SqlCipherDb, record: &SnapshotRecord) -> Result<(), String> {
    let blobs = serde_json::to_string(&record.referenced_blobs)
        .map_err(|err| format!("序列化快照引用冷块失败: {err}"))?;
    db.conn()
        .execute(
            "INSERT OR REPLACE INTO snapshot_records (\
                 id, generation, kind, schema_version, file_name, db_sha256, \
                 referenced_blobs_json, envelope_path, size_bytes, created_at\
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10);",
            rusqlite::params![
                record.id,
                record.generation as i64,
                kind_to_db(record.kind),
                record.schema_version,
                record.file_name,
                record.db_sha256,
                blobs,
                record.envelope_path,
                record.size_bytes as i64,
                record.created_at,
            ],
        )
        .map_err(|err| format!("写入 snapshot_records 失败: {err}"))?;
    Ok(())
}

pub fn list_snapshot_records(db: &SqlCipherDb) -> Result<Vec<SnapshotRecord>, String> {
    if !table_exists(db, "snapshot_records")? {
        return Ok(Vec::new());
    }
    let mut stmt = db
        .conn()
        .prepare(
            "SELECT id, generation, kind, schema_version, file_name, db_sha256, \
                    referenced_blobs_json, envelope_path, size_bytes, created_at \
             FROM snapshot_records \
             ORDER BY created_at DESC, generation DESC, id DESC;",
        )
        .map_err(|err| format!("准备快照列表查询失败: {err}"))?;
    let mut rows = stmt
        .query([])
        .map_err(|err| format!("执行快照列表查询失败: {err}"))?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().map_err(|err| err.to_string())? {
        out.push(row_to_record(row)?);
    }
    Ok(out)
}

pub fn get_snapshot_record(
    db: &SqlCipherDb,
    snapshot_id: &str,
) -> Result<Option<SnapshotRecord>, String> {
    if !table_exists(db, "snapshot_records")? {
        return Ok(None);
    }
    let mut stmt = db
        .conn()
        .prepare(
            "SELECT id, generation, kind, schema_version, file_name, db_sha256, \
                    referenced_blobs_json, envelope_path, size_bytes, created_at \
             FROM snapshot_records WHERE id = ?1;",
        )
        .map_err(|err| format!("准备快照查询失败: {err}"))?;
    let mut rows = stmt
        .query([snapshot_id])
        .map_err(|err| format!("执行快照查询失败: {err}"))?;
    match rows.next().map_err(|err| err.to_string())? {
        Some(row) => Ok(Some(row_to_record(row)?)),
        None => Ok(None),
    }
}

fn is_protected(kind: SnapshotKind) -> bool {
    matches!(kind, SnapshotKind::PreMigration | SnapshotKind::PreRekey)
}

/// 滚动保留：优先保留 `PreMigration` / `PreRekey`，其余按
/// `created_at DESC, generation DESC` 取最新补足 `max_retained`。
///
/// 返回 `(pruned_records, retained_count)`；调用方负责删除对应磁盘目录。
pub fn prune_snapshot_records(
    db: &SqlCipherDb,
    max_retained: u32,
) -> Result<(Vec<SnapshotRecord>, u64), String> {
    let mut records = list_snapshot_records(db)?;
    if records.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let max_retained = max_retained.max(1) as usize;
    records.sort_by(|left, right| {
        right
            .created_at
            .cmp(&left.created_at)
            .then_with(|| right.generation.cmp(&left.generation))
            .then_with(|| right.id.cmp(&left.id))
    });

    let mut kept: Vec<SnapshotRecord> = Vec::with_capacity(records.len().min(max_retained));
    for record in records.iter().filter(|record| is_protected(record.kind)) {
        if kept.len() >= max_retained {
            break;
        }
        kept.push(record.clone());
    }
    for record in records
        .iter()
        .filter(|record| !is_protected(record.kind))
    {
        if kept.len() >= max_retained {
            break;
        }
        kept.push(record.clone());
    }

    let mut pruned = Vec::new();
    for record in records {
        if kept.iter().any(|keep| keep.id == record.id) {
            continue;
        }
        db.conn()
            .execute("DELETE FROM snapshot_records WHERE id = ?1;", [&record.id])
            .map_err(|err| format!("裁剪 snapshot_records 失败: {err}"))?;
        pruned.push(record);
    }
    Ok((pruned, kept.len() as u64))
}

/// 写入 `snapshot_records` 并按 `max_retained` 滚动保留；同步删除被裁剪的磁盘目录。
///
/// 返回 `(pruned_snapshot_ids, retained_count)`，供命令层回显。
pub fn insert_and_prune_snapshots(
    db: &SqlCipherDb,
    record: &SnapshotRecord,
    data_dir: &Path,
    max_retained: u32,
) -> Result<(Vec<String>, u64), String> {
    insert_snapshot_record(db, record)?;
    let (pruned, retained) = prune_snapshot_records(db, max_retained)?;
    let mut pruned_ids = Vec::with_capacity(pruned.len());
    for item in pruned {
        let dir = data_dir.join("snapshots").join(&item.id);
        if dir.exists() {
            fs::remove_dir_all(&dir)
                .map_err(|err| format!("裁剪快照目录 {} 失败: {err}", dir.display()))?;
        }
        pruned_ids.push(item.id);
    }
    Ok((pruned_ids, retained))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::storage::sqlcipher::SqlCipherDb;

    fn temp_db(tag: &str) -> (std::path::PathBuf, SqlCipherDb) {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-snap-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut db = SqlCipherDb::open(&dir.join("vault.db"), &[31u8; 32]).unwrap();
        db.initialize().unwrap();
        (dir, db)
    }

    #[test]
    fn collect_live_cold_blob_ids_includes_essentials_cold_pointers() {
        let (dir, db) = temp_db("essentials-roots");
        let wifi_blob = "a".repeat(64);
        db.execute_batch(&format!(
            "INSERT INTO profiles (id, name, is_default, default_currency, accent_color, ext_fields_json, created_at, updated_at) \
             VALUES ('prf_snap', '主档案', 1, 'CNY', NULL, '{{}}', '1780000000000', '1780000000000');\
             INSERT INTO essentials (id, profile_id, kind, label, secret_value_enc, pinned_home, ssid, wifi_security, wifi_hidden) \
             VALUES ('ess_cold', 'prf_snap', 'wifi', 'Cold Wi-Fi', 'cold:{wifi_blob}', 1, 'Snap5G', 'WPA', 0),\
                    ('ess_legacy', 'prf_snap', 'wifi', 'Legacy Wi-Fi', 'avess1:legacy-ciphertext', 0, 'Legacy5G', 'WPA', 0),\
                    ('ess_null', 'prf_snap', 'pin', 'No Secret', NULL, 0, NULL, NULL, 0);"
        ))
        .unwrap();

        let roots = collect_live_cold_blob_ids(&db).expect("collect roots");
        assert!(
            roots.contains(&wifi_blob),
            "essentials 冷块指针必须进入 GC 根集"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_live_cold_blob_ids_tolerates_legacy_essentials_aead_rows() {
        let (dir, db) = temp_db("essentials-legacy");
        db.execute_batch(
            "INSERT INTO profiles (id, name, is_default, default_currency, accent_color, ext_fields_json, created_at, updated_at) \
             VALUES ('prf_snap', '主档案', 1, 'CNY', NULL, '{}', '1780000000000', '1780000000000');\
             INSERT INTO essentials (id, profile_id, kind, label, secret_value_enc, pinned_home, ssid, wifi_security, wifi_hidden) \
             VALUES ('ess_legacy', 'prf_snap', 'wifi', 'Legacy Wi-Fi', 'avess1:sealed-legacy', 0, 'Legacy5G', 'WPA', 0);",
        )
        .unwrap();

        let roots = collect_live_cold_blob_ids(&db)
            .expect("历史 AEAD 行不得触发 Fail-Closed 报错");
        assert!(!roots.iter().any(|id| id == "sealed-legacy"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
