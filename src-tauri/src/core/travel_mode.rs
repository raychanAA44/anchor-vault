//! DB-23 / ADV-15 · Travel Mode 物理清除（零残留行程模式）。
//!
//! 安全不变量：
//! * 激活前强制要求调用方提供非空、合法的 64-hex 加密备份锚点哈希，缺失或畸形一律 Fail-Closed 拒绝；
//! * 仅保留被明确标记 `travel_safe = 1` 的分组及其成员实体；其余实体（含未分组实体与同时落入非安全分组的实体）
//!   一律按 Fail-Closed 口径物理清除；
//! * 在单事务内物理删除实体、边、订阅、关联邮件、FTS5 索引，并在审计回执（不含被删敏感原文）落盘后提交；
//! * 提交后强制 `VACUUM` + `PRAGMA wal_checkpoint(TRUNCATE)` 并删除不再被引用的 `.avcb` 冷块，确保
//!   `vault.db` / `vault.db-wal` / `cold/` 无非安全组敏感特征串残留。

use std::collections::BTreeSet;

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::core::audit_chain::execute_with_audit_before_destroy;
use crate::core::storage::cold::ColdStore;
use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::{IpcError, IpcErrorCode};

pub const TRAVEL_MODE_ACTIVATE_ACTION: &str = "travel_mode_activate";
pub const TRAVEL_BACKUP_ANCHOR_HEX_LEN: usize = 64;

/// Fail-Closed 保留口径：只有同时满足「至少属于一个 `travel_safe = 1` 分组」且「不属于任何
/// `travel_safe = 0` 分组」的实体被保留；其余全部删除。
const PURGE_ENTITY_IDS_SQL: &str = "SELECT e.id FROM entities e WHERE \
NOT EXISTS (SELECT 1 FROM entity_groups eg JOIN groups g ON g.id = eg.group_id \
WHERE eg.entity_id = e.id AND g.travel_safe = 1) \
OR EXISTS (SELECT 1 FROM entity_groups eg JOIN groups g ON g.id = eg.group_id \
WHERE eg.entity_id = e.id AND g.travel_safe = 0)";

const BLOB_REF_COLUMNS: &[(&str, &str)] = &[
    ("entities", "attributes_json"),
    ("entities", "risk_json"),
    ("entities", "tags_json"),
    ("entities", "ext_fields_json"),
    ("mail_messages", "extracted_summary_json"),
    ("mail_messages", "verification_code_ref_json"),
    ("mail_messages", "raw_eml_ref_json"),
    ("mail_messages", "body_text_ref_json"),
    ("mail_messages", "attachments_json"),
    ("mail_channels", "credential_ref_json"),
    ("passkeys", "private_key_blob_id"),
    ("shred_receipts", "cold_blob_id"),
    ("registration_drafts", "temp_assets_json"),
    ("registration_drafts", "receipt_json"),
    ("staging_proposals", "payload_json"),
    ("staging_proposals", "diff_summary_json"),
    ("field_history", "old_value_ref_json"),
    ("field_history", "new_value_ref_json"),
    ("snapshot_records", "referenced_blobs_json"),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TravelGroupState {
    pub group_id: String,
    pub travel_safe: bool,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TravelActivationReport {
    pub backup_anchor_sha256: String,
    pub kept_group_count: u64,
    pub purged_group_count: u64,
    pub kept_entity_count: u64,
    pub purged_entity_count: u64,
    pub purged_edge_count: u64,
    pub purged_subscription_count: u64,
    pub purged_mail_count: u64,
    pub purged_cold_blob_count: u64,
    pub audit_seq: u64,
    pub audit_entry_hash: String,
    pub vacuumed: bool,
    pub wal_checkpoint_truncated: bool,
}

fn validation_error(message: impl Into<String>, detail: impl Into<String>) -> IpcError {
    IpcError {
        code: IpcErrorCode::ValidationFailed,
        message: message.into(),
        detail: Some(detail.into()),
    }
}

fn storage_error(context: &str, err: impl std::fmt::Display) -> IpcError {
    IpcError::storage(format!("{context}: {err}"))
}

/// 校验并归一化 64-hex 加密备份锚点哈希；空值或非十六进制一律 Fail-Closed 拒绝。
pub fn normalize_backup_anchor_sha256(raw: &str) -> Result<String, IpcError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(validation_error(
            "开启 Travel Mode 前必须提供非空加密备份锚点哈希",
            "TRAVEL_BACKUP_ANCHOR_REQUIRED",
        ));
    }
    if trimmed.len() != TRAVEL_BACKUP_ANCHOR_HEX_LEN
        || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(validation_error(
            "加密备份锚点哈希必须为 64 位十六进制字符串",
            "TRAVEL_BACKUP_ANCHOR_INVALID",
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Fail-Closed：备份锚点不仅要形似 64-hex，还必须命中真实登记的 `snapshot_records.db_sha256`
/// 或 `_meta.last_avbackup_sha256`；未命中的伪造锚点一律拒绝。
fn verify_backup_anchor_registered(conn: &Connection, anchor: &str) -> Result<(), IpcError> {
    let snapshot_table: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'snapshot_records';",
            [],
            |row| row.get(0),
        )
        .map_err(|err| storage_error("Travel Mode 快照表探测失败", err))?;
    if snapshot_table > 0 {
        let hit: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM snapshot_records WHERE lower(trim(db_sha256)) = ?1;",
                params![anchor],
                |row| row.get(0),
            )
            .map_err(|err| storage_error("Travel Mode 快照锚点核验失败", err))?;
        if hit > 0 {
            return Ok(());
        }
    }
    let meta_table: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = '_meta';",
            [],
            |row| row.get(0),
        )
        .map_err(|err| storage_error("Travel Mode 元数据表探测失败", err))?;
    if meta_table > 0 {
        let meta_anchor: Option<String> = conn
            .query_row(
                "SELECT value FROM _meta WHERE key = 'last_avbackup_sha256';",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| storage_error("Travel Mode 备份锚点元数据查询失败", err))?;
        if let Some(value) = meta_anchor {
            if value.trim().eq_ignore_ascii_case(anchor) {
                return Ok(());
            }
        }
    }
    Err(validation_error(
        "加密备份锚点未命中任何已登记快照或 .avbackup 备份锚点",
        "TRAVEL_BACKUP_ANCHOR_UNVERIFIED",
    ))
}

fn validate_actor(actor: &str) -> Result<String, IpcError> {
    let trimmed = actor.trim();
    if trimmed.is_empty() {
        return Err(validation_error(
            "Travel Mode 激活审计操作者不得为空",
            "TRAVEL_ACTOR_REQUIRED",
        ));
    }
    Ok(trimmed.to_string())
}

fn mail_purge_where_clause() -> String {
    format!(
        "mailbox_entity_id IN ({PURGE_ENTITY_IDS_SQL}) \
         OR EXISTS (SELECT 1 FROM json_each(mail_messages.linked_platform_ids_json) je \
                    WHERE je.value IN ({PURGE_ENTITY_IDS_SQL}))"
    )
}

/// 设置分组 `travel_safe` 标记（`true` 表示行程模式下保留该组）。
pub fn set_group_travel_safe(
    db: &SqlCipherDb,
    group_id: &str,
    travel_safe: bool,
    now_ms: i64,
) -> Result<TravelGroupState, IpcError> {
    let trimmed = group_id.trim();
    if trimmed.is_empty() {
        return Err(validation_error(
            "group_id 不得为空",
            "TRAVEL_GROUP_ID_INVALID",
        ));
    }
    let changed = db
        .conn()
        .execute(
            "UPDATE groups SET travel_safe = ?1, updated_at = ?2 WHERE id = ?3;",
            params![if travel_safe { 1i64 } else { 0i64 }, now_ms, trimmed],
        )
        .map_err(|err| storage_error("更新分组 travel_safe 失败", err))?;
    if changed == 0 {
        return Err(IpcError::not_found(format!("分组不存在: {trimmed}")));
    }
    Ok(TravelGroupState {
        group_id: trimmed.to_string(),
        travel_safe,
        updated_at: now_ms,
    })
}

fn query_count(conn: &Connection, sql: &str) -> Result<u64, IpcError> {
    conn.query_row(sql, [], |row| row.get::<_, i64>(0))
        .map(|v| v.max(0) as u64)
        .map_err(|err| storage_error("Travel Mode 计数查询失败", err))
}

fn collect_hex64_tokens(text: &str, out: &mut BTreeSet<String>) {
    for token in text.split(|c: char| !c.is_ascii_hexdigit()) {
        if token.len() == 64 {
            out.insert(token.to_ascii_lowercase());
        }
    }
}

fn collect_column_text(
    conn: &Connection,
    sql: &str,
    out: &mut BTreeSet<String>,
) -> Result<(), IpcError> {
    let mut stmt = conn
        .prepare(sql)
        .map_err(|err| storage_error("Travel Mode 冷块候选查询准备失败", err))?;
    let mut rows = stmt
        .query([])
        .map_err(|err| storage_error("Travel Mode 冷块候选查询失败", err))?;
    while let Some(row) = rows
        .next()
        .map_err(|err| storage_error("Travel Mode 冷块候选行读取失败", err))?
    {
        let text: Option<String> = row.get(0).unwrap_or(None);
        if let Some(text) = text {
            collect_hex64_tokens(&text, out);
        }
    }
    Ok(())
}

fn collect_candidate_blobs(
    conn: &Connection,
    purge_sql: &str,
    mail_cond: &str,
) -> Result<BTreeSet<String>, IpcError> {
    let mut candidates = BTreeSet::new();
    collect_column_text(
        conn,
        &format!(
            "SELECT COALESCE(attributes_json,'') || ' ' || COALESCE(risk_json,'') || ' ' \
             || COALESCE(tags_json,'') || ' ' || COALESCE(ext_fields_json,'') \
             FROM entities WHERE id IN ({purge_sql})"
        ),
        &mut candidates,
    )?;
    collect_column_text(
        conn,
        &format!(
            "SELECT COALESCE(raw_eml_ref_json,'') || ' ' || COALESCE(body_text_ref_json,'') \
             || ' ' || COALESCE(verification_code_ref_json,'') || ' ' \
             || COALESCE(attachments_json,'') || ' ' || COALESCE(extracted_summary_json,'') \
             FROM mail_messages WHERE {mail_cond}"
        ),
        &mut candidates,
    )?;
    collect_column_text(
        conn,
        &format!(
            "SELECT COALESCE(credential_ref_json,'') FROM mail_channels \
             WHERE mailbox_entity_id IN ({purge_sql})"
        ),
        &mut candidates,
    )?;
    collect_column_text(
        conn,
        &format!(
            "SELECT private_key_blob_id FROM passkeys WHERE entity_id IN ({purge_sql})"
        ),
        &mut candidates,
    )?;
    collect_column_text(
        conn,
        &format!(
            "SELECT COALESCE(old_value_ref_json,'') || ' ' || COALESCE(new_value_ref_json,'') \
             FROM field_history WHERE entity_id IN ({purge_sql})"
        ),
        &mut candidates,
    )?;
    collect_column_text(
        conn,
        &format!(
            "SELECT cold_blob_id FROM shred_receipts WHERE entity_id IN ({purge_sql})"
        ),
        &mut candidates,
    )?;
    Ok(candidates)
}

fn blob_still_referenced(conn: &Connection, blob_id: &str) -> Result<bool, IpcError> {
    let pattern = format!("%{blob_id}%");
    for (table, column) in BLOB_REF_COLUMNS {
        let sql = format!(
            "SELECT EXISTS(SELECT 1 FROM {table} WHERE COALESCE({column},'') LIKE ?1);"
        );
        let found: i64 = conn
            .query_row(&sql, params![pattern], |row| row.get(0))
            .map_err(|err| storage_error("Travel Mode 冷块引用核验失败", err))?;
        if found != 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

fn run_immediate_tx<T, F>(conn: &Connection, f: F) -> Result<T, IpcError>
where
    F: FnOnce(&Connection) -> Result<T, IpcError>,
{
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|err| storage_error("开启 Travel Mode 事务失败", err))?;
    match f(conn) {
        Ok(value) => {
            if let Err(err) = conn.execute_batch("COMMIT;") {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(storage_error("提交 Travel Mode 事务失败", err));
            }
            Ok(value)
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(err)
        }
    }
}

struct PurgeCounts {
    purged_entities: u64,
    purged_edges: u64,
    purged_subscriptions: u64,
    purged_mail: u64,
    candidates: BTreeSet<String>,
}

/// 激活 Travel Mode：审计回执先落盘，单事务物理清除非安全组数据，提交后 VACUUM + WAL 截断并删孤儿冷块。
pub fn activate_travel_mode(
    db: &mut SqlCipherDb,
    cold: &ColdStore,
    backup_anchor_sha256: &str,
    actor: &str,
    now_ms: i64,
) -> Result<TravelActivationReport, IpcError> {
    let anchor = normalize_backup_anchor_sha256(backup_anchor_sha256)?;
    let actor = validate_actor(actor)?;
    let conn = db.conn();
    verify_backup_anchor_registered(conn, &anchor)?;
    let mail_cond = mail_purge_where_clause();

    let kept_group_count = query_count(conn, "SELECT COUNT(*) FROM groups WHERE travel_safe = 1;")?;
    let purged_group_count =
        query_count(conn, "SELECT COUNT(*) FROM groups WHERE travel_safe = 0;")?;
    let planned_entities =
        query_count(conn, &format!("SELECT COUNT(*) FROM ({PURGE_ENTITY_IDS_SQL});"))?;
    let planned_edges = query_count(
        conn,
        &format!(
            "SELECT COUNT(*) FROM edges WHERE from_entity_id IN ({PURGE_ENTITY_IDS_SQL}) \
             OR to_entity_id IN ({PURGE_ENTITY_IDS_SQL});"
        ),
    )?;
    let planned_subscriptions = query_count(
        conn,
        &format!(
            "SELECT COUNT(*) FROM subscriptions WHERE account_id IN ({PURGE_ENTITY_IDS_SQL}) \
             OR payment_method_id IN ({PURGE_ENTITY_IDS_SQL});"
        ),
    )?;
    let planned_mail =
        query_count(conn, &format!("SELECT COUNT(*) FROM mail_messages WHERE {mail_cond};"))?;
    let candidates = collect_candidate_blobs(conn, PURGE_ENTITY_IDS_SQL, &mail_cond)?;

    let summary = serde_json::json!({
        "backup_anchor_sha256": anchor,
        "kept_group_count": kept_group_count,
        "purged_group_count": purged_group_count,
        "planned_purged_entities": planned_entities,
        "planned_purged_edges": planned_edges,
        "planned_purged_subscriptions": planned_subscriptions,
        "planned_purged_mail": planned_mail,
        "candidate_cold_block_count": candidates.len(),
        "mode": "travel_fail_closed",
    });

    let precomputed_candidates = candidates.clone();
    let (receipt, counts) = execute_with_audit_before_destroy(
        conn,
        TRAVEL_MODE_ACTIVATE_ACTION,
        &actor,
        None,
        &summary,
        now_ms,
        || {
            run_immediate_tx(conn, |tx| {
                let purged_mail = tx
                    .execute(
                        &format!("DELETE FROM mail_messages WHERE {mail_cond};"),
                        [],
                    )
                    .map_err(|err| storage_error("清除非安全组关联邮件失败", err))?
                    as u64;

                let purged_subscriptions = tx
                    .execute(
                        &format!(
                            "DELETE FROM subscriptions WHERE account_id IN ({PURGE_ENTITY_IDS_SQL}) \
                             OR payment_method_id IN ({PURGE_ENTITY_IDS_SQL});"
                        ),
                        [],
                    )
                    .map_err(|err| storage_error("清除非安全组订阅失败", err))?
                    as u64;

                let purged_edges = tx
                    .execute(
                        &format!(
                            "DELETE FROM edges WHERE from_entity_id IN ({PURGE_ENTITY_IDS_SQL}) \
                             OR to_entity_id IN ({PURGE_ENTITY_IDS_SQL});"
                        ),
                        [],
                    )
                    .map_err(|err| storage_error("清除非安全组实体边失败", err))?
                    as u64;

                tx.execute(
                    &format!(
                        "DELETE FROM entity_groups WHERE entity_id IN ({PURGE_ENTITY_IDS_SQL});"
                    ),
                    [],
                )
                .map_err(|err| storage_error("清除非安全组实体分组关系失败", err))?;
                tx.execute(
                    &format!("DELETE FROM passkeys WHERE entity_id IN ({PURGE_ENTITY_IDS_SQL});"),
                    [],
                )
                .map_err(|err| storage_error("清除非安全组 Passkey 绑定失败", err))?;
                tx.execute(
                    &format!(
                        "DELETE FROM http_acl_rules WHERE entity_id IN ({PURGE_ENTITY_IDS_SQL});"
                    ),
                    [],
                )
                .map_err(|err| storage_error("清除非安全组 HTTP ACL 规则失败", err))?;
                tx.execute(
                    &format!(
                        "DELETE FROM mail_channels WHERE mailbox_entity_id IN ({PURGE_ENTITY_IDS_SQL});"
                    ),
                    [],
                )
                .map_err(|err| storage_error("清除非安全组邮箱通道失败", err))?;

                let purged_entities = tx
                    .execute(
                        &format!("DELETE FROM entities WHERE id IN ({PURGE_ENTITY_IDS_SQL});"),
                        [],
                    )
                    .map_err(|err| storage_error("清除非安全组实体失败", err))?
                    as u64;

                // 外部内容 FTS5 重建：保证已删除实体的结构性索引零残留。
                tx.execute_batch("INSERT INTO entities_fts(entities_fts) VALUES('rebuild');")
                    .map_err(|err| storage_error("重建 entities_fts 索引失败", err))?;

                Ok(PurgeCounts {
                    purged_entities,
                    purged_edges,
                    purged_subscriptions,
                    purged_mail,
                    candidates: precomputed_candidates.clone(),
                })
            })
        },
    )?;

    // 提交后强制物理压实与 WAL 截断，确保删除内容不残留在页空洞或 WAL 帧中。
    db.execute_batch("VACUUM;")
        .map_err(|err| storage_error("Travel Mode VACUUM 失败", err))?;
    // DB-25：先释放只读孪生连接，再实读 checkpoint 三元组并校验磁盘 WAL 零字节，任何未截断即 Fail-Closed。
    db.close_readonly_twin();
    let (busy, log, checkpointed) = db
        .conn()
        .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })
        .map_err(|err| storage_error("Travel Mode WAL 截断失败", err))?;
    if busy != 0 {
        return Err(IpcError::storage(format!(
            "TRAVEL_WAL_NOT_TRUNCATED: busy={busy}, log={log}, checkpointed={checkpointed}"
        )));
    }
    if let Some(db_path) = db.db_path() {
        let mut wal_os = db_path.as_os_str().to_os_string();
        wal_os.push("-wal");
        let wal_path = std::path::PathBuf::from(wal_os);
        match std::fs::metadata(&wal_path) {
            Ok(meta) if meta.len() != 0 => {
                return Err(IpcError::storage(format!(
                    "TRAVEL_WAL_NOT_ZERO_BYTES: {} 仍为 {} 字节",
                    wal_path.display(),
                    meta.len()
                )));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(IpcError::storage(format!(
                    "TRAVEL_WAL_METADATA_FAILED: {}: {err}",
                    wal_path.display()
                )));
            }
        }
    }
    let conn = db.conn();

    // 删除不再被任何剩余行引用的冷块文件。
    let mut purged_cold_blob_count = 0u64;
    for blob_id in &counts.candidates {
        if blob_still_referenced(conn, blob_id)? {
            continue;
        }
        let removed = cold
            .delete_blob(blob_id)
            .map_err(|err| IpcError::storage(format!("删除无引用冷块 {blob_id} 失败: {err}")))?;
        if removed {
            purged_cold_blob_count += 1;
        }
    }

    let kept_entity_count = query_count(conn, "SELECT COUNT(*) FROM entities;")?;

    Ok(TravelActivationReport {
        backup_anchor_sha256: anchor,
        kept_group_count,
        purged_group_count,
        kept_entity_count,
        purged_entity_count: counts.purged_entities,
        purged_edge_count: counts.purged_edges,
        purged_subscription_count: counts.purged_subscriptions,
        purged_mail_count: counts.purged_mail,
        purged_cold_blob_count,
        audit_seq: receipt.seq,
        audit_entry_hash: receipt.entry_hash,
        vacuumed: true,
        wal_checkpoint_truncated: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db(tag: &str) -> (std::path::PathBuf, SqlCipherDb) {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-travel-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut db = SqlCipherDb::open(&dir.join("vault.db"), &[0x55u8; 32]).unwrap();
        assert_eq!(
            db.initialize().unwrap(),
            crate::core::storage::sqlcipher::LATEST_SCHEMA_VERSION
        );
        (dir, db)
    }

    #[test]
    fn travel_backup_anchor_rejects_fake_64_hex_and_accepts_registered_snapshot_or_meta() {
        let (dir, db) = temp_db("anchor-verify");
        let real_snapshot_anchor = "ab".repeat(32);
        let fake_anchor = "cd".repeat(32);
        let meta_anchor = "ef".repeat(32);

        let err = verify_backup_anchor_registered(db.conn(), &fake_anchor).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::ValidationFailed);
        assert_eq!(err.detail.as_deref(), Some("TRAVEL_BACKUP_ANCHOR_UNVERIFIED"));

        db.execute_batch(&format!(
            "INSERT INTO snapshot_records (id, generation, kind, schema_version, file_name, db_sha256, referenced_blobs_json, envelope_path, size_bytes, created_at) \
             VALUES ('snap_travel_anchor', 1, 'manual', 12, 'snap_001.db', '{real_snapshot_anchor}', '[]', 'snapshots/snap_001/vault.envelope', 4096, 100);"
        ))
        .unwrap();
        assert!(verify_backup_anchor_registered(db.conn(), &real_snapshot_anchor).is_ok());

        db.execute_batch(&format!(
            "INSERT INTO _meta (key, value) VALUES ('last_avbackup_sha256', '{meta_anchor}') \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value;"
        ))
        .unwrap();
        assert!(verify_backup_anchor_registered(db.conn(), &meta_anchor).is_ok());
        assert!(verify_backup_anchor_registered(db.conn(), &fake_anchor).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalize_backup_anchor_enforces_64_hex_case_insensitively() {
        let err = normalize_backup_anchor_sha256("   ").unwrap_err();
        assert!(err
            .detail
            .unwrap_or_default()
            .contains("TRAVEL_BACKUP_ANCHOR_REQUIRED"));
        let err = normalize_backup_anchor_sha256("not-a-sha256").unwrap_err();
        assert!(err
            .detail
            .unwrap_or_default()
            .contains("TRAVEL_BACKUP_ANCHOR_INVALID"));
        assert_eq!(
            normalize_backup_anchor_sha256(&"AB".repeat(32)).unwrap(),
            "ab".repeat(32)
        );
    }
}
