use super::*;

// ---------------------------------------------------------------------------
// Phase 2B · 白名单根 / 粉碎回执 / 粘贴暂存辅助
// ---------------------------------------------------------------------------

pub(super) const SCAN_ROOT_COLUMNS: &str =
    "id, canonical_path, label, enabled, last_scanned_at, created_at, updated_at";
pub(super) const SHRED_RECEIPT_COLUMNS: &str = "id, whitelist_root_id, canonical_path, volume_serial, \
    file_index_hi, file_index_lo, file_sha256, entity_id, cold_blob_id, status, created_at, \
    updated_at, shredded_at, error_message";

pub(super) fn map_scan_root(row: &Row<'_>) -> rusqlite::Result<ScanWhitelistRoot> {
    Ok(ScanWhitelistRoot {
        id: row.get(0)?,
        canonical_path: row.get(1)?,
        label: row.get(2)?,
        enabled: row.get::<_, i64>(3)? != 0,
        last_scanned_at: row.get(4)?,
        created_at: row.get(5)?,
        updated_at: row.get(6)?,
    })
}

pub(super) fn map_shred_receipt(row: &Row<'_>) -> rusqlite::Result<ShredReceipt> {
    Ok(ShredReceipt {
        id: row.get(0)?,
        whitelist_root_id: row.get(1)?,
        canonical_path: row.get(2)?,
        volume_serial: row.get::<_, i64>(3)?.max(0) as u64,
        file_index_hi: row.get::<_, i64>(4)?.max(0) as u64,
        file_index_lo: row.get::<_, i64>(5)?.max(0) as u64,
        file_sha256: row.get(6)?,
        entity_id: row.get(7)?,
        cold_blob_id: row.get(8)?,
        status: {
            let raw: String = row.get(9)?;
            serde_json::from_value(Value::String(raw)).map_err(|err| {
                rusqlite::Error::FromSqlConversionFailure(9, Type::Text, Box::new(err))
            })?
        },
        created_at: row.get(10)?,
        updated_at: row.get(11)?,
        shredded_at: row.get(12)?,
        error_message: row.get(13)?,
        recoverable_valid: true,
        invalid_reason: None,
    })
}

pub fn list_scan_whitelist_roots(db: &SqlCipherDb) -> RepoResult<Vec<ScanWhitelistRoot>> {
    let sql = format!("SELECT {SCAN_ROOT_COLUMNS} FROM scan_whitelist_roots ORDER BY created_at, id;");
    let mut stmt = db
        .conn()
        .prepare(&sql)
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    let rows = stmt
        .query_map([], map_scan_root)
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    let mut roots = Vec::new();
    for row in rows {
        roots.push(row.map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?);
    }
    Ok(roots)
}

pub fn get_scan_whitelist_root(
    db: &SqlCipherDb,
    root_id: &str,
) -> RepoResult<Option<ScanWhitelistRoot>> {
    validate_entity_id(root_id)?;
    let sql = format!("SELECT {SCAN_ROOT_COLUMNS} FROM scan_whitelist_roots WHERE id = ?1;");
    db.conn()
        .query_row(&sql, params![root_id], map_scan_root)
        .optional()
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))
}

pub fn add_scan_whitelist_root(
    db: &SqlCipherDb,
    canonical_path: &str,
    label: Option<&str>,
    now: i64,
) -> RepoResult<ScanWhitelistRoot> {
    let canonical_path = canonical_path.trim();
    if canonical_path.is_empty() || canonical_path.chars().count() > 4096 {
        return Err(RepoError::InvalidArgument(
            "白名单目录规范路径长度必须在 1..=4096 之间".to_string(),
        ));
    }
    if let Some(label) = label {
        if label.trim().is_empty() || label.chars().count() > 128 {
            return Err(RepoError::InvalidArgument(
                "白名单标签长度必须在 1..=128 之间".to_string(),
            ));
        }
    }
    let existing: Option<String> = db
        .conn()
        .query_row(
            "SELECT id FROM scan_whitelist_roots WHERE canonical_path = ?1;",
            params![canonical_path],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    if existing.is_some() {
        return Err(RepoError::Conflict(
            "该目录已在白名单中，禁止重复添加".to_string(),
        ));
    }
    let id = new_id("scanroot")?;
    db.conn()
        .execute(
            "INSERT INTO scan_whitelist_roots (id, canonical_path, label, enabled, last_scanned_at, \
             created_at, updated_at) VALUES (?1, ?2, ?3, 1, NULL, ?4, ?4);",
            params![id, canonical_path, label.map(str::trim), now],
        )
        .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
    get_scan_whitelist_root(db, &id)?.ok_or_else(|| {
        RepoError::Storage("白名单目录写入后回读失败".to_string())
    })
}

pub fn remove_scan_whitelist_root(db: &SqlCipherDb, root_id: &str) -> RepoResult<bool> {
    validate_entity_id(root_id)?;
    let references: i64 = db
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM shred_receipts WHERE whitelist_root_id = ?1;",
            params![root_id],
            |row| row.get(0),
        )
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    if references > 0 {
        return Err(RepoError::Conflict(format!(
            "白名单根仍被 {references} 条粉碎回执引用，禁止删除"
        )));
    }
    let affected = db
        .conn()
        .execute(
            "DELETE FROM scan_whitelist_roots WHERE id = ?1;",
            params![root_id],
        )
        .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
    Ok(affected > 0)
}

pub fn mark_scan_whitelist_roots_scanned(
    db: &SqlCipherDb,
    root_ids: &[String],
    now: i64,
) -> RepoResult<()> {
    for root_id in root_ids {
        validate_entity_id(root_id)?;
        db.conn()
            .execute(
                "UPDATE scan_whitelist_roots SET last_scanned_at = ?1, updated_at = ?1 \
                 WHERE id = ?2;",
                params![now, root_id],
            )
            .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
    }
    Ok(())
}

/// 仅对 `ready` 回执校验当前实体是否仍持有该冷块指针；不修改数据库。
pub fn enrich_shred_receipt_validity(
    db: &SqlCipherDb,
    receipt: &mut ShredReceipt,
) -> RepoResult<()> {
    if receipt.status != ShredReceiptStatus::Ready {
        return Ok(());
    }
    match entity_has_active_secret_blob(db, &receipt.entity_id, &receipt.cold_blob_id) {
        Ok(true) => {
            receipt.recoverable_valid = true;
            receipt.invalid_reason = None;
        }
        Ok(false) => {
            receipt.recoverable_valid = false;
            receipt.invalid_reason =
                Some("关联资产已更换或解绑冷块指针，禁止继续粉碎".to_string());
        }
        Err(RepoError::NotFound(_)) => {
            receipt.recoverable_valid = false;
            receipt.invalid_reason =
                Some("关联实体已不存在，无法确认冷块备份可恢复性".to_string());
        }
        Err(err) => return Err(err),
    }
    Ok(())
}

pub fn enrich_shred_receipts_validity(
    db: &SqlCipherDb,
    receipts: &mut [ShredReceipt],
) -> RepoResult<()> {
    for receipt in receipts {
        enrich_shred_receipt_validity(db, receipt)?;
    }
    Ok(())
}

pub fn list_shred_receipts(
    db: &SqlCipherDb,
    status: Option<ShredReceiptStatus>,
) -> RepoResult<Vec<ShredReceipt>> {
    let mut sql = format!("SELECT {SHRED_RECEIPT_COLUMNS} FROM shred_receipts");
    let mut filters: Vec<SqlValue> = Vec::new();
    if let Some(status) = status {
        sql.push_str(" WHERE status = ?1");
        filters.push(SqlValue::Text(enum_key(&status)?));
    }
    sql.push_str(" ORDER BY created_at DESC, id;");
    let mut stmt = db
        .conn()
        .prepare(&sql)
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    let rows = stmt
        .query_map(params_from_iter(filters.iter()), map_shred_receipt)
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    let mut receipts = Vec::new();
    for row in rows {
        receipts.push(row.map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?);
    }
    enrich_shred_receipts_validity(db, &mut receipts)?;
    Ok(receipts)
}

pub fn get_shred_receipt(
    db: &SqlCipherDb,
    receipt_id: &str,
) -> RepoResult<Option<ShredReceipt>> {
    validate_entity_id(receipt_id)?;
    let sql = format!("SELECT {SHRED_RECEIPT_COLUMNS} FROM shred_receipts WHERE id = ?1;");
    db.conn()
        .query_row(&sql, params![receipt_id], map_shred_receipt)
        .optional()
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))
}

/// 原子单次领取：只有 `ready` 且 SHA-256 匹配的回执才能进入 `shredding`。
pub fn claim_shred_receipt(
    db: &SqlCipherDb,
    receipt_id: &str,
    file_sha256: &str,
    now: i64,
) -> RepoResult<usize> {
    validate_entity_id(receipt_id)?;
    if file_sha256.len() != 64 || !file_sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(RepoError::InvalidArgument(
            "file_sha256 必须是 64 位十六进制".to_string(),
        ));
    }
    db.conn()
        .execute(
            "UPDATE shred_receipts SET status = 'shredding', updated_at = ?1 \
             WHERE id = ?2 AND status = 'ready' AND file_sha256 = ?3;",
            params![now, receipt_id, file_sha256],
        )
        .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))
}

pub fn finish_shred_receipt(
    db: &SqlCipherDb,
    receipt_id: &str,
    status: ShredReceiptStatus,
    error_message: Option<&str>,
    now: i64,
) -> RepoResult<ShredReceipt> {
    validate_entity_id(receipt_id)?;
    if !matches!(
        status,
        ShredReceiptStatus::Shredded | ShredReceiptStatus::ShredFailed
    ) {
        return Err(RepoError::InvalidArgument(
            "粉碎结束状态只允许 shredded / shred_failed".to_string(),
        ));
    }
    let shredded_at = matches!(status, ShredReceiptStatus::Shredded).then_some(now);
    let changes = db
        .conn()
        .execute(
            "UPDATE shred_receipts SET status = ?1, updated_at = ?2, shredded_at = ?3, \
             error_message = ?4 WHERE id = ?5 AND status = 'shredding';",
            params![
                enum_key(&status)?,
                now,
                shredded_at,
                error_message.map(|value| value.chars().take(512).collect::<String>()),
                receipt_id
            ],
        )
        .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
    if changes == 0 {
        return Err(RepoError::Conflict(
            "粉碎回执已不再处于 shredding，拒绝陈旧线程覆盖终态".to_string(),
        ));
    }
    get_shred_receipt(db, receipt_id)?.ok_or_else(|| {
        RepoError::Storage("粉碎回执更新后回读失败".to_string())
    })
}

/// 会话重开时将上次进程/锁屏中断遗留的 `shredding` 统一落为 `shred_failed`。
/// 绝不自动重试：磁盘是否已部分覆写不可证明，必须由用户重新扫描并确认。
pub fn fail_orphaned_shredding_receipts(
    db: &SqlCipherDb,
    reason: &str,
    now: i64,
) -> RepoResult<usize> {
    let reason: String = reason.chars().take(512).collect();
    db.conn()
        .execute(
            "UPDATE shred_receipts SET status = 'shred_failed', error_message = ?1, \
             updated_at = ?2 WHERE status = 'shredding';",
            params![reason, now],
        )
        .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))
}

pub fn entity_exists_for_shred(db: &SqlCipherDb, entity_id: &str) -> RepoResult<bool> {
    validate_entity_id(entity_id)?;
    let exists: i64 = db
        .conn()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM entities WHERE id = ?1);",
            params![entity_id],
            |row| row.get(0),
        )
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    Ok(exists != 0)
}

pub(super) fn collect_active_secret_ref_blob_ids(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            if map.contains_key("kind") {
                if let Some(Value::String(blob_id)) = map.get("cold_blob_id") {
                    out.push(blob_id.clone());
                }
            }
            for child in map.values() {
                collect_active_secret_ref_blob_ids(child, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_active_secret_ref_blob_ids(item, out);
            }
        }
        _ => {}
    }
}

/// 仅从实体当前 `attributes_json` 中提取活跃 `SecretRef.cold_blob_id`，
/// 明确忽略 `field_history` 中的历史引用。
pub fn entity_active_secret_blob_ids(
    db: &SqlCipherDb,
    entity_id: &str,
) -> RepoResult<Vec<String>> {
    validate_entity_id(entity_id)?;
    let attributes_json: String = db
        .conn()
        .query_row(
            "SELECT attributes_json FROM entities WHERE id = ?1;",
            params![entity_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?
        .ok_or_else(|| RepoError::NotFound(format!("实体不存在: {entity_id}")))?;
    let attributes: EntityAttributes = serde_json::from_str(&attributes_json)
        .map_err(|err| RepoError::Storage(format!("实体 attributes_json 解析失败: {err}")))?;
    let value = serde_json::to_value(&attributes)
        .map_err(|err| RepoError::Storage(format!("实体属性序列化失败: {err}")))?;
    let mut ids = Vec::new();
    collect_active_secret_ref_blob_ids(&value, &mut ids);
    Ok(ids)
}

pub fn entity_has_active_secret_blob(
    db: &SqlCipherDb,
    entity_id: &str,
    cold_blob_id: &str,
) -> RepoResult<bool> {
    Ok(entity_active_secret_blob_ids(db, entity_id)?
        .iter()
        .any(|blob_id| blob_id == cold_blob_id))
}

/// 判断文件是否已在待审绑定或粉碎回执中出现（path + sha256 双匹配）。
pub fn is_file_already_staged(
    db: &SqlCipherDb,
    canonical_path: &str,
    file_sha256: &str,
) -> RepoResult<bool> {
    let in_receipts: i64 = db
        .conn()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM shred_receipts WHERE canonical_path = ?1 \
             AND file_sha256 = ?2);",
            params![canonical_path, file_sha256],
            |row| row.get(0),
        )
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    if in_receipts != 0 {
        return Ok(true);
    }
    let mut stmt = db
        .conn()
        .prepare("SELECT value FROM _meta WHERE key LIKE 'shred_pending:%';")
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    for row in rows {
        let raw = row.map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
        let Ok(value) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let path_matches = value
            .get("canonical_path")
            .and_then(Value::as_str)
            .is_some_and(|path| path == canonical_path);
        let sha_matches = value
            .get("file_sha256")
            .and_then(Value::as_str)
            .is_some_and(|sha| sha == file_sha256);
        if path_matches && sha_matches {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod p2b_storage_tests {
    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    struct Harness {
        dir: std::path::PathBuf,
        db: SqlCipherDb,
    }

    impl Harness {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "anchor-vault-p2b-repo-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let mut db = SqlCipherDb::open(&dir.join("vault.db"), &[4u8; 32]).unwrap();
            db.initialize().unwrap();
            Self { dir, db }
        }

        fn insert_entity(&self) {
            self.db
                .conn()
                .execute(
                    "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, \
                     created_at, updated_at) VALUES ('ent_shred', 'email', 'shred@example.com', \
                     'normal', '{\"kind\":\"email\",\"address\":\"shred@example.com\"}', 1, 1);",
                    [],
                )
                .unwrap();
        }

        fn set_entity_attributes(&self, entity_id: &str, attributes: &Value) {
            self.db
                .conn()
                .execute(
                    "UPDATE entities SET attributes_json = ?1 WHERE id = ?2;",
                    params![attributes.to_string(), entity_id],
                )
                .unwrap();
        }

        fn insert_history_blob_ref(&self, entity_id: &str, blob_id: &str) {
            self.db
                .conn()
                .execute(
                    "INSERT INTO field_history (id, entity_id, field_path, old_value_ref_json, \
                     change_source, actor, changed_at) \
                     VALUES ('hist_fix', ?1, 'attributes.totp_secret_ref', ?2, 'manual_edit', 'human', 1);",
                    params![
                        entity_id,
                        serde_json::json!({"kind": "totp_secret", "cold_blob_id": blob_id})
                            .to_string()
                    ],
                )
                .unwrap();
        }

        fn insert_mail_channel(&self, channel_id: &str, cred_version: u64) {
            self.db
                .conn()
                .execute(
                    "INSERT INTO mail_channels (id, mailbox_entity_id, protocol, tls_mode, folder, \
                     last_uid, sync_status, cache_days, channel_version, cred_format_version, \
                     cred_version, reauth_required, oauth_client_id, oauth_redirect_uri, \
                     created_at, updated_at) \
                     VALUES (?1, 'ent_shred', 'gmail_oauth2', 'implicit_tls', 'INBOX', 0, 'idle', \
                     30, 1, 1, ?2, 0, 'client', 'http://127.0.0.1:43821/cb', 1, 1);",
                    params![channel_id, cred_version as i64],
                )
                .unwrap();
        }

        fn insert_receipt(&self, root_id: &str) -> String {
            let receipt_id = "shred_test".to_string();
            self.db
                .conn()
                .execute(
                    "INSERT INTO shred_receipts (id, whitelist_root_id, canonical_path, \
                     volume_serial, file_index_hi, file_index_lo, file_sha256, entity_id, \
                     cold_blob_id, status, created_at, updated_at, shredded_at, error_message) \
                     VALUES (?1, ?2, 'C:\\whitelist\\secret.env', 10, 20, 30, ?3, 'ent_shred', \
                     ?3, 'ready', 1, 1, NULL, NULL);",
                    params![receipt_id, root_id, SHA],
                )
                .unwrap();
            receipt_id
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn shred_receipt_claim_is_single_use_and_finish_is_honest() {
        let harness = Harness::new("claim");
        let root = add_scan_whitelist_root(&harness.db, r"C:\whitelist", None, 1).unwrap();
        harness.insert_entity();
        let receipt_id = harness.insert_receipt(&root.id);

        assert_eq!(
            claim_shred_receipt(&harness.db, &receipt_id, SHA, 10).unwrap(),
            1
        );
        assert_eq!(
            claim_shred_receipt(&harness.db, &receipt_id, SHA, 11).unwrap(),
            0,
            "第二次领取必须被原子单次约束拒绝"
        );
        assert_eq!(
            get_shred_receipt(&harness.db, &receipt_id)
                .unwrap()
                .unwrap()
                .status,
            ShredReceiptStatus::Shredding
        );
        let finished = finish_shred_receipt(
            &harness.db,
            &receipt_id,
            ShredReceiptStatus::Shredded,
            None,
            12,
        )
        .unwrap();
        assert_eq!(finished.status, ShredReceiptStatus::Shredded);
        assert_eq!(finished.shredded_at, Some(12));
        assert!(finished.error_message.is_none());
    }

    #[test]
    fn root_with_receipts_cannot_be_removed_until_receipts_are_cleared() {
        let harness = Harness::new("remove");
        let root = add_scan_whitelist_root(&harness.db, r"C:\whitelist", None, 1).unwrap();
        harness.insert_entity();
        let receipt_id = harness.insert_receipt(&root.id);
        let err = remove_scan_whitelist_root(&harness.db, &root.id).unwrap_err();
        assert!(matches!(err, RepoError::Conflict(_)));
        harness
            .db
            .conn()
            .execute("DELETE FROM shred_receipts WHERE id = ?1;", params![receipt_id])
            .unwrap();
        assert!(remove_scan_whitelist_root(&harness.db, &root.id).unwrap());
        assert!(get_scan_whitelist_root(&harness.db, &root.id)
            .unwrap()
            .is_none());
    }

    #[test]
    fn already_staged_matches_receipt_and_pending_binding() {
        let harness = Harness::new("staged");
        let root = add_scan_whitelist_root(&harness.db, r"C:\whitelist", None, 1).unwrap();
        harness.insert_entity();
        harness.insert_receipt(&root.id);
        assert!(is_file_already_staged(
            &harness.db,
            r"C:\whitelist\secret.env",
            SHA
        )
        .unwrap());
        assert!(!is_file_already_staged(
            &harness.db,
            r"C:\whitelist\other.env",
            SHA
        )
        .unwrap());

        let pending = serde_json::json!({
            "whitelist_root_id": root.id,
            "canonical_path": r"C:\whitelist\pending.env",
            "volume_serial": 1,
            "file_index_hi": 2,
            "file_index_lo": 3,
            "file_sha256": SHA,
            "cold_blob_id": SHA,
        });
        harness
            .db
            .conn()
            .execute(
                "INSERT INTO _meta (key, value) VALUES ('shred_pending:stage_x:item_y', ?1);",
                params![pending.to_string()],
            )
            .unwrap();
        assert!(is_file_already_staged(
            &harness.db,
            r"C:\whitelist\pending.env",
            SHA
        )
        .unwrap());
    }

    #[test]
    fn reauth_mark_cas_is_strictly_version_scoped() {
        let harness = Harness::new("reauth-cas");
        harness.insert_entity();
        harness.insert_mail_channel("mch_fix", 2);

        assert_eq!(
            mark_mail_channel_reauth_required_cas(&harness.db, "mch_fix", 2).unwrap(),
            1
        );
        assert!(
            get_mail_channel_record(&harness.db, "mch_fix")
                .unwrap()
                .reauth_required
        );

        harness
            .db
            .conn()
            .execute(
                "UPDATE mail_channels SET reauth_required = 0, updated_at = 1 WHERE id = 'mch_fix';",
                [],
            )
            .unwrap();
        assert_eq!(
            mark_mail_channel_reauth_required_cas(&harness.db, "mch_fix", 1).unwrap(),
            0
        );
        assert!(
            !get_mail_channel_record(&harness.db, "mch_fix")
                .unwrap()
                .reauth_required,
            "陈旧 cred_version 绝不允许误标新凭据"
        );
    }

    #[test]
    fn orphaned_shredding_receipts_fail_closed_and_never_retry() {
        let harness = Harness::new("orphan");
        let root = add_scan_whitelist_root(&harness.db, r"C:\whitelist", None, 1).unwrap();
        harness.insert_entity();
        let receipt_id = harness.insert_receipt(&root.id);
        assert_eq!(
            claim_shred_receipt(&harness.db, &receipt_id, SHA, 10).unwrap(),
            1
        );
        assert_eq!(
            fail_orphaned_shredding_receipts(
                &harness.db,
                "SHRED_INTERRUPTED_BY_LOCK_OR_CRASH",
                20,
            )
            .unwrap(),
            1
        );
        let receipt = get_shred_receipt(&harness.db, &receipt_id)
            .unwrap()
            .unwrap();
        assert_eq!(receipt.status, ShredReceiptStatus::ShredFailed);
        assert_eq!(
            receipt.error_message.as_deref(),
            Some("SHRED_INTERRUPTED_BY_LOCK_OR_CRASH")
        );
        assert_eq!(
            fail_orphaned_shredding_receipts(
                &harness.db,
                "SHRED_INTERRUPTED_BY_LOCK_OR_CRASH",
                21,
            )
            .unwrap(),
            0,
            "只允许收口一次"
        );
        assert_eq!(
            claim_shred_receipt(&harness.db, &receipt_id, SHA, 30).unwrap(),
            0,
            "shred_failed 回执绝不允许再次领取自动重试"
        );
    }

    #[test]
    fn finish_shred_receipt_rejects_stale_overwrite_after_terminal_state() {
        let harness = Harness::new("finish-stale");
        let root = add_scan_whitelist_root(&harness.db, r"C:\whitelist", None, 1).unwrap();
        harness.insert_entity();
        let receipt_id = harness.insert_receipt(&root.id);
        assert_eq!(
            claim_shred_receipt(&harness.db, &receipt_id, SHA, 10).unwrap(),
            1
        );
        let finished = finish_shred_receipt(
            &harness.db,
            &receipt_id,
            ShredReceiptStatus::Shredded,
            None,
            11,
        )
        .unwrap();
        assert_eq!(finished.status, ShredReceiptStatus::Shredded);
        let err = finish_shred_receipt(
            &harness.db,
            &receipt_id,
            ShredReceiptStatus::ShredFailed,
            Some("late"),
            12,
        )
        .unwrap_err();
        assert!(matches!(err, RepoError::Conflict(_)));
        assert_eq!(
            get_shred_receipt(&harness.db, &receipt_id)
                .unwrap()
                .unwrap()
                .status,
            ShredReceiptStatus::Shredded
        );
    }

    #[test]
    fn active_secret_blob_lookup_ignores_field_history() {
        let harness = Harness::new("active-secret");
        harness.insert_entity();
        harness.set_entity_attributes(
            "ent_shred",
            &serde_json::json!({
                "kind": "email",
                "address": "shred@example.com",
                "totp_secret_ref": {
                    "kind": "totp_secret",
                    "cold_blob_id": "new_blob"
                }
            }),
        );
        harness.insert_history_blob_ref("ent_shred", "old_blob");
        assert_eq!(
            entity_active_secret_blob_ids(&harness.db, "ent_shred").unwrap(),
            vec!["new_blob".to_string()]
        );
        assert!(entity_has_active_secret_blob(&harness.db, "ent_shred", "new_blob").unwrap());
        assert!(
            !entity_has_active_secret_blob(&harness.db, "ent_shred", "old_blob").unwrap(),
            "field_history 中的旧冷块不得视为活跃凭据"
        );
    }
}
