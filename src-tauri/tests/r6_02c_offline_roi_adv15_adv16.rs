//! WO-R6-02C · 独立集成黑盒验收：`DB-23`（Travel Mode 零残留）、`ADV-09`（Shamir 3-of-5 门限）、
//! `DB-24` & `ADV-16`（Spend Guard 轨 B 限额/商户/幂等/无明文 PAN/CVV）、
//! 家庭 `ShareGroupKey` 轮换与 PQC 槽位、以及本地证件隐私工具箱（EXIF/GPS 剥离 + 斜向水印 + SD-JWT）。

use std::fs;
use std::path::{Path, PathBuf};

use anchor_vault_lib::{
    privacy_toolbox, shamir, share_group, spend_guard, travel_mode, ColdStore, IpcErrorCode,
    SqlCipherDb,
};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const DB_KEY: [u8; 32] = [0x4du8; 32];
const COLD_KEY: [u8; 32] = [0x6bu8; 32];
const NOW_MS: i64 = 1_780_000_000_000;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "anchor-vault-r6c-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn open_vault(tag: &str) -> (PathBuf, SqlCipherDb, ColdStore) {
    let dir = temp_dir(tag);
    let mut db = SqlCipherDb::open(&dir.join("vault.db"), &DB_KEY).unwrap();
    assert_eq!(db.initialize().unwrap(), 12, "Schema v12 必须完成迁移");
    let cold = ColdStore::new(&dir, COLD_KEY).unwrap();
    (dir, db, cold)
}

fn b64u(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn sha256_b64u(input: &[u8]) -> String {
    let digest = Sha256::digest(input);
    URL_SAFE_NO_PAD.encode(digest)
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, out);
        } else {
            out.push(path);
        }
    }
}

// ---------------------------------------------------------------------------
// Schema v12 单事务加性迁移（表 / 列 / 约束 / 幂等）
// ---------------------------------------------------------------------------

#[test]
fn schema_v12_share_travel_spend_guard_tables_columns_and_constraints() {
    let (dir, mut db, _cold) = open_vault("schema12");
    // 再次 initialize 幂等停留在 12，不重复执行迁移。
    assert_eq!(db.initialize().unwrap(), 12);
    assert_eq!(
        db.query_text("SELECT value FROM _meta WHERE key = 'schema_version';")
            .unwrap(),
        "12"
    );
    assert_eq!(
        db.query_i64(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN \
             ('emergency_policies', 'spend_requests', 'spend_guard_limits', 'spend_reconciliation_bills');"
        )
        .unwrap(),
        4
    );
    assert_eq!(
        db.query_i64(
            "SELECT COUNT(*) FROM pragma_table_info('groups') WHERE name IN ('travel_safe', 'share_group_id');"
        )
        .unwrap(),
        2
    );
    assert_eq!(
        db.query_i64(
            "SELECT COUNT(*) FROM pragma_table_info('spend_requests') WHERE name IN \
             ('id','idempotency_key','actor_id','payment_entity_id','merchant_name','merchant_origin',\
              'amount_minor','currency','recurring_interval','execution_mode','status','expires_at',\
              'created_at','resolved_at');"
        )
        .unwrap(),
        14
    );
    assert_eq!(
        db.query_i64(
            "SELECT COUNT(*) FROM pragma_table_info('emergency_policies') WHERE name IN \
             ('id','policy_kind','threshold_m','total_shares_n','waiting_days','target_scope_json',\
              'contact_pubkey_b64','status','updated_at');"
        )
        .unwrap(),
        9
    );
    assert_eq!(
        db.query_i64(
            "SELECT COUNT(*) FROM pragma_table_info('spend_guard_limits') WHERE name IN \
             ('id','single_tx_limit_minor','daily_limit_minor','currency',\
              'allowed_merchant_origins_json','blocked_merchant_origins_json','updated_at');"
        )
        .unwrap(),
        7
    );

    // 合法写入 + 约束拒绝（STRICT / CHECK）。
    db.execute_batch(&format!(
        "INSERT INTO groups (id, name, cross_group_isolation, sort_order, created_at, updated_at) \
         VALUES ('grp_v12', 'V12 Group', 0, 1, {NOW_MS}, {NOW_MS}); \
         INSERT INTO emergency_policies (id, policy_kind, threshold_m, total_shares_n, waiting_days, \
         target_scope_json, contact_pubkey_b64, status, updated_at) \
         VALUES ('ep_v12', 'shamir_m_of_n', 3, 5, 7, '[]', 'cHVia2V5', 'active', {NOW_MS});"
    ))
    .unwrap();
    assert_eq!(db.query_i64("SELECT travel_safe FROM groups WHERE id = 'grp_v12';").unwrap(), 0);
    assert_eq!(
        db.query_i64("SELECT threshold_m FROM emergency_policies WHERE id = 'ep_v12';").unwrap(),
        3
    );
    assert!(db
        .execute_batch("UPDATE groups SET travel_safe = 2 WHERE id = 'grp_v12';")
        .is_err());
    assert!(db
        .execute_batch(
            "INSERT INTO emergency_policies (id, policy_kind, threshold_m, total_shares_n, \
             waiting_days, target_scope_json, contact_pubkey_b64, status, updated_at) \
             VALUES ('ep_bad1', 'bogus_kind', 2, 3, 0, '{}', '', 'active', 1);"
        )
        .is_err());
    assert!(db
        .execute_batch(
            "INSERT INTO emergency_policies (id, policy_kind, threshold_m, total_shares_n, \
             waiting_days, target_scope_json, contact_pubkey_b64, status, updated_at) \
             VALUES ('ep_bad2', 'shamir_m_of_n', 1, 3, 0, '{}', '', 'active', 1);"
        )
        .is_err());
    assert!(db
        .execute_batch(
            "INSERT INTO spend_requests (id, idempotency_key, actor_id, merchant_name, \
             merchant_origin, amount_minor, currency, execution_mode, status, created_at) \
             VALUES ('spr_bad1', 'k_bad1', 'actor', 'Shop', 'https://shop.example.com', 0, 'CNY', \
             'browser_autofill', 'pending', 1);"
        )
        .is_err());
    assert!(db
        .execute_batch(
            "INSERT INTO spend_requests (id, idempotency_key, actor_id, merchant_name, \
             merchant_origin, amount_minor, currency, execution_mode, status, created_at) \
             VALUES ('spr_bad2', 'k_bad2', 'actor', 'Shop', 'https://shop.example.com', 100, 'CNY', \
             'spt_token', 'pending', 1);"
        )
        .is_err());
    assert!(db
        .execute_batch(
            "INSERT INTO spend_requests (id, idempotency_key, actor_id, merchant_name, \
             merchant_origin, amount_minor, currency, execution_mode, status, created_at) \
             VALUES ('spr_bad3', 'k_bad3', 'actor', 'Shop', 'https://shop.example.com', 100, 'CNY', \
             'browser_autofill', 'unknown_status', 1);"
        )
        .is_err());
    let _ = &mut db;
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// ADV-09 · Shamir M-of-N
// ---------------------------------------------------------------------------

#[test]
fn adv09_shamir_3_of_5_all_combinations_restore_32b_and_reject_under_threshold_or_tamper() {
    let root_entropy: Vec<u8> = (0u8..32)
        .map(|i| i.wrapping_mul(13).wrapping_add(0x37))
        .collect();
    let shares = shamir::split_secret(&root_entropy, 3, 5, "vault_r6c_root").unwrap();
    assert_eq!(shares.len(), 5);

    // 每份分片编码/解码往返 + 纸卡负载往返。
    for (idx, share) in shares.iter().enumerate() {
        let encoded = shamir::encode_share(share).unwrap();
        let decoded = shamir::decode_share(&encoded).unwrap();
        assert_eq!(&decoded, share);
        let card = shamir::share_to_paper_card(share).unwrap();
        let from_card = shamir::parse_paper_card(&card).unwrap();
        assert_eq!(&from_card, share);
        assert_eq!(share.index as usize, idx + 1);
        assert_eq!(share.threshold, 3);
        assert_eq!(share.total, 5);
    }

    // C(5,3) = 10 种组合 100% 精确复原 32B 根熵。
    let mut combos = 0usize;
    for a in 0..5 {
        for b in (a + 1)..5 {
            for c in (b + 1)..5 {
                combos += 1;
                let picked = vec![shares[a].clone(), shares[b].clone(), shares[c].clone()];
                let recovered = shamir::combine_shares(&picked).unwrap();
                assert_eq!(recovered.len(), 32);
                assert_eq!(&recovered[..], &root_entropy[..]);
            }
        }
    }
    assert_eq!(combos, 10);

    // 任意 2 份（低于门限）必须拒绝重组。
    for a in 0..4 {
        let picked = vec![shares[a].clone(), shares[a + 1].clone()];
        let err = shamir::combine_shares(&picked).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::ValidationFailed);
        assert!(err
            .detail
            .unwrap_or_default()
            .contains("SHAMIR_INSUFFICIENT_SHARES"));
    }

    // 篡改编码态 1 字节被 CRC32 + SHA-256 校验和拦截。
    let mut encoded = shamir::encode_share(&shares[0]).unwrap();
    let payload_byte = encoded.len() - 4 - 32 - 3;
    encoded[payload_byte] ^= 0x40;
    let err = shamir::decode_share(&encoded).unwrap_err();
    assert!(err
        .detail
        .unwrap_or_default()
        .contains("SHAMIR_CHECKSUM_MISMATCH"));

    // 篡改内存态载荷同样在 combine 前被校验和拦截。
    let mut tampered = shares[0].clone();
    let mut payload = tampered.payload.to_vec();
    payload[0] ^= 0x01;
    tampered.payload = zeroize_like(payload);
    let err = shamir::combine_shares(&[
        tampered,
        shares[1].clone(),
        shares[2].clone(),
    ])
    .unwrap_err();
    assert!(err
        .detail
        .unwrap_or_default()
        .contains("SHAMIR_CHECKSUM_MISMATCH"));
}

fn zeroize_like(bytes: Vec<u8>) -> zeroize::Zeroizing<Vec<u8>> {
    zeroize::Zeroizing::new(bytes)
}

// ---------------------------------------------------------------------------
// DB-23 / ADV-15 · Travel Mode 物理清除
// ---------------------------------------------------------------------------

fn insert_entity(
    db: &SqlCipherDb,
    id: &str,
    entity_type: &str,
    display_name: &str,
    attributes_json: &str,
) {
    db.execute_batch(&format!(
        "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at) \
         VALUES ('{id}', '{entity_type}', '{display_name}', 'normal', '{attributes_json}', {NOW_MS}, {NOW_MS});"
    ))
    .unwrap();
}

#[test]
fn db23_travel_mode_requires_backup_anchor_and_physically_purges_non_safe_residue() {
    let (dir, mut db, cold) = open_vault("travel");
    let marker_safe_entity = format!("TRAVELSAFE{}{}", "A7C2", "91D0");
    let marker_unsafe_entity = format!("TRAVELUNSAFE{}{}", "B7C2", "91D0");
    let marker_unsafe_attr = format!("TRAVELATTRMARK{}", "C7C291D0");
    let marker_unsafe_mail = format!("TRAVELLMAIL{}", "D7C291D0");
    let marker_linked_mail = format!("TRAVELINKMAIL{}", "E7C291D0");
    let marker_unsafe_sub = format!("TRAVELSUB{}", "F7C291D0");
    let marker_unsafe_edge = format!("TRAVELEDGE{}", "17C291D0");
    let marker_unsafe_blob_plain = format!("TRAVELBLOBPLAIN{}", "27C291D0");
    let marker_safe_mail = format!("TRAVELSAFEMAIL{}", "37C291D0");

    db.execute_batch(&format!(
        "INSERT INTO groups (id, name, cross_group_isolation, sort_order, created_at, updated_at) \
         VALUES ('grp_safe', 'Safe Trip', 0, 1, {NOW_MS}, {NOW_MS}); \
         INSERT INTO groups (id, name, cross_group_isolation, sort_order, created_at, updated_at) \
         VALUES ('grp_unsafe', 'Home Vault', 0, 2, {NOW_MS}, {NOW_MS}); \
         INSERT INTO groups (id, name, cross_group_isolation, sort_order, created_at, updated_at) \
         VALUES ('grp_unmarked', 'Unmarked', 0, 3, {NOW_MS}, {NOW_MS});"
    ))
    .unwrap();

    // 冷块：非安全实体的密码引用、非安全邮件原始 EML、安全实体引用。
    let unsafe_blob = cold
        .put(marker_unsafe_blob_plain.as_bytes(), Some("text/plain"))
        .unwrap();
    let unsafe_mail_blob = cold
        .put(b"unsafe-raw-eml-synthetic-bytes", Some("message/rfc822"))
        .unwrap();
    let linked_mail_blob = cold
        .put(b"linked-mail-attachment-synthetic", Some("application/octet-stream"))
        .unwrap();
    let safe_blob = cold
        .put(b"safe-trip-note-synthetic", Some("text/plain"))
        .unwrap();
    let unsafe_blob_id = unsafe_blob.blob_id.clone();
    let unsafe_mail_blob_id = unsafe_mail_blob.blob_id.clone();
    let linked_mail_blob_id = linked_mail_blob.blob_id.clone();
    let safe_blob_id = safe_blob.blob_id.clone();

    let safe_attrs = json!({
        "kind": "platform_account",
        "platform_name": "SafeTripAccount",
        "note_ref": {"kind": "password", "cold_blob_id": safe_blob_id}
    })
    .to_string();
    let unsafe_attrs = json!({
        "kind": "platform_account",
        "platform_name": marker_unsafe_attr,
        "password_ref": {"kind": "password", "cold_blob_id": unsafe_blob_id}
    })
    .to_string();
    let mixed_attrs = json!({
        "kind": "platform_account",
        "platform_name": format!("MIXED{}", "D7C291D0")
    })
    .to_string();
    let ungrouped_attrs = json!({
        "kind": "platform_account",
        "platform_name": format!("UNGROUPED{}", "E7C291D0")
    })
    .to_string();
    insert_entity(&db, "ent_safe", "platform_account", &marker_safe_entity, &safe_attrs);
    insert_entity(
        &db,
        "ent_unsafe",
        "platform_account",
        &marker_unsafe_entity,
        &unsafe_attrs,
    );
    insert_entity(&db, "ent_mixed", "platform_account", "MIXEDENT", &mixed_attrs);
    insert_entity(
        &db,
        "ent_ungrouped",
        "platform_account",
        "UNGROUPEDENT",
        &ungrouped_attrs,
    );
    db.execute_batch(
        "INSERT INTO entity_groups (entity_id, group_id) VALUES ('ent_safe', 'grp_safe'); \
         INSERT INTO entity_groups (entity_id, group_id) VALUES ('ent_unsafe', 'grp_unsafe'); \
         INSERT INTO entity_groups (entity_id, group_id) VALUES ('ent_mixed', 'grp_safe'); \
         INSERT INTO entity_groups (entity_id, group_id) VALUES ('ent_mixed', 'grp_unsafe');",
    )
    .unwrap();

    // 边：安全实体 ↔ 非安全实体（应被清除），metadata 含特征串。
    let edge_meta = json!({"note": marker_unsafe_edge}).to_string();
    db.execute_batch(&format!(
        "INSERT INTO edges (id, from_entity_id, to_entity_id, relation, metadata_json, created_at) \
         VALUES ('edge_unsafe', 'ent_safe', 'ent_unsafe', 'uses', '{edge_meta}', {NOW_MS});"
    ))
    .unwrap();

    // 订阅：只挂在非安全实体上（应被清除）。
    db.execute_batch(&format!(
        "INSERT INTO subscriptions (id, account_id, payment_method_id, cycle, amount_minor, currency, auto_renew, status) \
         VALUES ('{marker_unsafe_sub}', 'ent_unsafe', 'ent_safe', 'monthly', 1999, 'CNY', 1, 'active');"
    ))
    .unwrap();

    // 关联邮件：非安全邮箱实体邮件、安全邮箱实体但 linked_platform_ids 指向非安全实体、以及安全邮件。
    let mail_ref_unsafe = json!({
        "blob_id": unsafe_mail_blob_id,
        "byte_len": 31,
        "mime": "message/rfc822",
        "created_at": NOW_MS
    })
    .to_string();
    let mail_ref_linked = json!({
        "blob_id": linked_mail_blob_id,
        "byte_len": 33,
        "mime": "application/octet-stream",
        "created_at": NOW_MS
    })
    .to_string();
    db.execute_batch(&format!(
        "INSERT INTO mail_messages (id, mailbox_entity_id, remote_uid, subject, received_at, event_class, raw_eml_ref_json, link_status, created_at) \
         VALUES ('mail_unsafe', 'ent_unsafe', 'uid_unsafe_1', '{marker_unsafe_mail}', {NOW_MS}, 'other', '{mail_ref_unsafe}', 'linked', {NOW_MS}); \
         INSERT INTO mail_messages (id, mailbox_entity_id, remote_uid, subject, received_at, event_class, raw_eml_ref_json, linked_platform_ids_json, link_status, created_at) \
         VALUES ('mail_linked', 'ent_safe', 'uid_safe_2', '{marker_linked_mail}', {NOW_MS}, 'other', '{mail_ref_linked}', '[\"ent_unsafe\"]', 'linked', {NOW_MS}); \
         INSERT INTO mail_messages (id, mailbox_entity_id, remote_uid, subject, received_at, event_class, link_status, created_at) \
         VALUES ('mail_safe', 'ent_safe', 'uid_safe_1', '{marker_safe_mail}', {NOW_MS}, 'other', 'unmatched', {NOW_MS});"
    ))
    .unwrap();

    // FTS5 预检：非安全实体与邮件特征串确实进入索引。
    assert!(
        db.query_i64(&format!(
            "SELECT COUNT(*) FROM entities_fts WHERE entities_fts MATCH '{marker_unsafe_entity}';"
        ))
        .unwrap()
            >= 1
    );
    assert!(
        db.query_i64(&format!(
            "SELECT COUNT(*) FROM mail_messages_fts WHERE mail_messages_fts MATCH '{marker_unsafe_mail}';"
        ))
        .unwrap()
            >= 1
    );

    // Fail-Closed：缺锚点 / 畸形锚点一律拒绝，且不产生审计与删除。
    let err =
        travel_mode::activate_travel_mode(&mut db, &cold, "   ", "human:alice", NOW_MS).unwrap_err();
    assert_eq!(err.code, IpcErrorCode::ValidationFailed);
    assert!(err
        .detail
        .unwrap_or_default()
        .contains("TRAVEL_BACKUP_ANCHOR_REQUIRED"));
    let err =
        travel_mode::activate_travel_mode(&mut db, &cold, "not-a-sha256", "human:alice", NOW_MS)
            .unwrap_err();
    assert!(err
        .detail
        .unwrap_or_default()
        .contains("TRAVEL_BACKUP_ANCHOR_INVALID"));
    let fake_anchor = "cd".repeat(32);
    let err = travel_mode::activate_travel_mode(&mut db, &cold, &fake_anchor, "human:alice", NOW_MS)
        .unwrap_err();
    assert_eq!(err.code, IpcErrorCode::ValidationFailed);
    assert!(err
        .detail
        .unwrap_or_default()
        .contains("TRAVEL_BACKUP_ANCHOR_UNVERIFIED"));
    assert_eq!(
        db.query_i64("SELECT COUNT(*) FROM audit_chain_events WHERE action_kind = 'travel_mode_activate';")
            .unwrap(),
        0
    );

    // 登记真实快照记录后，备份锚点才允许通过（大小写不敏感归一化）。
    db.execute_batch(&format!(
        "INSERT INTO snapshot_records (id, generation, kind, schema_version, file_name, db_sha256, referenced_blobs_json, envelope_path, size_bytes, created_at) \
         VALUES ('snap_travel_real', 1, 'manual', 12, 'snap_001.db', '{}', '[]', 'snapshots/snap_001/vault.envelope', 4096, {});",
        "ab".repeat(32),
        NOW_MS
    ))
    .unwrap();

    // 标记安全组（未标记组与实际未分组实体均按 fail-closed 口径清除）。
    travel_mode::set_group_travel_safe(&db, "grp_safe", true, NOW_MS).unwrap();
    // DB-25：先预热并缓存同进程只读孪生连接，验证激活 Travel Mode 时能释放它并完成 WAL 归零。
    db.warm_readonly_twin().unwrap();
    assert!(db.has_readonly_twin(), "DB-25 前置：只读孪生连接必须已实际打开");
    let uppercase_anchor = "AB".repeat(32);
    let report =
        travel_mode::activate_travel_mode(&mut db, &cold, &uppercase_anchor, "human:alice", NOW_MS)
            .unwrap();
    assert!(
        !db.has_readonly_twin(),
        "DB-25：Travel Mode 截断 WAL 前必须释放只读孪生连接"
    );
    assert_eq!(report.backup_anchor_sha256, "ab".repeat(32));
    assert_eq!(report.kept_group_count, 1);
    assert_eq!(report.purged_group_count, 2);
    assert_eq!(report.kept_entity_count, 1);
    assert_eq!(report.purged_entity_count, 3);
    assert_eq!(report.purged_edge_count, 1);
    assert_eq!(report.purged_subscription_count, 1);
    assert_eq!(report.purged_mail_count, 2);
    assert_eq!(report.purged_cold_blob_count, 3);
    assert!(report.vacuumed);
    assert!(report.wal_checkpoint_truncated);
    assert_eq!(report.audit_seq, 1);
    assert_eq!(report.audit_entry_hash.len(), 64);

    // 逻辑态零残留：仅安全实体/安全邮件存活，FTS 与指针全部清除。
    assert_eq!(db.query_i64("SELECT COUNT(*) FROM entities;").unwrap(), 1);
    assert_eq!(
        db.query_text("SELECT id FROM entities LIMIT 1;").unwrap(),
        "ent_safe"
    );
    assert_eq!(db.query_i64("SELECT COUNT(*) FROM edges;").unwrap(), 0);
    assert_eq!(db.query_i64("SELECT COUNT(*) FROM subscriptions;").unwrap(), 0);
    assert_eq!(
        db.query_i64("SELECT COUNT(*) FROM mail_messages;").unwrap(),
        1
    );
    assert_eq!(
        db.query_text("SELECT id FROM mail_messages LIMIT 1;").unwrap(),
        "mail_safe"
    );
    assert_eq!(
        db.query_i64(&format!(
            "SELECT COUNT(*) FROM entities_fts WHERE entities_fts MATCH '{marker_unsafe_entity}';"
        ))
        .unwrap(),
        0
    );
    assert_eq!(
        db.query_i64(&format!(
            "SELECT COUNT(*) FROM entities_fts WHERE entities_fts MATCH '{marker_safe_entity}';"
        ))
        .unwrap(),
        1
    );
    assert_eq!(
        db.query_i64(&format!(
            "SELECT COUNT(*) FROM mail_messages_fts WHERE mail_messages_fts MATCH '{marker_unsafe_mail}';"
        ))
        .unwrap(),
        0
    );
    assert_eq!(
        db.query_i64(&format!(
            "SELECT COUNT(*) FROM mail_messages_fts WHERE mail_messages_fts MATCH '{marker_linked_mail}';"
        ))
        .unwrap(),
        0
    );
    assert_eq!(
        db.query_i64(&format!(
            "SELECT COUNT(*) FROM mail_messages_fts WHERE mail_messages_fts MATCH '{marker_safe_mail}';"
        ))
        .unwrap(),
        1
    );

    // 冷块：非安全实体/邮件引用已删除，安全实体仍引用的冷块保留。
    assert!(!cold.path_for(&unsafe_blob_id).exists());
    assert!(!cold.path_for(&unsafe_mail_blob_id).exists());
    assert!(!cold.path_for(&linked_mail_blob_id).exists());
    assert!(cold.path_for(&safe_blob_id).exists());

    // 审计摘要零被删敏感原文。
    let audit_summary =
        db.query_text("SELECT summary_json FROM audit_chain_events WHERE action_kind = 'travel_mode_activate' ORDER BY seq DESC LIMIT 1;")
            .unwrap();
    for marker in [
        &marker_unsafe_entity,
        &marker_unsafe_attr,
        &marker_unsafe_mail,
        &marker_linked_mail,
        &marker_unsafe_sub,
        &marker_unsafe_edge,
    ] {
        assert!(
            !audit_summary.contains(marker.as_str()),
            "审计摘要不得含被删敏感原文: {marker}"
        );
    }
    assert_eq!(
        db.query_text("PRAGMA journal_mode;").unwrap().to_ascii_lowercase(),
        "wal"
    );
    let wal_path = dir.join("vault.db-wal");
    match fs::metadata(&wal_path) {
        Ok(meta) => assert_eq!(
            meta.len(),
            0,
            "DB-25：开启过 readonly_twin 后 WAL 必须被 TRUNCATE 截断为零字节"
        ),
        Err(err) => assert_eq!(
            err.kind(),
            std::io::ErrorKind::NotFound,
            "DB-25：读取 vault.db-wal 元数据失败: {err}"
        ),
    }

    // 落盘二进制扫描：vault.db / vault.db-wal / cold/ 文件名与内容零敏感特征串。
    drop(db);
    let mut files = Vec::new();
    collect_files(&dir, &mut files);
    let needles = [
        marker_unsafe_entity.as_str(),
        marker_unsafe_attr.as_str(),
        marker_unsafe_mail.as_str(),
        marker_linked_mail.as_str(),
        marker_unsafe_sub.as_str(),
        marker_unsafe_edge.as_str(),
        marker_unsafe_blob_plain.as_str(),
        unsafe_blob_id.as_str(),
        unsafe_mail_blob_id.as_str(),
        linked_mail_blob_id.as_str(),
    ];
    for file in &files {
        let name = file.file_name().unwrap().to_string_lossy();
        let bytes = fs::read(file).unwrap_or_default();
        for needle in needles {
            assert!(
                !name.contains(needle),
                "文件名校验残留 {needle} in {}",
                file.display()
            );
            assert!(
                !bytes.windows(needle.len()).any(|window| window == needle.as_bytes()),
                "二进制残留 {needle} in {}",
                file.display()
            );
        }
    }
    drop(cold);
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// DB-24 / ADV-16 · Agentic Spend Guard 轨 B
// ---------------------------------------------------------------------------

fn spend_limits_input() -> spend_guard::SpendGuardLimitsInput {
    spend_guard::SpendGuardLimitsInput {
        single_tx_limit_minor: 10_000,
        daily_limit_minor: 15_000,
        currency: "CNY".to_string(),
        allowed_merchant_origins: vec![
            "https://shop.example.com".to_string(),
            "https://blocked.example.net".to_string(),
        ],
        blocked_merchant_origins: vec!["https://blocked.example.net".to_string()],
    }
}

fn spend_input(key: &str, origin: &str, amount_minor: i64) -> spend_guard::SpendRequestInput {
    spend_guard::SpendRequestInput {
        idempotency_key: key.to_string(),
        actor_id: "agent:procurement-demo".to_string(),
        payment_entity_id: Some("ent_card".to_string()),
        merchant_name: "Synthetic Shop".to_string(),
        merchant_origin: origin.to_string(),
        amount_minor,
        currency: "CNY".to_string(),
        recurring_interval: None,
        execution_mode: spend_guard::SpendExecutionMode::BrowserAutofill,
        expires_at: Some(NOW_MS + 600_000),
    }
}

fn assert_no_card_like_json(value: &Value, context: &str) {
    const TIMESTAMP_KEYS: &[&str] = &[
        "approved_at",
        "created_at",
        "resolved_at",
        "expires_at",
        "occurred_at",
        "updated_at",
    ];
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                let lower = key.to_ascii_lowercase();
                for forbidden in ["pan", "cvv", "card_number", "cardnumber", "full_pan"] {
                    assert!(
                        !lower.contains(forbidden),
                        "{context} 出现禁用敏感字段 key={key}"
                    );
                }
                if TIMESTAMP_KEYS.contains(&lower.as_str()) {
                    continue;
                }
                assert_no_card_like_json(child, &format!("{context}.{key}"));
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                assert_no_card_like_json(item, &format!("{context}[{idx}]"));
            }
        }
        Value::String(text) => {
            if text.len() >= 13
                && text.len() <= 19
                && text.bytes().all(|b| b.is_ascii_digit())
            {
                panic!("{context} 出现疑似卡号数字串（长度 {}）", text.len());
            }
        }
        Value::Number(number) => {
            if let Some(int_value) = number.as_i64() {
                let digits = int_value.to_string();
                if digits.len() >= 13 && digits.len() <= 19 {
                    panic!("{context} 出现疑似卡号数值（位数 {}）", digits.len());
                }
            }
        }
        _ => {}
    }
}

#[test]
fn db24_adv16_spend_guard_hard_rejects_replay_limits_merchants_and_audits_without_pan_cvv() {
    let (dir, db, _cold) = open_vault("spend");
    insert_entity(
        &db,
        "ent_card",
        "card",
        "Synthetic Card Entity",
        r#"{"kind":"card","card_label":"synthetic-non-sensitive","pan_ref":null,"cvv_ref":null}"#,
    );

    let gate = spend_guard::SpendGateContext::unlocked();
    // 未配置限额前 Fail-Closed 拒绝。
    let err = spend_guard::submit_spend_request(
        &db,
        &spend_input("idem-before-limits", "https://shop.example.com", 500),
        &gate,
        NOW_MS,
    )
    .unwrap_err();
    assert_eq!(err.code, IpcErrorCode::Forbidden);
    assert!(err
        .detail
        .unwrap_or_default()
        .contains("SPEND_LIMITS_NOT_CONFIGURED"));

    let limits = spend_guard::set_spend_guard_limits(&db, &spend_limits_input(), NOW_MS).unwrap();
    assert_eq!(
        limits.allowed_merchant_origins,
        vec![
            "https://shop.example.com".to_string(),
            "https://blocked.example.net".to_string()
        ]
    );
    assert!(spend_guard::get_spend_limits(&db).unwrap().is_some());

    // 锁屏 / 全防窥态一律 Fail-Closed 拒单且零落库。
    let locked_gate = spend_guard::SpendGateContext {
        vault_locked: true,
        privacy_mask_full: false,
    };
    let err = spend_guard::submit_spend_request(
        &db,
        &spend_input("idem-locked", "https://shop.example.com", 100),
        &locked_gate,
        NOW_MS,
    )
    .unwrap_err();
    assert_eq!(err.code, IpcErrorCode::CryptoLocked);

    let masked_gate = spend_guard::SpendGateContext {
        vault_locked: false,
        privacy_mask_full: true,
    };
    let err = spend_guard::submit_spend_request(
        &db,
        &spend_input("idem-masked", "https://shop.example.com", 100),
        &masked_gate,
        NOW_MS,
    )
    .unwrap_err();
    assert_eq!(err.code, IpcErrorCode::ValidationFailed);
    assert!(err
        .detail
        .unwrap_or_default()
        .contains("PRIVACY_MASK_BLOCKED"));
    assert_eq!(db.query_i64("SELECT COUNT(*) FROM spend_requests;").unwrap(), 0);

    // 非法/跨商户域名 / 黑名单命中硬拒（Forbidden + SPEND_MERCHANT_NOT_ALLOWED）。
    for (key, origin) in [
        ("idem-cross-merchant", "https://other.example.com"),
        ("idem-http", "http://shop.example.com"),
        ("idem-localhost", "https://localhost"),
        ("idem-blocked", "https://blocked.example.net"),
    ] {
        let err = spend_guard::submit_spend_request(
            &db,
            &spend_input(key, origin, 100),
            &gate,
            NOW_MS,
        )
        .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::Forbidden, "origin={origin}");
        assert!(err
            .detail
            .unwrap_or_default()
            .contains("SPEND_MERCHANT_NOT_ALLOWED"));
    }
    assert_eq!(db.query_i64("SELECT COUNT(*) FROM spend_requests;").unwrap(), 0);

    // 轨 A/虚拟卡已裁除：virtual_card 一律拒单。
    let mut virtual_card = spend_input("idem-virtual-card", "https://shop.example.com", 100);
    virtual_card.execution_mode = spend_guard::SpendExecutionMode::VirtualCard;
    let err = spend_guard::submit_spend_request(&db, &virtual_card, &gate, NOW_MS).unwrap_err();
    assert_eq!(err.code, IpcErrorCode::Forbidden);
    assert!(err.detail.unwrap_or_default().contains("SPEND_TRACK_B_ONLY"));

    // 合法请求（大写 Origin 归一化）→ pending。
    let first = spend_guard::submit_spend_request(
        &db,
        &spend_input("idem-001", "HTTPS://Shop.Example.COM:443", 4_000),
        &gate,
        NOW_MS,
    )
    .unwrap();
    assert_eq!(first.status, "pending");
    assert_eq!(first.merchant_origin, "https://shop.example.com");
    assert_eq!(first.execution_mode, "browser_autofill");
    assert_eq!(first.amount_minor, 4_000);

    // 重复 idempotency_key 直接 Conflict + SPEND_IDEMPOTENCY_REPLAY（即使金额不同）。
    let err = spend_guard::submit_spend_request(
        &db,
        &spend_input("idem-001", "https://shop.example.com", 4_001),
        &gate,
        NOW_MS,
    )
    .unwrap_err();
    assert_eq!(err.code, IpcErrorCode::Conflict);
    assert!(err
        .detail
        .unwrap_or_default()
        .contains("SPEND_IDEMPOTENCY_REPLAY"));
    assert_eq!(db.query_i64("SELECT COUNT(*) FROM spend_requests;").unwrap(), 1);

    // 超单笔限额硬拒。
    let err = spend_guard::submit_spend_request(
        &db,
        &spend_input("idem-over-single", "https://shop.example.com", 10_001),
        &gate,
        NOW_MS,
    )
    .unwrap_err();
    assert_eq!(err.code, IpcErrorCode::Forbidden);
    assert!(err
        .detail
        .unwrap_or_default()
        .contains("SPEND_LIMIT_EXCEEDED"));
    assert_eq!(db.query_i64("SELECT COUNT(*) FROM spend_requests;").unwrap(), 1);

    // 过期请求拒收。
    let mut expired_input = spend_input("idem-expired", "https://shop.example.com", 500);
    expired_input.expires_at = Some(NOW_MS - 1);
    let err = spend_guard::submit_spend_request(&db, &expired_input, &gate, NOW_MS).unwrap_err();
    assert!(err.detail.unwrap_or_default().contains("SPEND_REQUEST_EXPIRED"));

    // 人工审批通过：仅生成轨 B 非敏回执 + 待核销账单草稿 + 审计链同步追加。
    let resolved = spend_guard::resolve_spend_request(
        &db,
        &first.id,
        spend_guard::SpendResolveDecision::Approve,
        "human:alice",
        true,
        &gate,
        NOW_MS + 1_000,
    )
    .unwrap();
    assert_eq!(resolved.request.status, "approved");
    let receipt = resolved.receipt.expect("轨 B 非敏授权回执");
    assert_eq!(receipt.execution_mode, "browser_autofill");
    assert!(!receipt.contains_card_data);
    assert_eq!(receipt.amount_minor, 4_000);
    let bill = resolved.reconciliation_bill.expect("待核销账单草稿");
    assert_eq!(bill.status, "pending_reconciliation");
    assert_eq!(bill.spend_request_id, first.id);
    assert!(resolved.audit_seq >= 1);
    assert_eq!(resolved.audit_entry_hash.len(), 64);
    assert_eq!(
        db.query_i64("SELECT COUNT(*) FROM spend_reconciliation_bills;").unwrap(),
        1
    );
    assert_eq!(
        db.query_i64(
            "SELECT COUNT(*) FROM audit_chain_events WHERE action_kind = 'spend_guard_approved';"
        )
        .unwrap(),
        1
    );

    // 重复裁决硬拒 Conflict + SPEND_REQUEST_ALREADY_RESOLVED。
    let err = spend_guard::resolve_spend_request(
        &db,
        &first.id,
        spend_guard::SpendResolveDecision::Approve,
        "human:alice",
        false,
        &gate,
        NOW_MS + 2_000,
    )
    .unwrap_err();
    assert_eq!(err.code, IpcErrorCode::Conflict);
    assert!(err
        .detail
        .unwrap_or_default()
        .contains("SPEND_REQUEST_ALREADY_RESOLVED"));

    // 当日累计（approved/consumed）：再批 6000 后累计 10000；新提交 6000 触发日限额硬拒。
    let second = spend_guard::submit_spend_request(
        &db,
        &spend_input("idem-002", "https://shop.example.com", 6_000),
        &gate,
        NOW_MS + 3_000,
    )
    .unwrap();
    let second_resolved = spend_guard::resolve_spend_request(
        &db,
        &second.id,
        spend_guard::SpendResolveDecision::Approve,
        "human:alice",
        false,
        &gate,
        NOW_MS + 4_000,
    )
    .unwrap();
    assert_eq!(second_resolved.request.status, "approved");
    assert!(second_resolved.reconciliation_bill.is_none());

    let err = spend_guard::submit_spend_request(
        &db,
        &spend_input("idem-over-daily", "https://shop.example.com", 6_000),
        &gate,
        NOW_MS + 5_000,
    )
    .unwrap_err();
    assert_eq!(err.code, IpcErrorCode::Forbidden);
    assert!(err
        .detail
        .unwrap_or_default()
        .contains("SPEND_LIMIT_EXCEEDED"));

    // 拒绝路径：不生成回执、不写账单、审计链同步追加。
    let third = spend_guard::submit_spend_request(
        &db,
        &spend_input("idem-003", "https://shop.example.com", 100),
        &gate,
        NOW_MS + 6_000,
    )
    .unwrap();
    let rejected = spend_guard::resolve_spend_request(
        &db,
        &third.id,
        spend_guard::SpendResolveDecision::Reject,
        "human:alice",
        true,
        &gate,
        NOW_MS + 7_000,
    )
    .unwrap();
    assert_eq!(rejected.request.status, "rejected");
    assert!(rejected.receipt.is_none());
    assert!(rejected.reconciliation_bill.is_none());
    assert_eq!(
        db.query_i64(
            "SELECT COUNT(*) FROM audit_chain_events WHERE action_kind = 'spend_guard_rejected';"
        )
        .unwrap(),
        1
    );
    assert_eq!(
        db.query_i64("SELECT COUNT(*) FROM spend_reconciliation_bills;").unwrap(),
        1
    );

    // 过期裁决：pending 请求超过 expires_at 后拒绝并落为 expired。
    let mut short_lived = spend_input("idem-004", "https://shop.example.com", 200);
    short_lived.expires_at = Some(NOW_MS + 8_500);
    let pending = spend_guard::submit_spend_request(&db, &short_lived, &gate, NOW_MS + 8_000)
        .unwrap();
    let err = spend_guard::resolve_spend_request(
        &db,
        &pending.id,
        spend_guard::SpendResolveDecision::Approve,
        "human:alice",
        false,
        &gate,
        NOW_MS + 9_000,
    )
    .unwrap_err();
    assert!(err.detail.unwrap_or_default().contains("SPEND_REQUEST_EXPIRED"));
    assert_eq!(
        db.query_text(&format!(
            "SELECT status FROM spend_requests WHERE id = '{}';",
            pending.id
        ))
        .unwrap(),
        "expired"
    );

    // 零明文 PAN/CVV 落盘：表结构无卡数据列，审计摘要与回执无卡号/CVV 字段与长数字串。
    for table in ["spend_requests", "spend_reconciliation_bills", "spend_guard_limits"] {
        let forbidden_cols = db
            .query_i64(&format!(
                "SELECT COUNT(*) FROM pragma_table_info('{table}') WHERE lower(name) IN \
                 ('pan','cvv','card_number','cardnumber','pan_enc','cvv_enc','full_pan');"
            ))
            .unwrap();
        assert_eq!(forbidden_cols, 0, "{table} 不得含明文卡数据列");
    }
    let receipt_value = serde_json::to_value(&receipt).unwrap();
    assert_no_card_like_json(&receipt_value, "spend_receipt");
    let audit_rows = db
        .query_i64("SELECT COUNT(*) FROM audit_chain_events;")
        .unwrap();
    assert!(audit_rows >= 3);
    let summaries = db
        .query_text("SELECT group_concat(summary_json, ' ') FROM audit_chain_events;")
        .unwrap();
    for forbidden_token in ["\"pan\"", "\"cvv\"", "card_number", "cardNumber"] {
        assert!(
            !summaries.to_ascii_lowercase().contains(&forbidden_token.to_ascii_lowercase()),
            "审计摘要不得含字段 {forbidden_token}"
        );
    }
    for seq in 1..=audit_rows {
        let summary_json = db
            .query_text(&format!(
                "SELECT summary_json FROM audit_chain_events WHERE seq = {seq};"
            ))
            .unwrap();
        let parsed: Value = serde_json::from_str(&summary_json).unwrap();
        assert_no_card_like_json(&parsed, &format!("audit_summary[{seq}]"));
    }
    let _ = &dir;
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// ShareGroupKey 轮换与 PQC 槽位
// ---------------------------------------------------------------------------

#[test]
fn share_group_key_rotation_forward_secrecy_and_reserved_pqc_slot() {
    let salt = [0x5au8; 16];
    let members = vec![
        share_group::ShareGroupMemberSpec {
            member_id: "owner_1".to_string(),
            role: share_group::ShareGroupRole::Owner,
            recipient_pubkey_b64: STANDARD.encode(b"synthetic-owner-pubkey"),
        },
        share_group::ShareGroupMemberSpec {
            member_id: "editor_1".to_string(),
            role: share_group::ShareGroupRole::Editor,
            recipient_pubkey_b64: STANDARD.encode(b"synthetic-editor-pubkey"),
        },
        share_group::ShareGroupMemberSpec {
            member_id: "viewer_1".to_string(),
            role: share_group::ShareGroupRole::Viewer,
            recipient_pubkey_b64: STANDARD.encode(b"synthetic-viewer-pubkey"),
        },
    ];
    assert_eq!(share_group::HKDF_DOMAIN_SHARE_GROUP, b"av.v1.share_group");
    let (key, envelopes) =
        share_group::create_share_group("sg_family_01", &members, &salt).unwrap();
    assert_eq!(key.epoch(), 1);
    assert_eq!(envelopes.len(), 3);
    for envelope in &envelopes {
        assert_eq!(envelope.kem_alg, "x25519-ed25519-v1");
        assert!(envelope.pqc_kem_ciphertext_b64.is_none());
        let opened = key.unwrap_member_envelope(envelope, &salt).unwrap();
        assert_eq!(opened.len(), 32);
        assert_eq!(
            serde_json::to_value(envelope.role).unwrap(),
            json!(envelope.role.as_str())
        );
    }

    // 成员移出 → 自动轮换 key_epoch + 1。
    let remaining: Vec<share_group::ShareGroupMemberSpec> = members
        .iter()
        .filter(|member| member.member_id != "editor_1")
        .cloned()
        .collect();
    let (new_key, new_envelopes) = share_group::rotate_share_group_key(
        "sg_family_01",
        &key,
        "editor_1",
        &remaining,
        &salt,
    )
    .unwrap();
    assert_eq!(new_key.epoch(), 2);
    assert_eq!(new_envelopes.len(), 2);
    assert!(new_envelopes.iter().all(|e| e.member_id != "editor_1"));
    assert!(new_envelopes.iter().all(|e| e.key_epoch == 2));
    for envelope in &new_envelopes {
        // 旧密钥无法解开新轮换载荷（前向保密）。
        let err = key.unwrap_member_envelope(envelope, &salt).unwrap_err();
        let detail = err.detail.unwrap_or_default();
        assert!(
            detail.contains("SHARE_GROUP_KEY_EPOCH_MISMATCH")
                || detail.contains("SHARE_GROUP_ENVELOPE_UNWRAP_FAILED"),
            "unexpected detail: {detail}"
        );
        assert!(new_key.unwrap_member_envelope(envelope, &salt).is_ok());
    }
    assert!(new_key
        .unwrap_member_envelope(&envelopes[0], &salt)
        .is_err());

    // PQC 预留槽：kem_alg = x25519-mlkem768 + pqc_kem_ciphertext_b64 无损往返。
    let reserved_ciphertext = b64u(b"synthetic-pqc-kem-ciphertext-reserved-slot");
    let pqc_envelope = new_key
        .wrap_member_envelope(
            "sg_family_01",
            "owner_1",
            share_group::ShareGroupRole::Owner,
            &STANDARD.encode(b"synthetic-owner-pubkey"),
            &salt,
            Some("x25519-mlkem768"),
            Some(reserved_ciphertext.clone()),
        )
        .unwrap();
    assert_eq!(pqc_envelope.kem_alg, "x25519-mlkem768");
    assert_eq!(
        pqc_envelope.pqc_kem_ciphertext_b64.as_deref(),
        Some(reserved_ciphertext.as_str())
    );
    let json_text = serde_json::to_string(&pqc_envelope).unwrap();
    let restored: share_group::ShareGroupMemberEnvelope = serde_json::from_str(&json_text).unwrap();
    assert_eq!(restored, pqc_envelope);
    assert_eq!(
        restored.pqc_kem_ciphertext_b64.as_deref(),
        Some(reserved_ciphertext.as_str())
    );
    assert!(new_key.unwrap_member_envelope(&restored, &salt).is_ok());

    // 冷块存储往返（仅加密落盘，返回可解码的 epoch）。
    let dir = temp_dir("sharegroup");
    let cold = ColdStore::new(&dir, COLD_KEY).unwrap();
    let blob = cold
        .put(
            &new_key.encode_storage(),
            Some("application/vnd.anchor-vault.share-group-key"),
        )
        .unwrap();
    let raw = cold.get(&blob.blob_id).unwrap();
    let decoded = share_group::ShareGroupKey::decode_storage(&raw).unwrap();
    assert_eq!(decoded.epoch(), 2);
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 本地证件隐私工具箱
// ---------------------------------------------------------------------------

fn jpeg_segment(marker: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0xFF, marker];
    let len = (payload.len() + 2) as u16;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn parse_png_chunks(bytes: &[u8]) -> Vec<(String, usize)> {
    let mut chunks = Vec::new();
    let mut pos = 8usize;
    while pos + 12 <= bytes.len() {
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        let kind = String::from_utf8_lossy(&bytes[pos + 4..pos + 8]).to_string();
        chunks.push((kind, len));
        pos += 12 + len;
    }
    chunks
}

fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_input = Vec::new();
    crc_input.extend_from_slice(kind);
    crc_input.extend_from_slice(data);
    out.extend_from_slice(&shamir::crc32_ieee(&crc_input).to_be_bytes());
    out
}

#[test]
fn privacy_toolbox_strips_jpeg_png_metadata_applies_watermark_and_decodes_sd_jwt() {
    // ---------- JPEG：APP1 EXIF/GPS + APP2 ICC + APP13 IPTC + COM 全部剔除 ----------
    let mut jpeg = Vec::new();
    jpeg.extend_from_slice(&[0xFF, 0xD8]);
    jpeg.extend_from_slice(&jpeg_segment(0xE0, b"JFIF\0SyntheticApp0Payload"));
    jpeg.extend_from_slice(&jpeg_segment(
        0xE1,
        b"Exif\0\0GPSLatitude=31.2304ModelMarkerTRAVELPHONE",
    ));
    jpeg.extend_from_slice(&jpeg_segment(0xE2, b"ICC_PROFILE\0SyntheticIccPayload"));
    jpeg.extend_from_slice(&jpeg_segment(0xED, b"Photoshop 3.0\0IPTC_MARKER"));
    jpeg.extend_from_slice(&jpeg_segment(0xFE, b"COMMENT_MARKER_SECRET"));
    jpeg.extend_from_slice(&jpeg_segment(0xDB, &[0x00, 0x01, 0x02, 0x03]));
    jpeg.extend_from_slice(&jpeg_segment(0xC0, &[8, 0, 16, 0, 16, 1, 1, 0x11, 0]));
    jpeg.extend_from_slice(&jpeg_segment(0xC4, &[0x00, 0x01, 0x02]));
    let sos_payload = [1u8, 2, 3];
    jpeg.extend_from_slice(&jpeg_segment(0xDA, &sos_payload));
    let entropy = [
        0x12u8, 0x34, 0xFF, 0x00, 0x56, 0xFF, 0xD0, 0x78, 0x9A,
    ];
    jpeg.extend_from_slice(&entropy);
    jpeg.extend_from_slice(&[0xFF, 0xD9]);

    let stripped = privacy_toolbox::strip_image_metadata(&jpeg).unwrap();
    assert_eq!(stripped.format, "jpeg");
    assert!(stripped.removed_items.iter().any(|item| item.starts_with("APP1:")));
    assert!(stripped.removed_items.iter().any(|item| item.starts_with("APP2:")));
    assert!(stripped.removed_items.iter().any(|item| item.starts_with("APP13:")));
    assert!(stripped.removed_items.iter().any(|item| item.starts_with("COM:")));
    let out = &stripped.bytes;
    assert_eq!(&out[..2], &[0xFF, 0xD8]);
    assert_eq!(&out[out.len() - 2..], &[0xFF, 0xD9]);
    for kept in [0xDBu8, 0xC0, 0xC4, 0xDA] {
        assert!(
            out.windows(2).any(|w| w[0] == 0xFF && w[1] == kept),
            "JPEG 必须保留 0xFF{kept:02X} 段"
        );
    }
    for removed_marker in [0xE0u8, 0xE1, 0xE2, 0xED, 0xFE] {
        assert!(
            !out.windows(2).any(|w| w[0] == 0xFF && w[1] == removed_marker),
            "JPEG 不得残留 0xFF{removed_marker:02X} 段"
        );
    }
    for needle in [
        b"Exif".as_slice(),
        b"GPSLatitude".as_slice(),
        b"ModelMarker".as_slice(),
        b"ICC_PROFILE".as_slice(),
        b"IPTC_MARKER".as_slice(),
        b"COMMENT_MARKER".as_slice(),
    ] {
        assert!(!out.windows(needle.len()).any(|w| w == needle));
    }
    assert!(out.windows(entropy.len()).any(|w| w == entropy));
    assert!(privacy_toolbox::strip_image_metadata(b"not-an-image").is_err());

    // ---------- PNG：仅保留 IHDR / PLTE / IDAT / IEND / tRNS ----------
    let mut png = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&2u32.to_be_bytes());
    ihdr.extend_from_slice(&2u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    png.extend_from_slice(&png_chunk(b"IHDR", &ihdr));
    png.extend_from_slice(&png_chunk(b"tEXt", b"Author\0TEXT_MARKER_ALPHA"));
    png.extend_from_slice(&png_chunk(b"zTXt", b"Comment\0ZTXT_MARKER_BETA"));
    png.extend_from_slice(&png_chunk(b"iTXt", b"XML:com.adobe\0ITXT_MARKER_GAMMA"));
    png.extend_from_slice(&png_chunk(b"tIME", &[7, 234, 12, 20, 1, 2, 3]));
    png.extend_from_slice(&png_chunk(b"eXIf", b"EXIF_MARKER_DELTA"));
    png.extend_from_slice(&png_chunk(b"pHYs", &[0, 0, 0, 1, 0, 0, 0, 1, 0]));
    png.extend_from_slice(&png_chunk(b"tRNS", &[0]));
    png.extend_from_slice(&png_chunk(b"IDAT", b"synthetic-compressed-payload"));
    png.extend_from_slice(&png_chunk(b"IEND", &[]));

    let png_out = privacy_toolbox::strip_image_metadata(&png).unwrap();
    assert_eq!(png_out.format, "png");
    for removed in ["tEXt:", "zTXt:", "iTXt:", "tIME:", "eXIf:", "pHYs:"] {
        assert!(
            png_out.removed_items.iter().any(|item| item.starts_with(removed)),
            "missing removed item {removed}"
        );
    }
    let chunk_kinds: Vec<String> = parse_png_chunks(&png_out.bytes)
        .into_iter()
        .map(|(kind, _)| kind)
        .collect();
    assert_eq!(chunk_kinds, vec!["IHDR", "tRNS", "IDAT", "IEND"]);
    for needle in [
        b"TEXT_MARKER_ALPHA".as_slice(),
        b"ZTXT_MARKER_BETA".as_slice(),
        b"ITXT_MARKER_GAMMA".as_slice(),
        b"EXIF_MARKER_DELTA".as_slice(),
    ] {
        assert!(!png_out
            .bytes
            .windows(needle.len())
            .any(|w| w == needle));
    }

    // ---------- 斜向水印：RGBA / PNG / BMP / SVG ----------
    let (width, height) = (320u32, 200u32);
    let (canvas, modified) = privacy_toolbox::build_watermarked_canvas_rgba(
        width,
        height,
        "仅供 实名核验 · 2026-12-20 · 他用无效",
    )
    .unwrap();
    assert!(modified > 1_000, "modified_pixels={modified}");
    let dark_pixels = canvas
        .chunks_exact(4)
        .filter(|px| px[0] == 18 && px[1] == 18 && px[2] == 18)
        .count();
    assert!(dark_pixels > 200, "dark_pixels={dark_pixels}");
    let png_bytes = privacy_toolbox::encode_png_rgba(width, height, &canvas).unwrap();
    let png_roundtrip = privacy_toolbox::strip_png_metadata(&png_bytes).unwrap();
    assert_eq!(png_roundtrip.bytes, png_bytes, "输出 PNG 必须为合法标准 PNG");
    assert!(png_roundtrip.removed_items.is_empty());

    let solid_rgba = vec![230u8; (160 * 120 * 4) as usize];
    let bmp_bytes = privacy_toolbox::encode_bmp_24_rgba(160, 120, &solid_rgba).unwrap();
    assert_eq!(&bmp_bytes[..2], b"BM");
    let (watermarked_bmp, outcome) =
        privacy_toolbox::apply_diagonal_watermark_bmp(&bmp_bytes, "仅供实名核验 2026-12-20 他用无效")
            .unwrap();
    assert_eq!(outcome.width, 160);
    assert_eq!(outcome.height, 120);
    assert!(outcome.modified_pixels > 200);
    assert_ne!(watermarked_bmp, bmp_bytes, "BMP 像素矩阵必须被不可逆改写");
    let (decoded_w, decoded_h, decoded_rgba) =
        privacy_toolbox::decode_bmp_rgba(&watermarked_bmp).unwrap();
    assert_eq!((decoded_w, decoded_h), (160, 120));
    assert!(decoded_rgba
        .chunks_exact(4)
        .any(|px| px[0] == 18 && px[1] == 18 && px[2] == 18));

    let svg = privacy_toolbox::render_watermark_svg(
        800,
        600,
        "仅供 <实名> 核验 & 2026-12-20 · 他用无效",
    )
    .unwrap();
    assert!(svg.contains("patternTransform=\"rotate(-30)\""));
    assert!(svg.contains("&lt;实名&gt;"));
    assert!(svg.contains("&amp;"));
    assert!(svg.contains("他用无效"));
    assert!(!svg.contains("<script"));
    assert!(!svg.contains("href="));
    assert!(!svg.contains("url(http"));

    // ---------- 只读 SD-JWT：SHA-256(disclosure) 与 _sd 哈希匹配 ----------
    let disclosure_1 = json!(["salt-one", "given_name", "Alice"]).to_string();
    let disclosure_2 = json!(["salt-two", "age", 30]).to_string();
    let disclosure_3 = json!(["salt-three", "country", "CN"]).to_string();
    let d1 = b64u(disclosure_1.as_bytes());
    let d2 = b64u(disclosure_2.as_bytes());
    let d3 = b64u(disclosure_3.as_bytes());
    let payload = json!({
        "iss": "https://issuer.example",
        "vct": "https://example.org/credential/test",
        "_sd_alg": "sha-256",
        "_sd": [sha256_b64u(d1.as_bytes()), sha256_b64u(d2.as_bytes())],
        "nested": {"_sd": [sha256_b64u(d3.as_bytes())]}
    });
    let issuer_jwt = format!(
        "{}.{}.{}",
        b64u(json!({"alg": "ES256", "typ": "vc+sd-jwt"}).to_string().as_bytes()),
        b64u(payload.to_string().as_bytes()),
        b64u(b"synthetic-signature")
    );
    let token = format!("{issuer_jwt}~{d1}~{d2}~{d3}~");
    let decoded = privacy_toolbox::decode_sd_jwt_readonly(&token).unwrap();
    assert_eq!(decoded.issuer_header["alg"], json!("ES256"));
    assert_eq!(decoded.issuer_payload["iss"], json!("https://issuer.example"));
    assert_eq!(decoded.disclosures.len(), 3);
    assert_eq!(decoded.matched_disclosure_count, 3);
    assert_eq!(decoded.unmatched_disclosure_count, 0);
    assert_eq!(decoded.unmatched_digests.len(), 0);
    assert!(decoded.all_disclosures_matched);
    assert!(decoded.all_digests_matched);
    assert!(!decoded.key_binding_present);
    assert!(!decoded.signature_checked);
    assert_eq!(decoded.sd_alg, "sha-256");
    assert_eq!(decoded.disclosures[0].claim_name.as_deref(), Some("given_name"));
    assert_eq!(decoded.disclosures[0].claim_value, json!("Alice"));
    assert_eq!(decoded.disclosures[1].claim_value, json!(30));
    assert_eq!(decoded.disclosures[2].claim_value, json!("CN"));
    assert!(decoded.disclosures.iter().all(|d| d.matched));

    // 缺披露：_sd 中未提供对应 Disclosure → unmatched_digests 记录。
    let partial_token = format!("{issuer_jwt}~{d1}~{d2}");
    let partial = privacy_toolbox::decode_sd_jwt_readonly(&partial_token).unwrap();
    assert_eq!(partial.matched_disclosure_count, 2);
    assert_eq!(partial.unmatched_disclosure_count, 0);
    assert!(!partial.all_digests_matched);
    assert!(partial
        .unmatched_digests
        .contains(&sha256_b64u(d3.as_bytes())));

    // 篡改 Disclosure：哈希不再匹配 _sd。
    let tampered_disc = b64u(json!(["salt-two", "age", 31]).to_string().as_bytes());
    let tampered_token = format!("{issuer_jwt}~{d1}~{tampered_disc}~{d3}");
    let tampered = privacy_toolbox::decode_sd_jwt_readonly(&tampered_token).unwrap();
    assert_eq!(tampered.matched_disclosure_count, 2);
    assert_eq!(tampered.unmatched_disclosure_count, 1);
    assert!(!tampered.all_disclosures_matched);
    assert!(tampered
        .unmatched_digests
        .contains(&sha256_b64u(d2.as_bytes())));

    // KB-JWT 识别（仅只读解析，不冒称验签）。
    let kb_jwt = format!(
        "{}.{}.{}",
        b64u(json!({"alg": "ES256", "typ": "kb+jwt"}).to_string().as_bytes()),
        b64u(json!({"aud": "https://verifier.example", "nonce": "n-1"}).to_string().as_bytes()),
        b64u(b"synthetic-kb-signature")
    );
    let kb_token = format!("{issuer_jwt}~{d1}~{d2}~{d3}~{kb_jwt}");
    let kb_decoded = privacy_toolbox::decode_sd_jwt_readonly(&kb_token).unwrap();
    assert!(kb_decoded.key_binding_present);
    assert_eq!(
        kb_decoded.key_binding_header.as_ref().unwrap()["typ"],
        json!("kb+jwt")
    );
    assert_eq!(
        kb_decoded.key_binding_payload.as_ref().unwrap()["aud"],
        json!("https://verifier.example")
    );
    assert!(!kb_decoded.signature_checked);

    // 未知 _sd_alg / RFC 9901 严检（alg=none、非法 typ、重复 _sd）/ 畸形输入拒绝。
    let bad_alg_payload = json!({"_sd_alg": "sha-512", "_sd": []});
    let bad_alg_jwt = format!(
        "{}.{}.{}",
        b64u(br#"{"alg":"ES256","typ":"dc+sd-jwt"}"#),
        b64u(bad_alg_payload.to_string().as_bytes()),
        b64u(b"sig")
    );
    let err = privacy_toolbox::decode_sd_jwt_readonly(&bad_alg_jwt).unwrap_err();
    assert!(err
        .detail
        .unwrap_or_default()
        .contains("SD_JWT_UNSUPPORTED_SD_ALG"));
    let alg_none_jwt = format!(
        "{}.{}.{}",
        b64u(br#"{"alg":"none","typ":"dc+sd-jwt"}"#),
        b64u(br#"{"_sd":[]}"#),
        b64u(b"sig")
    );
    assert!(privacy_toolbox::decode_sd_jwt_readonly(&alg_none_jwt)
        .unwrap_err()
        .detail
        .unwrap_or_default()
        .contains("SD_JWT_ALG_NONE_FORBIDDEN"));
    assert!(privacy_toolbox::decode_sd_jwt_readonly("not-a-jwt").is_err());
}
