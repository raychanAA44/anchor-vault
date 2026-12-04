//! Phase 2A 邮件中枢回归测试：净化计数、OTP 擦除与 FTS、加盐冷块 TTL、
//! reveal 封锁、锁屏侧车回收、迟到代次拒绝与发现只写暂存提案。

use std::path::PathBuf;

use rusqlite::params;

use crate::core::entities::{
    EmailAttributes, Entity, EntityAttributes, MailChannelProtocol, MailChannelTlsMode,
};
use crate::core::storage::cold::ColdStore;
use crate::core::storage::sqlcipher::repo::{self, RepoError};
use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::{
    DiscoverUnmanagedMailRequest, GetMailSanitizedBodyRequest, IpcErrorCode, MailSearchQuery,
    MarkMailReadRequest, RevealSecretRequest, SoftDeleteMailRequest, UpsertEntityRequest,
    UpsertMailChannelRequest,
};
use crate::mail::{bridge::ActiveBridge, ingest, parser};
use crate::runtime::VaultRuntime;

struct Harness {
    dir: PathBuf,
    db: SqlCipherDb,
    cold: ColdStore,
}

impl Harness {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-mail-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut db = SqlCipherDb::open(&dir.join("vault.db"), &[21u8; 32]).unwrap();
        db.initialize().unwrap();
        let cold = ColdStore::new(&dir, [22u8; 32]).unwrap();
        Self { dir, db, cold }
    }

    fn create_email(&self, address: &str) -> Entity {
        repo::upsert_entity(
            &self.db,
            &self.cold,
            &UpsertEntityRequest {
                id: None,
                display_name: address.to_string(),
                region_code: Some("US-CA".to_string()),
                group_ids: Vec::new(),
                status: None,
                tags: Vec::new(),
                attributes: EntityAttributes::Email(EmailAttributes {
                    address: address.to_string(),
                    provider: None,
                    login_method: None,
                    recovery_email: None,
                    recovery_phone: None,
                    totp_secret_ref: None,
                    backup_codes_ref: None,
                    session_state_ref: None,
                    owner_identity_id: None,
                    mail_channel: None,
                    notes: None,
                }),
                change_source: None,
                note: None,
            },
        )
        .unwrap()
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn raw_eml(from_address: &str, from_name: &str, subject: &str, body: &str) -> Vec<u8> {
    format!(
        "From: {from_name} <{from_address}>\r\nTo: me@example.net\r\nSubject: {subject}\r\n\
MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n"
    )
    .into_bytes()
}

fn raw_html_eml(from_address: &str, from_name: &str, subject: &str, body: &str) -> Vec<u8> {
    format!(
        "From: {from_name} <{from_address}>\r\nTo: me@example.net\r\nSubject: {subject}\r\n\
MIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{body}\r\n"
    )
    .into_bytes()
}

fn scalar(db: &SqlCipherDb, sql: &str, params: impl rusqlite::Params) -> i64 {
    db.conn().query_row(sql, params, |row| row.get(0)).unwrap()
}

#[test]
fn otp_digits_are_redacted_before_db_and_fts() {
    let h = Harness::new("redact");
    let mailbox = h.create_email("owner@example.net");
    let now = parser::now_millis();
    let raw = raw_eml(
        "security@platform.example",
        "Security 654321",
        "Your verification code 654321",
        "Your verification code is 654321. Do not share it.",
    );
    let outcome = ingest::ingest_eml(&h.db, &h.cold, &mailbox.id, None, &raw, now).unwrap();
    assert!(outcome.has_otp);
    let message = outcome.message;
    assert!(!message.subject.contains("654321"));
    assert!(message.subject.contains("••••••"));
    let from_name = message.from.as_ref().unwrap().name.as_deref().unwrap();
    assert!(!from_name.contains("654321"));
    let summary = message
        .extracted_summary
        .as_ref()
        .unwrap()
        .summary_text
        .as_deref()
        .unwrap();
    assert!(!summary.contains("654321"));
    let fts_hits = scalar(
        &h.db,
        "SELECT COUNT(*) FROM mail_messages_fts WHERE mail_messages_fts MATCH '\"654321\"';",
        [],
    );
    assert_eq!(fts_hits, 0, "FTS5 绝不能索引到原始 OTP 数字");
    let fts_subject_hits = scalar(
        &h.db,
        "SELECT COUNT(*) FROM mail_messages_fts WHERE mail_messages_fts MATCH '\"verification\"';",
        [],
    );
    assert!(fts_subject_hits > 0);

    let query = MailSearchQuery {
        mailbox_entity_id: Some(mailbox.id.clone()),
        channel_id: None,
        link_status: None,
        event_class: None,
        search_text: Some("verification".to_string()),
        otp_within_hours: None,
        include_marketing: None,
        include_deleted: None,
        page: Default::default(),
    };
    let page = repo::search_mail_messages(&h.db, &query, now).unwrap();
    assert_eq!(page.items.len(), 1);
    assert!(page.items[0].otp_active);
    let mut digits_query = query.clone();
    digits_query.search_text = Some("654321".to_string());
    let digits_page = repo::search_mail_messages(&h.db, &digits_query, now).unwrap();
    assert_eq!(digits_page.items.len(), 0, "FTS 不得命中被擦除的 OTP");

    let body = ingest::get_sanitized_body(
        &h.db,
        &h.cold,
        &GetMailSanitizedBodyRequest {
            message_id: message.id.clone(),
        },
        now,
    )
    .unwrap();
    assert!(!body.sanitized_html.contains("654321"));
    assert!(body.extracted_signals.otp_present);
    assert_eq!(
        body.extracted_signals.otp_masked_hint.as_deref(),
        Some("••••••")
    );

    repo::mark_mail_read(
        &h.db,
        &MarkMailReadRequest {
            message_id: message.id.clone(),
            is_read: true,
        },
    )
    .unwrap();
    let deleted = repo::soft_delete_mail(
        &h.db,
        &SoftDeleteMailRequest {
            message_id: message.id.clone(),
            deleted: true,
        },
    )
    .unwrap();
    assert!(deleted.deleted_at.is_some());
    let after_delete = repo::search_mail_messages(&h.db, &query, now).unwrap();
    assert_eq!(after_delete.items.len(), 0);
}

#[test]
fn identical_otp_emails_get_distinct_salted_blobs_and_independent_ttl() {
    let h = Harness::new("salted");
    let mailbox = h.create_email("owner@example.net");
    let now = parser::now_millis();
    let first_raw = raw_html_eml(
        "first@platform.example",
        "First",
        "Your verification code 777888",
        "<p>Your verification code is <b>777888</b></p>",
    );
    let second_raw = raw_eml(
        "second@platform.example",
        "Second",
        "Your verification code 777888",
        "Your verification code is 777888",
    );
    let first = ingest::ingest_eml(&h.db, &h.cold, &mailbox.id, None, &first_raw, now)
        .unwrap()
        .message;
    let second = ingest::ingest_eml(&h.db, &h.cold, &mailbox.id, None, &second_raw, now)
        .unwrap()
        .message;
    let first_blob = first
        .verification_code_ref
        .as_ref()
        .unwrap()
        .cold_blob_id
        .clone();
    let second_blob = second
        .verification_code_ref
        .as_ref()
        .unwrap()
        .cold_blob_id
        .clone();
    assert_ne!(
        first_blob, second_blob,
        "相同 OTP 必须因盐不同产生不同 blob_id"
    );
    assert!(ingest::authorize_otp_copy(&h.db, &h.cold, &first_blob, now)
        .unwrap()
        .is_some());
    assert!(
        ingest::authorize_otp_copy(&h.db, &h.cold, &second_blob, now)
            .unwrap()
            .is_some()
    );

    let raw_ref = first.raw_eml_ref.as_ref().unwrap().blob_id.clone();
    let body_ref = first.body_text_ref.as_ref().unwrap().blob_id.clone();
    let sanitized_ref = repo::get_mail_message_stored(&h.db, &first.id)
        .unwrap()
        .sanitized_html_ref
        .unwrap()
        .blob_id;
    h.db.conn()
        .execute(
            "UPDATE mail_messages SET verification_expires_at = ?1 WHERE id = ?2;",
            params![now - 1, first.id],
        )
        .unwrap();
    let expired = ingest::authorize_otp_copy(&h.db, &h.cold, &first_blob, now);
    assert!(expired.is_err(), "过期 OTP 必须被拒绝");
    assert!(
        ingest::authorize_otp_copy(&h.db, &h.cold, &second_blob, now)
            .unwrap()
            .is_some()
    );

    let purged = repo::purge_expired_otp(&h.db, &h.cold, None, now).unwrap();
    assert_eq!(purged, 1);
    assert!(h.cold.get(&first_blob).is_err());
    assert!(h.cold.get(&raw_ref).is_err());
    assert!(h.cold.get(&body_ref).is_err());
    let reading = h.cold.get(&sanitized_ref).unwrap();
    let reading = String::from_utf8(reading).unwrap();
    assert!(!reading.contains("777888"), "净化阅读副本不得含 OTP 明文");
    assert!(reading.contains("verification code"));
    assert!(
        ingest::authorize_otp_copy(&h.db, &h.cold, &second_blob, now)
            .unwrap()
            .is_some()
    );
}

#[test]
fn reveal_secret_hard_rejects_verification_code_blobs() {
    let h = Harness::new("reveal");
    let (blob, _salt) = h.cold.put_salted_otp("mail_forged", "123456").unwrap();
    let request = RevealSecretRequest {
        cold_blob_id: blob.blob_id.clone(),
        target_entity_id: None,
        target_field: None,
    };
    let error = repo::reveal_secret(&h.db, &h.cold, &request).unwrap_err();
    let ipc: crate::ipc::IpcError = error.into();
    assert_eq!(ipc.code, IpcErrorCode::Forbidden);

    assert_eq!(
        h.cold
            .open_salted_otp(&blob.blob_id, "mail_forged")
            .unwrap()
            .unwrap()
            .as_str(),
        "123456"
    );
    assert!(h
        .cold
        .open_salted_otp(&blob.blob_id, "other_message")
        .is_err());
}

#[test]
fn private_copy_guard_rejects_expired_and_forged_otp_blobs() {
    let h = Harness::new("copy-guard");
    let mailbox = h.create_email("owner@example.net");
    let now = parser::now_millis();
    let raw = raw_eml(
        "security@platform.example",
        "Security",
        "Your verification code 909090",
        "Your verification code is 909090",
    );
    let message = ingest::ingest_eml(&h.db, &h.cold, &mailbox.id, None, &raw, now)
        .unwrap()
        .message;
    let blob = message
        .verification_code_ref
        .as_ref()
        .unwrap()
        .cold_blob_id
        .clone();
    h.db.conn()
        .execute(
            "UPDATE mail_messages SET verification_expires_at = ?1 WHERE id = ?2;",
            params![now - 1, message.id],
        )
        .unwrap();
    let expired = match ingest::authorize_otp_copy(&h.db, &h.cold, &blob, now) {
        Err(err) => err,
        Ok(_) => panic!("过期 OTP 必须被拒绝"),
    };
    let ipc: crate::ipc::IpcError = expired;
    assert_eq!(ipc.code, IpcErrorCode::Forbidden);

    let forged = "a".repeat(64);
    assert!(ingest::authorize_otp_copy(&h.db, &h.cold, &forged, now).is_err());
    let salted_forged = h.cold.put_salted_otp("other", "123456").unwrap().0;
    let forged_result = ingest::authorize_otp_copy(&h.db, &h.cold, &salted_forged.blob_id, now);
    assert!(forged_result.is_err());
}

#[test]
fn lock_kills_and_waits_for_active_bridges_and_rejects_stale_epoch() {
    let dir = std::env::temp_dir().join(format!(
        "anchor-vault-mail-lock-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let runtime = VaultRuntime::new_locked(&dir, true);
    let child = if cfg!(windows) {
        std::process::Command::new("cmd.exe")
            .args(["/C", "ping -n 30 127.0.0.1 >nul"])
            .spawn()
            .unwrap()
    } else {
        std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap()
    };
    let epoch_before = runtime.session_epoch();
    let bridge = ActiveBridge::from_test_child(child);
    assert!(runtime.register_bridge(epoch_before, bridge).is_ok());
    assert_eq!(runtime.active_bridge_count(), 1);

    let result = runtime.lock();
    assert!(result.locked);
    assert!(result.zeroized);
    assert_eq!(runtime.active_bridge_count(), 0, "锁屏必须等到侧车计数归零");
    assert!(runtime.ensure_session_epoch(epoch_before).is_err());
    assert!(runtime.with_session::<()>(|_| Ok(())).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn discover_unmanaged_writes_only_staging_proposals() {
    let h = Harness::new("discover");
    let mailbox = h.create_email("owner@example.net");
    let now = parser::now_millis();
    let raw = raw_eml(
        "billing@acmeshop.example",
        "Acme Shop Billing",
        "Your payment receipt",
        "Payment receipt: order total $19.99. Thanks for your purchase.",
    );
    ingest::ingest_eml(&h.db, &h.cold, &mailbox.id, None, &raw, now).unwrap();
    let entities_before = scalar(&h.db, "SELECT COUNT(*) FROM entities;", []);
    assert_eq!(entities_before, 1);

    let request = DiscoverUnmanagedMailRequest {
        mailbox_entity_id: Some(mailbox.id.clone()),
        create_proposals: true,
    };
    let response = ingest::discover_unmanaged(&h.db, &h.cold, &request).unwrap();
    assert_eq!(response.candidates.len(), 1);
    assert_eq!(response.candidates[0].detected_domain, "acmeshop.example");
    assert_eq!(response.created_proposals.len(), 1);
    assert_eq!(
        response.created_proposals[0].source,
        crate::ipc::StagingSource::Imap
    );
    assert_eq!(
        scalar(&h.db, "SELECT COUNT(*) FROM entities;", []),
        entities_before,
        "发现流程绝不能直接写 entities"
    );
    assert_eq!(
        scalar(
            &h.db,
            "SELECT COUNT(*) FROM staging_proposals WHERE source = 'imap' AND status = 'pending';",
            []
        ),
        1
    );

    let second = ingest::discover_unmanaged(&h.db, &h.cold, &request).unwrap();
    assert_eq!(second.created_proposals.len(), 0);
    assert!(second.candidates[0].already_staged);
    assert_eq!(
        scalar(&h.db, "SELECT COUNT(*) FROM staging_proposals;", []),
        1
    );
}

#[test]
fn sync_ingest_rejects_stale_channel_version_and_honors_uidvalidity() {
    let h = Harness::new("sync-version");
    let mailbox = h.create_email("owner@example.net");
    let channel = repo::upsert_mail_channel(
        &h.db,
        &h.cold,
        &UpsertMailChannelRequest {
            id: None,
            mailbox_entity_id: mailbox.id.clone(),
            protocol: MailChannelProtocol::EmlImport,
            host: None,
            port: None,
            tls_mode: MailChannelTlsMode::None,
            username: None,
            secret_plaintext: None,
            credential_ref: None,
            proxy_node_id: None,
            folder: None,
            cache_days: None,
            expected_channel_version: None,
        },
    )
    .unwrap()
    .channel;
    let now = parser::now_millis();
    let raw = raw_eml(
        "notice@platform.example",
        "Notice",
        "Account notice",
        "Your account has been updated.",
    );
    let stale = ingest::sync_ingest(
        &h.db,
        &h.cold,
        &channel.id,
        channel.channel_version + 9,
        &mailbox.id,
        "owner@example.net",
        "INBOX",
        1001,
        false,
        &[(7u32, raw.clone())],
        now,
    );
    assert!(matches!(
        stale,
        Err(crate::ipc::IpcError {
            code: crate::ipc::IpcErrorCode::Conflict,
            ..
        })
    ));
    assert_eq!(
        scalar(&h.db, "SELECT COUNT(*) FROM mail_messages;", []),
        0,
        "通道版本冲突必须整体回滚"
    );

    let committed = ingest::sync_ingest(
        &h.db,
        &h.cold,
        &channel.id,
        channel.channel_version,
        &mailbox.id,
        "owner@example.net",
        "INBOX",
        1001,
        false,
        &[(7u32, raw)],
        now,
    )
    .unwrap();
    assert_eq!(committed.inserted_count, 1);
    assert_eq!(committed.channel_version, channel.channel_version + 1);
    assert_eq!(
        scalar(
            &h.db,
            "SELECT last_uid FROM mail_channels WHERE id = ?1;",
            params![channel.id]
        ),
        7
    );
}

#[test]
fn mail_channel_is_projected_read_only_and_entity_cannot_overwrite_it() {
    let h = Harness::new("projection");
    let mailbox = h.create_email("owner@example.net");
    let channel = repo::upsert_mail_channel(
        &h.db,
        &h.cold,
        &UpsertMailChannelRequest {
            id: None,
            mailbox_entity_id: mailbox.id.clone(),
            protocol: MailChannelProtocol::EmlImport,
            host: None,
            port: None,
            tls_mode: MailChannelTlsMode::None,
            username: None,
            secret_plaintext: None,
            credential_ref: None,
            proxy_node_id: None,
            folder: None,
            cache_days: None,
            expected_channel_version: None,
        },
    )
    .unwrap();
    assert_eq!(channel.channel.channel_version, 1);

    let projected = repo::get_entity(&h.db, &mailbox.id).unwrap();
    match &projected.entity.attributes {
        EntityAttributes::Email(email) => {
            assert!(email.mail_channel.is_some(), "读取时必须投影 mail_channels");
        }
        _ => panic!("expected email"),
    }

    let mut forged = projected.entity.attributes.clone();
    if let EntityAttributes::Email(email) = &mut forged {
        email.mail_channel = Some(crate::core::entities::MailChannel {
            protocol: crate::core::entities::MailProtocol::Imap,
            proxy_node_id: None,
            credential_ref: None,
            last_sync_at: None,
            online_status: None,
        });
    }
    let error = repo::upsert_entity(
        &h.db,
        &h.cold,
        &UpsertEntityRequest {
            id: Some(mailbox.id.clone()),
            display_name: mailbox.display_name.clone(),
            region_code: None,
            group_ids: Vec::new(),
            status: None,
            tags: Vec::new(),
            attributes: forged,
            change_source: None,
            note: None,
        },
    )
    .unwrap_err();
    match error {
        RepoError::ValidationFailed(message) => {
            assert!(message.contains("邮箱通道配置禁止通过实体改写"));
        }
        other => panic!("unexpected error: {other:?}"),
    }
}
