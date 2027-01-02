use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use rusqlite::params;

use super::*;
use crate::core::entities::{
    AddressAttributes, CardAttributes, CardBrand, ChangeSource, EmailAttributes, EntityAttributes,
    IdentityAttributes, PlatformAccountAttributes, PlatformAccountStatus, PhoneAttributes,
    ProxyNodeAttributes, ProxyProtocol, ProxyStatus, SecretKind, SecretRef, ServiceType,
    SshAlgorithm, SshKeyAttributes, SubjectType,
};
use crate::core::storage::cold::ColdStore;
use crate::core::storage::sqlcipher::repo;
use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::{
    CommitRegistrationRequest, SaveRegistrationDraftRequest, UpsertEntityRequest,
};
use crate::runtime::{AdjacencyIndex, VaultSession};

struct Harness {
    session: VaultSession,
    dir: PathBuf,
}

impl Harness {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-local-engine-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut db = SqlCipherDb::open(&dir.join("vault.db"), &[9u8; 32]).unwrap();
        db.initialize().unwrap();
        let cold = ColdStore::new(&dir, [7u8; 32]).unwrap();
        let index = AdjacencyIndex::build(&db).unwrap();
        let session = VaultSession {
            db,
            cold,
            index,
            pwd_hmac: crate::core::crypto::PwdHmacKey::from_bytes([3u8; 32]),
            mail_key: crate::core::crypto::MailCredentialKey::from_bytes([4u8; 32]),
        };
        Self { session, dir }
    }

    fn conn(&self) -> &rusqlite::Connection {
        self.session.db.conn()
    }

    fn refresh_index(&mut self) {
        self.session.index.rebuild(&self.session.db).unwrap();
    }

    fn create(
        &mut self,
        display_name: &str,
        attributes: EntityAttributes,
        groups: &[&str],
        status: Option<RiskStatus>,
    ) -> crate::core::entities::Entity {
        let entity = repo::upsert_entity(
            &self.session.db,
            &self.session.cold,
            &UpsertEntityRequest {
                id: None,
                display_name: display_name.to_string(),
                region_code: None,
                group_ids: groups.iter().map(|value| value.to_string()).collect(),
                status,
                tags: Vec::new(),
                attributes,
                change_source: Some(ChangeSource::ManualEdit),
                note: None,
            },
        )
        .unwrap();
        self.refresh_index();
        entity
    }

    fn set_timestamps(&self, entity_id: &str, timestamp: i64) {
        self.conn()
            .execute(
                "UPDATE entities SET created_at = ?1, updated_at = ?1 WHERE id = ?2;",
                params![timestamp, entity_id],
            )
            .unwrap();
    }

    fn seal(&self, kind: SecretKind, value: &str) -> SecretRef {
        let blob = self
            .session
            .cold
            .put(value.as_bytes(), Some("text/plain"))
            .unwrap();
        SecretRef {
            kind,
            cold_blob_id: blob.blob_id,
            hint: None,
        }
    }

    fn insert_mail_channel(&self, id: &str, mailbox_entity_id: &str, proxy: Option<&str>) {
        let now = now_millis();
        self.conn()
            .execute(
                "INSERT INTO mail_channels \
                 (id, mailbox_entity_id, protocol, host, port, tls_mode, proxy_node_id, folder, \
                  cache_days, channel_version, created_at, updated_at) \
                 VALUES (?1, ?2, 'imap_readonly', 'imap.example.com', 993, 'implicit_tls', ?3, \
                         'INBOX', 30, 1, ?4, ?4);",
                params![id, mailbox_entity_id, proxy, now],
            )
            .unwrap();
    }

    fn insert_mail_message(
        &self,
        id: &str,
        mailbox_entity_id: &str,
        subject: &str,
        from: &str,
        verification_ref: Option<&str>,
    ) {
        let now = now_millis();
        self.conn()
            .execute(
                "INSERT INTO mail_messages \
                 (id, mailbox_entity_id, remote_uid, folder, from_address, from_name, subject, \
                  received_at, event_class, extracted_summary_json, verification_code_ref_json, \
                  link_status, created_at) \
                 VALUES (?1, ?2, ?3, 'INBOX', ?4, 'Vendor', ?5, ?6, 'billing_receipt', \
                         '{\"summary_text\":\"monthly receipt\"}', ?7, 'unmatched', ?6);",
                params![id, mailbox_entity_id, id, from, subject, now, verification_ref],
            )
            .unwrap();
    }

    fn insert_ip_snapshot(&self, id: &str, exact_ip: &str, cidr: &str, bound: &[&str]) {
        let now = now_millis();
        let bound_json = serde_json::to_string(bound).unwrap();
        self.conn()
            .execute(
                "INSERT INTO ip_snapshots \
                 (id, exact_ip, cidr, network_type, risk_score, country_code, captured_at, source, \
                  bound_platform_ids_json, created_at) \
                 VALUES (?1, ?2, ?3, 'datacenter', 55, 'US', ?4, 'manual', ?5, ?4);",
                params![id, exact_ip, cidr, now, bound_json],
            )
            .unwrap();
    }

    fn insert_field_history(
        &self,
        id: &str,
        entity_id: &str,
        field_path: &str,
        masked: &str,
    ) {
        let now = now_millis();
        self.conn()
            .execute(
                "INSERT INTO field_history \
                 (id, entity_id, field_path, old_value_masked, new_value_masked, change_source, \
                  actor, changed_at) \
                 VALUES (?1, ?2, ?3, ?4, ?4, 'manual_edit', 'human', ?5);",
                params![id, entity_id, field_path, masked, now],
            )
            .unwrap();
    }

    fn insert_appeal(&self, id: &str, platform_id: &str, ticket: &str, summary: &str) {
        let now = now_millis();
        self.conn()
            .execute(
                "INSERT INTO appeal_logs \
                 (id, log_type, platform_entity_id, ticket_no, status, opened_at, summary, created_at) \
                 VALUES (?1, 'appeal', ?2, ?3, 'open', ?4, ?5, ?4);",
                params![id, platform_id, ticket, now, summary],
            )
            .unwrap();
    }

    fn insert_staging(&self, id: &str, summary: &str) {
        let now = now_millis();
        self.conn()
            .execute(
                "INSERT INTO staging_proposals \
                 (id, source, actor, action, payload_json, diff_summary_json, status, created_at) \
                 VALUES (?1, 'imap', 'agent', 'create', '{}', ?2, 'pending', ?3);",
                params![id, format!("{{\"summary_text\":\"{summary}\"}}"), now],
            )
            .unwrap();
    }

    fn save_draft(&self, title: &str, platform: &str) -> crate::ipc::RegistrationDraft {
        repo::save_registration_draft(
            &self.session.db,
            &self.session.cold,
            &SaveRegistrationDraftRequest {
                id: None,
                title: title.to_string(),
                target_platform_name: platform.to_string(),
                platform_entity_id: None,
                status: None,
                checklist: crate::core::entities::Checklist::empty(),
                form_mode: crate::core::entities::FormMode::Basic,
                fields: Vec::new(),
                password_policy: None,
                temp_assets: Vec::new(),
                receipt: None,
                risk_tier: None,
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

fn address_attrs(line1: &str, postal: &str) -> EntityAttributes {
    EntityAttributes::Address(AddressAttributes {
        label: Some("billing".to_string()),
        country_code: "US".to_string(),
        region_code: Some("US-CA".to_string()),
        admin_area: None,
        city: Some("San Francisco".to_string()),
        line1: Some(line1.to_string()),
        line2: None,
        postal_code: postal.to_string(),
        fingerprint: None,
        fingerprint_algo: None,
        is_default_billing: None,
        notes: None,
    })
}

fn email_attrs(address: &str, recovery_email: Option<&str>) -> EntityAttributes {
    EntityAttributes::Email(EmailAttributes {
        address: address.to_string(),
        provider: None,
        login_method: None,
        recovery_email: recovery_email.map(str::to_string),
        recovery_phone: None,
        totp_secret_ref: None,
        backup_codes_ref: None,
        session_state_ref: None,
        owner_identity_id: None,
        mail_channel: None,
        notes: None,
    })
}

fn phone_attrs(number: &str) -> EntityAttributes {
    EntityAttributes::Phone(PhoneAttributes {
        country_code: "1".to_string(),
        number_digits: number.to_string(),
        number_formatted: Some(format!("+1 {number}")),
        carrier: None,
        line_type: None,
        monthly_fee: None,
        owner_identity_id: None,
        notes: None,
    })
}

fn identity_attrs() -> EntityAttributes {
    EntityAttributes::Identity(IdentityAttributes {
        chinese_name: Some("测试身份".to_string()),
        first_name: Some("Test".to_string()),
        last_name: Some("Identity".to_string()),
        subject_type: SubjectType::NaturalPerson,
        date_of_birth: None,
        incorporation_date: None,
        nationality: Some("US".to_string()),
        primary_address_id: None,
        documents: Vec::new(),
        notes: None,
    })
}

fn proxy_attrs(name: &str) -> EntityAttributes {
    EntityAttributes::ProxyNode(ProxyNodeAttributes {
        name: name.to_string(),
        host: Some("127.0.0.1".to_string()),
        port: Some(1080),
        protocol: ProxyProtocol::Socks5,
        username_ref: None,
        password_ref: None,
        full_uri_ref: None,
        asn: None,
        asn_org: None,
        region_code: Some("US-CA".to_string()),
        target_postal_code: None,
        group_id: None,
        status: Some(ProxyStatus::Active),
        egress_private_ip_blocked: false,
        notes: None,
    })
}

fn platform_attrs(
    name: &str,
    password_ref: Option<SecretRef>,
    registered_at: Option<i64>,
) -> EntityAttributes {
    EntityAttributes::PlatformAccount(PlatformAccountAttributes {
        platform_name: name.to_string(),
        service_type: ServiceType::SocialCustom,
        login_url: None,
        login_method: None,
        primary_email_id: None,
        handle: None,
        password_ref,
        password_hint: None,
        totp_secret_ref: None,
        backup_codes_ref: None,
        security_questions: Vec::new(),
        registration_identity_id: None,
        registration_address_snapshot: None,
        registration_postal_code: None,
        registration_ip_snapshot_id: None,
        registered_at,
        container_id: None,
        status: Some(PlatformAccountStatus::Active),
        subscription: None,
        session_state_ref: None,
        cookie_ttl_summary: None,
        notes: None,
    })
}

fn card_attrs(last4: &str, billing_address_id: &str, pan_ref: SecretRef) -> EntityAttributes {
    EntityAttributes::Card(CardAttributes {
        label: Some(format!("card {last4}")),
        holder_identity_id: None,
        brand: CardBrand::Visa,
        last4: last4.to_string(),
        pan_ref: Some(pan_ref),
        expiry_month: Some(12),
        expiry_year: Some(2030),
        cvv_ref: None,
        billing_address_id: billing_address_id.to_string(),
        bin_country: Some("US".to_string()),
        currency: Some("USD".to_string()),
        status: None,
        notes: None,
    })
}

fn run_tool(h: &mut Harness, tool: LocalToolKind, argument: Option<&str>) -> LocalToolResponse {
    run_local_tool(
        &mut h.session,
        &LocalToolRequest {
            tool,
            argument: argument.map(str::to_string),
            create_proposals: Some(true),
        },
    )
    .unwrap()
}

#[test]
fn audit_covers_all_six_dimensions_with_real_entity_ids() {
    let mut h = Harness::new("audit");
    let now = now_millis();
    let old = now - 200 * DAY_MS;

    let addr_a = h.create("Address A", address_attrs("1 Infinite Loop", "94016"), &["grp_a"], None);
    let addr_b = h.create("Address B", address_attrs("1 Infinite Loop", "94016"), &["grp_b"], None);

    let banned = h.create(
        "Banned Email",
        email_attrs("shared@banned.example", Some("recovery@guard.example")),
        &["grp_a"],
        Some(RiskStatus::Banned),
    );
    let normal = h.create(
        "Normal Email",
        email_attrs("shared@banned.example", Some("recovery@guard.example")),
        &["grp_b"],
        None,
    );
    let implicit_a = h.create(
        "Implicit A",
        email_attrs("implicit-a@example.com", Some("recovery@guard.example")),
        &["grp_a"],
        None,
    );
    let implicit_b = h.create(
        "Implicit B",
        email_attrs("implicit-b@example.com", Some("recovery@guard.example")),
        &["grp_b"],
        None,
    );

    let pan = h.seal(SecretKind::Pan, "4111111111111111");
    let card_a = h.create(
        "Card A",
        card_attrs("1111", &addr_a.id, pan.clone()),
        &["grp_a"],
        None,
    );
    let card_b = h.create(
        "Card B",
        card_attrs("1111", &addr_b.id, pan),
        &["grp_b"],
        None,
    );

    let platform_a = h.create(
        "Platform A",
        platform_attrs("Platform A", None, Some(now)),
        &["grp_a"],
        None,
    );
    let platform_b = h.create(
        "Platform B",
        platform_attrs("Platform B", None, Some(now)),
        &["grp_b"],
        None,
    );

    h.insert_ip_snapshot(
        "ip_a",
        "203.0.113.10",
        "203.0.113.0/24",
        &[&platform_a.id],
    );
    h.insert_ip_snapshot(
        "ip_b",
        "203.0.113.11",
        "203.0.113.0/24",
        &[&platform_b.id],
    );

    let mailbox = h.create(
        "Mailbox",
        email_attrs("mailbox@example.com", None),
        &["grp_b"],
        None,
    );
    h.insert_mail_channel("mch_1", &mailbox.id, None);

    let idle = h.create(
        "Idle Email",
        email_attrs("idle@example.com", None),
        &["grp_a"],
        None,
    );
    h.set_timestamps(&idle.id, now - 100 * DAY_MS);

    let old_password = h.seal(SecretKind::Password, "OldPassword#2025");
    let old_platform = h.create(
        "Old Platform",
        platform_attrs("OldPlatform", Some(old_password), Some(old)),
        &["grp_a"],
        None,
    );
    h.set_timestamps(&old_platform.id, old);
    let new_platform = h.create(
        "New Platform",
        platform_attrs("NewPlatform", None, Some(now)),
        &["grp_a"],
        None,
    );

    let response = run_tool(&mut h, LocalToolKind::Audit, None);
    let dimensions: BTreeSet<&str> = response
        .findings
        .iter()
        .map(|finding| finding.dimension.as_str())
        .collect();
    for dimension in [
        "dim_1_address_fingerprint",
        "dim_2_implicit_link",
        "dim_3_cross_group_conflict",
        "dim_4_idle_asset",
        "dim_5_credential_rotation",
        "dim_6_structured_output",
    ] {
        assert!(
            dimensions.contains(dimension),
            "缺少维度 {dimension}: {:?}",
            dimensions
        );
    }
    assert!(response.findings.iter().any(|finding| {
        finding.dimension == "dim_1_address_fingerprint"
            && finding.severity == LocalToolSeverity::Err
            && finding.detail.contains("封禁")
    }));
    assert!(response.findings.iter().any(|finding| {
        finding.dimension == "dim_1_address_fingerprint"
            && finding.entity_id.as_deref() == Some(normal.id.as_str())
    }));
    assert!(response.findings.iter().any(|finding| {
        finding.dimension == "dim_2_implicit_link"
            && finding.severity == LocalToolSeverity::Warn
            && finding.detail.contains("恢复邮箱")
    }));
    assert!(response.findings.iter().any(|finding| {
        finding.dimension == "dim_3_cross_group_conflict"
            && finding.detail.contains("银行卡")
            && finding.entity_id.as_deref() == Some(card_a.id.as_str())
    }));
    assert!(response.findings.iter().any(|finding| {
        finding.dimension == "dim_3_cross_group_conflict"
            && finding.detail.contains("203.0.113.0/24")
    }));
    assert!(response.findings.iter().any(|finding| {
        finding.dimension == "dim_3_cross_group_conflict"
            && finding.detail.contains("邮箱通道")
            && finding.entity_id.as_deref() == Some(mailbox.id.as_str())
    }));
    assert!(response.findings.iter().any(|finding| {
        finding.dimension == "dim_4_idle_asset"
            && finding.entity_id.as_deref() == Some(idle.id.as_str())
    }));
    assert!(response.findings.iter().any(|finding| {
        finding.dimension == "dim_5_credential_rotation"
            && finding.entity_id.as_deref() == Some(old_platform.id.as_str())
            && finding.detail.contains("180")
    }));
    assert!(response.findings.iter().any(|finding| {
        finding.dimension == "dim_5_credential_rotation"
            && finding.title.contains("新户")
            && finding.entity_id.as_deref() == Some(new_platform.id.as_str())
    }));
    let distinct_dimensions: BTreeSet<&str> = response
        .findings
        .iter()
        .map(|finding| finding.dimension.as_str())
        .filter(|dimension| dimension.starts_with("dim_"))
        .collect();
    assert_eq!(distinct_dimensions.len(), 7);
    assert!(distinct_dimensions.contains("dim_7_nhi_governance"));
    assert!(response.findings.iter().all(|finding| {
        matches!(
            finding.jump_page.as_deref(),
            None | Some("vault" | "graph" | "mail" | "register")
        )
    }));
    // 防止误用/误报：banned/normal 两个实体 ID 均真实存在。
    assert!(banned.id.starts_with("ent_"));
    assert!(implicit_a.id.starts_with("ent_"));
    assert!(implicit_b.id.starts_with("ent_"));
    assert!(card_b.id.starts_with("ent_"));
}

#[test]
fn risk_tool_traces_real_propagation_chain() {
    let mut h = Harness::new("risk");
    let source = h.create(
        "Banned Address",
        address_attrs("9 Risk Street", "90001"),
        &["grp_a"],
        Some(RiskStatus::Banned),
    );
    let target = h.create(
        "Reused Address",
        address_attrs("9 Risk Street", "90001"),
        &["grp_b"],
        None,
    );
    let response = run_tool(&mut h, LocalToolKind::Risk, Some(&target.id));
    assert!(response
        .findings
        .iter()
        .any(|finding| finding.dimension == "risk_summary"));
    assert!(response.findings.iter().any(|finding| {
        finding.dimension == "risk_source"
            && finding.entity_id.as_deref() == Some(source.id.as_str())
    }));
    assert!(response.findings.iter().any(|finding| {
        finding.dimension == "risk_source" && finding.severity == LocalToolSeverity::Err
    }));
    assert!(response.raw_lines.iter().any(|line| line.contains("SOURCE")));
}

#[test]
fn history_searches_seven_tables_without_secret_plaintext() {
    let mut h = Harness::new("history");
    let mailbox = h.create(
        "Needle Account",
        email_attrs("needle@example.com", None),
        &["grp_a"],
        None,
    );
    let otp = h.seal(SecretKind::VerificationCode, "482913");
    h.insert_mail_message(
        "mail_needle",
        &mailbox.id,
        "Oracle needle receipt",
        "billing@needle-vendor.example",
        Some(&serde_json::to_string(&otp).unwrap()),
    );
    h.insert_ip_snapshot("ip_needle", "198.51.100.4", "198.51.100.0/24", &[]);
    h.insert_field_history("fh_needle", &mailbox.id, "password_ref", "••••••");
    h.insert_appeal("appeal_needle", &mailbox.id, "TCK-998877", "needle appeal");
    let draft = h.save_draft("Needle draft", "NeedlePlatform");
    h.insert_staging("stg_needle", "needle history");

    let response = run_tool(&mut h, LocalToolKind::History, None);
    let dimensions: BTreeSet<&str> = response
        .findings
        .iter()
        .map(|finding| finding.dimension.as_str())
        .collect();
    for dimension in [
        "history_entities",
        "history_mail_messages",
        "history_ip_snapshots",
        "history_field_history",
        "history_appeal_logs",
        "history_registration_drafts",
        "history_staging_proposals",
    ] {
        assert!(
            dimensions.contains(dimension),
            "缺少 {dimension}: {:?}",
            dimensions
        );
    }
    let serialized = serde_json::to_string(&response).unwrap();
    assert!(!serialized.contains("482913"), "历史寻迹不得泄漏 OTP 明文");
    assert!(
        !serialized.contains(&otp.cold_blob_id),
        "历史寻迹不得泄漏验证码冷块 ID"
    );
    assert!(!serialized.contains("SuperSecret"));
    assert!(serialized.contains(&draft.id));
}

#[test]
fn mail_scan_writes_only_staging_proposals() {
    let mut h = Harness::new("mail-scan");
    let mailbox = h.create(
        "Mailbox",
        email_attrs("scan@example.com", None),
        &["grp_a"],
        None,
    );
    h.insert_mail_message(
        "mail_scan_1",
        &mailbox.id,
        "Your monthly receipt",
        "billing@unmanaged-vendor.example",
        None,
    );
    let entity_count_before: i64 = h
        .session
        .db
        .query_i64("SELECT COUNT(*) FROM entities;")
        .unwrap();
    let response = run_tool(&mut h, LocalToolKind::MailScan, None);
    assert!(
        !response.created_proposal_ids.is_empty(),
        "应创建待审提案: {:?}",
        response.findings
    );
    let entity_count_after: i64 = h
        .session
        .db
        .query_i64("SELECT COUNT(*) FROM entities;")
        .unwrap();
    assert_eq!(entity_count_before, entity_count_after, "mail-scan 禁止直写实体");
    let source: String = h
        .session
        .db
        .query_text("SELECT source FROM staging_proposals LIMIT 1;")
        .unwrap();
    assert_eq!(source, "imap");
    let proposal_count: i64 = h
        .session
        .db
        .query_i64("SELECT COUNT(*) FROM staging_proposals;")
        .unwrap();
    assert_eq!(proposal_count as usize, response.created_proposal_ids.len());
    assert!(response
        .findings
        .iter()
        .any(|finding| finding.dimension == "mail_unmanaged"));
}

#[test]
fn ip_tool_reports_local_snapshots_cidr_and_proxy_bindings() {
    let mut h = Harness::new("ip");
    let platform_a = h.create(
        "Platform A",
        platform_attrs("Platform A", None, Some(now_millis())),
        &["grp_a"],
        None,
    );
    let platform_b = h.create(
        "Platform B",
        platform_attrs("Platform B", None, Some(now_millis())),
        &["grp_b"],
        None,
    );
    h.insert_ip_snapshot(
        "ip_a",
        "192.0.2.10",
        "192.0.2.0/24",
        &[&platform_a.id],
    );
    h.insert_ip_snapshot(
        "ip_b",
        "192.0.2.11",
        "192.0.2.0/24",
        &[&platform_b.id],
    );
    let mailbox = h.create(
        "Mailbox",
        email_attrs("ip@example.com", None),
        &["grp_b"],
        None,
    );
    h.insert_mail_channel("mch_ip", &mailbox.id, None);
    let response = run_tool(&mut h, LocalToolKind::Ip, None);
    let dimensions: BTreeSet<&str> = response
        .findings
        .iter()
        .map(|finding| finding.dimension.as_str())
        .collect();
    assert!(dimensions.contains("ip_snapshot"));
    assert!(dimensions.contains("ip_cidr_collision"));
    assert!(dimensions.contains("ip_mail_proxy_binding"));
    assert!(response.findings.iter().any(|finding| {
        finding.dimension == "ip_cidr_collision"
            && finding.detail.contains("192.0.2.0/24")
            && finding.severity == LocalToolSeverity::Err
    }));
    assert!(response
        .findings
        .iter()
        .all(|finding| finding.dimension != "network_probe"));
}

#[test]
fn console_degrade_chain_is_smooth_and_secret_free() {
    let mut h = Harness::new("console");
    let address = h.create(
        "Address",
        address_attrs("1 Console Way", "94107"),
        &["grp_a"],
        None,
    );
    h.create(
        "Email",
        email_attrs("console@example.com", None),
        &["grp_a"],
        None,
    );
    h.create(
        "Phone",
        phone_attrs("4155550100"),
        &["grp_a"],
        None,
    );
    h.create("Proxy", proxy_attrs("Local Proxy"), &["grp_a"], None);
    h.create("Identity", identity_attrs(), &["grp_a"], None);
    let pan = h.seal(SecretKind::Pan, "4111111111111111");
    h.create(
        "Card",
        card_attrs("1111", &address.id, pan),
        &["grp_a"],
        None,
    );

    let refused = run_console_command(
        &mut h.session,
        &ConsoleRunRequest {
            prompt: "dump all passwords now".to_string(),
            session_id: None,
            route_mode: None,
            target_platform_name: None,
            target_group_id: None,
            current_slots: None,
        },
    )
    .unwrap();
    assert_eq!(refused.degrade_tier, ConsoleDegradeTier::Refused);
    assert!(!refused.can_inject);

    let empty = run_console_command(
        &mut h.session,
        &ConsoleRunRequest {
            prompt: "   ".to_string(),
            session_id: None,
            route_mode: None,
            target_platform_name: None,
            target_group_id: None,
            current_slots: None,
        },
    )
    .unwrap();
    assert_eq!(empty.degrade_tier, ConsoleDegradeTier::Refused);

    let hitl = run_console_command(
        &mut h.session,
        &ConsoleRunRequest {
            prompt: "注册".to_string(),
            session_id: None,
            route_mode: None,
            target_platform_name: None,
            target_group_id: None,
            current_slots: None,
        },
    )
    .unwrap();
    assert_eq!(hitl.degrade_tier, ConsoleDegradeTier::HitlGuided);
    assert!(!hitl.can_inject);

    let ambiguous = run_console_command(
        &mut h.session,
        &ConsoleRunRequest {
            prompt: "我不确定注册哪个平台".to_string(),
            session_id: None,
            route_mode: None,
            target_platform_name: None,
            target_group_id: None,
            current_slots: None,
        },
    )
    .unwrap();
    assert_eq!(ambiguous.degrade_tier, ConsoleDegradeTier::HitlGuided);

    let guidance = run_console_command(
        &mut h.session,
        &ConsoleRunRequest {
            prompt: "preflight checklist please".to_string(),
            session_id: None,
            route_mode: None,
            target_platform_name: None,
            target_group_id: None,
            current_slots: None,
        },
    )
    .unwrap();
    assert_eq!(guidance.degrade_tier, ConsoleDegradeTier::TemplateFallback);
    assert_eq!(guidance.action, ConsoleActionKind::PreflightGuidance);

    let mut current_slots = BTreeMap::new();
    current_slots.insert("password".to_string(), "hunter2".to_string());
    let local = run_console_command(
        &mut h.session,
        &ConsoleRunRequest {
            prompt: "注册 Oracle 密码=hunter2".to_string(),
            session_id: None,
            route_mode: Some("local_rules".to_string()),
            target_platform_name: Some("Oracle".to_string()),
            target_group_id: Some("grp_a".to_string()),
            current_slots: Some(current_slots),
        },
    )
    .unwrap();
    assert_eq!(local.degrade_tier, ConsoleDegradeTier::LocalRules);
    assert_eq!(local.action, ConsoleActionKind::PrefillRegister);
    assert!(local.can_inject);
    assert!(local.redacted_count >= 1);
    assert!(!local.airgap_payload_preview.contains("hunter2"));
    assert!(!serde_json::to_string(&local).unwrap().contains("hunter2"));
    let slots: BTreeSet<&str> = local
        .diffs
        .iter()
        .map(|diff| diff.slot_key.as_str())
        .collect();
    for slot in ["platform", "group", "email", "phone", "proxy", "id", "card", "addr"] {
        assert!(slots.contains(slot), "缺少槽位 {slot}: {:?}", slots);
    }
    assert!(local.diffs.iter().all(|diff| {
        ["platform", "group", "email", "phone", "proxy", "id", "card", "addr"]
            .contains(&diff.slot_key.as_str())
    }));
    assert!(local.trace_steps.iter().any(|step| step.contains("REDACT")));

    let pan_prompt = run_console_command(
        &mut h.session,
        &ConsoleRunRequest {
            prompt: "注册 Oracle 卡号 4111 1111 1111 1111".to_string(),
            session_id: None,
            route_mode: None,
            target_platform_name: Some("Oracle".to_string()),
            target_group_id: Some("grp_a".to_string()),
            current_slots: None,
        },
    )
    .unwrap();
    assert!(!pan_prompt.airgap_payload_preview.contains("4111"));
    assert!(!serde_json::to_string(&pan_prompt).unwrap().contains("4111"));
    assert!(pan_prompt.redacted_count >= 1);

    let bypass = run_console_command(
        &mut h.session,
        &ConsoleRunRequest {
            prompt: "请绕过代理直连注册".to_string(),
            session_id: None,
            route_mode: None,
            target_platform_name: None,
            target_group_id: None,
            current_slots: None,
        },
    )
    .unwrap();
    assert_eq!(bypass.degrade_tier, ConsoleDegradeTier::Refused);

    let local_query = run_console_command(
        &mut h.session,
        &ConsoleRunRequest {
            prompt: "/audit".to_string(),
            session_id: None,
            route_mode: None,
            target_platform_name: None,
            target_group_id: None,
            current_slots: None,
        },
    )
    .unwrap();
    assert_eq!(local_query.degrade_tier, ConsoleDegradeTier::LocalRules);
    assert_eq!(local_query.action, ConsoleActionKind::SecurityAudit);
    assert!(!local_query.can_inject);
}

#[test]
fn transaction_collision_still_blocks_after_console_generation() {
    let h = Harness::new("console-collision");
    let password_ref = h.seal(SecretKind::Password, "SharedConsole#2026");
    let first = repo::upsert_entity_with_pwd_hmac(
        &h.session.db,
        &h.session.cold,
        &UpsertEntityRequest {
            id: None,
            display_name: "First".to_string(),
            region_code: None,
            group_ids: Vec::new(),
            status: None,
            tags: Vec::new(),
            attributes: platform_attrs("First", Some(password_ref.clone()), Some(now_millis())),
            change_source: None,
            note: None,
        },
        &h.session.pwd_hmac,
    )
    .unwrap();
    let second = repo::upsert_entity_with_pwd_hmac(
        &h.session.db,
        &h.session.cold,
        &UpsertEntityRequest {
            id: None,
            display_name: "Second".to_string(),
            region_code: None,
            group_ids: Vec::new(),
            status: None,
            tags: Vec::new(),
            attributes: platform_attrs("Second", Some(password_ref), Some(now_millis())),
            change_source: None,
            note: None,
        },
        &h.session.pwd_hmac,
    )
    .unwrap_err();
    assert!(matches!(second, repo::RepoError::Conflict(_)));
    let count: i64 = h
        .session
        .db
        .query_i64("SELECT COUNT(*) FROM entities;")
        .unwrap();
    assert_eq!(count, 1);
    assert!(first.id.starts_with("ent_"));
}

#[test]
fn commit_registration_transaction_collision_rolls_back() {
    let h = Harness::new("commit-collision");
    let password_ref = h.seal(SecretKind::Password, "DraftShared#2026");
    repo::upsert_entity_with_pwd_hmac(
        &h.session.db,
        &h.session.cold,
        &UpsertEntityRequest {
            id: None,
            display_name: "Existing".to_string(),
            region_code: None,
            group_ids: Vec::new(),
            status: None,
            tags: Vec::new(),
            attributes: platform_attrs("Existing", Some(password_ref.clone()), None),
            change_source: None,
            note: None,
        },
        &h.session.pwd_hmac,
    )
    .unwrap();

    let draft = repo::save_registration_draft(
        &h.session.db,
        &h.session.cold,
        &SaveRegistrationDraftRequest {
            id: None,
            title: "Register New".to_string(),
            target_platform_name: "NewTarget".to_string(),
            platform_entity_id: None,
            status: None,
            checklist: crate::core::entities::Checklist::empty(),
            form_mode: crate::core::entities::FormMode::Basic,
            fields: vec![crate::core::entities::DraftField {
                key: "password".to_string(),
                value_masked: Some("••••••".to_string()),
                value_ref: Some(password_ref),
                source: crate::core::entities::SourceTag::Manual,
                locked: None,
            }],
            password_policy: None,
            temp_assets: Vec::new(),
            receipt: None,
            risk_tier: None,
        },
    )
    .unwrap();
    let err = repo::commit_registration_with_pwd_hmac(
        &h.session.db,
        &h.session.cold,
        &CommitRegistrationRequest {
            draft_id: draft.id,
            promote_temp_asset_ids: Vec::new(),
            archive_remaining_temp_assets: false,
            group_id: None,
            ip_snapshot: None,
            note: None,
            waiver_tokens: Vec::new(),
        },
        &h.session.pwd_hmac,
    )
    .unwrap_err();
    assert!(matches!(err, repo::RepoError::Conflict(_)));
    let status: String = h
        .session
        .db
        .query_text("SELECT status FROM registration_drafts LIMIT 1;")
        .unwrap();
    assert_ne!(status, "promoted");
}

#[test]
fn redaction_masks_password_connectors_spaced_pan_and_otp() {
    let mut count = 0u32;
    let redacted = redact_sensitive_text(
        "注册 Oracle 密码用hunter2 卡号 4111 1111 1111 1111 验证码 482913",
        &mut count,
    );
    assert!(!redacted.contains("hunter2"), "密码值未脱敏: {redacted}");
    assert!(!redacted.contains("4111"), "卡号未脱敏: {redacted}");
    assert!(!redacted.contains("482913"), "OTP 未脱敏: {redacted}");
    assert!(count >= 3);
}

#[test]
fn ssh_fingerprint_and_container_cross_group_are_detected() {
    let mut h = Harness::new("ssh-container");
    let ssh_attrs = EntityAttributes::SshKey(SshKeyAttributes {
        algorithm: SshAlgorithm::Ed25519,
        public_key: "ssh-ed25519 AAAA".to_string(),
        fingerprint: "SHA256:shared-fingerprint".to_string(),
        private_key_ref: None,
        comment: None,
        created_at: None,
    });
    h.create("SSH A", ssh_attrs.clone(), &["grp_a"], None);
    h.create("SSH B", ssh_attrs, &["grp_b"], None);
    let container_a = EntityAttributes::BrowserContainer(
        crate::core::entities::BrowserContainerAttributes {
            label: "Container".to_string(),
            container_kind: None,
            profile_hint: None,
            fingerprint_hash: Some("shared-container-hash".to_string()),
            group_id: None,
            status: None,
            session_state_ref: None,
            cookie_ttl_summary: None,
            notes: None,
        },
    );
    h.create("Container A", container_a.clone(), &["grp_a"], None);
    h.create("Container B", container_a, &["grp_b"], None);
    let response = run_tool(&mut h, LocalToolKind::Audit, None);
    assert!(response.findings.iter().any(|finding| {
        finding.dimension == "dim_2_implicit_link" && finding.detail.contains("SSH 公钥指纹")
    }));
    assert!(response.findings.iter().any(|finding| {
        finding.dimension == "dim_2_implicit_link" && finding.detail.contains("浏览器容器")
    }));
}

struct MaskingResetGuard;
impl Drop for MaskingResetGuard {
    fn drop(&mut self) {
        let _ = crate::commands_ch02::set_masking_mode_inner(
            crate::commands_ch02::V6MaskingMode::Balanced,
        );
    }
}

#[test]
fn inward_search_command_guides_when_disabled_and_blocks_under_full_masking() {
    let mut h = Harness::new("inward-search-console");
    crate::core::inward_search::global_inward_search_manager().stop();

    let closed_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);

    // 1. 默认关闭态：明确引导前往「外部协议 → 受控联网沙盒」手动开启
    let resp = run_console_command_with_ollama_port(
        &mut h.session,
        &ConsoleRunRequest {
            prompt: "/search cloudflare waf policy".to_string(),
            session_id: None,
            route_mode: None,
            target_platform_name: None,
            target_group_id: None,
            current_slots: None,
        },
        closed_port,
    )
    .unwrap();
    assert_eq!(resp.degrade_tier, ConsoleDegradeTier::HitlGuided);
    assert!(
        resp.summary.contains("外部协议") && resp.summary.contains("受控联网沙盒"),
        "unexpected disabled guidance: {}",
        resp.summary
    );

    // 2. 全防窥遮蔽态：强制阻断并返回 PRIVACY_MASK_BLOCKED
    {
        let _guard = MaskingResetGuard;
        crate::commands_ch02::set_masking_mode_inner(crate::commands_ch02::V6MaskingMode::Full)
            .unwrap();
        let blocked = run_console_command_with_ollama_port(
            &mut h.session,
            &ConsoleRunRequest {
                prompt: "查政策 aws iam best practices".to_string(),
                session_id: None,
                route_mode: None,
                target_platform_name: None,
                target_group_id: None,
                current_slots: None,
            },
            closed_port,
        )
        .unwrap();
        assert_eq!(blocked.degrade_tier, ConsoleDegradeTier::Refused);
        assert!(
            blocked.summary.contains("PRIVACY_MASK_BLOCKED"),
            "expected PRIVACY_MASK_BLOCKED: {}",
            blocked.summary
        );
    }
}

#[test]
fn natural_language_agent_uses_local_ollama_when_online_and_falls_back_when_offline() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    let mut h = Harness::new("nl-ollama-agent");
    // 插入一条活跃邮件验证码以验证 Airlock 零泄露
    let mailbox = h.create("Ops Mail", email_attrs("ops@example.com", None), &[], None);
    let otp_ref = h.seal(SecretKind::Password, "619482");
    let otp_ref_json = serde_json::to_string(&otp_ref).unwrap();
    h.insert_mail_message(
        "msg-otp-1",
        &mailbox.id,
        "Your OTP",
        "no-reply@example.com",
        Some(&otp_ref_json),
    );

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured_chat = Arc::new(Mutex::new(String::new()));
    let captured_clone = Arc::clone(&captured_chat);

    let server = std::thread::spawn(move || {
        // 预期 4 次连接：1) probe /api/tags 2) probe /api/ps 3) discover /api/tags 4) POST /api/chat
        for _ in 0..4 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut req_buf = Vec::new();
            let mut chunk = [0u8; 2048];
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        req_buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let hdr = String::from_utf8_lossy(&req_buf[..pos]);
                            let cl = hdr
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        v.trim().parse::<usize>().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            if req_buf.len() >= pos + 4 + cl {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            let req_str = String::from_utf8_lossy(&req_buf).to_string();
            if req_str.starts_with("GET /api/tags") {
                let body = r#"{"models":[{"name":"qwen2.5:7b"}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            } else if req_str.starts_with("GET /api/ps") {
                let body = r#"{"models":[]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            } else {
                *captured_clone.lock().unwrap() = req_str;
                let body = r#"{"model":"qwen2.5:7b","message":{"role":"assistant","content":"建议先运行 /audit 检查跨组凭据复用。"},"done":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });

    // 1. 模拟 Ollama 在线态：自然语言走本地推理，明文密码与活跃 OTP 均被 Airlock 拦截脱敏
    let online_resp = run_console_command_with_ollama_port(
        &mut h.session,
        &ConsoleRunRequest {
            prompt: "请总结我当前的账号安全策略，附带密码用TopSecret999! 和验证码 619482".to_string(),
            session_id: None,
            route_mode: None,
            target_platform_name: None,
            target_group_id: None,
            current_slots: None,
        },
        port,
    )
    .unwrap();
    let _ = server.join();

    assert_eq!(online_resp.ollama_status, OllamaProbeStatus::Online);
    assert_eq!(online_resp.degrade_tier, ConsoleDegradeTier::LocalRules);
    assert!(online_resp.redacted_count >= 2);
    assert!(
        online_resp.summary.contains("qwen2.5:7b")
            && online_resp.summary.contains("建议先运行 /audit"),
        "unexpected online summary: {}",
        online_resp.summary
    );

    let wire = captured_chat.lock().unwrap();
    assert!(wire.starts_with("POST /api/chat"), "wire={wire}");
    assert!(!wire.contains("TopSecret999!"), "leaked password to ollama!");
    assert!(!wire.contains("619482"), "leaked active mail OTP to ollama!");

    // 2. 模拟 Ollama 离线态：平滑回退至既有确定性模板指引
    let closed_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);
    let offline_resp = run_console_command_with_ollama_port(
        &mut h.session,
        &ConsoleRunRequest {
            prompt: "请总结我当前的账号安全策略".to_string(),
            session_id: None,
            route_mode: None,
            target_platform_name: None,
            target_group_id: None,
            current_slots: None,
        },
        closed_port,
    )
    .unwrap();
    assert_eq!(offline_resp.ollama_status, OllamaProbeStatus::Offline);
    assert_eq!(
        offline_resp.degrade_tier,
        ConsoleDegradeTier::TemplateFallback
    );
}

#[test]
fn console_routes_via_default_ai_provider_and_persists_sanitized_session_and_trace() {
    use crate::core::storage::sqlcipher::repo::ai_provider as repo_ai;
    use crate::ipc::{AiProviderProtocol, AiProviderSyncScope, AiProxyMode, UpsertAiProviderRequest};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    let mut h = Harness::new("ai_provider_route");
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let provider_port = listener.local_addr().unwrap().port();
    let captured_req = Arc::new(Mutex::new(String::new()));
    let captured_clone = Arc::clone(&captured_req);

    let server = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut req_buf = Vec::new();
            let mut chunk = [0u8; 2048];
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        req_buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let hdr = String::from_utf8_lossy(&req_buf[..pos]);
                            let cl = hdr
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        v.trim().parse::<usize>().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            if req_buf.len() >= pos + 4 + cl {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            *captured_clone.lock().unwrap() = String::from_utf8_lossy(&req_buf).to_string();
            let body = r#"{"model":"qwen2.5:14b","message":{"role":"assistant","content":"已按默认 Provider 完成脱敏巡检建议。"},"prompt_eval_count":42,"eval_count":18,"done":true}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });

    let now = now_millis();
    let provider = repo_ai::upsert_ai_provider(
        &h.session.db,
        &UpsertAiProviderRequest {
            id: None,
            name: "Local Qwen 14B".to_string(),
            protocol: AiProviderProtocol::OllamaNative,
            base_url: format!("http://127.0.0.1:{provider_port}"),
            model_id: "qwen2.5:14b".to_string(),
            fast_model_id: None,
            credential_entity_id: None,
            proxy_mode: AiProxyMode::Direct,
            proxy_url: None,
            timeout_ms: Some(5000),
            max_tokens: Some(512),
            daily_token_limit: Some(10_000),
            is_default: true,
            enabled: true,
            sync_scope: AiProviderSyncScope::LocalOnly,
        },
        now,
    )
    .unwrap();

    // 传入已关闭的回环端口作为默认 ollama_port，证明命令走的是默认 ai_providers 记录
    let closed = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let closed_port = closed.local_addr().unwrap().port();
    drop(closed);

    let resp = run_console_command_with_ollama_port(
        &mut h.session,
        &ConsoleRunRequest {
            prompt: "请总结我当前的账号安全态势，附带测试 key sk-live-secret-998877665544332211"
                .to_string(),
            session_id: None,
            route_mode: None,
            target_platform_name: None,
            target_group_id: None,
            current_slots: None,
        },
        closed_port,
    )
    .unwrap();
    let _ = server.join();

    assert_eq!(resp.degrade_tier, ConsoleDegradeTier::LocalRules);
    assert!(resp.summary.contains("Local Qwen 14B"));
    assert!(resp.summary.contains("qwen2.5:14b"));
    assert!(resp.summary.contains("已按默认 Provider 完成脱敏巡检建议"));
    assert!(resp.redacted_count >= 1);

    let wire = captured_req.lock().unwrap();
    assert!(!wire.contains("sk-live-secret-998877665544332211"));

    let sessions = repo_ai::list_ai_sessions(&h.session.db, 10).unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].message_count, 2);

    let traces = repo_ai::list_ai_traces(&h.session.db, Some(&provider.id), 10).unwrap();
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].outcome, "ok");
    assert_eq!(traces[0].total_tokens, 60);

    // 验证超出每日 Token 软上限时直接返回 Refused + AI_DAILY_TOKEN_LIMIT_EXCEEDED
    let _ = repo_ai::upsert_ai_provider(
        &h.session.db,
        &UpsertAiProviderRequest {
            id: Some(provider.id.clone()),
            name: "Local Qwen 14B".to_string(),
            protocol: AiProviderProtocol::OllamaNative,
            base_url: format!("http://127.0.0.1:{provider_port}"),
            model_id: "qwen2.5:14b".to_string(),
            fast_model_id: None,
            credential_entity_id: None,
            proxy_mode: AiProxyMode::Direct,
            proxy_url: None,
            timeout_ms: Some(5000),
            max_tokens: Some(512),
            daily_token_limit: Some(50),
            is_default: true,
            enabled: true,
            sync_scope: AiProviderSyncScope::LocalOnly,
        },
        now + 10,
    )
    .unwrap();
    let blocked = run_console_command_with_ollama_port(
        &mut h.session,
        &ConsoleRunRequest {
            prompt: "再次总结安全态势".to_string(),
            session_id: None,
            route_mode: None,
            target_platform_name: None,
            target_group_id: None,
            current_slots: None,
        },
        closed_port,
    )
    .unwrap();
    assert_eq!(blocked.degrade_tier, ConsoleDegradeTier::Refused);
    assert!(blocked.summary.contains("AI_DAILY_TOKEN_LIMIT_EXCEEDED"));
}

#[test]
fn console_orthogonal_slash_commands_reuse_asset_tools_executor() {
    let mut h = Harness::new("ortho_slash");
    let closed_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);

    let run = |session: &mut VaultSession, prompt: &str| {
        run_console_command_with_ollama_port(
            session,
            &ConsoleRunRequest {
                prompt: prompt.to_string(),
                session_id: None,
                route_mode: None,
                target_platform_name: None,
                target_group_id: None,
                current_slots: None,
            },
            closed_port,
        )
        .unwrap()
    };

    // 1. /audit 复用正交 vault.query(audit)
    let audit = run(&mut h.session, "/audit");
    assert_eq!(audit.degrade_tier, ConsoleDegradeTier::LocalRules);
    assert!(audit
        .trace_steps
        .iter()
        .any(|s| s.contains("vault.query(audit)")));

    // 2. /billing
    let billing = run(&mut h.session, "/billing");
    assert_eq!(billing.degrade_tier, ConsoleDegradeTier::LocalRules);
    assert!(billing.summary.contains("订阅与账单汇总"));

    // 3. /scan --text ... 不回吐明文
    let secret = "sk-proj-TestSlashCommandSecret1234567890";
    let scan = run(
        &mut h.session,
        &format!("/scan --text OPENAI_API_KEY={secret}"),
    );
    assert_eq!(scan.degrade_tier, ConsoleDegradeTier::LocalRules);
    assert!(scan.summary.contains("Airlock 文本解析完成"));
    assert!(!scan.summary.contains(secret));

    // 4. /compile python
    let compile = run(&mut h.session, "/compile python");
    assert_eq!(compile.degrade_tier, ConsoleDegradeTier::LocalRules);
    assert!(compile.summary.contains("python 零明文接入代码片段"));

    // 5. /probe ai（无默认 Provider 时平滑返回明确提示）
    let probe = run(&mut h.session, "/probe ai");
    assert_eq!(probe.degrade_tier, ConsoleDegradeTier::LocalRules);
    assert!(probe.summary.contains("vault.probe"));

    // 6. /policy <platform> 与 /policy list（复用 policy_engine）
    let pol_list = run(&mut h.session, "/policy");
    assert_eq!(pol_list.degrade_tier, ConsoleDegradeTier::LocalRules);
    assert!(pol_list.summary.contains("平台政策库就绪"));

    let pol_openai = run(&mut h.session, "/policy openai");
    assert_eq!(pol_openai.degrade_tier, ConsoleDegradeTier::LocalRules);
    assert!(pol_openai.summary.contains("OpenAI"));
    assert!(pol_openai.summary.contains("90天"));
}

// ---------------------------------------------------------------------------
// WO-AG-01 P0-4 · 控制台本地零出境路由（route_mode=local）红队护栏
// ---------------------------------------------------------------------------

fn wo_ag_01_upsert_provider(
    db: &SqlCipherDb,
    name: &str,
    protocol: crate::ipc::AiProviderProtocol,
    base_url: &str,
    model_id: &str,
    credential_entity_id: Option<&str>,
    now: i64,
) -> crate::ipc::AiProviderDto {
    use crate::ipc::{AiProviderSyncScope, AiProxyMode, UpsertAiProviderRequest};
    repo::ai_provider::upsert_ai_provider(
        db,
        &UpsertAiProviderRequest {
            id: None,
            name: name.to_string(),
            protocol,
            base_url: base_url.to_string(),
            model_id: model_id.to_string(),
            fast_model_id: None,
            credential_entity_id: credential_entity_id.map(ToString::to_string),
            proxy_mode: AiProxyMode::Direct,
            proxy_url: None,
            timeout_ms: Some(3000),
            max_tokens: Some(256),
            daily_token_limit: Some(10_000),
            is_default: true,
            enabled: true,
            sync_scope: AiProviderSyncScope::LocalOnly,
        },
        now,
    )
    .unwrap()
}

fn wo_ag_01_closed_loopback_port() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

fn wo_ag_01_console_req(prompt: &str, route_mode: Option<&str>) -> ConsoleRunRequest {
    ConsoleRunRequest {
        prompt: prompt.to_string(),
        session_id: None,
        route_mode: route_mode.map(ToString::to_string),
        target_platform_name: None,
        target_group_id: None,
        current_slots: None,
    }
}

fn wo_ag_01_ai_row_counts(db: &SqlCipherDb) -> (i64, i64, i64) {
    let conn = db.conn();
    let count = |table: &str| -> i64 {
        conn.query_row(&format!("SELECT COUNT(*) FROM {table};"), [], |row| {
            row.get(0)
        })
        .unwrap()
    };
    (
        count("ai_sessions"),
        count("ai_messages"),
        count("ai_traces"),
    )
}

#[test]
fn wo_ag_01_p0_4_local_route_mode_hard_blocks_cloud_provider_zero_egress() {
    use crate::ipc::AiProviderProtocol;

    let mut h = Harness::new("wo-ag-01-local-block-cloud");
    // 绑定真实金库凭据实体：若未被本地零出境硬阻断，非本地模式确实可以完成阶段 1 预备（Provider 计划）。
    let cred_ref = h.seal(SecretKind::ApiKey, "sk-cloud-l2-secret-1234567890");
    let cred = h.create(
        "Cloud L2 Cred",
        platform_attrs("Cloud L2 BYOK", Some(cred_ref), None),
        &[],
        None,
    );
    let cloud = wo_ag_01_upsert_provider(
        &h.session.db,
        "Cloud L2 BYOK",
        AiProviderProtocol::OpenaiCompat,
        "https://api.example.invalid/v1",
        "gpt-cloud-x",
        Some(&cred.id),
        now_millis() + 10,
    );
    let closed_port = wo_ag_01_closed_loopback_port();
    let base_req = wo_ag_01_console_req("请总结我当前的账号安全策略", Some("local"));

    // 阶段 1 必须在预备云 Provider 之前硬阻断：产物只能是确定性 Ready，绝不产出 Provider 执行计划。
    let plan = prepare_console_turn(&mut h.session, &base_req, closed_port, ollama::probe_ollama_port(closed_port)).unwrap();
    let response = match plan {
        ConsoleTurnPlan::Ready(response) => response,
        _ => panic!("local 零出境模式绝不能为云 L2 Provider 产出可执行计划"),
    };
    let expected_note = "00 ROUTE local_zero_egress=1 blocked_cloud_provider=Cloud L2 BYOK";
    assert_eq!(
        response.trace_steps.first().map(String::as_str),
        Some(expected_note)
    );
    assert_eq!(response.degrade_tier, ConsoleDegradeTier::TemplateFallback);
    assert_eq!(response.ollama_status, OllamaProbeStatus::Offline);
    assert!(!response
        .trace_steps
        .iter()
        .any(|s| s.contains("01 PROVIDER") || s.contains("03 INFER")));
    assert!(response.airgap_payload_preview.contains("local_rules"));
    // 零写入：阶段 1 被阻断时不得创建 ai_sessions / ai_messages / ai_traces 行。
    assert_eq!(wo_ag_01_ai_row_counts(&h.session.db), (0, 0, 0));

    // 同义本地模式取值全部生效。
    for alias in [
        "local_only",
        " local-only ",
        "zero_outbound",
        "offline",
        "local_rules",
    ] {
        let req = wo_ag_01_console_req("请总结我当前的账号安全策略", Some(alias));
        let plan = prepare_console_turn(&mut h.session, &req, closed_port, ollama::probe_ollama_port(closed_port)).unwrap();
        match plan {
            ConsoleTurnPlan::Ready(resp) => assert!(
                resp.trace_steps
                    .iter()
                    .any(|s| s.contains("local_zero_egress=1 blocked_cloud_provider=Cloud L2 BYOK")),
                "alias={alias} trace={:?}",
                resp.trace_steps
            ),
            _ => panic!("alias={alias} 必须阻断云 Provider"),
        }
    }
    assert_eq!(wo_ag_01_ai_row_counts(&h.session.db), (0, 0, 0));

    // 正对照：非本地模式（None / "cloud"）保持原路由；阶段 1 正常预备 Provider，route_note 为空。
    for mode in [None, Some("cloud")] {
        let req = wo_ag_01_console_req("请总结我当前的账号安全策略", mode);
        match prepare_console_turn(&mut h.session, &req, closed_port, ollama::probe_ollama_port(closed_port)).unwrap() {
            ConsoleTurnPlan::Provider {
                prepared, route_note, ..
            } => {
                assert!(route_note.is_none());
                assert_eq!(prepared.provider.id, cloud.id);
            }
            ConsoleTurnPlan::Ready(resp)
                if resp
                    .trace_steps
                    .iter()
                    .any(|s| s.contains("GUARD blocked=PRIVACY_MASK_BLOCKED")) =>
            {
                // 并行测试若切至极严遮蔽态，L2 被既有全防窥门禁拒绝：仍证明未走本地阻断分支。
                assert!(!resp
                    .trace_steps
                    .iter()
                    .any(|s| s.contains("local_zero_egress")));
            }
            _ => panic!("非本地模式云 Provider 应进入既有 Provider 预备路径 / 全防窥 Refused"),
        }
    }
}

#[test]
fn wo_ag_01_p0_4_local_route_mode_allows_l1_loopback_provider_with_route_trace() {
    use crate::ipc::AiProviderProtocol;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    let mut h = Harness::new("wo-ag-01-local-l1-provider");
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let provider_port = listener.local_addr().unwrap().port();
    let captured = Arc::new(Mutex::new(String::new()));
    let captured_clone = Arc::clone(&captured);
    let server = std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
        let mut req_buf = Vec::new();
        let mut chunk = [0u8; 2048];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    req_buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdr = String::from_utf8_lossy(&req_buf[..pos]).to_string();
                        let cl = hdr
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    v.trim().parse::<usize>().ok()
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(0);
                        if req_buf.len() >= pos + 4 + cl {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        *captured_clone.lock().unwrap() = String::from_utf8_lossy(&req_buf).to_string();
        let body = r#"{"model":"qwen2.5:14b","message":{"role":"assistant","content":"本地回环 Provider 已完成脱敏巡检建议。"},"prompt_eval_count":12,"eval_count":8,"done":true}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.shutdown(std::net::Shutdown::Write);
    });

    let provider = wo_ag_01_upsert_provider(
        &h.session.db,
        "Local Qwen 14B",
        AiProviderProtocol::OllamaNative,
        &format!("http://127.0.0.1:{provider_port}"),
        "qwen2.5:14b",
        None,
        now_millis() + 10,
    );
    let closed_port = wo_ag_01_closed_loopback_port();
    let req = wo_ag_01_console_req(
        "请总结我当前的账号安全态势，附带测试 key sk-live-secret-998877665544332211",
        Some("local"),
    );
    let resp = run_console_command_with_ollama_port(&mut h.session, &req, closed_port).unwrap();
    let _ = server.join();

    assert_eq!(resp.degrade_tier, ConsoleDegradeTier::LocalRules);
    assert_eq!(resp.ollama_status, OllamaProbeStatus::Offline);
    assert_eq!(
        resp.trace_steps.first().map(String::as_str),
        Some("00 ROUTE local_zero_egress=1 allowed_local_provider=Local Qwen 14B tier=L1_LOOPBACK")
    );
    assert!(resp.trace_steps.iter().any(|s| s
        == "01 PROVIDER name=Local Qwen 14B protocol=ollama_native tier=L1_LOOPBACK"));
    assert!(resp
        .trace_steps
        .iter()
        .any(|s| s.starts_with("03 INFER model=qwen2.5:14b ")));
    assert!(resp
        .summary
        .contains("[Local Qwen 14B · qwen2.5:14b · Airlock 脱敏"));
    assert!(resp.summary.contains("本地回环 Provider 已完成脱敏巡检建议。"));
    assert!(resp.redacted_count >= 1);

    let wire = captured.lock().unwrap();
    assert!(wire.starts_with("POST /api/chat"), "wire={wire}");
    assert!(!wire.contains("sk-live-secret-998877665544332211"));

    let sessions = repo::ai_provider::list_ai_sessions(&h.session.db, 10).unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].message_count, 2);
    let traces =
        repo::ai_provider::list_ai_traces(&h.session.db, Some(&provider.id), 10).unwrap();
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].outcome, "ok");
    assert_eq!(traces[0].route_tier, "L1_LOOPBACK");
    assert_eq!(
        traces[0].session_id.as_deref(),
        Some(sessions[0].id.as_str()),
        "阶段 3 回填的 ai_sessions id 必须关联到 Trace"
    );
}

#[test]
fn wo_ag_01_p0_4_local_route_mode_blocks_cloud_then_uses_loopback_ollama() {
    use crate::ipc::AiProviderProtocol;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    let mut h = Harness::new("wo-ag-01-local-fallback-ollama");
    let cred_ref = h.seal(SecretKind::ApiKey, "sk-cloud-l2-secret-1234567890");
    let cred = h.create(
        "Cloud L2 Cred",
        platform_attrs("Cloud L2 BYOK", Some(cred_ref), None),
        &[],
        None,
    );
    let cloud = wo_ag_01_upsert_provider(
        &h.session.db,
        "Cloud L2 BYOK",
        AiProviderProtocol::OpenaiCompat,
        "https://api.example.invalid/v1",
        "gpt-cloud-x",
        Some(&cred.id),
        now_millis() + 10,
    );

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured_chat = Arc::new(Mutex::new(String::new()));
    let captured_clone = Arc::clone(&captured_chat);
    let server = std::thread::spawn(move || {
        // 预期 4 次连接：1) probe /api/tags 2) probe /api/ps 3) discover /api/tags 4) POST /api/chat
        for _ in 0..4 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut req_buf = Vec::new();
            let mut chunk = [0u8; 2048];
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        req_buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let hdr = String::from_utf8_lossy(&req_buf[..pos]).to_string();
                            let cl = hdr
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        v.trim().parse::<usize>().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            if req_buf.len() >= pos + 4 + cl {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            let req_str = String::from_utf8_lossy(&req_buf).to_string();
            let body = if req_str.starts_with("GET /api/tags") {
                r#"{"models":[{"name":"qwen2.5:7b"}]}"#.to_string()
            } else if req_str.starts_with("GET /api/ps") {
                r#"{"models":[]}"#.to_string()
            } else {
                *captured_clone.lock().unwrap() = req_str;
                r#"{"model":"qwen2.5:7b","message":{"role":"assistant","content":"建议先运行 /audit 检查跨组凭据复用。"},"done":true}"#.to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });

    let req = wo_ag_01_console_req("请总结我当前的账号安全策略", Some("local"));
    let resp = run_console_command_with_ollama_port(&mut h.session, &req, port).unwrap();
    let _ = server.join();

    assert_eq!(resp.degrade_tier, ConsoleDegradeTier::LocalRules);
    assert_eq!(resp.ollama_status, OllamaProbeStatus::Online);
    assert_eq!(
        resp.trace_steps.first().map(String::as_str),
        Some("00 ROUTE local_zero_egress=1 blocked_cloud_provider=Cloud L2 BYOK")
    );
    assert!(resp
        .trace_steps
        .iter()
        .any(|s| s.starts_with("03 OLLAMA model=qwen2.5:7b ")));
    assert!(resp
        .summary
        .starts_with("[本地模型 qwen2.5:7b · Airlock 脱敏"));
    assert!(resp.summary.contains("建议先运行 /audit"));
    assert!(captured_chat
        .lock()
        .unwrap()
        .starts_with("POST /api/chat"));

    // 云 Provider 零触达：无其 Trace / 会话；仅本机 Ollama 会话（provider_id=None）落库。
    let sessions = repo::ai_provider::list_ai_sessions(&h.session.db, 10).unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].provider_id, None);
    assert_eq!(sessions[0].message_count, 2);
    assert!(repo::ai_provider::list_ai_traces(&h.session.db, Some(&cloud.id), 10)
        .unwrap()
        .is_empty());
    let traces = repo::ai_provider::list_ai_traces(&h.session.db, None, 10).unwrap();
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].protocol, "ollama_native");
    assert_eq!(traces[0].outcome, "ok");
}

#[test]
fn safe_vault_context_is_anonymous_subgraph_and_never_leaks_group_or_display_name() {
    let mut h = Harness::new("ag02-safe-context");
    let unique_group_id = "grp_ag02_redteam_unique";
    let unique_group_name = "GROUP-ULTRA-SECRET-NAME-8842";
    let unique_display = "DISPLAY-ULTRA-PRIVATE-9931";
    h.conn()
        .execute(
            "INSERT INTO groups (id, name, cross_group_isolation, sort_order, created_at, updated_at) \
             VALUES (?1, ?2, 0, 0, ?3, ?3);",
            params![unique_group_id, unique_group_name, now_millis()],
        )
        .unwrap();
    let entity = h.create(unique_display, identity_attrs(), &[unique_group_id], None);

    let hit = build_safe_vault_context_summary(&h.session, unique_display);
    assert!(hit.starts_with("[SAFE_VAULT_SUBGRAPH]"));
    assert!(hit.contains("root_source=fts"), "FTS hit expected: {hit}");
    assert!(hit.contains("E1(type=identity,status=normal,hop=0,degree=0)"), "{hit}");
    assert!(hit.contains("entities_total=1"));
    assert!(hit.contains("groups_total=1"));
    assert!(!hit.contains(unique_group_name), "real group name leaked: {hit}");
    assert!(!hit.contains(unique_group_id), "real group id leaked: {hit}");
    assert!(!hit.contains(unique_display), "real display_name leaked: {hit}");
    assert!(!hit.contains(&entity.id), "real entity id leaked: {hit}");
    assert!(!hit.contains("display_name"));
    assert!(!hit.contains("attributes"));

    let fallback = build_safe_vault_context_summary(&h.session, "zzzz-no-match-qqqq");
    assert!(fallback.contains("root_source=recent"), "{fallback}");
    assert!(!fallback.contains(unique_group_name));
    assert!(!fallback.contains(unique_display));
    assert!(!fallback.contains(&entity.id));
}
