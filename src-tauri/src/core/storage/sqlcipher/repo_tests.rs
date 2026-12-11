//! P1A 核心存储回归测试：7 表 CRUD、冷块、高敏历史、回收站、随卡账单 SSOT、
//! 不可变注册地址快照、usage kind、总览/邮箱聚合与图谱邻接查询。

use std::path::PathBuf;

use crate::core::entities::{
    AddressAttributes, AssetType, BrowserContainerAttributes, CardAttributes, CardBrand,
    ChangeSource, Checklist, CloudAccountAttributes, ContainerKind, ContainerStatus,
    CookieTtlSummary as EntityCookieTtlSummary, DraftField, DraftStatus, EdgeRelation,
    EmailAttributes, EntityAttributes, FormMode, IpSnapshot, IpSource, NetworkType,
    PlatformAccountAttributes, PlatformAccountStatus, RiskStatus, SecretKind, SecretRef,
    ServerEntry, ServiceType, ShredReceiptStatus, SourceTag, SshAlgorithm, SshKeyAttributes,
    TempAsset, UsageAction, UsageContext, UsageKind,
};
use crate::core::storage::cold::ColdStore;
use crate::core::storage::sqlcipher::{SqlCipherDb, repo};
use crate::ipc::{
    AppealLogQuery, CommitRegistrationRequest, DeleteEntityRequest, EdgeQuery, EntityQuery,
    FieldHistoryQuery, IpSnapshotQuery, MailMessageQuery, PageRequest, RecordUsageEventRequest,
    RegistrationDraftQuery, RestoreEntityRequest, RevealSecretRequest, SaveRegistrationDraftRequest,
    SealSecretRequest, UpsertEdgeRequest, UpsertEntityRequest, UpsertGroupRequest, UsageEventQuery,
};

struct Harness {
    dir: PathBuf,
    db: SqlCipherDb,
    cold: ColdStore,
}

impl Harness {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-repo-{tag}-{}-{}",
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
        Self { dir, db, cold }
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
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

fn email_attrs(address: &str) -> EntityAttributes {
    EntityAttributes::Email(EmailAttributes {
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
    })
}

fn platform_attrs(name: &str) -> PlatformAccountAttributes {
    PlatformAccountAttributes {
        platform_name: name.to_string(),
        service_type: ServiceType::SocialCustom,
        login_url: None,
        login_method: None,
        primary_email_id: None,
        handle: None,
        password_ref: None,
        password_hint: None,
        totp_secret_ref: None,
        backup_codes_ref: None,
        security_questions: Vec::new(),
        registration_identity_id: None,
        registration_address_snapshot: None,
        registration_postal_code: None,
        registration_ip_snapshot_id: None,
        registered_at: None,
        container_id: None,
        status: Some(PlatformAccountStatus::Active),
        subscription: None,
        session_state_ref: None,
        cookie_ttl_summary: None,
        notes: None,
    }
}

fn ssh_attrs(fingerprint: &str) -> EntityAttributes {
    EntityAttributes::SshKey(SshKeyAttributes {
        algorithm: SshAlgorithm::Ed25519,
        public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest".to_string(),
        fingerprint: fingerprint.to_string(),
        private_key_ref: None,
        comment: None,
        created_at: None,
    })
}

fn cloud_attrs(ssh_key_id: &str) -> EntityAttributes {
    EntityAttributes::CloudAccount(CloudAccountAttributes {
        console_url: "https://console.example.com".to_string(),
        account_id: None,
        tenancy_id: None,
        root_credential_ref: None,
        iam_credential_refs: Vec::new(),
        mfa_recovery_refs: Vec::new(),
        api_export_format: None,
        api_export_ref: None,
        servers: vec![ServerEntry {
            host: "203.0.113.10".to_string(),
            ssh_user: "root".to_string(),
            port: Some(22),
            os: None,
            region_code: None,
            ssh_key_id: Some(ssh_key_id.to_string()),
        }],
        notes: None,
    })
}

fn browser_attrs(
    label: &str,
    cookie_ttl_summary: Option<EntityCookieTtlSummary>,
) -> EntityAttributes {
    EntityAttributes::BrowserContainer(BrowserContainerAttributes {
        label: label.to_string(),
        container_kind: Some(ContainerKind::ChromeProfile),
        profile_hint: None,
        fingerprint_hash: None,
        group_id: None,
        status: Some(ContainerStatus::Active),
        session_state_ref: None,
        cookie_ttl_summary,
        notes: None,
    })
}

fn create_entity(
    h: &Harness,
    name: &str,
    attributes: EntityAttributes,
    group_ids: Vec<String>,
) -> crate::core::entities::Entity {
    repo::upsert_entity(
        &h.db,
        &h.cold,
        &UpsertEntityRequest {
            id: None,
            display_name: name.to_string(),
            region_code: Some("US-CA".to_string()),
            group_ids,
            status: None,
            tags: vec!["test".to_string()],
            attributes,
            change_source: None,
            note: None,
        },
    )
    .unwrap()
}

fn create_card(h: &Harness, name: &str, address_id: &str) -> crate::core::entities::Entity {
    create_entity(
        h,
        name,
        EntityAttributes::Card(CardAttributes {
            label: Some(name.to_string()),
            holder_identity_id: None,
            brand: CardBrand::Visa,
            last4: "4242".to_string(),
            pan_ref: None,
            expiry_month: Some(12),
            expiry_year: Some(2030),
            cvv_ref: None,
            billing_address_id: address_id.to_string(),
            bin_country: None,
            currency: Some("USD".to_string()),
            status: None,
            notes: None,
        }),
        Vec::new(),
    )
}

fn draft_request(
    platform: &str,
    checklist: Checklist,
    fields: Vec<DraftField>,
    temp_assets: Vec<TempAsset>,
) -> SaveRegistrationDraftRequest {
    SaveRegistrationDraftRequest {
        id: None,
        title: format!("Register {platform}"),
        target_platform_name: platform.to_string(),
        platform_entity_id: None,
        status: Some(DraftStatus::Ready),
        checklist,
        form_mode: FormMode::Full,
        fields,
        password_policy: None,
        temp_assets,
        receipt: None,
        risk_tier: None,
    }
}

fn password_field(reference: SecretRef) -> DraftField {
    DraftField {
        key: "password".to_string(),
        value_masked: Some("••••••".to_string()),
        value_ref: Some(reference),
        source: SourceTag::Manual,
        locked: None,
    }
}

#[test]
fn seven_truth_tables_crud_and_filters_roundtrip() {
    let h = Harness::new("crud");
    let group = repo::upsert_group(
        &h.db,
        &UpsertGroupRequest {
            id: None,
            name: "Isolated".to_string(),
            cross_group_isolation: true,
            sort_order: Some(3),
        },
    )
    .unwrap();
    let email = create_entity(
        &h,
        "mailbox@example.com",
        email_attrs("mailbox@example.com"),
        vec![group.id.clone()],
    );
    let platform = create_entity(
        &h,
        "Demo Platform",
        EntityAttributes::PlatformAccount(platform_attrs("Demo Platform")),
        Vec::new(),
    );
    let edge = repo::upsert_edge(
        &h.db,
        &UpsertEdgeRequest {
            id: None,
            from_entity_id: platform.id.clone(),
            to_entity_id: email.id.clone(),
            relation: EdgeRelation::RegisteredWith,
            group_id: Some(group.id.clone()),
            metadata: None,
        },
    )
    .unwrap();

    let received = now();
    h.db.conn()
        .execute(
            "INSERT INTO mail_messages (id, mailbox_entity_id, remote_uid, subject, received_at, \
             event_class, link_status, is_read, created_at) VALUES ('mail_1', ?1, 'uid-1', 'Verify', ?2, \
             'verification_code', 'pending', 0, ?2);",
            rusqlite::params![email.id, received],
        )
        .unwrap();
    h.db.conn()
        .execute(
            "INSERT INTO ip_snapshots (id, exact_ip, cidr, network_type, risk_score, country_code, \
             captured_at, source, bound_platform_ids_json, created_at) \
             VALUES ('ip_1', '198.51.100.7', '198.51.100.0/24', 'residential_isp', 12, 'US', ?1, \
             'registration', ?2, ?1);",
            rusqlite::params![received, format!("[\"{}\"]", platform.id)],
        )
        .unwrap();
    h.db.conn()
        .execute(
            "INSERT INTO appeal_logs (id, log_type, status, opened_at, created_at) \
             VALUES ('appeal_1', 'local_audit', 'open', ?1, ?1);",
            rusqlite::params![received],
        )
        .unwrap();

    let usage = repo::record_usage_event(
        &h.db,
        &RecordUsageEventRequest {
            action: None,
            kind: Some(UsageKind::OtpCopy),
            target_entity_id: email.id.clone(),
            target_field: Some("verification_code_ref".to_string()),
            platform_id: Some(platform.id.clone()),
            group_id: Some(group.id.clone()),
            context: UsageContext::MailHub,
            occurred_at: Some(received),
            session_id: Some("sess-1".to_string()),
            detail: Some("otp copied".to_string()),
        },
    )
    .unwrap();
    assert_eq!(usage.action, UsageAction::PrivateCopy);
    assert_eq!(usage.kind, UsageKind::OtpCopy);

    let draft = repo::save_registration_draft(
        &h.db,
        &h.cold,
        &SaveRegistrationDraftRequest {
            id: None,
            title: "Demo registration".to_string(),
            target_platform_name: "Demo Platform".to_string(),
            platform_entity_id: Some(platform.id.clone()),
            status: Some(DraftStatus::Ready),
            checklist: Checklist::empty(),
            form_mode: FormMode::Basic,
            fields: Vec::new(),
            password_policy: None,
            temp_assets: Vec::new(),
            receipt: None,
            risk_tier: None,
        },
    )
    .unwrap();
    assert_eq!(draft.status, DraftStatus::Ready);

    let entities = repo::list_entities(
        &h.db,
        &EntityQuery {
            entity_type: None,
            group_id: Some(group.id.clone()),
            region_code: None,
            status: None,
            text: None,
            include_archived: None,
            only_archived: None,
            page: PageRequest::default(),
        },
    )
    .unwrap();
    assert_eq!(entities.total, 1);
    assert_eq!(entities.items[0].id, email.id);
    assert_eq!(entities.items[0].group_ids, vec![group.id.clone()]);

    let detail = repo::get_entity(&h.db, &platform.id).unwrap();
    assert_eq!(detail.edges.len(), 1);
    assert_eq!(detail.entity.id, platform.id);

    let mail = repo::list_mail_messages(
        &h.db,
        &MailMessageQuery {
            mailbox_entity_id: Some(email.id.clone()),
            link_status: None,
            event_class: None,
            page: PageRequest::default(),
        },
    )
    .unwrap();
    assert_eq!(mail.total, 1);
    assert_eq!(mail.items[0].subject, "Verify");

    let ips = repo::list_ip_snapshots(
        &h.db,
        &IpSnapshotQuery {
            platform_entity_id: Some(platform.id.clone()),
            cidr: Some("198.51.100.0/24".to_string()),
            page: PageRequest::default(),
        },
    )
    .unwrap();
    assert_eq!(ips.total, 1);

    let history = repo::list_field_history(
        &h.db,
        &FieldHistoryQuery {
            entity_id: Some(email.id.clone()),
            field_path: Some("display_name".to_string()),
            page: PageRequest::default(),
        },
    )
    .unwrap();
    assert_eq!(history.total, 0, "新建实体不应产生字段历史");

    let appeals = repo::list_appeal_logs(
        &h.db,
        &AppealLogQuery {
            platform_entity_id: None,
            status: None,
            log_type: None,
            page: PageRequest::default(),
        },
    )
    .unwrap();
    assert_eq!(appeals.total, 1);

    let drafts = repo::list_registration_drafts(
        &h.db,
        &RegistrationDraftQuery {
            status: Some(DraftStatus::Ready),
            page: PageRequest::default(),
        },
    )
    .unwrap();
    assert_eq!(drafts.total, 1);
    assert_eq!(repo::get_registration_draft(&h.db, &draft.id).unwrap().id, draft.id);

    let usage_page = repo::list_usage_events(
        &h.db,
        &UsageEventQuery {
            target_entity_id: Some(email.id.clone()),
            action: None,
            kind: Some(UsageKind::OtpCopy),
            context: Some(UsageContext::MailHub),
            from: Some(received - 1),
            to: Some(received + 1),
            page: PageRequest::default(),
        },
    )
    .unwrap();
    assert_eq!(usage_page.total, 1);
    assert_eq!(usage_page.items[0].id, usage.id);

    let groups = repo::list_groups(&h.db).unwrap();
    assert_eq!(groups.len(), 1);
    assert!(groups[0].cross_group_isolation);
    assert_eq!(edge.from_entity_id, platform.id);
}

#[test]
fn seal_and_reveal_secret_roundtrip_and_empty_rejection() {
    let h = Harness::new("cold");
    let plaintext = "S3cr3t-P@ssw0rd-锚点";
    let sealed = repo::seal_secret(
        &h.cold,
        &SealSecretRequest {
            kind: SecretKind::Password,
            plaintext: plaintext.to_string(),
            hint: Some("work".to_string()),
        },
    )
    .unwrap();
    assert_eq!(sealed.kind, SecretKind::Password);
    assert_eq!(sealed.hint.as_deref(), Some("work"));
    assert_eq!(sealed.cold_blob_id.len(), 64);

    let revealed = repo::reveal_secret(
        &h.db,
        &h.cold,
        &RevealSecretRequest {
            cold_blob_id: sealed.cold_blob_id.clone(),
            target_entity_id: None,
            target_field: None,
        },
    )
    .unwrap();
    assert_eq!(revealed.plaintext, plaintext);

    let empty = repo::seal_secret(
        &h.cold,
        &SealSecretRequest {
            kind: SecretKind::ApiKey,
            plaintext: "   ".to_string(),
            hint: None,
        },
    )
    .unwrap_err();
    assert!(matches!(empty, repo::RepoError::InvalidArgument(_)));

    let missing = repo::reveal_secret(
        &h.db,
        &h.cold,
        &RevealSecretRequest {
            cold_blob_id: "a".repeat(64),
            target_entity_id: None,
            target_field: None,
        },
    )
    .unwrap_err();
    assert!(matches!(missing, repo::RepoError::NotFound(_)));
}

#[test]
fn sensitive_field_history_never_stores_plaintext() {
    let h = Harness::new("history");
    let first = repo::seal_secret(
        &h.cold,
        &SealSecretRequest {
            kind: SecretKind::Password,
            plaintext: "first-plaintext".to_string(),
            hint: Some("v1".to_string()),
        },
    )
    .unwrap();
    let second = repo::seal_secret(
        &h.cold,
        &SealSecretRequest {
            kind: SecretKind::Password,
            plaintext: "second-plaintext".to_string(),
            hint: Some("v2".to_string()),
        },
    )
    .unwrap();

    let mut attrs = platform_attrs("Secret Platform");
    attrs.password_ref = Some(crate::core::entities::SecretRef {
        kind: SecretKind::Password,
        cold_blob_id: first.cold_blob_id.clone(),
        hint: Some("v1".to_string()),
    });
    let entity = create_entity(
        &h,
        "Secret Platform",
        EntityAttributes::PlatformAccount(attrs.clone()),
        Vec::new(),
    );
    attrs.password_ref = Some(crate::core::entities::SecretRef {
        kind: SecretKind::Password,
        cold_blob_id: second.cold_blob_id.clone(),
        hint: Some("v2".to_string()),
    });
    repo::upsert_entity(
        &h.db,
        &h.cold,
        &UpsertEntityRequest {
            id: Some(entity.id.clone()),
            display_name: "Secret Platform".to_string(),
            region_code: Some("US-CA".to_string()),
            group_ids: Vec::new(),
            status: None,
            tags: vec!["test".to_string()],
            attributes: EntityAttributes::PlatformAccount(attrs),
            change_source: None,
            note: Some("rotate password".to_string()),
        },
    )
    .unwrap();

    let history = repo::list_field_history(
        &h.db,
        &FieldHistoryQuery {
            entity_id: Some(entity.id.clone()),
            field_path: Some("attributes.password_ref".to_string()),
            page: PageRequest::default(),
        },
    )
    .unwrap();
    assert_eq!(history.total, 1);
    let entry = &history.items[0];
    assert_eq!(entry.old_value_masked.as_deref(), Some("••••••"));
    assert_eq!(entry.new_value_masked.as_deref(), Some("••••••"));
    assert_eq!(
        entry.old_value_ref.as_ref().map(|r| r.blob_id.as_str()),
        Some(first.cold_blob_id.as_str())
    );
    assert_eq!(
        entry.new_value_ref.as_ref().map(|r| r.blob_id.as_str()),
        Some(second.cold_blob_id.as_str())
    );

    let leaked: i64 = h
        .db
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM field_history WHERE old_value_masked LIKE '%plaintext%' \
             OR new_value_masked LIKE '%plaintext%' OR old_value_ref_json LIKE '%plaintext%' \
             OR new_value_ref_json LIKE '%plaintext%';",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(leaked, 0);
    let entity_leak: i64 = h
        .db
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM entities WHERE attributes_json LIKE '%plaintext%';",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(entity_leak, 0);
}

#[test]
fn soft_delete_restore_and_hard_delete_conflicts() {
    let h = Harness::new("delete");
    let email = create_entity(&h, "trash@example.com", email_attrs("trash@example.com"), Vec::new());
    let deleted = repo::delete_entity(
        &h.db,
        &DeleteEntityRequest {
            entity_id: email.id.clone(),
            reason: Some("cleanup".to_string()),
            hard_delete: None,
        },
    )
    .unwrap();
    assert!(!deleted.purged);
    assert!(deleted.archived_at.is_some());

    let archived = repo::list_entities(
        &h.db,
        &EntityQuery {
            entity_type: None,
            group_id: None,
            region_code: None,
            status: None,
            text: None,
            include_archived: None,
            only_archived: Some(true),
            page: PageRequest::default(),
        },
    )
    .unwrap();
    assert_eq!(archived.total, 1);
    let archived_by_status = repo::list_entities(
        &h.db,
        &EntityQuery {
            entity_type: None,
            group_id: None,
            region_code: None,
            status: Some(RiskStatus::Archived),
            text: None,
            include_archived: None,
            only_archived: None,
            page: PageRequest::default(),
        },
    )
    .unwrap();
    assert_eq!(archived_by_status.total, 1);

    let restored = repo::restore_entity(
        &h.db,
        &RestoreEntityRequest {
            entity_id: email.id.clone(),
            restore_status: Some(RiskStatus::Expiring),
        },
    )
    .unwrap();
    assert_eq!(restored.status, RiskStatus::Expiring);
    assert_eq!(restored.archived_at, None);

    let expired = create_entity(&h, "expired@example.com", email_attrs("expired@example.com"), Vec::new());
    repo::delete_entity(
        &h.db,
        &DeleteEntityRequest {
            entity_id: expired.id.clone(),
            reason: None,
            hard_delete: None,
        },
    )
    .unwrap();
    h.db.conn()
        .execute(
            "UPDATE entities SET archived_at = ?2 WHERE id = ?1;",
            rusqlite::params![expired.id, now() - 31 * 86_400_000],
        )
        .unwrap();
    let err = repo::restore_entity(
        &h.db,
        &RestoreEntityRequest {
            entity_id: expired.id.clone(),
            restore_status: None,
        },
    )
    .unwrap_err();
    assert!(matches!(err, repo::RepoError::Conflict(_)));

    let address = create_entity(
        &h,
        "Billing Address",
        address_attrs("1 Market St", "94105"),
        Vec::new(),
    );
    let card = create_card(&h, "Visa 4242", &address.id);
    let err = repo::delete_entity(
        &h.db,
        &DeleteEntityRequest {
            entity_id: address.id.clone(),
            reason: None,
            hard_delete: Some(true),
        },
    )
    .unwrap_err();
    assert!(matches!(err, repo::RepoError::Conflict(_)));

    let purged = repo::delete_entity(
        &h.db,
        &DeleteEntityRequest {
            entity_id: card.id.clone(),
            reason: None,
            hard_delete: Some(true),
        },
    )
    .unwrap();
    assert!(purged.purged);
    assert!(repo::get_entity(&h.db, &card.id).is_err());
}

#[test]
fn card_billing_ssot_and_registration_address_snapshot_is_immutable() {
    let h = Harness::new("registration");
    let address = create_entity(
        &h,
        "Registration Address",
        address_attrs("500 Original Ave", "94107"),
        Vec::new(),
    );
    let card = create_card(&h, "Visa 4242", &address.id);
    assert_eq!(card.entity_type, crate::core::entities::EntityType::Card);

    let invalid = repo::upsert_entity(
        &h.db,
        &h.cold,
        &UpsertEntityRequest {
            id: None,
            display_name: "Broken Card".to_string(),
            region_code: Some("US-CA".to_string()),
            group_ids: Vec::new(),
            status: None,
            tags: Vec::new(),
            attributes: EntityAttributes::Card(CardAttributes {
                label: None,
                holder_identity_id: None,
                brand: CardBrand::Other,
                last4: "0001".to_string(),
                pan_ref: None,
                expiry_month: None,
                expiry_year: None,
                cvv_ref: None,
                billing_address_id: "ent_missing".to_string(),
                bin_country: None,
                currency: None,
                status: None,
                notes: None,
            }),
            change_source: None,
            note: None,
        },
    )
    .unwrap_err();
    assert!(matches!(invalid, repo::RepoError::ValidationFailed(_)));

    let mut checklist = Checklist::empty();
    checklist.billing_address.asset_id = Some(address.id.clone());
    checklist.billing_address.checked = true;
    checklist.email.asset_id = None;
    let email_temp = TempAsset {
        temp_id: "tmp_email".to_string(),
        asset_type: AssetType::Email,
        label: "reg-target@example.com".to_string(),
        payload_masked: Some("reg-target@example.com".to_string()),
        payload_ref: None,
        created_at: now(),
        promoted_entity_id: None,
    };
    let phone_temp = TempAsset {
        temp_id: "tmp_phone".to_string(),
        asset_type: AssetType::Phone,
        label: "+1 4155550100".to_string(),
        payload_masked: Some("+1 4155550100".to_string()),
        payload_ref: None,
        created_at: now(),
        promoted_entity_id: None,
    };
    let draft = repo::save_registration_draft(
        &h.db,
        &h.cold,
        &SaveRegistrationDraftRequest {
            id: None,
            title: "Register Example".to_string(),
            target_platform_name: "Example".to_string(),
            platform_entity_id: None,
            status: Some(DraftStatus::Ready),
            checklist,
            form_mode: FormMode::Full,
            fields: Vec::new(),
            password_policy: None,
            temp_assets: vec![email_temp, phone_temp],
            receipt: None,
            risk_tier: None,
        },
    )
    .unwrap();

    let committed = repo::commit_registration(
        &h.db,
        &h.cold,
        &CommitRegistrationRequest {
            draft_id: draft.id.clone(),
            promote_temp_asset_ids: vec!["tmp_email".to_string()],
            archive_remaining_temp_assets: true,
            group_id: None,
            ip_snapshot: Some(IpSnapshot {
                id: "ip_registration".to_string(),
                exact_ip: "203.0.113.9".to_string(),
                cidr: "203.0.113.0/24".to_string(),
                asn: Some(64500),
                asn_org: Some("Example ISP".to_string()),
                network_type: NetworkType::ResidentialIsp,
                risk_score: 10,
                country_code: "US".to_string(),
                region_code: Some("US-CA".to_string()),
                city: Some("San Francisco".to_string()),
                postal_code: Some("94107".to_string()),
                captured_at: now(),
                source: IpSource::Registration,
                proxy_node_id: None,
                bound_platform_ids: Vec::new(),
                bound_registration_draft_ids: Vec::new(),
                created_at: now(),
            }),
            note: Some("commit".to_string()),
            waiver_tokens: Vec::new(),
        },
    )
    .unwrap();

    assert_eq!(committed.draft.status, DraftStatus::Promoted);
    assert_eq!(committed.archived_temp_entity_ids.len(), 1);
    assert!(committed.created_edges.len() >= 2);
    let archived = repo::get_entity(&h.db, &committed.archived_temp_entity_ids[0]).unwrap();
    assert_eq!(archived.entity.status, RiskStatus::Archived);
    assert!(archived.entity.display_name.starts_with("[临时] "));

    let snapshot = match &committed.platform_entity.attributes {
        EntityAttributes::PlatformAccount(attrs) => attrs
            .registration_address_snapshot
            .clone()
            .expect("提交注册必须固化不可变地址快照"),
        other => panic!("平台实体类型异常: {other:?}"),
    };
    assert_eq!(snapshot.line1.as_deref(), Some("500 Original Ave"));
    assert!(snapshot.fingerprint.starts_with("avfp1_"));
    assert_eq!(snapshot.fingerprint.len(), 38);

    repo::upsert_entity(
        &h.db,
        &h.cold,
        &UpsertEntityRequest {
            id: Some(address.id.clone()),
            display_name: "Registration Address".to_string(),
            region_code: Some("US-CA".to_string()),
            group_ids: Vec::new(),
            status: None,
            tags: Vec::new(),
            attributes: address_attrs("999 Mutated Ave", "94107"),
            change_source: None,
            note: None,
        },
    )
    .unwrap();
    let platform = repo::get_entity(&h.db, &committed.platform_entity.id).unwrap();
    let snapshot_after = match &platform.entity.attributes {
        EntityAttributes::PlatformAccount(attrs) => attrs.registration_address_snapshot.clone().unwrap(),
        other => panic!("平台实体类型异常: {other:?}"),
    };
    assert_eq!(
        snapshot_after.line1.as_deref(),
        Some("500 Original Ave"),
        "地址簿后续修改不得回写历史注册快照"
    );

    let ips = repo::list_ip_snapshots(
        &h.db,
        &IpSnapshotQuery {
            platform_entity_id: Some(committed.platform_entity.id.clone()),
            cidr: None,
            page: PageRequest::default(),
        },
    )
    .unwrap();
    assert_eq!(ips.total, 1);
    assert!(ips.items[0]
        .bound_registration_draft_ids
        .contains(&draft.id));
}

#[test]
fn usage_kind_defaults_and_query_filters_roundtrip() {
    let h = Harness::new("usage");
    let target = create_entity(&h, "usage@example.com", email_attrs("usage@example.com"), Vec::new());
    let now_ms = now();

    let otp = repo::record_usage_event(
        &h.db,
        &RecordUsageEventRequest {
            action: None,
            kind: Some(UsageKind::OtpCopy),
            target_entity_id: target.id.clone(),
            target_field: None,
            platform_id: None,
            group_id: None,
            context: UsageContext::MailHub,
            occurred_at: Some(now_ms),
            session_id: None,
            detail: None,
        },
    )
    .unwrap();
    assert_eq!(otp.action, UsageAction::PrivateCopy);
    assert_eq!(otp.kind, UsageKind::OtpCopy);

    let reveal = repo::record_usage_event(
        &h.db,
        &RecordUsageEventRequest {
            action: Some(UsageAction::Reveal),
            kind: None,
            target_entity_id: target.id.clone(),
            target_field: Some("password_ref".to_string()),
            platform_id: None,
            group_id: None,
            context: UsageContext::Vault,
            occurred_at: Some(now_ms + 10),
            session_id: None,
            detail: None,
        },
    )
    .unwrap();
    assert_eq!(reveal.kind, UsageKind::Reveal);

    let invalid = repo::record_usage_event(
        &h.db,
        &RecordUsageEventRequest {
            action: None,
            kind: None,
            target_entity_id: target.id.clone(),
            target_field: None,
            platform_id: None,
            group_id: None,
            context: UsageContext::Vault,
            occurred_at: None,
            session_id: None,
            detail: None,
        },
    )
    .unwrap_err();
    assert!(matches!(invalid, repo::RepoError::InvalidArgument(_)));

    let by_kind = repo::list_usage_events(
        &h.db,
        &UsageEventQuery {
            target_entity_id: None,
            action: None,
            kind: Some(UsageKind::OtpCopy),
            context: None,
            from: None,
            to: None,
            page: PageRequest::default(),
        },
    )
    .unwrap();
    assert_eq!(by_kind.total, 1);
    assert_eq!(by_kind.items[0].id, otp.id);

    let by_action = repo::list_usage_events(
        &h.db,
        &UsageEventQuery {
            target_entity_id: None,
            action: Some(UsageAction::Reveal),
            kind: None,
            context: Some(UsageContext::Vault),
            from: Some(now_ms + 1),
            to: Some(now_ms + 20),
            page: PageRequest::default(),
        },
    )
    .unwrap();
    assert_eq!(by_action.total, 1);
    assert_eq!(by_action.items[0].id, reveal.id);
}

#[test]
fn overview_and_mail_hub_snapshots_match_truth_tables() {
    let h = Harness::new("overview");
    let mailbox = create_entity(
        &h,
        "hub@example.com",
        email_attrs("hub@example.com"),
        Vec::new(),
    );
    h.db.conn()
        .execute(
            "INSERT INTO mail_messages (id, mailbox_entity_id, remote_uid, subject, received_at, \
             event_class, link_status, is_read, created_at) VALUES ('mail_a', ?1, 'a', 'A', ?2, \
             'account_notice', 'pending', 0, ?2);",
            rusqlite::params![mailbox.id, now() - 1000],
        )
        .unwrap();
    h.db.conn()
        .execute(
            "INSERT INTO mail_messages (id, mailbox_entity_id, remote_uid, subject, received_at, \
             event_class, link_status, is_read, created_at) VALUES ('mail_b', ?1, 'b', 'B', ?2, \
             'billing_receipt', 'linked', 1, ?2);",
            rusqlite::params![mailbox.id, now()],
        )
        .unwrap();
    let group_a = repo::upsert_group(
        &h.db,
        &UpsertGroupRequest {
            id: Some("grp_iso_a".to_string()),
            name: "Isolated A".to_string(),
            cross_group_isolation: true,
            sort_order: None,
        },
    )
    .unwrap();
    let group_b = repo::upsert_group(
        &h.db,
        &UpsertGroupRequest {
            id: Some("grp_iso_b".to_string()),
            name: "Isolated B".to_string(),
            cross_group_isolation: true,
            sort_order: None,
        },
    )
    .unwrap();
    let isolated_a = create_entity(
        &h,
        "iso-a@example.com",
        email_attrs("iso-a@example.com"),
        vec![group_a.id.clone()],
    );
    let isolated_b = create_entity(
        &h,
        "iso-b@example.com",
        email_attrs("iso-b@example.com"),
        vec![group_b.id.clone()],
    );
    repo::upsert_edge(
        &h.db,
        &UpsertEdgeRequest {
            id: Some("edge_cross_group".to_string()),
            from_entity_id: isolated_a.id.clone(),
            to_entity_id: isolated_b.id.clone(),
            relation: EdgeRelation::Custom,
            group_id: None,
            metadata: None,
        },
    )
    .unwrap();

    repo::record_usage_event(
        &h.db,
        &RecordUsageEventRequest {
            action: Some(UsageAction::AddressCopy),
            kind: None,
            target_entity_id: mailbox.id.clone(),
            target_field: None,
            platform_id: None,
            group_id: None,
            context: UsageContext::Overview,
            occurred_at: None,
            session_id: None,
            detail: None,
        },
    )
    .unwrap();

    let overview = repo::overview_snapshot(&h.db).unwrap();
    assert_eq!(overview.entity_counts.get("email"), Some(&3));
    assert_eq!(overview.risk_buckets.normal, 3);
    assert_eq!(overview.usage_pulse_60d.len(), 60);
    assert_eq!(overview.usage_pulse_60d.iter().sum::<u32>(), 1);
    assert_eq!(overview.recent_usage.len(), 1);
    assert_eq!(overview.cross_group_conflicts, 1);

    let hub = repo::mail_hub_snapshot(&h.db).unwrap();
    assert_eq!(hub.mailbox_count, 3);
    assert_eq!(hub.unread_count, 1);
    assert_eq!(hub.pending_link_count, 1);
    assert!(hub.last_sync_at.is_some());
}

#[test]
fn edge_neighborhood_depth_relation_rebind_and_rollback_history() {
    let h = Harness::new("graph");
    let group = repo::upsert_group(
        &h.db,
        &UpsertGroupRequest {
            id: None,
            name: "Graph".to_string(),
            cross_group_isolation: false,
            sort_order: None,
        },
    )
    .unwrap();
    let email = create_entity(&h, "graph@example.com", email_attrs("graph@example.com"), Vec::new());
    let platform = create_entity(
        &h,
        "Graph Platform",
        EntityAttributes::PlatformAccount(platform_attrs("Graph Platform")),
        Vec::new(),
    );
    let edge = repo::upsert_edge(
        &h.db,
        &UpsertEdgeRequest {
            id: None,
            from_entity_id: platform.id.clone(),
            to_entity_id: email.id.clone(),
            relation: EdgeRelation::RegisteredWith,
            group_id: Some(group.id.clone()),
            metadata: None,
        },
    )
    .unwrap();

    let neighborhood = repo::query_edges(
        &h.db,
        &EdgeQuery {
            entity_id: platform.id.clone(),
            depth: 1,
            relations: vec![EdgeRelation::RegisteredWith],
            page: PageRequest::default(),
        },
    )
    .unwrap();
    assert_eq!(neighborhood.edges.len(), 1);
    assert_eq!(neighborhood.entities.len(), 2);

    let invalid = repo::query_edges(
        &h.db,
        &EdgeQuery {
            entity_id: platform.id.clone(),
            depth: 0,
            relations: Vec::new(),
            page: PageRequest::default(),
        },
    )
    .unwrap_err();
    assert!(matches!(invalid, repo::RepoError::InvalidArgument(_)));

    let other = create_entity(&h, "other@example.com", email_attrs("other@example.com"), Vec::new());
    let rebound = repo::rebind_edge(
        &h.db,
        &crate::ipc::RebindEdgeRequest {
            edge_id: edge.id.clone(),
            new_from_entity_id: Some(other.id.clone()),
            new_to_entity_id: Some(platform.id.clone()),
            new_relation: Some(EdgeRelation::Uses),
            group_id: None,
            note: Some("rebind".to_string()),
        },
    )
    .unwrap();
    assert_eq!(rebound.edge.from_entity_id, other.id);
    assert_eq!(rebound.edge.relation, EdgeRelation::Uses);
    assert_eq!(rebound.history_entry.change_source, ChangeSource::GraphRebind);

    let first = repo::seal_secret(
        &h.cold,
        &SealSecretRequest {
            kind: SecretKind::Password,
            plaintext: "rollback-one".to_string(),
            hint: None,
        },
    )
    .unwrap();
    let second = repo::seal_secret(
        &h.cold,
        &SealSecretRequest {
            kind: SecretKind::Password,
            plaintext: "rollback-two".to_string(),
            hint: None,
        },
    )
    .unwrap();
    let mut attrs = platform_attrs("Rollback Platform");
    attrs.password_ref = Some(crate::core::entities::SecretRef {
        kind: SecretKind::Password,
        cold_blob_id: first.cold_blob_id.clone(),
        hint: Some("one".to_string()),
    });
    let rollback_entity = create_entity(
        &h,
        "Rollback Platform",
        EntityAttributes::PlatformAccount(attrs.clone()),
        Vec::new(),
    );
    attrs.password_ref = Some(crate::core::entities::SecretRef {
        kind: SecretKind::Password,
        cold_blob_id: second.cold_blob_id.clone(),
        hint: Some("two".to_string()),
    });
    repo::upsert_entity(
        &h.db,
        &h.cold,
        &UpsertEntityRequest {
            id: Some(rollback_entity.id.clone()),
            display_name: "Rollback Platform".to_string(),
            region_code: Some("US-CA".to_string()),
            group_ids: Vec::new(),
            status: None,
            tags: vec!["test".to_string()],
            attributes: EntityAttributes::PlatformAccount(attrs),
            change_source: None,
            note: None,
        },
    )
    .unwrap();
    let history = repo::list_field_history(
        &h.db,
        &FieldHistoryQuery {
            entity_id: Some(rollback_entity.id.clone()),
            field_path: Some("attributes.password_ref".to_string()),
            page: PageRequest::default(),
        },
    )
    .unwrap();
    assert_eq!(history.total, 1);
    let rolled = repo::rollback_field(
        &h.db,
        &crate::ipc::RollbackFieldRequest {
            history_id: history.items[0].id.clone(),
            note: Some("restore".to_string()),
        },
    )
    .unwrap();
    assert_eq!(rolled.history_entry.change_source, ChangeSource::FieldRestore);
    assert_eq!(
        rolled.history_entry.restored_from_id.as_deref(),
        Some(history.items[0].id.as_str())
    );
    match &rolled.entity.attributes {
        EntityAttributes::PlatformAccount(attrs) => assert_eq!(
            attrs.password_ref.as_ref().map(|r| r.cold_blob_id.as_str()),
            Some(first.cold_blob_id.as_str())
        ),
        other => panic!("回滚后实体类型异常: {other:?}"),
    }
}

#[test]
fn registration_draft_gate_rejects_plaintext_sensitive_fields_and_unverified_refs() {
    let h = Harness::new("draft_gate");
    let sealed = repo::seal_secret(
        &h.cold,
        &SealSecretRequest {
            kind: SecretKind::Password,
            plaintext: "Anchor_Plain123".to_string(),
            hint: Some("work".to_string()),
        },
    )
    .unwrap();

    let plaintext_masked = draft_request(
        "Gate",
        Checklist::empty(),
        vec![DraftField {
            key: "password".to_string(),
            value_masked: Some("Anchor_Plain123".to_string()),
            value_ref: Some(sealed.clone()),
            source: SourceTag::Manual,
            locked: None,
        }],
        Vec::new(),
    );
    let err = repo::save_registration_draft(&h.db, &h.cold, &plaintext_masked).unwrap_err();
    assert!(matches!(err, repo::RepoError::ValidationFailed(_)));

    let missing_ref = draft_request(
        "Gate",
        Checklist::empty(),
        vec![DraftField {
            key: "password".to_string(),
            value_masked: None,
            value_ref: None,
            source: SourceTag::Manual,
            locked: None,
        }],
        Vec::new(),
    );
    let err = repo::save_registration_draft(&h.db, &h.cold, &missing_ref).unwrap_err();
    assert!(matches!(err, repo::RepoError::ValidationFailed(_)));

    let unverified_ref = draft_request(
        "Gate",
        Checklist::empty(),
        vec![password_field(SecretRef {
            kind: SecretKind::Password,
            cold_blob_id: "f".repeat(64),
            hint: None,
        })],
        Vec::new(),
    );
    let err = repo::save_registration_draft(&h.db, &h.cold, &unverified_ref).unwrap_err();
    assert!(matches!(err, repo::RepoError::NotFound(_)));

    let full_pan_temp = TempAsset {
        temp_id: "tmp_full_pan".to_string(),
        asset_type: AssetType::Card,
        label: "Visa".to_string(),
        payload_masked: Some("4242424242424242".to_string()),
        payload_ref: None,
        created_at: now(),
        promoted_entity_id: None,
    };
    let err = repo::save_registration_draft(
        &h.db,
        &h.cold,
        &draft_request("Gate", Checklist::empty(), Vec::new(), vec![full_pan_temp]),
    )
    .unwrap_err();
    assert!(matches!(err, repo::RepoError::ValidationFailed(_)));

    let valid_card_temp = TempAsset {
        temp_id: "tmp_last4".to_string(),
        asset_type: AssetType::Card,
        label: "Visa".to_string(),
        payload_masked: Some("Visa 4242".to_string()),
        payload_ref: None,
        created_at: now(),
        promoted_entity_id: None,
    };
    // 完整卡号 last4 必须被共用校验拒绝。
    let err = repo::upsert_entity(
        &h.db,
        &h.cold,
        &UpsertEntityRequest {
            id: None,
            display_name: "Bad last4".to_string(),
            region_code: None,
            group_ids: Vec::new(),
            status: None,
            tags: Vec::new(),
            attributes: EntityAttributes::Card(CardAttributes {
                label: None,
                holder_identity_id: None,
                brand: CardBrand::Visa,
                last4: "4242424242424242".to_string(),
                pan_ref: None,
                expiry_month: None,
                expiry_year: None,
                cvv_ref: None,
                billing_address_id: "ent_missing".to_string(),
                bin_country: None,
                currency: None,
                status: None,
                notes: None,
            }),
            change_source: None,
            note: None,
        },
    )
    .unwrap_err();
    assert!(matches!(err, repo::RepoError::ValidationFailed(_)));

    repo::save_registration_draft(
        &h.db,
        &h.cold,
        &draft_request(
            "Gate",
            Checklist::empty(),
            vec![password_field(sealed)],
            vec![valid_card_temp],
        ),
    )
    .unwrap();
}

#[test]
fn commit_registration_promotes_password_ref_and_only_checked_slots_create_edges() {
    let h = Harness::new("commit_password");
    let email = create_entity(
        &h,
        "reg@example.com",
        email_attrs("reg@example.com"),
        Vec::new(),
    );
    let identity = create_entity(
        &h,
        "Registration Identity",
        EntityAttributes::Identity(crate::core::entities::IdentityAttributes {
            chinese_name: None,
            first_name: Some("Test".to_string()),
            last_name: Some("Person".to_string()),
            subject_type: crate::core::entities::SubjectType::NaturalPerson,
            date_of_birth: None,
            incorporation_date: None,
            nationality: None,
            primary_address_id: None,
            documents: Vec::new(),
            notes: None,
        }),
        Vec::new(),
    );
    let container = create_entity(
        &h,
        "Registration Container",
        EntityAttributes::BrowserContainer(crate::core::entities::BrowserContainerAttributes {
            label: "registration-container".to_string(),
            container_kind: None,
            profile_hint: None,
            fingerprint_hash: None,
            group_id: None,
            status: None,
            session_state_ref: None,
            cookie_ttl_summary: None,
            notes: None,
        }),
        Vec::new(),
    );
    let billing = create_entity(
        &h,
        "Registration Billing",
        address_attrs("1 Unchecked Way", "94107"),
        Vec::new(),
    );
    let plaintext = "S3cr3t-Registration-Password";
    let sealed = repo::seal_secret(
        &h.cold,
        &SealSecretRequest {
            kind: SecretKind::Password,
            plaintext: plaintext.to_string(),
            hint: Some("registration".to_string()),
        },
    )
    .unwrap();

    let mut unchecked = Checklist::empty();
    unchecked.email.asset_id = Some(email.id.clone());
    unchecked.email.checked = false;
    unchecked.identity.asset_id = Some(identity.id.clone());
    unchecked.ip_container.asset_id = Some(container.id.clone());
    unchecked.billing_address.asset_id = Some(billing.id.clone());
    let draft = repo::save_registration_draft(
        &h.db,
        &h.cold,
        &draft_request(
            "Unchecked Platform",
            unchecked,
            vec![password_field(sealed.clone())],
            Vec::new(),
        ),
    )
    .unwrap();
    let committed = repo::commit_registration(
        &h.db,
        &h.cold,
        &CommitRegistrationRequest {
            draft_id: draft.id,
            promote_temp_asset_ids: Vec::new(),
            archive_remaining_temp_assets: false,
            group_id: None,
            ip_snapshot: None,
            note: None,
            waiver_tokens: Vec::new(),
        },
    )
    .unwrap();
    assert!(
        committed.created_edges.is_empty(),
        "未勾选槽位即便填了 asset_id 也绝不生成关联边"
    );

    let stored = repo::get_entity(&h.db, &committed.platform_entity.id).unwrap();
    let stored_ref = match &stored.entity.attributes {
        EntityAttributes::PlatformAccount(attrs) => attrs
            .password_ref
            .clone()
            .expect("提交注册必须写入有效 password_ref"),
        other => panic!("平台实体类型异常: {other:?}"),
    };
    assert_eq!(stored_ref.cold_blob_id, sealed.cold_blob_id);
    match &stored.entity.attributes {
        EntityAttributes::PlatformAccount(attrs) => {
            assert_eq!(attrs.password_hint.as_deref(), Some("registration"));
            assert!(
                attrs.primary_email_id.is_none(),
                "未勾选邮箱槽位即便传入 asset_id 也不得写入 primary_email_id"
            );
            assert!(
                attrs.registration_identity_id.is_none(),
                "未勾选身份槽位即便传入 asset_id 也不得写入 registration_identity_id"
            );
            assert!(
                attrs.container_id.is_none(),
                "未勾选容器槽位即便传入 asset_id 也不得写入 container_id"
            );
            assert!(
                attrs.registration_address_snapshot.is_none(),
                "未勾选账单地址槽位即便传入 asset_id 也不得写入 registration_address_snapshot"
            );
        }
        other => panic!("平台实体类型异常: {other:?}"),
    }
    let revealed = repo::reveal_secret(
        &h.db,
        &h.cold,
        &RevealSecretRequest {
            cold_blob_id: stored_ref.cold_blob_id,
            target_entity_id: Some(committed.platform_entity.id.clone()),
            target_field: Some("attributes.password_ref".to_string()),
        },
    )
    .unwrap();
    assert_eq!(revealed.plaintext, plaintext);

    let mut checked = Checklist::empty();
    checked.email.asset_id = Some(email.id.clone());
    checked.email.checked = true;
    let draft = repo::save_registration_draft(
        &h.db,
        &h.cold,
        &draft_request("Checked Platform", checked, Vec::new(), Vec::new()),
    )
    .unwrap();
    let committed = repo::commit_registration(
        &h.db,
        &h.cold,
        &CommitRegistrationRequest {
            draft_id: draft.id,
            promote_temp_asset_ids: Vec::new(),
            archive_remaining_temp_assets: false,
            group_id: None,
            ip_snapshot: None,
            note: None,
            waiver_tokens: Vec::new(),
        },
    )
    .unwrap();
    assert!(committed
        .created_edges
        .iter()
        .any(|edge| edge.to_entity_id == email.id));
    match &committed.platform_entity.attributes {
        EntityAttributes::PlatformAccount(attrs) => assert_eq!(
            attrs.primary_email_id.as_deref(),
            Some(email.id.as_str()),
            "勾选邮箱槽位必须采纳其 asset_id 写入 primary_email_id"
        ),
        other => panic!("平台实体类型异常: {other:?}"),
    }
}

#[test]
fn commit_registration_rejects_temp_asset_impersonating_existing_entity() {
    let h = Harness::new("commit_impersonate");
    let email = create_entity(
        &h,
        "existing@example.com",
        email_attrs("existing@example.com"),
        Vec::new(),
    );
    let impersonating = TempAsset {
        temp_id: email.id.clone(),
        asset_type: AssetType::Email,
        label: "existing@example.com".to_string(),
        payload_masked: Some("existing@example.com".to_string()),
        payload_ref: None,
        created_at: now(),
        promoted_entity_id: None,
    };
    let draft = repo::save_registration_draft(
        &h.db,
        &h.cold,
        &draft_request("Impersonate", Checklist::empty(), Vec::new(), vec![impersonating]),
    )
    .unwrap();
    let err = repo::commit_registration(
        &h.db,
        &h.cold,
        &CommitRegistrationRequest {
            draft_id: draft.id,
            promote_temp_asset_ids: vec![email.id.clone()],
            archive_remaining_temp_assets: false,
            group_id: None,
            ip_snapshot: None,
            note: None,
            waiver_tokens: Vec::new(),
        },
    )
    .unwrap_err();
    assert!(matches!(err, repo::RepoError::Conflict(_)));
    assert_eq!(
        h.db.query_i64(
            "SELECT COUNT(*) FROM entities WHERE entity_type = 'platform_account';"
        )
        .unwrap(),
        0
    );
}

#[test]
fn commit_registration_hard_rejects_cross_group_duplicate_and_banned_risk() {
    let h = Harness::new("commit_risk");
    create_entity(
        &h,
        "Acme",
        EntityAttributes::PlatformAccount(platform_attrs("Acme")),
        Vec::new(),
    );
    let baseline_platforms = h
        .db
        .query_i64("SELECT COUNT(*) FROM entities WHERE entity_type = 'platform_account';")
        .unwrap();

    let duplicate_draft = repo::save_registration_draft(
        &h.db,
        &h.cold,
        &draft_request("Acme", Checklist::empty(), Vec::new(), Vec::new()),
    )
    .unwrap();
    let err = repo::commit_registration(
        &h.db,
        &h.cold,
        &CommitRegistrationRequest {
            draft_id: duplicate_draft.id,
            promote_temp_asset_ids: Vec::new(),
            archive_remaining_temp_assets: false,
            group_id: None,
            ip_snapshot: None,
            note: None,
            waiver_tokens: Vec::new(),
        },
    )
    .unwrap_err();
    assert!(matches!(err, repo::RepoError::Conflict(_)));
    assert_eq!(
        h.db.query_i64("SELECT COUNT(*) FROM entities WHERE entity_type = 'platform_account';")
            .unwrap(),
        baseline_platforms
    );

    let isolation = repo::upsert_group(
        &h.db,
        &UpsertGroupRequest {
            id: Some("grp_iso".to_string()),
            name: "Isolation".to_string(),
            cross_group_isolation: true,
            sort_order: None,
        },
    )
    .unwrap();
    let target_group = repo::upsert_group(
        &h.db,
        &UpsertGroupRequest {
            id: Some("grp_target".to_string()),
            name: "Target".to_string(),
            cross_group_isolation: false,
            sort_order: None,
        },
    )
    .unwrap();
    let cross_email = create_entity(
        &h,
        "cross@example.com",
        email_attrs("cross@example.com"),
        vec![isolation.id],
    );
    let mut cross_checklist = Checklist::empty();
    cross_checklist.email.asset_id = Some(cross_email.id);
    cross_checklist.email.checked = true;
    let cross_draft = repo::save_registration_draft(
        &h.db,
        &h.cold,
        &draft_request("Bravo", cross_checklist, Vec::new(), Vec::new()),
    )
    .unwrap();
    let err = repo::commit_registration(
        &h.db,
        &h.cold,
        &CommitRegistrationRequest {
            draft_id: cross_draft.id,
            promote_temp_asset_ids: Vec::new(),
            archive_remaining_temp_assets: false,
            group_id: Some(target_group.id),
            ip_snapshot: None,
            note: None,
            waiver_tokens: Vec::new(),
        },
    )
    .unwrap_err();
    assert!(matches!(err, repo::RepoError::Conflict(_)));

    let banned_source = repo::upsert_entity(
        &h.db,
        &h.cold,
        &UpsertEntityRequest {
            id: None,
            display_name: "Banned Source".to_string(),
            region_code: None,
            group_ids: Vec::new(),
            status: Some(RiskStatus::Banned),
            tags: Vec::new(),
            attributes: EntityAttributes::PlatformAccount(platform_attrs("Banned Source")),
            change_source: None,
            note: None,
        },
    )
    .unwrap();
    let tainted_email = create_entity(
        &h,
        "banned@example.com",
        email_attrs("banned@example.com"),
        Vec::new(),
    );
    repo::upsert_edge(
        &h.db,
        &UpsertEdgeRequest {
            id: Some("edge_tainted".to_string()),
            from_entity_id: tainted_email.id.clone(),
            to_entity_id: banned_source.id,
            relation: EdgeRelation::RegisteredWith,
            group_id: None,
            metadata: None,
        },
    )
    .unwrap();
    let mut banned_checklist = Checklist::empty();
    banned_checklist.email.asset_id = Some(tainted_email.id);
    banned_checklist.email.checked = true;
    let banned_draft = repo::save_registration_draft(
        &h.db,
        &h.cold,
        &draft_request("Charlie", banned_checklist, Vec::new(), Vec::new()),
    )
    .unwrap();
    let err = repo::commit_registration(
        &h.db,
        &h.cold,
        &CommitRegistrationRequest {
            draft_id: banned_draft.id,
            promote_temp_asset_ids: Vec::new(),
            archive_remaining_temp_assets: false,
            group_id: None,
            ip_snapshot: None,
            note: None,
            waiver_tokens: Vec::new(),
        },
    )
    .unwrap_err();
    assert!(matches!(err, repo::RepoError::Conflict(_)));

    assert_eq!(
        h.db.query_i64("SELECT COUNT(*) FROM entities WHERE entity_type = 'platform_account';")
            .unwrap(),
        baseline_platforms + 1,
        "仅保留测试夹具封禁源，注册提交不得新增平台实体"
    );
    assert_eq!(
        h.db.query_i64(
            "SELECT COUNT(*) FROM edges WHERE id = 'edge_tainted';"
        )
        .unwrap(),
        1,
        "仅测试夹具边保留，注册提交不得新增任何边"
    );
}

#[test]
fn overview_snapshot_reports_cloud_account_ssh_reuse_conflict_sources() {
    let h = Harness::new("overview-ssh-conflict");
    let group_a = repo::upsert_group(
        &h.db,
        &UpsertGroupRequest {
            id: Some("grp_iso_overview_a".to_string()),
            name: "Isolated A".to_string(),
            cross_group_isolation: true,
            sort_order: None,
        },
    )
    .unwrap();
    let group_b = repo::upsert_group(
        &h.db,
        &UpsertGroupRequest {
            id: Some("grp_iso_overview_b".to_string()),
            name: "Isolated B".to_string(),
            cross_group_isolation: true,
            sort_order: None,
        },
    )
    .unwrap();
    let ssh = create_entity(
        &h,
        "Shared SSH",
        ssh_attrs("SHA256:OverviewSharedFingerprint0123456789"),
        Vec::new(),
    );
    let cloud_a = create_entity(
        &h,
        "Cloud A",
        cloud_attrs(&ssh.id),
        vec![group_a.id.clone()],
    );
    let cloud_b = create_entity(
        &h,
        "Cloud B",
        cloud_attrs(&ssh.id),
        vec![group_b.id.clone()],
    );

    let overview = repo::overview_snapshot(&h.db).unwrap();
    assert_eq!(
        overview.cross_group_conflicts,
        overview.conflict_items.len() as u64,
        "冲突计数必须与 conflict_items 完全一致"
    );
    let ssh_conflict = overview
        .conflict_items
        .iter()
        .find(|item| item.category == "ssh")
        .expect("必须检出 CloudAccount 跨组 SSH 复用");
    assert_eq!(ssh_conflict.severity, "err");
    assert!(ssh_conflict
        .source_entity_ids
        .iter()
        .any(|id| id == &ssh.id));
    assert!(ssh_conflict
        .affected_entity_ids
        .iter()
        .any(|id| id == &cloud_a.id));
    assert!(ssh_conflict
        .affected_entity_ids
        .iter()
        .any(|id| id == &cloud_b.id));
}

#[test]
fn cookie_ttl_alerts_use_metadata_only_and_ignore_session_only_cookies() {
    let h = Harness::new("cookie-ttl-alerts");
    let now_ms = 1_760_000_000_000_i64;
    let expired = create_entity(
        &h,
        "Expired Chrome",
        browser_attrs(
            "Expired Chrome",
            Some(EntityCookieTtlSummary {
                domain_count: 1,
                cookie_count: 3,
                expired_count: 1,
                expiring_soon_count: 0,
                session_only_count: 2,
                earliest_expires_at: Some(now_ms - 1_000),
            }),
        ),
        Vec::new(),
    );
    let mut platform = platform_attrs("Expiring Platform");
    platform.cookie_ttl_summary = Some(EntityCookieTtlSummary {
        domain_count: 1,
        cookie_count: 2,
        expired_count: 0,
        expiring_soon_count: 0,
        session_only_count: 0,
        earliest_expires_at: Some(now_ms + 2 * 24 * 60 * 60 * 1000),
    });
    let expiring = create_entity(
        &h,
        "Expiring Platform",
        EntityAttributes::PlatformAccount(platform),
        Vec::new(),
    );
    let session_only = create_entity(
        &h,
        "Session Only",
        browser_attrs(
            "Session Only",
            Some(EntityCookieTtlSummary {
                domain_count: 1,
                cookie_count: 1,
                expired_count: 0,
                expiring_soon_count: 0,
                session_only_count: 1,
                earliest_expires_at: None,
            }),
        ),
        Vec::new(),
    );

    // 零冷块文件：仅依赖 attributes_json 元数据也必须产出告警。
    let alerts = repo::collect_cookie_ttl_alerts(h.db.conn(), now_ms).unwrap();
    assert_eq!(alerts.len(), 2);
    assert_eq!(alerts[0].entity_id, expired.id);
    assert!(alerts[0].expired_count >= 1);
    assert_eq!(alerts[0].earliest_expires_at, Some(now_ms - 1_000));
    assert_eq!(alerts[1].entity_id, expiring.id);
    assert!(alerts[1].expiring_soon_count >= 1);
    assert!(!alerts
        .iter()
        .any(|alert| alert.entity_id == session_only.id));

    let overview = repo::overview_snapshot(&h.db).unwrap();
    assert_eq!(overview.cookie_ttl_alerts.len(), 2);
}

#[test]
fn shred_receipt_validity_tracks_rebinding_and_missing_entity() {
    let h = Harness::new("shred-validity");
    let blob = h
        .cold
        .put(b"recoverable-secret", Some("text/plain"))
        .unwrap();
    let mut attrs = email_attrs("shred@example.com");
    if let EntityAttributes::Email(email) = &mut attrs {
        email.session_state_ref = Some(SecretRef {
            kind: SecretKind::SessionState,
            cold_blob_id: blob.blob_id.clone(),
            hint: Some("session".to_string()),
        });
    }
    let email = create_entity(&h, "shred@example.com", attrs, Vec::new());
    h.db.conn()
        .execute(
            "INSERT INTO scan_whitelist_roots (id, canonical_path, enabled, created_at, updated_at) \
             VALUES ('root_shred_validity', 'C:\\vault', 1, ?1, ?1);",
            rusqlite::params![now()],
        )
        .unwrap();
    h.db.conn()
        .execute(
            "INSERT INTO shred_receipts (id, whitelist_root_id, canonical_path, volume_serial, \
             file_index_hi, file_index_lo, file_sha256, entity_id, cold_blob_id, status, \
             created_at, updated_at) VALUES ('shred_validity_1', 'root_shred_validity', \
             'C:\\vault\\secret.txt', 1, 0, 1, ?1, ?2, ?3, 'ready', ?4, ?4);",
            rusqlite::params![
                "0".repeat(64),
                email.id,
                blob.blob_id,
                now()
            ],
        )
        .unwrap();

    let receipts = repo::list_shred_receipts(&h.db, Some(ShredReceiptStatus::Ready)).unwrap();
    assert_eq!(receipts.len(), 1);
    assert!(receipts[0].recoverable_valid);
    assert!(receipts[0].invalid_reason.is_none());

    // 实体换绑/解绑冷块指针后，禁止继续粉碎。
    let mut rebound = email_attrs("shred@example.com");
    if let EntityAttributes::Email(email_attrs_value) = &mut rebound {
        email_attrs_value.session_state_ref = None;
    }
    h.db.conn()
        .execute(
            "UPDATE entities SET attributes_json = ?1 WHERE id = ?2;",
            rusqlite::params![serde_json::to_string(&rebound).unwrap(), email.id],
        )
        .unwrap();
    let receipts = repo::list_shred_receipts(&h.db, None).unwrap();
    assert_eq!(receipts.len(), 1);
    assert!(!receipts[0].recoverable_valid);
    assert!(receipts[0]
        .invalid_reason
        .as_deref()
        .is_some_and(|reason| reason.contains("已更换或解绑冷块指针")));

    // 实体行不存在时同样给明确中文原因（不依赖 list 的 FK 级联）。
    let mut missing = receipts[0].clone();
    missing.entity_id = "ent_missing_for_shred".to_string();
    repo::enrich_shred_receipt_validity(&h.db, &mut missing).unwrap();
    assert!(!missing.recoverable_valid);
    assert!(missing
        .invalid_reason
        .as_deref()
        .is_some_and(|reason| reason.contains("已不存在")));
}

#[test]
fn mutation_revision_is_monotonic_and_persisted_in_meta() {
    let h = Harness::new("mutation-revision");
    let first = repo::next_mutation_revision(&h.db).unwrap();
    let second = repo::next_mutation_revision(&h.db).unwrap();
    assert!(first >= 1);
    assert_eq!(second, first + 1);
    let stored: String = h
        .db
        .conn()
        .query_row(
            "SELECT value FROM _meta WHERE key = 'mutation_revision';",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stored, second.to_string());
}
