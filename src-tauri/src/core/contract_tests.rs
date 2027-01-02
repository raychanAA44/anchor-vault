//! CH-02 契约一致性测试：
//! 1. 所有 JSON Schema 均可解析且带 `$id`；
//! 2. Rust DTO 序列化结果 100% 通过对应 Schema（含跨文件 `$ref`）；
//! 3. 七张真相表与关键列存在于 SQLCipher 迁移；
//! 4. `entity_type` 与 `attributes.kind` 永不漂移。

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use jsonschema::{Retrieve, Uri};
use serde_json::Value;

use crate::core::entities::{
    contract_version, Actor, AddressAttributes, AddressSnapshot, AppealLog, AppealLogType,
    AppealStatus, AppealTimelineEntry, AssetType, AuditChannel, BrowserContainerAttributes,
    CardAttributes, CardBrand, CardStatus, Checklist, CloudAccountAttributes, CloudApiExportFormat,
    ColdBlobRef, ContainerKind, DocumentRef, DraftStatus, Edge, EdgeMetadata, EdgeRelation,
    EmailAttributes, EmailLoginMethod, EntitiesDocument, Entity, EntityAttributes, EntityType,
    FingerprintAlgo, FormMode, Group, IdentityAttributes, IpSnapshot, IpSource, LineType,
    MailChannel, MailChannelProtocol, MailChannelRecord, MailChannelSyncStatus,
    MailChannelTlsMode, MailChannelsDocument, MailEventClass, MailLinkStatus, MailMessage,
    MailProtocol, Money, NetworkType, PasswordMode, PhoneAttributes, PlatformAccountAttributes,
    PlatformLoginMethod, ProxyNodeAttributes, ProxyProtocol, ProxyStatus, Receipt,
    RegistrationDraft, RiskPropagation, RiskStatus, RiskTier, ScanWhitelistRoot, SecretKind,
    SecretRef, SecurityQuestion, ServerEntry, ServiceType, ShredReceipt, ShredReceiptStatus,
    ShredReceiptsDocument, SshAlgorithm, SshKeyAttributes, SubjectType, Subscription,
    SubscriptionCycle, TableDocument, TempAsset, UsageAction, UsageContext, UsageEvent, UsageKind,
};
use crate::core::storage::sqlcipher::{SqlCipherDb, LATEST_SCHEMA_VERSION};
use crate::ipc::{
    mail_bridge_sidecar_filename, ActivityHeartbeatResponse, AddScanWhitelistRootRequest,
    AllowedMetadataFieldPath, Argon2Params, BackfillPasswordHmacResponse, BiometricStatus,
    CapsuleExcludedSensitiveCounts, CheckPassphraseStrengthRequest, CheckPassphraseStrengthResponse,
    CheckPasswordCollisionRequest, CheckPasswordCollisionResponse, ColdBlobPointerField,
    CommitPasteSlotRequest, CommitPasteSlotResponse, CommitRegistrationRequest,
    CompilePasteRequest, CompilePasteResponse, ConsoleActionKind, ConsoleDegradeTier,
    ConsoleDiffItem, ConsoleRunRequest, ConsoleRunResponse, CookieTtlAlertItem, CookieTtlSummary,
    CreateAppealFromMailRequest, CreateSnapshotRequest, CreateSnapshotResponse,
    DeleteEdgeResponse, DeleteEntityRequest, DeleteMailChannelRequest, DeleteMailChannelResponse,
    DiscoverUnmanagedMailRequest, DiscoverUnmanagedMailResponse, EntityCookieTtlSummary,
    EnvelopeFormatVersion, EnvelopeStatus, ExecuteShredRequest, ExecuteShredResponse,
    ExportAvBackupRequest, ExportAvBackupResponse, ExportOfflineCapsuleRequest,
    ExportOfflineCapsuleResponse, ExportPortableArchiveRequest, ExportPortableArchiveResponse,
    FetchMailRemoteImagesRequest, FetchMailRemoteImagesResponse, FetchedMailRemoteImage,
    ForgeMasterKeyRequest, ForgeMasterKeyResponse, GeneratePatternPasswordRequest,
    GeneratePatternPasswordResponse, GenerateSshKeyRequest, GenerateSshKeyResponse,
    GetActiveMailOtpRequest, GetMailSanitizedBodyRequest, GraphNodeRiskState, GraphProjectionEdge,
    GraphProjectionGroup, GraphProjectionNode, GraphProjectionResponse, ImportEmlRequest,
    ImportEmlResponse, IpcError, IpcErrorCode, ListMailboxAccountsRequest,
    ListShredReceiptsQuery, ListSnapshotsResponse, LocalToolFinding, LocalToolKind,
    LocalToolRequest, LocalToolResponse, LocalToolSeverity, LockVaultResult, MailBlockedResource,
    MailChannelView, MailExtractedSignals, MailMessageListItem, MailOAuthCompleteRequest,
    MailOAuthCompleteResponse, MailOAuthLoopbackStatusRequest, MailOAuthLoopbackStatusResponse,
    MailOAuthRefreshRequest, MailOAuthRefreshResponse, MailOAuthStartRequest,
    MailOAuthStartResponse, MailOtpBannerDto, MailRemoteImageFailure, MailSanitizedBodyResponse,
    MailSearchQuery, MailboxBoundAccountSummary, MarkMailReadRequest, MetadataPatchValue,
    MutationDomain, MutationReceipt, OllamaProbeStatus, OverviewConflictItem, OverviewSnapshot,
    PassphraseStrengthLevel, PassphraseStrengthReport, PasswordPatternSummary,
    PasteExtractedField, PasteFormatKind, PastePrefillHint, PortableArchiveFormat,
    PreflightCandidateScore, PreflightScoreResponse, PrepareRotationChallengeResponse,
    PrivateCopyRequest, PrivateCopyResponse,
    ProbeOllamaResponse, RebindEdgeRequest, RecoveryPhraseChallenge, RecoveryPhraseWordAnswer,
    RecoverySlot, RegistrationWaiverToken, RemoveScanWhitelistRootRequest, RemoveScanWhitelistRootResponse,
    ResolveStagingAction, ResolveStagingRequest, ResolveStagingResponse, RestoreAvBackupRequest,
    RestoreAvBackupResponse, RiskSeverityTier, RollbackSnapshotRequest, RollbackSnapshotResponse,
    RotatePassphraseRequest, RotatePassphraseResponse, RunColdGcResponse, ScanCredentialFinding,
    ScanFindingKind, ScanWhitelistRequest, ScanWhitelistResponse, SecurityPrefs, SnapshotKind,
    SnapshotRecordDto, SoftDeleteMailRequest, SoftDeleteMailResponse, SshSignRequest,
    SshSignResponse, StageScannedFileSelection, StageScannedFilesRequest,
    StageScannedFilesResponse, StagingAction, StagingColdBlobSlot, StagingDiffSummary,
    StagingEdgeItem, StagingEntityItem, StagingFieldPatch, StagingFieldPatchOp, StagingPayload,
    StagingProposal, StagingSelection, StagingSource, StagingStatus, SyncMailChannelRequest,
    SyncMailChannelResponse, UnlockVaultRequest, UnlockVaultResult, UnmanagedMailCandidate,
    UpsertEntityRequest, UpsertMailChannelRequest, UpsertPasswordPatternRequest, UsageEventQuery,
    VaultEnvelopeInfo, VaultEnvelopeProbeResponse, VaultRotateMasterKeyRequest,
    VaultRotateMasterKeyResponse, VaultSecurityStatus, VaultUnlockWithRecoveryRequest,
    ExportFailedImportCsvRequest, ExportFailedImportCsvResponse, FileDialogFilter,
    ImportBatchStatus, ImportBatchSummaryDto, ImportClusterItem, ImportClusterKind,
    ImportClusterSummary, ImportColumnMapping, ImportCommitRequest, ImportCommitResponse,
    ImportConflictPolicy, ImportEntityBreakdown, ImportErrorCode, ImportPreviewRequest,
    ImportPreviewResponse, ImportPreviewRow, ImportProbeRequest, ImportProbeResponse,
    ImportRollbackBatchRequest, ImportRollbackBatchResponse, ImportRowFailure, ImportSampleRow,
    ImportSourceFormat, ImportTargetField, ListImportBatchesResponse, ListSyncPeersResponse,
    PickFileRequest, PickFolderRequest, PickPathResponse, RevealInFolderRequest,
    RevealInFolderResponse, SaveFileRequest, SyncConfigDto, SyncConflictChoiceMode,
    SyncConflictDetail, SyncConflictEntityIdsResponse, SyncConflictFieldChoice,
    SyncConflictFieldDiff, SyncConflictKind, SyncDeltaExportResponse, SyncPeerDto,
    SyncScanApplyResponse, TrustSyncPeerRequest, UpdateSyncConfigRequest,
    WriteImportTemplateRequest, WriteImportTemplateResponse,
    BRIDGE_FRAME_VERSION, BRIDGE_MAX_FRAME_BYTES, MAIL_BRIDGE_BIN_STEM,
};

const SCHEMA_FILES: &[&str] = &[
    "entities.schema.json",
    "mail_messages.schema.json",
    "mail_channels.schema.json",
    "shred_receipts.schema.json",
    "ip_snapshots.schema.json",
    "usage_events.schema.json",
    "field_history.schema.json",
    "appeal_logs.schema.json",
    "registration_drafts.schema.json",
    "staging_proposals.schema.json",
    "field_catalog.schema.json",
    "common.schema.json",
];

#[derive(Clone)]
struct InMemoryRetriever {
    schemas: HashMap<String, Value>,
}

impl Retrieve for InMemoryRetriever {
    fn retrieve(
        &self,
        uri: &Uri<String>,
    ) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        self.schemas
            .get(uri.as_str())
            .cloned()
            .ok_or_else(|| format!("未解析的 Schema 引用: {uri}").into())
    }
}

fn schema_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../schemas/ch02")
}

fn load_schemas() -> HashMap<String, Value> {
    let dir = schema_dir();
    let mut schemas = HashMap::new();
    for entry in
        fs::read_dir(&dir).unwrap_or_else(|err| panic!("读取 {} 失败: {err}", dir.display()))
    {
        let path = entry.unwrap().path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let raw = fs::read_to_string(&path).unwrap();
        let value: Value = serde_json::from_str(&raw)
            .unwrap_or_else(|err| panic!("{} JSON 解析失败: {err}", path.display()));
        let id = value
            .get("$id")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{} 缺少 $id", path.display()));
        schemas.insert(id.to_string(), value);
    }
    schemas
}

fn schema_id(file: &str) -> String {
    format!("https://anchor-vault.local/schemas/ch02/{file}")
}

fn assert_valid(schema_file: &str, instance: &Value) {
    let schemas = load_schemas();
    let schema = schemas
        .get(&schema_id(schema_file))
        .unwrap_or_else(|| panic!("未加载 {schema_file}"))
        .clone();
    let validator = jsonschema::options()
        .with_retriever(InMemoryRetriever { schemas })
        .build(&schema)
        .unwrap_or_else(|err| panic!("构建 {schema_file} 校验器失败: {err}"));

    let errors: Vec<String> = validator
        .iter_errors(instance)
        .map(|err| format!("{} at {}", err, err.instance_path()))
        .collect();
    assert!(
        errors.is_empty(),
        "{schema_file} 校验失败（{} 条）:\n{}\n实例:\n{}",
        errors.len(),
        errors.join("\n"),
        serde_json::to_string_pretty(instance).unwrap()
    );
}

fn validate_def(schema_file: &str, def_name: &str, instance: &Value) -> Vec<String> {
    let schemas = load_schemas();
    let wrapper = serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": format!("{}#/$defs/{}", schema_id(schema_file), def_name)
    });
    let validator = jsonschema::options()
        .with_retriever(InMemoryRetriever { schemas })
        .build(&wrapper)
        .unwrap_or_else(|err| panic!("构建 {schema_file}#/$defs/{def_name} 校验器失败: {err}"));

    validator
        .iter_errors(instance)
        .map(|err| format!("{} at {}", err, err.instance_path()))
        .collect()
}

fn assert_def_valid(schema_file: &str, def_name: &str, instance: &Value) {
    let errors = validate_def(schema_file, def_name, instance);
    assert!(
        errors.is_empty(),
        "{schema_file}#/$defs/{def_name} 校验失败（{} 条）:\n{}\n实例:\n{}",
        errors.len(),
        errors.join("\n"),
        serde_json::to_string_pretty(instance).unwrap()
    );
}

fn assert_def_invalid(schema_file: &str, def_name: &str, instance: &Value, reason: &str) {
    let errors = validate_def(schema_file, def_name, instance);
    assert!(
        !errors.is_empty(),
        "{schema_file}#/$defs/{def_name} 应拒绝非法样例（{reason}），却通过了:\n{}",
        serde_json::to_string_pretty(instance).unwrap()
    );
}

fn sample_entities_document() -> EntitiesDocument {
    let ts = 1_760_000_000_000i64;
    let address_fp = format!("avfp1_{}", "a".repeat(32));

    let identity = Entity::new(
        "ent_identity_alice",
        "Alice Chen",
        EntityAttributes::Identity(IdentityAttributes {
            chinese_name: Some("陈爱丽丝".to_string()),
            first_name: Some("Alice".to_string()),
            last_name: Some("Chen".to_string()),
            subject_type: SubjectType::NaturalPerson,
            date_of_birth: Some("1990-01-01".to_string()),
            incorporation_date: None,
            nationality: Some("US".to_string()),
            primary_address_id: Some("ent_address_us_west".to_string()),
            documents: vec![DocumentRef {
                document_type: crate::core::entities::DocumentType::Passport,
                last4: "X123".to_string(),
                issuing_region: Some("US".to_string()),
                expires_on: Some("2032-01-01".to_string()),
                scan_ref: None,
            }],
            notes: None,
        }),
        ts,
    );

    let address = Entity::new(
        "ent_address_us_west",
        "US West Delaware Warehouse",
        EntityAttributes::Address(AddressAttributes {
            label: Some("US West".to_string()),
            country_code: "US".to_string(),
            region_code: Some("US-DE".to_string()),
            admin_area: Some("DE".to_string()),
            city: Some("Wilmington".to_string()),
            line1: Some("1 Main Street".to_string()),
            line2: None,
            postal_code: "19801".to_string(),
            fingerprint: Some(address_fp.clone()),
            fingerprint_algo: Some(FingerprintAlgo::LatinV1),
            is_default_billing: Some(true),
            notes: None,
        }),
        ts,
    );

    let card = Entity::new(
        "ent_card_visa_4829",
        "Visa 4829",
        EntityAttributes::Card(CardAttributes {
            label: Some("Primary Visa".to_string()),
            holder_identity_id: Some("ent_identity_alice".to_string()),
            brand: CardBrand::Visa,
            last4: "4829".to_string(),
            pan_ref: None,
            expiry_month: Some(12),
            expiry_year: Some(2030),
            cvv_ref: None,
            billing_address_id: "ent_address_us_west".to_string(),
            bin_country: Some("US".to_string()),
            currency: Some("USD".to_string()),
            status: Some(CardStatus::Active),
            notes: None,
        }),
        ts,
    );

    let phone = Entity::new(
        "ent_phone_us_01",
        "+1 213 555 0100",
        EntityAttributes::Phone(PhoneAttributes {
            country_code: "+1".to_string(),
            number_digits: "2135550100".to_string(),
            number_formatted: Some("+1 (213) 555-0100".to_string()),
            carrier: Some("T-Mobile".to_string()),
            line_type: Some(LineType::Esim),
            monthly_fee: Some(Money {
                amount_minor: 1500,
                currency: "USD".to_string(),
            }),
            owner_identity_id: Some("ent_identity_alice".to_string()),
            notes: None,
        }),
        ts,
    );

    let email = Entity::new(
        "ent_email_primary",
        "alice@example.com",
        EntityAttributes::Email(EmailAttributes {
            address: "alice@example.com".to_string(),
            provider: Some("Example Mail".to_string()),
            login_method: Some(EmailLoginMethod::Password),
            recovery_email: Some("recovery@example.com".to_string()),
            recovery_phone: Some("+1 213 555 0101".to_string()),
            totp_secret_ref: None,
            backup_codes_ref: None,
            session_state_ref: None,
            owner_identity_id: Some("ent_identity_alice".to_string()),
            mail_channel: Some(MailChannel {
                protocol: MailProtocol::Imap,
                proxy_node_id: Some("ent_proxy_socks5".to_string()),
                credential_ref: None,
                last_sync_at: Some(ts),
                online_status: Some(crate::core::entities::MailOnlineStatus::Online),
            }),
            notes: None,
        }),
        ts,
    );

    let proxy = Entity::new(
        "ent_proxy_socks5",
        "US-DE SOCKS5 01",
        EntityAttributes::ProxyNode(ProxyNodeAttributes {
            name: "US-DE SOCKS5 01".to_string(),
            host: Some("10.0.0.10".to_string()),
            port: Some(1080),
            protocol: ProxyProtocol::Socks5,
            username_ref: None,
            password_ref: None,
            full_uri_ref: None,
            asn: Some(7922),
            asn_org: Some("Comcast".to_string()),
            region_code: Some("US-DE".to_string()),
            target_postal_code: Some("19801".to_string()),
            group_id: Some("grp_primary".to_string()),
            status: Some(ProxyStatus::Active),
            egress_private_ip_blocked: false,
            notes: None,
        }),
        ts,
    );

    let container = Entity::new(
        "ent_container_chrome_us",
        "Chrome Profile: US-DE",
        EntityAttributes::BrowserContainer(BrowserContainerAttributes {
            label: "Chrome Profile: US-DE".to_string(),
            container_kind: Some(ContainerKind::ChromeProfile),
            profile_hint: Some("Profile 4".to_string()),
            fingerprint_hash: Some("fp_hash_demo".to_string()),
            group_id: Some("grp_primary".to_string()),
            status: Some(crate::core::entities::ContainerStatus::Active),
            session_state_ref: None,
            cookie_ttl_summary: None,
            notes: None,
        }),
        ts,
    );

    let platform = Entity::new(
        "ent_platform_acme",
        "Acme Cloud",
        EntityAttributes::PlatformAccount(PlatformAccountAttributes {
            platform_name: "Acme Cloud".to_string(),
            service_type: ServiceType::CloudServers,
            login_url: Some("https://console.example.com/login".to_string()),
            login_method: Some(PlatformLoginMethod::Password),
            primary_email_id: Some("ent_email_primary".to_string()),
            handle: Some("alice-ops".to_string()),
            password_ref: None,
            password_hint: Some("A••••••9".to_string()),
            totp_secret_ref: None,
            backup_codes_ref: None,
            security_questions: vec![SecurityQuestion {
                question: "First pet?".to_string(),
                answer_ref: crate::core::entities::SecretRef {
                    kind: crate::core::entities::SecretKind::SecurityAnswer,
                    cold_blob_id: "b".repeat(64),
                    hint: None,
                },
            }],
            registration_identity_id: Some("ent_identity_alice".to_string()),
            registration_address_snapshot: Some(AddressSnapshot {
                address_id: Some("ent_address_us_west".to_string()),
                country_code: "US".to_string(),
                region_code: Some("US-DE".to_string()),
                admin_area: Some("DE".to_string()),
                city: Some("Wilmington".to_string()),
                line1: Some("1 Main Street".to_string()),
                line2: None,
                postal_code: "19801".to_string(),
                fingerprint: address_fp.clone(),
                fingerprint_algo: Some(FingerprintAlgo::LatinV1),
                captured_at: ts,
            }),
            registration_postal_code: Some("19801".to_string()),
            registration_ip_snapshot_id: Some("ip_68_132_44_17".to_string()),
            registered_at: Some(ts),
            container_id: Some("ent_container_chrome_us".to_string()),
            status: Some(crate::core::entities::PlatformAccountStatus::Active),
            subscription: Some(Subscription {
                plan: Some("Pro".to_string()),
                amount_minor: Some(2000),
                currency: Some("USD".to_string()),
                cycle: Some(SubscriptionCycle::Monthly),
                store_region_lock: Some("US".to_string()),
                renew_at: Some(ts + 86_400_000),
                note: None,
            }),
            session_state_ref: None,
            cookie_ttl_summary: None,
            notes: None,
        }),
        ts,
    );

    let cloud = Entity::new(
        "ent_cloud_acme_tenancy",
        "Acme Tenancy",
        EntityAttributes::CloudAccount(CloudAccountAttributes {
            console_url: "https://console.example.com".to_string(),
            account_id: Some("acct-001".to_string()),
            tenancy_id: Some("tenancy-001".to_string()),
            root_credential_ref: None,
            iam_credential_refs: vec![],
            mfa_recovery_refs: vec![],
            api_export_format: Some(CloudApiExportFormat::Mcp),
            api_export_ref: None,
            servers: vec![ServerEntry {
                host: "10.0.0.20".to_string(),
                ssh_user: "root".to_string(),
                port: Some(22),
                os: Some("Ubuntu 24.04".to_string()),
                region_code: Some("US-DE".to_string()),
                ssh_key_id: Some("ent_ssh_ed25519".to_string()),
            }],
            notes: None,
        }),
        ts,
    );

    let ssh = Entity::new(
        "ent_ssh_ed25519",
        "ed25519 ops key",
        EntityAttributes::SshKey(SshKeyAttributes {
            algorithm: SshAlgorithm::Ed25519,
            public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDemo".to_string(),
            fingerprint: "SHA256:demoFingerprint".to_string(),
            private_key_ref: None,
            comment: Some("ops".to_string()),
            created_at: Some(ts),
        }),
        ts,
    );

    let mut platform = platform;
    platform.risk_propagation.push(RiskPropagation {
        source_entity_id: "ent_platform_banned".to_string(),
        source_status: crate::core::entities::RiskSourceStatus::Banned,
        weight: 0.75,
        propagated_at: ts,
        reason: Some("shared /24".to_string()),
    });

    let group = Group {
        id: "grp_primary".to_string(),
        name: "Primary Daily".to_string(),
        cross_group_isolation: true,
        sort_order: Some(1),
        created_at: ts,
        updated_at: Some(ts),
    };

    let edge = Edge {
        id: "edge_card_to_platform".to_string(),
        from_entity_id: "ent_card_visa_4829".to_string(),
        to_entity_id: "ent_platform_acme".to_string(),
        relation: EdgeRelation::BilledTo,
        group_id: Some("grp_primary".to_string()),
        first_seen_at: Some(ts),
        last_seen_at: Some(ts),
        metadata: Some(EdgeMetadata {
            registration_at: Some(ts),
            note: None,
            weight: Some(0.9),
            source: Some(crate::core::entities::SourceTag::Manual),
        }),
        risk_propagation: vec![],
        created_at: ts,
    };

    EntitiesDocument {
        schema_version: contract_version(),
        meta: None,
        groups: vec![group],
        entities: vec![
            identity, address, card, phone, email, proxy, container, platform, cloud, ssh,
        ],
        edges: vec![edge],
    }
}

#[test]
fn all_ch02_schemas_parse_and_have_ids() {
    let schemas = load_schemas();
    assert_eq!(schemas.len(), SCHEMA_FILES.len());
    for file in SCHEMA_FILES {
        assert!(schemas.contains_key(&schema_id(file)), "缺少 {file} 的 $id");
    }
}

#[test]
fn every_ch02_schema_compiles() {
    let schemas = load_schemas();
    for (id, schema) in &schemas {
        let retriever = InMemoryRetriever {
            schemas: schemas.clone(),
        };
        jsonschema::options()
            .with_retriever(retriever)
            .build(schema)
            .unwrap_or_else(|err| panic!("Schema {id} 编译失败: {err}"));
    }
}

#[test]
fn entities_document_matches_schema_and_kind_never_drifts() {
    let doc = sample_entities_document();
    let value = serde_json::to_value(&doc).unwrap();
    assert_valid("entities.schema.json", &value);

    let roundtrip: EntitiesDocument = serde_json::from_value(value).unwrap();
    assert_eq!(roundtrip, doc, "Rust DTO 必须可无损反序列化");

    for entity in &doc.entities {
        let attr_kind = serde_json::to_value(&entity.attributes).unwrap()["kind"]
            .as_str()
            .unwrap()
            .to_string();
        let type_kind = serde_json::to_value(&entity.entity_type).unwrap();
        assert_eq!(attr_kind, type_kind.as_str().unwrap());
        assert_eq!(entity.attributes.entity_type(), entity.entity_type);
    }
}

#[test]
fn all_seven_truth_tables_match_schema() {
    let ts = 1_760_000_000_000i64;

    let mail = MailMessage {
        id: "mail_001".to_string(),
        mailbox_entity_id: "ent_email_primary".to_string(),
        remote_uid: "INBOX:1001".to_string(),
        folder: Some("INBOX".to_string()),
        from: Some(crate::core::entities::MailFrom {
            address: "noreply@example.com".to_string(),
            name: Some("Acme".to_string()),
        }),
        to_addresses: vec!["alice@example.com".to_string()],
        subject: "Your verification code".to_string(),
        received_at: ts,
        event_class: MailEventClass::VerificationCode,
        extracted_summary: Some(crate::core::entities::ExtractedSummary {
            summary_text: Some("Acme login verification".to_string()),
            merchant: Some("Acme".to_string()),
            amount_minor: None,
            currency: None,
            event_at: Some(ts),
        }),
        verification_code_ref: None,
        verification_expires_at: Some(ts + 600_000),
        raw_eml_ref: None,
        body_text_ref: None,
        attachments: vec![],
        linked_platform_ids: vec!["ent_platform_acme".to_string()],
        link_status: MailLinkStatus::Linked,
        risk_flags: vec![crate::core::entities::MailRiskFlag::TrackingPixel],
        is_read: false,
        labels: vec!["security".to_string()],
        created_at: ts,
    };
    assert_valid(
        "mail_messages.schema.json",
        &serde_json::to_value(TableDocument::new(vec![mail])).unwrap(),
    );

    let ip = IpSnapshot {
        id: "ip_68_132_44_17".to_string(),
        exact_ip: "68.132.44.17".to_string(),
        cidr: "68.132.44.0/24".to_string(),
        asn: Some(7922),
        asn_org: Some("Comcast".to_string()),
        network_type: NetworkType::ResidentialIsp,
        risk_score: 18,
        country_code: "US".to_string(),
        region_code: Some("US-DE".to_string()),
        city: Some("Wilmington".to_string()),
        postal_code: Some("19801".to_string()),
        captured_at: ts,
        source: IpSource::Registration,
        proxy_node_id: Some("ent_proxy_socks5".to_string()),
        bound_platform_ids: vec!["ent_platform_acme".to_string()],
        bound_registration_draft_ids: vec![],
        created_at: ts,
    };
    assert_valid(
        "ip_snapshots.schema.json",
        &serde_json::to_value(TableDocument::new(vec![ip])).unwrap(),
    );

    let usage = UsageEvent {
        id: "use_001".to_string(),
        action: UsageAction::TotpCopy,
        kind: UsageKind::TotpCopy,
        target_entity_id: "ent_platform_acme".to_string(),
        target_field: Some("attributes.totp_secret_ref".to_string()),
        platform_id: Some("ent_platform_acme".to_string()),
        group_id: Some("grp_primary".to_string()),
        context: UsageContext::Overview,
        occurred_at: ts,
        session_id: Some("session_demo".to_string()),
        detail: Some("hold-to-copy".to_string()),
    };
    assert_valid(
        "usage_events.schema.json",
        &serde_json::to_value(TableDocument::new(vec![usage])).unwrap(),
    );

    let history = crate::core::entities::FieldHistoryEntry {
        id: "hist_001".to_string(),
        entity_id: "ent_address_us_west".to_string(),
        field_path: "attributes.line1".to_string(),
        old_value_masked: Some("1 Ma•••• St".to_string()),
        new_value_masked: Some("2 Ma•••• St".to_string()),
        old_value_ref: None,
        new_value_ref: None,
        change_source: crate::core::entities::ChangeSource::ManualEdit,
        actor: crate::core::entities::Actor::Human,
        changed_at: ts,
        batch_id: None,
        restored_from_id: None,
        note: None,
    };
    assert_valid(
        "field_history.schema.json",
        &serde_json::to_value(TableDocument::new(vec![history])).unwrap(),
    );

    let appeal = AppealLog {
        id: "appeal_001".to_string(),
        log_type: AppealLogType::Appeal,
        platform_entity_id: Some("ent_platform_acme".to_string()),
        error_code: Some("ACCOUNT_SUSPENDED".to_string()),
        ticket_no: Some("CASE-19482710".to_string()),
        status: AppealStatus::AwaitingReply,
        opened_at: ts,
        closed_at: None,
        timeline: vec![AppealTimelineEntry {
            at: ts,
            actor: crate::core::entities::Actor::Human,
            channel: AuditChannel::WebForm,
            summary: "Submitted appeal".to_string(),
            attachment_ref: None,
        }],
        template: Some(crate::core::entities::AppealTemplate {
            lang: Some(crate::core::entities::AppealLang::ZhCn),
            tone: Some(crate::core::entities::AppealTone::Firm),
        }),
        sensitive_audit: false,
        related_usage_event_ids: vec![],
        summary: Some("Suspended after payment review".to_string()),
        notes: None,
        created_at: ts,
    };
    assert_valid(
        "appeal_logs.schema.json",
        &serde_json::to_value(TableDocument::new(vec![appeal])).unwrap(),
    );

    let draft = RegistrationDraft {
        id: "draft_001".to_string(),
        title: "Acme registration".to_string(),
        target_platform_name: "Acme Cloud".to_string(),
        platform_entity_id: None,
        status: DraftStatus::Draft,
        checklist: Checklist::empty(),
        form_mode: FormMode::Basic,
        fields: vec![crate::core::entities::DraftField {
            key: "email".to_string(),
            value_masked: Some("a•••@example.com".to_string()),
            value_ref: None,
            source: crate::core::entities::SourceTag::Manual,
            locked: Some(true),
        }],
        password_policy: Some(crate::core::entities::PasswordPolicy {
            mode: Some(PasswordMode::Pattern),
            pattern_note: Some("Word+Year+Symbol".to_string()),
        }),
        temp_assets: vec![TempAsset {
            temp_id: "temp_01".to_string(),
            asset_type: AssetType::Email,
            label: "Temp mailbox".to_string(),
            payload_masked: Some("t•••@example.com".to_string()),
            payload_ref: None,
            created_at: ts,
            promoted_entity_id: None,
        }],
        receipt: Some(Receipt {
            confirmation_no: Some("RCPT-001".to_string()),
            submitted_at: Some(ts),
            notes: None,
            screenshot_ref: None,
        }),
        risk_tier: Some(RiskTier::Low),
        promoted_entity_id: None,
        created_at: ts,
        updated_at: ts,
    };
    assert_valid(
        "registration_drafts.schema.json",
        &serde_json::to_value(TableDocument::new(vec![draft])).unwrap(),
    );
}

#[test]
fn csp_and_dependency_manifest_remain_zero_outbound() {
    const TAURI_CONF: &str = include_str!("../../tauri.conf.json");
    let conf: Value = serde_json::from_str(TAURI_CONF).unwrap();
    let csp = conf["app"]["security"]["csp"]
        .as_str()
        .expect("tauri.conf.json 必须显式声明 CSP");
    assert!(
        csp.contains("connect-src 'none'"),
        "CSP 必须锁死 connect-src 'none'，实际: {csp}"
    );

    const CARGO: &str = include_str!("../../Cargo.toml");
    // ADR-001：rusqlite 已被项目所有者明确批准用于 SQLCipher；
    // 这里仍禁止网络客户端、sqlx、tauri-plugin-sql 与明文 SQLite 路径。
    let banned = [
        "reqwest",
        "ureq",
        "surf",
        "hyper",
        "tokio-tungstenite",
        "sqlx",
        "libsql",
        "tauri-plugin-sql",
    ];
    for (index, line) in CARGO.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
            continue;
        }
        for name in banned {
            assert!(
                !trimmed.contains(name),
                "Cargo.toml 第 {} 行引入红线禁用依赖 {name}: {trimmed}",
                index + 1
            );
        }
    }
    assert!(
        CARGO.contains("bundled-sqlcipher-vendored-openssl"),
        "ADR-001 要求 rusqlite 必须启用 bundled-sqlcipher-vendored-openssl"
    );
}

#[test]
fn sql_migration_contains_all_truth_tables_and_key_columns() {
    const SQL: &str = include_str!("storage/migrations/0001_ch02.sql");
    let expectations: &[(&str, &[&str])] = &[
        (
            "entities",
            &["id", "entity_type", "attributes_json", "risk_json"],
        ),
        ("edges", &["from_entity_id", "to_entity_id", "relation"]),
        (
            "mail_messages",
            &["mailbox_entity_id", "raw_eml_ref_json", "link_status"],
        ),
        (
            "ip_snapshots",
            &["exact_ip", "cidr", "risk_score", "source"],
        ),
        (
            "usage_events",
            &["action", "target_entity_id", "occurred_at"],
        ),
        (
            "field_history",
            &["field_path", "old_value_ref_json", "change_source"],
        ),
        (
            "appeal_logs",
            &["ticket_no", "timeline_json", "sensitive_audit"],
        ),
        (
            "registration_drafts",
            &["checklist_json", "temp_assets_json", "receipt_json"],
        ),
    ];

    for (table, columns) in expectations {
        assert!(
            SQL.contains(&format!("CREATE TABLE {table}")),
            "迁移缺少表 {table}"
        );
        for column in *columns {
            assert!(SQL.contains(column), "表 {table} 缺少关键列 {column}");
        }
    }
    assert!(SQL.contains("CREATE VIRTUAL TABLE entities_fts USING fts5"));
    assert!(!SQL.to_ascii_lowercase().contains("password_plain"));
}

fn assert_roundtrip<T>(value: &T)
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let encoded = serde_json::to_value(value).unwrap();
    let decoded: T = serde_json::from_value(encoded.clone())
        .unwrap_or_else(|err| panic!("反序列化失败: {err}\n{encoded}"));
    assert_eq!(&decoded, value, "roundtrip mismatch: {encoded}");
}

#[test]
fn usage_event_kind_roundtrip_and_v1_compat_match_schema() {
    let ts = 1_760_000_000_000i64;
    let all_kinds = [
        UsageKind::Usage,
        UsageKind::Copy,
        UsageKind::PrivateCopy,
        UsageKind::Reveal,
        UsageKind::SshSign,
        UsageKind::TotpCopy,
        UsageKind::OtpCopy,
        UsageKind::FieldRestore,
        UsageKind::Export,
        UsageKind::Audit,
        UsageKind::System,
    ];

    for (idx, kind) in all_kinds.iter().enumerate() {
        let event = UsageEvent {
            id: format!("use_kind_{idx}"),
            action: kind.compat_action(),
            kind: *kind,
            target_entity_id: "ent_platform_acme".to_string(),
            target_field: Some("attributes.verification_code_ref".to_string()),
            platform_id: Some("ent_platform_acme".to_string()),
            group_id: Some("grp_primary".to_string()),
            context: UsageContext::MailHub,
            occurred_at: ts + idx as i64,
            session_id: None,
            detail: Some("otp_copy / semantic kind check".to_string()),
        };
        assert_roundtrip(&event);
        assert_valid(
            "usage_events.schema.json",
            &serde_json::to_value(TableDocument::new(vec![event])).unwrap(),
        );
    }

    // 显式校验 action -> kind 与 v1 缺省 JSON（不含 kind 字段）默认落入 'usage'。
    assert_eq!(UsageKind::from_action(UsageAction::PasswordCopy), UsageKind::PrivateCopy);
    assert_eq!(UsageKind::from_action(UsageAction::EmailCopy), UsageKind::Copy);
    assert_eq!(UsageKind::from_action(UsageAction::TotpCopy), UsageKind::TotpCopy);

    let legacy_v1_doc = serde_json::json!({
        "schema_version": "ch02.1",
        "items": [{
            "id": "use_legacy_v1",
            "action": "reveal",
            "target_entity_id": "ent_platform_acme",
            "context": "vault",
            "occurred_at": ts
        }]
    });
    assert_valid("usage_events.schema.json", &legacy_v1_doc);
    let parsed_doc: TableDocument<UsageEvent> = serde_json::from_value(legacy_v1_doc).unwrap();
    assert_eq!(parsed_doc.items[0].kind, UsageKind::Usage);

    // 非法 kind 必须被 Schema 拒绝。
    let invalid_kind = serde_json::json!({
        "id": "use_bad_kind",
        "action": "private_copy",
        "kind": "plaintext_dump",
        "target_entity_id": "ent_platform_acme",
        "context": "vault",
        "occurred_at": ts
    });
    assert_def_invalid(
        "usage_events.schema.json",
        "UsageEvent",
        &invalid_kind,
        "未知 usage kind 必须被拒绝",
    );

    let query = UsageEventQuery {
        target_entity_id: Some("ent_platform_acme".to_string()),
        action: Some(UsageAction::PrivateCopy),
        kind: Some(UsageKind::OtpCopy),
        context: Some(UsageContext::MailHub),
        from: Some(ts),
        to: Some(ts + 60_000),
        page: Default::default(),
    };
    assert_roundtrip(&query);
}

#[test]
fn staging_proposals_match_schema() {
    let ts = 1_760_000_000_000i64;
    let blob_id = "c".repeat(64);

    let pending_proposal = StagingProposal {
        id: "stage_proposal_001".to_string(),
        source: StagingSource::Parser,
        actor: Actor::Agent,
        target_entity_id: Some("ent_platform_acme".to_string()),
        expected_target_revision: Some("rev_1760000000000".to_string()),
        action: StagingAction::Update,
        payload: StagingPayload {
            entity_items: vec![StagingEntityItem {
                item_id: "item_ent_001".to_string(),
                action: StagingAction::Update,
                target_entity_id: Some("ent_platform_acme".to_string()),
                expected_target_revision: Some("rev_1760000000000".to_string()),
                entity_type: EntityType::PlatformAccount,
                display_name: Some("Acme Cloud".to_string()),
                region_code: Some("US".to_string()),
                group_ids: vec!["grp_primary".to_string()],
                status: Some(RiskStatus::Normal),
                tags: vec!["cloud".to_string()],
                attributes: None,
                field_patches: vec![StagingFieldPatch {
                    field_path: AllowedMetadataFieldPath::AttributesLoginUrl,
                    op: StagingFieldPatchOp::Set,
                    value: Some(MetadataPatchValue::Text(
                        "https://console.example.com/login".to_string(),
                    )),
                }],
                cold_blob_refs: vec![
                    StagingColdBlobSlot {
                        pointer_field: ColdBlobPointerField::PasswordRef,
                        secret_ref: Some(SecretRef {
                            kind: SecretKind::Password,
                            cold_blob_id: blob_id.clone(),
                            hint: Some("A••••9".to_string()),
                        }),
                        cold_blob_ref: None,
                    },
                    StagingColdBlobSlot {
                        pointer_field: ColdBlobPointerField::RawEmlRef,
                        secret_ref: None,
                        cold_blob_ref: Some(ColdBlobRef {
                            blob_id: blob_id.clone(),
                            byte_len: 1024,
                            mime: Some("message/rfc822".to_string()),
                            created_at: ts,
                        }),
                    },
                ],
            }],
            edge_items: vec![StagingEdgeItem {
                item_id: "item_edge_001".to_string(),
                action: StagingAction::Create,
                target_edge_id: None,
                expected_target_revision: None,
                from_entity_id: "ent_email_primary".to_string(),
                to_entity_id: "ent_platform_acme".to_string(),
                relation: EdgeRelation::RegisteredWith,
                group_id: Some("grp_primary".to_string()),
                metadata: Some(EdgeMetadata {
                    registration_at: Some(ts),
                    note: Some("parsed signup link".to_string()),
                    weight: Some(1.0),
                    source: Some(crate::core::entities::SourceTag::Assistant),
                }),
            }],
            note: Some("parsed welcome mail".to_string()),
        },
        diff_summary: StagingDiffSummary {
            total_items: 2,
            entity_creates: Some(0),
            entity_updates: Some(1),
            entity_merges: Some(0),
            entity_archives: Some(0),
            edge_changes: Some(1),
            changed_fields: vec!["attributes.login_url".to_string(), "password_ref".to_string()],
            cold_blob_pointer_count: Some(1),
            summary_text: Some("Update Acme login URL + password cold pointer + edge".to_string()),
            warnings: vec![],
            sync_conflict: None,
        },
        status: StagingStatus::Pending,
        created_at: ts,
        resolved_at: None,
        resolved_by: None,
    };
    assert_roundtrip(&pending_proposal);
    assert_valid(
        "staging_proposals.schema.json",
        &serde_json::to_value(TableDocument::new(vec![pending_proposal.clone()])).unwrap(),
    );

    let approved_proposal = StagingProposal {
        status: StagingStatus::Approved,
        resolved_at: Some(ts + 5_000),
        resolved_by: Some("human:primary".to_string()),
        ..pending_proposal.clone()
    };
    assert_valid(
        "staging_proposals.schema.json",
        &serde_json::to_value(TableDocument::new(vec![approved_proposal.clone()])).unwrap(),
    );

    let resolve_req = ResolveStagingRequest {
        proposal_id: "stage_proposal_001".to_string(),
        action: ResolveStagingAction::Approve,
        selection: Some(StagingSelection {
            entity_item_ids: vec!["item_ent_001".to_string()],
            edge_item_ids: vec![],
        }),
        expected_target_revision: Some("rev_1760000000000".to_string()),
        resolved_by: Some("human:primary".to_string()),
        note: Some("partial approve entity first".to_string()),
        conflict_resolutions: Vec::new(),
    };
    assert_roundtrip(&resolve_req);
    assert_def_valid(
        "staging_proposals.schema.json",
        "ResolveStagingRequest",
        &serde_json::to_value(&resolve_req).unwrap(),
    );

    let resolve_res = ResolveStagingResponse {
        proposal: pending_proposal,
        applied_entity_ids: vec!["ent_platform_acme".to_string()],
        applied_edge_ids: vec![],
        remaining_items: 1,
        receipt: None,
    };
    assert_roundtrip(&resolve_res);
    assert_def_valid(
        "staging_proposals.schema.json",
        "ResolveStagingResponse",
        &serde_json::to_value(&resolve_res).unwrap(),
    );

    // 反例校验：pending 态不得带 resolved_at；approved 态必须带 resolved_at & resolved_by；
    // update+target 缺 expected_target_revision 必拒；明文密料与非白名单字段必拒。
    let pending_with_resolved = serde_json::json!({
        "id": "stage_bad_1",
        "source": "mcp",
        "actor": "agent",
        "action": "create",
        "payload": {
            "entity_items": [{
                "item_id": "item_1",
                "action": "create",
                "entity_type": "email",
                "display_name": "a@example.com"
            }]
        },
        "diff_summary": { "total_items": 1 },
        "status": "pending",
        "created_at": ts,
        "resolved_at": ts + 1
    });
    assert_def_invalid(
        "staging_proposals.schema.json",
        "StagingProposal",
        &pending_with_resolved,
        "pending 态不得包含 resolved_at",
    );

    let approved_without_resolver = serde_json::json!({
        "id": "stage_bad_2",
        "source": "mcp",
        "actor": "agent",
        "action": "create",
        "payload": {
            "entity_items": [{
                "item_id": "item_1",
                "action": "create",
                "entity_type": "email",
                "display_name": "a@example.com"
            }]
        },
        "diff_summary": { "total_items": 1 },
        "status": "approved",
        "created_at": ts,
        "resolved_at": ts + 1
    });
    assert_def_invalid(
        "staging_proposals.schema.json",
        "StagingProposal",
        &approved_without_resolver,
        "approved 态缺少 resolved_by 必须拒绝",
    );

    let update_missing_revision = serde_json::json!({
        "id": "stage_bad_3",
        "source": "ide",
        "actor": "agent",
        "target_entity_id": "ent_platform_acme",
        "action": "update",
        "payload": {
            "entity_items": [{
                "item_id": "item_1",
                "action": "update",
                "target_entity_id": "ent_platform_acme",
                "entity_type": "platform_account"
            }]
        },
        "diff_summary": { "total_items": 1 },
        "status": "pending",
        "created_at": ts
    });
    assert_def_invalid(
        "staging_proposals.schema.json",
        "StagingProposal",
        &update_missing_revision,
        "update 且指定 target_entity_id 时缺少 expected_target_revision 必须拒绝",
    );

    let plaintext_secret_in_patch = serde_json::json!({
        "id": "stage_bad_4",
        "source": "parser",
        "actor": "agent",
        "action": "create",
        "payload": {
            "entity_items": [{
                "item_id": "item_1",
                "action": "create",
                "entity_type": "platform_account",
                "field_patches": [{
                    "field_path": "attributes.password",
                    "op": "set",
                    "value": "hunter2"
                }]
            }]
        },
        "diff_summary": { "total_items": 1 },
        "status": "pending",
        "created_at": ts
    });
    assert_def_invalid(
        "staging_proposals.schema.json",
        "StagingProposal",
        &plaintext_secret_in_patch,
        "禁止明文 password 路径进入提案字段补丁",
    );

    let non_whitelisted_cold_slot = serde_json::json!({
        "pointer_field": "plaintext_cvv",
        "cold_blob_ref": {
            "blob_id": blob_id,
            "byte_len": 3,
            "created_at": ts
        }
    });
    assert_def_invalid(
        "staging_proposals.schema.json",
        "StagingColdBlobSlot",
        &non_whitelisted_cold_slot,
        "非白名单冷块指针字段必须拒绝",
    );
}

#[test]
fn p1a_and_p1b_dtos_roundtrip() {
    let upsert = UpsertEntityRequest {
        id: None,
        display_name: "Acme Secondary".to_string(),
        region_code: Some("US".to_string()),
        group_ids: vec!["grp_primary".to_string()],
        status: Some(RiskStatus::Normal),
        tags: vec!["saas".to_string()],
        attributes: EntityAttributes::Identity(IdentityAttributes {
            chinese_name: None,
            first_name: Some("Alice".to_string()),
            last_name: Some("Chen".to_string()),
            subject_type: SubjectType::NaturalPerson,
            date_of_birth: None,
            incorporation_date: None,
            nationality: Some("US".to_string()),
            primary_address_id: None,
            documents: vec![],
            notes: None,
        }),
        change_source: None,
        note: Some("contract roundtrip".to_string()),
    };
    assert_roundtrip(&upsert);

    let delete = DeleteEntityRequest {
        entity_id: "ent_platform_acme".to_string(),
        reason: Some("duplicate".to_string()),
        hard_delete: Some(false),
    };
    assert_roundtrip(&delete);

    let rebind = RebindEdgeRequest {
        edge_id: "edge_001".to_string(),
        new_from_entity_id: None,
        new_to_entity_id: Some("ent_email_primary".to_string()),
        new_relation: Some(EdgeRelation::Uses),
        group_id: Some("grp_primary".to_string()),
        note: None,
    };
    assert_roundtrip(&rebind);

    let commit = CommitRegistrationRequest {
        draft_id: "draft_001".to_string(),
        promote_temp_asset_ids: vec!["tmp_email_01".to_string()],
        archive_remaining_temp_assets: true,
        group_id: Some("grp_primary".to_string()),
        ip_snapshot: None,
        note: Some("commit".to_string()),
        waiver_tokens: vec![RegistrationWaiverToken {
            kind: "cross_group".to_string(),
            hold_ms: 650,
            confirmed_at: Some(1_710_000_000_000),
        }],
    };
    assert_roundtrip(&commit);

    let preflight = PreflightScoreResponse {
        overall_tier: RiskSeverityTier::Warn,
        overall_score: 42,
        candidates: vec![PreflightCandidateScore {
            entity_id: "ent_email_primary".to_string(),
            entity_type: EntityType::Email,
            tier: RiskSeverityTier::Warn,
            score: 42,
            linked_count: 3,
            cross_group_conflict: false,
            reasons: vec!["shared_card_tail".to_string()],
        }],
        blocked_reasons: vec![],
        warnings: vec!["implicit_link".to_string()],
    };
    assert_roundtrip(&preflight);

    let graph = GraphProjectionResponse {
        nodes: vec![GraphProjectionNode {
            id: "ent_platform_acme".to_string(),
            label: "Acme".to_string(),
            entity_type: EntityType::PlatformAccount,
            status: RiskStatus::RiskHold,
            risk_state: GraphNodeRiskState::Taint,
            risk_weight: 0.82,
            group_ids: vec!["grp_primary".to_string()],
            region_code: Some("US".to_string()),
            degree: 4,
            sensitive: true,
            detail: "risk propagated".to_string(),
        }],
        edges: vec![GraphProjectionEdge {
            id: "edge_001".to_string(),
            source: "ent_email_primary".to_string(),
            target: "ent_platform_acme".to_string(),
            relation: EdgeRelation::RegisteredWith,
            risk_state: GraphNodeRiskState::Shadow,
            group_id: Some("grp_primary".to_string()),
            cross_group_conflict: false,
            implicit_link: true,
        }],
        groups: vec![GraphProjectionGroup {
            id: "grp_primary".to_string(),
            name: "Primary".to_string(),
            cross_group_isolation: true,
            member_count: 7,
        }],
        tainted_node_count: 1,
        shadow_edge_count: 1,
        conflict_edge_count: 0,
    };
    assert_roundtrip(&graph);

    let delete_edge = DeleteEdgeResponse {
        edge_id: "edge_001".to_string(),
        deleted: true,
        receipt: None,
    };
    assert_roundtrip(&delete_edge);

    let argon2_params = Argon2Params {
        memory_kib: 262_144,
        iterations: 3,
        parallelism: 2,
    };
    let check_req = CheckPassphraseStrengthRequest {
        passphrase: "correct horse battery staple".to_string(),
    };
    assert_roundtrip(&check_req);
    assert!(
        !format!("{check_req:?}").contains("correct horse"),
        "CheckPassphraseStrengthRequest Debug 必须脱敏口令"
    );

    let strength_report = PassphraseStrengthReport {
        level: PassphraseStrengthLevel::VeryStrong,
        score: 92,
        length: 28,
        char_classes: 3,
        meets_minimum: true,
        warnings: vec![],
    };
    let check_res = CheckPassphraseStrengthResponse {
        report: strength_report.clone(),
        requires_weak_ack: false,
        min_length_met: true,
    };
    assert_roundtrip(&check_res);

    let recovery_slot = RecoverySlot {
        slot_id: "slot_01".to_string(),
        kind: "recovery_phrase".to_string(),
        enabled: true,
        wrapped_root_key_b64: Some("AAAA_SECRET_WRAPPED_KEY".to_string()),
    };
    assert!(
        !format!("{recovery_slot:?}").contains("AAAA_SECRET_WRAPPED_KEY"),
        "RecoverySlot Debug 必须脱敏 wrapped_root_key_b64"
    );

    let forge = ForgeMasterKeyRequest {
        passphrase: "correct horse battery staple".to_string(),
        confirm_weak_ack: false,
        strength_check: Some(strength_report),
        migrate_dev_vault: true,
        recovery_slot: Some(recovery_slot.clone()),
        argon2_params: Some(argon2_params),
    };
    assert_roundtrip(&forge);
    assert!(
        !format!("{forge:?}").contains("correct horse"),
        "ForgeMasterKeyRequest Debug 必须脱敏口令"
    );

    let forge_res = ForgeMasterKeyResponse {
        forged: true,
        envelope_version: 1,
        envelope_status: EnvelopeStatus::Unlocked,
        argon2_params,
        migrated_from_dev: true,
        recovery_phrase_words: vec!["anchor".to_string(), "cedar".to_string()],
        recovery_slots: vec![recovery_slot],
    };
    assert_roundtrip(&forge_res);
    assert!(
        !format!("{forge_res:?}").contains("anchor"),
        "ForgeMasterKeyResponse Debug 必须脱敏恢复短语"
    );

    let unlock_req = UnlockVaultRequest {
        passphrase: "correct horse battery staple".to_string(),
    };
    assert_roundtrip(&unlock_req);
    assert!(
        !format!("{unlock_req:?}").contains("correct horse"),
        "UnlockVaultRequest Debug 必须脱敏口令"
    );

    for status in [
        EnvelopeStatus::Uninitialized,
        EnvelopeStatus::DevMigrationNeeded,
        EnvelopeStatus::Locked,
        EnvelopeStatus::Unlocked,
        EnvelopeStatus::IntegrityUnchecked,
    ] {
        let probe = VaultEnvelopeProbeResponse {
            envelope_status: status,
            locked: status != EnvelopeStatus::Unlocked,
            dev_mode: status == EnvelopeStatus::DevMigrationNeeded,
            db_exists: status != EnvelopeStatus::Uninitialized,
            envelope_exists: matches!(
                status,
                EnvelopeStatus::Locked
                    | EnvelopeStatus::Unlocked
                    | EnvelopeStatus::IntegrityUnchecked
            ),
            envelope_version: Some(1),
            argon2_params: Some(argon2_params),
            recovery_slot_kinds: vec!["recovery_phrase".to_string()],
            failed_attempts: 0,
            retry_after_secs: 0,
            cipher_integrity_checked: status == EnvelopeStatus::Unlocked,
            integrity_detail: if status == EnvelopeStatus::IntegrityUnchecked {
                Some("locked: cipher_integrity_check deferred until unlock".to_string())
            } else {
                None
            },
        };
        assert_roundtrip(&probe);
    }

    let unlock = UnlockVaultResult {
        unlocked: true,
        envelope_status: EnvelopeStatus::Unlocked,
        failed_attempts: 0,
        retry_after_secs: 0,
        message: None,
    };
    assert_roundtrip(&unlock);

    let lock = LockVaultResult {
        locked: true,
        envelope_status: EnvelopeStatus::Locked,
        zeroized: true,
    };
    assert_roundtrip(&lock);

    let security_unlocked = VaultSecurityStatus {
        contract_version: contract_version(),
        schema_version: Some(LATEST_SCHEMA_VERSION),
        sqlcipher_version: Some("4.6.0 community".to_string()),
        sqlite_version: "3.46.0".to_string(),
        cipher_integrity: Some(true),
        hot_store: "messagepack+zstd+xchacha20poly1305".to_string(),
        cold_store: "sha256+zstd+xchacha20poly1305".to_string(),
        locked: false,
        dev_mode: false,
        sqlcipher_wal: true,
        envelope_version: Some(1),
        argon2_params: Some(argon2_params),
        outbound_connections: 0,
        envelope_status: EnvelopeStatus::Unlocked,
        csp_connect_src: "none".to_string(),
        network_policy: "zero_outbound".to_string(),
        close_action: None,
        background_blur_shield: None,
        lock_on_minimize: None,
        sound_enabled: None,
    };
    assert_roundtrip(&security_unlocked);

    let security_locked = VaultSecurityStatus {
        schema_version: None,
        sqlcipher_version: None,
        cipher_integrity: None,
        locked: true,
        envelope_status: EnvelopeStatus::IntegrityUnchecked,
        ..security_unlocked
    };
    assert_roundtrip(&security_locked);

    for code in [
        IpcErrorCode::NotImplemented,
        IpcErrorCode::InvalidArgument,
        IpcErrorCode::NotFound,
        IpcErrorCode::Conflict,
        IpcErrorCode::CryptoLocked,
        IpcErrorCode::RateLimited,
        IpcErrorCode::ValidationFailed,
        IpcErrorCode::Storage,
        IpcErrorCode::Forbidden,
        IpcErrorCode::Internal,
    ] {
        assert_roundtrip(&code);
    }

    // 统一存储线码断言：仅输出 "storage"，并兼容反序列化旧别名 "storage_error" -> Storage。
    assert_eq!(
        serde_json::to_value(IpcErrorCode::Storage).unwrap(),
        serde_json::json!("storage")
    );
    let legacy_err: IpcErrorCode = serde_json::from_str("\"storage_error\"").unwrap();
    assert_eq!(legacy_err, IpcErrorCode::Storage);
    assert_eq!(
        serde_json::to_value(legacy_err).unwrap(),
        serde_json::json!("storage")
    );
}

#[test]
fn wire_protocol_samples_match_p1a_p1b_contract() {
    // P1A 线协议 JSON 样例校验
    let resolve_wire = r#"{
        "proposal_id": "stage_proposal_001",
        "action": "approve",
        "selection": {
            "entity_item_ids": ["item_ent_001"],
            "edge_item_ids": []
        },
        "expected_target_revision": "rev_1760000000000",
        "resolved_by": "human:primary"
    }"#;
    let resolve_req: ResolveStagingRequest = serde_json::from_str(resolve_wire).unwrap();
    assert_eq!(resolve_req.action, ResolveStagingAction::Approve);
    assert_eq!(
        resolve_req.expected_target_revision.as_deref(),
        Some("rev_1760000000000")
    );

    let usage_query_wire = r#"{
        "kind": "otp_copy",
        "context": "mail_hub",
        "page": { "limit": 25 }
    }"#;
    let usage_query: UsageEventQuery = serde_json::from_str(usage_query_wire).unwrap();
    assert_eq!(usage_query.kind, Some(UsageKind::OtpCopy));
    assert_eq!(usage_query.page.limit, 25);

    // P1B 线协议 JSON 样例校验
    let probe_wire = r#"{
        "envelope_status": "integrity_unchecked",
        "locked": true,
        "dev_mode": false,
        "db_exists": true,
        "envelope_exists": true,
        "envelope_version": 1,
        "argon2_params": { "memory_kib": 65536, "iterations": 3, "parallelism": 4 },
        "recovery_slot_kinds": ["recovery_phrase"],
        "failed_attempts": 2,
        "retry_after_secs": 0,
        "cipher_integrity_checked": false,
        "integrity_detail": "awaiting passphrase"
    }"#;
    let probe: VaultEnvelopeProbeResponse = serde_json::from_str(probe_wire).unwrap();
    assert_eq!(probe.envelope_status, EnvelopeStatus::IntegrityUnchecked);
    assert!(!probe.cipher_integrity_checked);

    let strength_wire = r#"{ "passphrase": "vault-wire-check-passphrase" }"#;
    let strength_req: CheckPassphraseStrengthRequest =
        serde_json::from_str(strength_wire).unwrap();
    assert!(!format!("{strength_req:?}").contains("vault-wire-check-passphrase"));

    let forge_wire = r#"{
        "passphrase": "vault-forge-wire-passphrase",
        "confirm_weak_ack": false,
        "migrate_dev_vault": true
    }"#;
    let forge_req: ForgeMasterKeyRequest = serde_json::from_str(forge_wire).unwrap();
    assert!(!format!("{forge_req:?}").contains("vault-forge-wire-passphrase"));

    let unlock_wire = r#"{ "passphrase": "vault-unlock-wire-passphrase" }"#;
    let unlock_req: UnlockVaultRequest = serde_json::from_str(unlock_wire).unwrap();
    assert!(!format!("{unlock_req:?}").contains("vault-unlock-wire-passphrase"));

    let ipc_err = IpcError::storage("cipher check failed");
    let err_json = serde_json::to_value(&ipc_err).unwrap();
    assert_eq!(err_json["code"], serde_json::json!("storage"));
    assert_eq!(err_json["message"], serde_json::json!("cipher check failed"));
}

#[test]
fn staging_migration_v2_and_v3_apply_on_encrypted_sqlcipher() {
    const SQL_0002: &str = include_str!("storage/migrations/0002_staging.sql");
    const SQL_0003: &str = include_str!("storage/migrations/0003_monotonic_version_audit.sql");
    assert!(SQL_0002.contains("CREATE TABLE staging_proposals"));
    assert!(SQL_0002.contains("CREATE TABLE usage_event_kinds"));
    assert!(SQL_0002.contains("ALTER TABLE usage_events ADD COLUMN kind"));
    assert!(SQL_0003.contains("ALTER TABLE entities ADD COLUMN version"));
    assert!(SQL_0003.contains("ALTER TABLE edges ADD COLUMN version"));
    assert!(SQL_0003.contains("CREATE TABLE staging_resolution_logs"));
    for kind in [
        "usage",
        "copy",
        "private_copy",
        "reveal",
        "ssh_sign",
        "totp_copy",
        "otp_copy",
        "field_restore",
        "export",
        "audit",
        "system",
    ] {
        assert!(
            SQL_0002.contains(&format!("('{kind}',")),
            "0002 迁移缺少 usage_event_kinds 种子 {kind}"
        );
    }
    assert_eq!(LATEST_SCHEMA_VERSION, 12);

    let dir = std::env::temp_dir().join(format!(
        "anchor-vault-contract-v2-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("vault.db");
    let key = [9u8; crate::core::crypto::KEY_LEN];
    {
        let mut db = SqlCipherDb::open(&path, &key).unwrap();
        assert_eq!(db.initialize().unwrap(), LATEST_SCHEMA_VERSION);
        assert_eq!(
            db.query_text("SELECT value FROM _meta WHERE key = 'schema_version';")
                .unwrap(),
            LATEST_SCHEMA_VERSION.to_string()
        );
        assert_eq!(
            db.query_i64(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'staging_proposals';",
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.query_i64(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'usage_event_kinds';",
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.query_i64("SELECT COUNT(*) FROM usage_event_kinds;").unwrap(),
            11
        );
        assert_eq!(
            db.query_i64(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'staging_resolution_logs';",
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.query_i64(
                "SELECT COUNT(*) FROM pragma_table_info('entities') WHERE name = 'version';",
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.query_i64(
                "SELECT COUNT(*) FROM pragma_table_info('edges') WHERE name = 'version';",
            )
            .unwrap(),
            1
        );

        db.execute_batch(
            "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at) \
             VALUES ('ent_contract_email', 'email', 'Contract Email', 'normal', '{}', 1760000000000, 1760000000000);",
        )
        .unwrap();
        db.execute_batch(
            "INSERT INTO staging_proposals (id, source, actor, target_entity_id, expected_target_revision, action, payload_json, diff_summary_json, status, created_at) \
             VALUES ('stage_sql_001', 'parser', 'agent', NULL, NULL, 'create', '{\"entity_items\":[{\"item_id\":\"item_1\",\"action\":\"create\",\"entity_type\":\"platform_account\",\"display_name\":\"Acme\"}]}', '{\"total_items\":1}', 'pending', 1760000000000);",
        )
        .unwrap();
        db.execute_batch(
            "INSERT INTO staging_proposals (id, source, actor, target_entity_id, expected_target_revision, action, payload_json, diff_summary_json, status, created_at, resolved_at, resolved_by) \
             VALUES ('stage_sql_002', 'mcp', 'agent', 'ent_contract_email', 'rev_1760000000000', 'update', '{\"entity_items\":[{\"item_id\":\"item_2\",\"action\":\"update\",\"target_entity_id\":\"ent_contract_email\",\"expected_target_revision\":\"rev_1760000000000\",\"entity_type\":\"email\"}]}', '{\"total_items\":1}', 'approved', 1760000000000, 1760000005000, 'human:primary');",
        )
        .unwrap();

        // SQLite CHECK 硬约束必须拦截非法 JSON、审核元数据残缺、update 缺版本锚点及未知 usage kind。
        for bad_sql in [
            "INSERT INTO staging_proposals (id, source, actor, target_entity_id, action, payload_json, diff_summary_json, status, created_at) \
             VALUES ('bad_json_payload', 'parser', 'agent', NULL, 'create', 'not-json', '{}', 'pending', 1760000000000);",
            "INSERT INTO staging_proposals (id, source, actor, target_entity_id, action, payload_json, diff_summary_json, status, created_at) \
             VALUES ('bad_empty_diff', 'parser', 'agent', NULL, 'create', '{}', '', 'pending', 1760000000000);",
            "INSERT INTO staging_proposals (id, source, actor, target_entity_id, action, payload_json, diff_summary_json, status, created_at) \
             VALUES ('bad_array_diff', 'parser', 'agent', NULL, 'create', '{}', '[]', 'pending', 1760000000000);",
            "INSERT INTO staging_proposals (id, source, actor, target_entity_id, action, payload_json, diff_summary_json, status, created_at, resolved_at) \
             VALUES ('bad_pending_resolved_at', 'parser', 'agent', NULL, 'create', '{}', '{}', 'pending', 1760000000000, 1760000001000);",
            "INSERT INTO staging_proposals (id, source, actor, target_entity_id, action, payload_json, diff_summary_json, status, created_at, resolved_at, resolved_by) \
             VALUES ('bad_approved_blank_by', 'parser', 'agent', NULL, 'create', '{}', '{}', 'approved', 1760000000000, 1760000001000, '   ');",
            "INSERT INTO staging_proposals (id, source, actor, target_entity_id, action, payload_json, diff_summary_json, status, created_at) \
             VALUES ('bad_update_no_rev', 'mcp', 'agent', 'ent_contract_email', 'update', '{}', '{}', 'pending', 1760000000000);",
            "INSERT INTO usage_events (id, action, target_entity_id, context, occurred_at, kind) \
             VALUES ('bad_usage_kind', 'reveal', 'ent_contract_email', 'vault', 1760000000002, 'bogus_kind');",
        ] {
            assert!(
                db.execute_batch(bad_sql).is_err(),
                "SQLite CHECK 约束应拒绝非法语句: {bad_sql}"
            );
        }

        db.execute_batch(
            "INSERT INTO usage_events (id, action, target_entity_id, context, occurred_at) \
             VALUES ('use_default_kind', 'reveal', 'ent_contract_email', 'vault', 1760000000000);",
        )
        .unwrap();
        db.execute_batch(
            "INSERT INTO usage_events (id, action, target_entity_id, context, occurred_at, kind) \
             VALUES ('use_explicit_kind', 'totp_copy', 'ent_contract_email', 'vault', 1760000000001, 'totp_copy');",
        )
        .unwrap();

        assert_eq!(
            db.query_i64("SELECT COUNT(*) FROM staging_proposals;").unwrap(),
            2
        );
        assert_eq!(
            db.query_text("SELECT kind FROM usage_events WHERE id = 'use_default_kind';")
                .unwrap(),
            "usage"
        );
        assert_eq!(
            db.query_text("SELECT kind FROM usage_events WHERE id = 'use_explicit_kind';")
                .unwrap(),
            "totp_copy"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn release_binary_never_embeds_mock_seed_or_hot_store() {
    const LIB_RS: &str = include_str!("../lib.rs");
    assert!(!LIB_RS.contains("include_str!"));
    assert!(!LIB_RS.contains("DEV_SEED"));
    assert!(!LIB_RS.contains("mock_vault_v01"));
    assert!(!LIB_RS.contains("EncryptedHotStore"));
    assert!(!LIB_RS.contains("bootstrap_document"));
}

#[test]
fn p1a_closure_dtos_roundtrip_and_redaction() {
    use crate::core::entities::{Actor, SecretKind, UsageContext, UsageKind};
    use crate::ipc::{
        CreateStagingProposalRequest, RecordUsageEventRequest, RevealSecretResponse,
        SealSecretRequest, StagingAction, StagingPayload, StagingSource, UpsertGroupRequest,
    };
    use zeroize::Zeroize;

    let request: RecordUsageEventRequest = serde_json::from_value(serde_json::json!({
        "kind": "otp_copy",
        "target_entity_id": "ent_demo",
        "context": "mail_hub"
    }))
    .unwrap();
    assert_eq!(request.kind, Some(UsageKind::OtpCopy));
    assert!(request.action.is_none());
    assert_eq!(request.context, UsageContext::MailHub);
    let wire = serde_json::to_value(&request).unwrap();
    assert!(wire.get("action").is_none(), "缺省可选字段不得输出 null");
    assert!(wire.get("occurred_at").is_none());
    assert!(serde_json::from_value::<RecordUsageEventRequest>(serde_json::json!({
        "kind": "otp_copy",
        "target_entity_id": "ent_demo",
        "context": "mail_hub",
        "unknown_field": 1
    }))
    .is_err());

    let mut seal = SealSecretRequest {
        kind: SecretKind::Password,
        plaintext: "super-secret-plaintext".to_string(),
        hint: Some("work".to_string()),
    };
    let debug = format!("{seal:?}");
    assert!(!debug.contains("super-secret-plaintext"));
    assert!(debug.contains("<redacted>"));
    seal.zeroize();
    assert!(seal.plaintext.is_empty(), "Zeroize 必须清空明文");

    let reveal = RevealSecretResponse {
        cold_blob_id: "a".repeat(64),
        plaintext: "revealed-plaintext".to_string(),
    };
    let debug = format!("{reveal:?}");
    assert!(!debug.contains("revealed-plaintext"));
    assert!(debug.contains("<redacted>"));

    let group = UpsertGroupRequest {
        id: Some("grp_demo".to_string()),
        name: "Isolated".to_string(),
        cross_group_isolation: true,
        sort_order: Some(1),
    };
    let group_wire = serde_json::to_value(&group).unwrap();
    assert_eq!(
        serde_json::from_value::<UpsertGroupRequest>(group_wire).unwrap(),
        group
    );

    let proposal = CreateStagingProposalRequest {
        source: StagingSource::Parser,
        actor: Actor::Agent,
        target_entity_id: None,
        expected_target_revision: None,
        action: StagingAction::Create,
        payload: StagingPayload::default(),
        diff_summary: None,
    };
    let proposal_wire = serde_json::to_value(&proposal).unwrap();
    assert_eq!(
        serde_json::from_value::<CreateStagingProposalRequest>(proposal_wire).unwrap(),
        proposal
    );
}

#[test]
fn p1b_lock_rotate_and_clipboard_dtos_roundtrip() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<ForgeMasterKeyRequest>();
    assert_zeroize_on_drop::<UnlockVaultRequest>();
    assert_zeroize_on_drop::<CheckPassphraseStrengthRequest>();
    assert_zeroize_on_drop::<RotatePassphraseRequest>();
    assert_zeroize_on_drop::<PrivateCopyRequest>();

    let rotate = RotatePassphraseRequest {
        current_passphrase: "current-rotate-passphrase".to_string(),
        new_passphrase: "next-rotate-passphrase".to_string(),
        confirm_weak_ack: true,
        strength_check: None,
    };
    assert_roundtrip(&rotate);
    let rotate_debug = format!("{rotate:?}");
    assert!(!rotate_debug.contains("current-rotate-passphrase"));
    assert!(!rotate_debug.contains("next-rotate-passphrase"));
    assert!(rotate_debug.contains("<redacted>"));

    let rotate_response = RotatePassphraseResponse {
        rotated: true,
        envelope_version: 1,
        envelope_status: EnvelopeStatus::Unlocked,
        failed_attempts: 0,
        retry_after_secs: 0,
    };
    assert_roundtrip(&rotate_response);

    let prefs = SecurityPrefs {
        idle_lock_minutes: 15,
        clipboard_ttl_secs: 30,
        lock_on_suspend: true,
    };
    assert_roundtrip(&prefs);
    assert_eq!(SecurityPrefs::default(), prefs);
    assert!(
        serde_json::from_str::<SecurityPrefs>(
            r#"{"idle_lock_minutes":15,"clipboard_ttl_secs":30,"lock_on_suspend":true,"extra":1}"#
        )
        .is_err(),
        "SecurityPrefs 必须拒绝未知字段"
    );

    let private = PrivateCopyRequest {
        text: Some("clipboard-wire-secret".to_string()),
        cold_blob_id: None,
        target_entity_id: Some("ent_wire".to_string()),
        target_field: Some("attributes.password".to_string()),
        action: Some(UsageAction::PrivateCopy),
        kind: Some(UsageKind::PrivateCopy),
        context: Some(UsageContext::Vault),
        ttl_secs: Some(30),
    };
    assert_roundtrip(&private);
    let private_debug = format!("{private:?}");
    assert!(!private_debug.contains("clipboard-wire-secret"));
    assert!(private_debug.contains("<redacted>"));

    let private_response = PrivateCopyResponse {
        copied: true,
        sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".to_string(),
        ttl_secs: 30,
        usage_event_id: Some("evt_wire".to_string()),
    };
    assert_roundtrip(&private_response);

    let heartbeat = ActivityHeartbeatResponse {
        last_activity_ms: 1_760_000_000_000,
        idle_lock_minutes: 15,
        locked: false,
    };
    assert_roundtrip(&heartbeat);
}

#[test]
fn p2a_mail_channel_schema_v4_migration_and_all_dtos_contract() {
    use zeroize::Zeroize;

    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<UpsertMailChannelRequest>();
    assert_zeroize_on_drop::<ImportEmlRequest>();
    assert_zeroize_on_drop::<UpsertPasswordPatternRequest>();
    assert_zeroize_on_drop::<GeneratePatternPasswordResponse>();
    assert_zeroize_on_drop::<CheckPasswordCollisionRequest>();

    // 1. SecretKind 新增枚举与 mail_channels.schema.json 校验。
    for kind in [SecretKind::VerificationCode, SecretKind::PasswordPattern] {
        let secret_ref = SecretRef {
            kind,
            cold_blob_id: "b".repeat(64),
            hint: Some("redacted".to_string()),
        };
        let errs = validate_def(
            "common.schema.json",
            "SecretRef",
            &serde_json::to_value(&secret_ref).unwrap(),
        );
        assert!(errs.is_empty(), "SecretRef 校验失败: {errs:?}");
    }

    let channel_doc = MailChannelsDocument::new(vec![MailChannelRecord {
        id: "mch_001".to_string(),
        mailbox_entity_id: "ent_email_001".to_string(),
        protocol: MailChannelProtocol::ImapReadonly,
        host: Some("imap.example.com".to_string()),
        port: Some(993),
        tls_mode: MailChannelTlsMode::ImplicitTls,
        username: Some("ops@example.com".to_string()),
        credential_ref: Some(SecretRef {
            kind: SecretKind::OauthToken,
            cold_blob_id: "c".repeat(64),
            hint: Some("imap".to_string()),
        }),
        proxy_node_id: Some("ent_proxy_us".to_string()),
        folder: "INBOX".to_string(),
        uidvalidity: Some(42),
        last_uid: 108,
        sync_status: MailChannelSyncStatus::Ok,
        last_sync_at: Some(1_760_000_000_000),
        last_error: None,
        cache_days: 30,
        channel_version: 1,
        cred_format_version: 0,
        cred_version: 1,
        reauth_required: false,
        oauth_client_id: None,
        oauth_redirect_uri: None,
        worker_endpoint_url: None,
        created_at: 1_760_000_000_000,
        updated_at: 1_760_000_000_000,
    }]);
    assert_valid(
        "mail_channels.schema.json",
        &serde_json::to_value(&channel_doc).unwrap(),
    );

    // 2. tauri.conf.json CSP 强化与 sidecar 目标三元组命名校验。
    let tauri_conf: Value = serde_json::from_str(include_str!("../../tauri.conf.json")).unwrap();
    let csp = tauri_conf["app"]["security"]["csp"].as_str().unwrap();
    for directive in [
        "connect-src 'none'",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'none'",
    ] {
        assert!(csp.contains(directive), "CSP 缺少 {directive}: {csp}");
    }
    assert_eq!(MAIL_BRIDGE_BIN_STEM, "mail-bridge");
    assert_eq!(
        mail_bridge_sidecar_filename("x86_64-pc-windows-msvc").unwrap(),
        "mail-bridge-x86_64-pc-windows-msvc.exe"
    );
    assert_eq!(
        mail_bridge_sidecar_filename("aarch64-apple-darwin").unwrap(),
        "mail-bridge-aarch64-apple-darwin"
    );
    assert!(mail_bridge_sidecar_filename("../bad").is_err());

    // 3. 批 1 + 批 2 全部 DTO 序列化往返、脱敏 Debug 与零明文 OTP 校验。
    let mut upsert_ch = UpsertMailChannelRequest {
        id: Some("mch_001".to_string()),
        mailbox_entity_id: "ent_email_001".to_string(),
        protocol: MailChannelProtocol::ImapReadonly,
        host: Some("imap.example.com".to_string()),
        port: Some(993),
        tls_mode: MailChannelTlsMode::ImplicitTls,
        username: Some("ops@example.com".to_string()),
        secret_plaintext: Some("imap-secret-pass-42".to_string()),
        credential_ref: None,
        proxy_node_id: Some("ent_proxy_us".to_string()),
        folder: Some("INBOX".to_string()),
        cache_days: Some(30),
        expected_channel_version: Some(1),
        oauth_client_id: None,
        oauth_client_secret: None,
        oauth_redirect_uri: None,
        worker_endpoint_url: None,
    };
    assert_roundtrip(&upsert_ch);
    let ch_dbg = format!("{upsert_ch:?}");
    assert!(!ch_dbg.contains("imap-secret-pass-42"));
    assert!(ch_dbg.contains("<redacted>"));
    upsert_ch.zeroize();
    assert!(upsert_ch.secret_plaintext.is_none());

    let channel_view = MailChannelView {
        channel: channel_doc.items[0].clone(),
        mailbox_address: "ops@example.com".to_string(),
        mailbox_group_ids: vec!["grp_a".to_string()],
        proxy_name: Some("US-Proxy".to_string()),
        proxy_missing_warning: false,
        proxy_egress_private_ip_blocked: false,
        bound_account_count: 2,
    };
    assert_roundtrip(&channel_view);
    assert_roundtrip(&DeleteMailChannelRequest {
        channel_id: "mch_001".to_string(),
        expected_channel_version: Some(1),
    });
    assert_roundtrip(&DeleteMailChannelResponse {
        deleted: true,
        channel_id: "mch_001".to_string(),
        receipt: None,
    });
    assert_roundtrip(&SyncMailChannelRequest {
        channel_id: "mch_001".to_string(),
        max_messages: Some(50),
    });
    assert_roundtrip(&SyncMailChannelResponse {
        channel_id: "mch_001".to_string(),
        channel_version: 2,
        fetched_count: 3,
        inserted_count: 2,
        uidvalidity_reset: false,
        sync_status: MailChannelSyncStatus::Ok,
        last_sync_at: 1_760_000_001_000,
        last_error: None,
        receipt: None,
    });

    let eml_req = ImportEmlRequest {
        mailbox_entity_id: "ent_email_001".to_string(),
        channel_id: None,
        filename: Some("sample.eml".to_string()),
        raw_eml_text: Some("Subject: Hello\r\n\r\nRawSecretEML".to_string()),
        raw_eml_base64: None,
    };
    assert_roundtrip(&eml_req);
    assert!(!format!("{eml_req:?}").contains("RawSecretEML"));
    let sample_msg = MailMessage {
        id: "msg_001".to_string(),
        mailbox_entity_id: "ent_email_001".to_string(),
        remote_uid: "101".to_string(),
        folder: Some("INBOX".to_string()),
        from: None,
        to_addresses: Vec::new(),
        subject: "Verification Ready".to_string(),
        received_at: 1_760_000_000_000,
        event_class: MailEventClass::VerificationCode,
        extracted_summary: None,
        verification_code_ref: None,
        verification_expires_at: None,
        raw_eml_ref: None,
        body_text_ref: None,
        attachments: Vec::new(),
        linked_platform_ids: Vec::new(),
        link_status: MailLinkStatus::Unmatched,
        risk_flags: Vec::new(),
        is_read: false,
        labels: Vec::new(),
        created_at: 1_760_000_000_000,
    };
    assert_roundtrip(&ImportEmlResponse {
        message: sample_msg.clone(),
        blocked_resource_count: 1,
        has_otp: false,
        duplicate: false,
        receipt: None,
    });
    assert_roundtrip(&MailMessageListItem {
        message: sample_msg,
        channel_id: Some("mch_001".to_string()),
        blocked_resource_count: 1,
        deleted_at: None,
        otp_active: false,
        otp_masked_hint: None,
    });
    assert_roundtrip(&MailSearchQuery {
        mailbox_entity_id: Some("ent_email_001".to_string()),
        channel_id: None,
        link_status: Some(MailLinkStatus::Pending),
        event_class: Some(MailEventClass::VerificationCode),
        search_text: Some("Oracle".to_string()),
        otp_within_hours: Some(24),
        include_marketing: Some(false),
        include_deleted: Some(false),
        page: Default::default(),
    });
    assert_roundtrip(&GetMailSanitizedBodyRequest {
        message_id: "msg_001".to_string(),
    });
    assert_roundtrip(&MailSanitizedBodyResponse {
        message_id: "msg_001".to_string(),
        sanitized_html: "<p>Hello</p>".to_string(),
        plain_preview: "Hello".to_string(),
        blocked_resource_count: 2,
        blocked_items: vec![MailBlockedResource {
            kind: "remote_image".to_string(),
            count: 2,
        }],
        sanitized_html_sha256: "0".repeat(64),
        remote_image_count: 0,
        extracted_signals: MailExtractedSignals {
            otp_present: true,
            otp_blob_id: Some("d".repeat(64)),
            otp_expires_at: Some(1_760_000_900_000),
            otp_masked_hint: Some("••••••".to_string()),
            confirm_links_redacted: vec!["https://example.com/[redacted]".to_string()],
            ticket_numbers: vec!["SR-3-123".to_string()],
            error_codes: vec!["E403".to_string()],
            merchant: Some("Oracle".to_string()),
            amount_minor: Some(2000),
            currency: Some("USD".to_string()),
            detected_domain: Some("oracle.com".to_string()),
        },
    });
    assert_roundtrip(&MarkMailReadRequest {
        message_id: "msg_001".to_string(),
        is_read: true,
    });
    assert_roundtrip(&SoftDeleteMailRequest {
        message_id: "msg_001".to_string(),
        deleted: true,
    });
    assert_roundtrip(&SoftDeleteMailResponse {
        message_id: "msg_001".to_string(),
        deleted_at: Some(1_760_000_100_000),
        receipt: None,
    });
    assert_roundtrip(&CreateAppealFromMailRequest {
        message_id: "msg_001".to_string(),
        platform_entity_id: Some("ent_plat_001".to_string()),
        ticket_no: Some("SR-3-123".to_string()),
        error_code: None,
        summary: Some("From mail".to_string()),
    });
    assert_roundtrip(&DiscoverUnmanagedMailRequest {
        mailbox_entity_id: None,
        create_proposals: true,
    });
    assert_roundtrip(&DiscoverUnmanagedMailResponse {
        candidates: vec![UnmanagedMailCandidate {
            message_id: "msg_002".to_string(),
            mailbox_entity_id: "ent_email_001".to_string(),
            detected_domain: "vercel.com".to_string(),
            suggested_platform_name: "Vercel".to_string(),
            event_class: MailEventClass::BillingReceipt,
            merchant: Some("Vercel".to_string()),
            amount_minor: Some(2000),
            currency: Some("USD".to_string()),
            summary_text: Some("Team Pro".to_string()),
            already_staged: false,
        }],
        created_proposals: Vec::new(),
    });
    assert_roundtrip(&GetActiveMailOtpRequest {
        mailbox_entity_id: Some("ent_email_001".to_string()),
    });
    let otp_banner = MailOtpBannerDto {
        session_epoch: 3,
        message_id: "msg_001".to_string(),
        mailbox_entity_id: "ent_email_001".to_string(),
        mailbox_address: "ops@example.com".to_string(),
        from_address: "noreply@oracle.com".to_string(),
        from_name: Some("Oracle".to_string()),
        masked_code: "••••••".to_string(),
        cold_blob_id: "e".repeat(64),
        received_at: 1_760_000_000_000,
        expires_at: 1_760_000_900_000,
    };
    assert_roundtrip(&otp_banner);
    assert!(serde_json::to_value(&otp_banner)
        .unwrap()
        .as_object()
        .unwrap()
        .keys()
        .all(|k| k != "code" && k != "plaintext"));
    assert_roundtrip(&ListMailboxAccountsRequest {
        mailbox_entity_id: Some("ent_email_001".to_string()),
    });
    assert_roundtrip(&MailboxBoundAccountSummary {
        entity_id: "ent_plat_001".to_string(),
        display_name: "Oracle Cloud".to_string(),
        entity_type: EntityType::PlatformAccount,
        status: RiskStatus::Normal,
        group_ids: vec!["grp_a".to_string()],
        risk_weight_max: 0.0,
        updated_at: 1_760_000_000_000,
        relation_kind: "registered_with".to_string(),
    });

    // 批 2 DTO 往返与脱敏校验
    assert_roundtrip(&LocalToolRequest {
        tool: LocalToolKind::Audit,
        argument: Some("oracle".to_string()),
        create_proposals: Some(false),
    });
    assert_roundtrip(&LocalToolResponse {
        tool: LocalToolKind::Audit,
        latency_ms: 4,
        summary: "6 dimensions ok".to_string(),
        findings: vec![LocalToolFinding {
            dimension: "dim_1_address".to_string(),
            title: "Address check".to_string(),
            detail: "ok".to_string(),
            severity: LocalToolSeverity::Ok,
            entity_id: None,
            entity_type: None,
            jump_page: Some("vault".to_string()),
        }],
        created_proposal_ids: Vec::new(),
        raw_lines: vec!["01 DIM_1 ok".to_string()],
    });
    assert_roundtrip(&ProbeOllamaResponse {
        status: OllamaProbeStatus::Offline,
        endpoint: "127.0.0.1:11434".to_string(),
        latency_ms: 500,
        fallback_mode: "local_rule_engine".to_string(),
        message: "local rule mode".to_string(),
    });
    assert_roundtrip(&ConsoleRunRequest {
        prompt: "register oracle".to_string(),
        session_id: Some("aisess_contract_roundtrip".to_string()),
        route_mode: Some("local_rules".to_string()),
        target_platform_name: Some("Oracle".to_string()),
        target_group_id: Some("grp_a".to_string()),
        current_slots: None,
    });
    assert_roundtrip(&ConsoleRunResponse {
        schema_version: "v1".to_string(),
        action: ConsoleActionKind::PrefillRegister,
        degrade_tier: ConsoleDegradeTier::LocalRules,
        ollama_status: OllamaProbeStatus::Offline,
        redacted_count: 1,
        airgap_payload_preview: "{}".to_string(),
        trace_steps: vec!["01 INTENT".to_string()],
        summary: "ready".to_string(),
        diffs: vec![ConsoleDiffItem {
            slot_key: "email".to_string(),
            label: "01 Email".to_string(),
            old_value: "old@example.com".to_string(),
            new_value: "new@example.com".to_string(),
            new_entity_id: Some("ent_email_001".to_string()),
        }],
        can_inject: true,
    });

    assert_roundtrip(&PasswordPatternSummary {
        id: "pat_001".to_string(),
        name: "Default".to_string(),
        template_ref: SecretRef {
            kind: SecretKind::PasswordPattern,
            cold_blob_id: "f".repeat(64),
            hint: Some("{prefix}***".to_string()),
        },
        template_masked_hint: "{prefix}***".to_string(),
        is_default: true,
        min_length: 12,
        min_char_classes: 3,
        hmac_version: "password-hmac/v1".to_string(),
        backfill_completed: true,
        created_at: 1_760_000_000_000,
        updated_at: 1_760_000_000_000,
    });
    let pat_req = UpsertPasswordPatternRequest {
        id: None,
        name: "Default".to_string(),
        template_plaintext: "SecretPrefix-{site_code:3}-{rand_digits:4}".to_string(),
        is_default: true,
        min_length: Some(12),
        min_char_classes: Some(3),
    };
    assert_roundtrip(&pat_req);
    assert!(!format!("{pat_req:?}").contains("SecretPrefix-"));

    assert_roundtrip(&GeneratePatternPasswordRequest {
        pattern_id: None,
        site_name: "Oracle".to_string(),
        target_entity_id: None,
        seal_to_cold: Some(false),
    });
    let gen_resp = GeneratePatternPasswordResponse {
        generated_password: "Generated#Site9912!".to_string(),
        length: 20,
        char_classes: 4,
        collision_rerolls: 0,
        hmac_version: "password-hmac/v1".to_string(),
        sealed_ref: None,
    };
    assert_roundtrip(&gen_resp);
    assert!(!format!("{gen_resp:?}").contains("Generated#Site9912!"));

    let chk_req = CheckPasswordCollisionRequest {
        candidate_password: "CandidateSecret#123".to_string(),
        exclude_entity_id: None,
    };
    assert_roundtrip(&chk_req);
    assert!(!format!("{chk_req:?}").contains("CandidateSecret#123"));
    assert_roundtrip(&CheckPasswordCollisionResponse {
        collides: false,
        matched_entity_ids: Vec::new(),
        hmac_version: "password-hmac/v1".to_string(),
        backfill_completed: true,
    });
    assert_roundtrip(&BackfillPasswordHmacResponse {
        scanned_blobs: 3,
        inserted_fingerprints: 3,
        backfill_completed: true,
        hmac_version: "password-hmac/v1".to_string(),
        receipt: None,
    });

    // 4. 0004_mail_channels_and_pattern.sql DDL/FTS5/HMAC 表约束实测。
    let dir = std::env::temp_dir().join(format!(
        "anchor-vault-contract-v4-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("vault.db");
    let key = [12u8; crate::core::crypto::KEY_LEN];
    {
        let mut db = SqlCipherDb::open(&path, &key).unwrap();
        assert_eq!(db.initialize().unwrap(), LATEST_SCHEMA_VERSION);
        db.execute_batch(
            "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at) \
             VALUES ('ent_c4_email', 'email', 'c4@example.com', 'normal', '{\"kind\":\"email\",\"address\":\"c4@example.com\"}', 1760000000000, 1760000000000); \
             INSERT INTO mail_channels (id, mailbox_entity_id, protocol, tls_mode, folder, last_uid, sync_status, cache_days, channel_version, created_at, updated_at) \
             VALUES ('mch_c4', 'ent_c4_email', 'imap_readonly', 'implicit_tls', 'INBOX', 0, 'idle', 30, 1, 1760000000000, 1760000000000); \
             INSERT INTO mail_messages (id, mailbox_entity_id, remote_uid, folder, channel_id, uidvalidity, uid, from_address, subject, received_at, event_class, extracted_summary_json, link_status, created_at) \
             VALUES ('msg_c4', 'ent_c4_email', '101', 'INBOX', 'mch_c4', 9, 101, 'sec@cloud.test', 'Verification Ready', 1760000001000, 'verification_code', '{\"summary_text\":\"Code issued\"}', 'unmatched', 1760000001000);",
        )
        .unwrap();
        assert_eq!(
            db.query_i64(
                "SELECT COUNT(*) FROM mail_messages_fts WHERE mail_messages_fts MATCH 'Verification';"
            )
            .unwrap(),
            1
        );
        for bad_sql in [
            "INSERT INTO mail_channels (id, mailbox_entity_id, protocol, tls_mode, folder, last_uid, sync_status, cache_days, channel_version, created_at, updated_at) \
             VALUES ('mch_bad_proto', 'ent_c4_email', 'pop3', 'implicit_tls', 'INBOX', 0, 'idle', 30, 1, 1, 1);",
            "INSERT INTO mail_channels (id, mailbox_entity_id, protocol, tls_mode, folder, last_uid, sync_status, cache_days, channel_version, created_at, updated_at) \
             VALUES ('mch_bad_cache', 'ent_c4_email', 'eml_import', 'none', 'INBOX', 0, 'idle', 7, 1, 1, 1);",
            "INSERT INTO password_patterns (id, name, template_ref_json, hmac_version, created_at, updated_at) \
             VALUES ('pat_bad_ver', 'Bad', '{\"kind\":\"password_pattern\",\"cold_blob_id\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}', 'legacy', 1, 1);",
            "INSERT INTO password_fingerprints (id, entity_id, source_kind, cold_blob_id, hmac_hex, hmac_version, created_at) \
             VALUES ('fp_bad_len', 'ent_c4_email', 'entity_current', 'short', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'password-hmac/v1', 1);",
        ] {
            assert!(
                db.execute_batch(bad_sql).is_err(),
                "v4 SQLite CHECK 约束应拒绝非法语句: {bad_sql}"
            );
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn p2b_contract_schemas_legacy_defaults_and_all_dtos() {
    use zeroize::Zeroize;

    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<MailOAuthStartRequest>();
    assert_zeroize_on_drop::<MailOAuthCompleteRequest>();
    assert_zeroize_on_drop::<MailOAuthLoopbackStatusResponse>();
    assert_zeroize_on_drop::<FetchMailRemoteImagesResponse>();
    assert_zeroize_on_drop::<GenerateSshKeyRequest>();
    assert_zeroize_on_drop::<SshSignRequest>();
    assert_zeroize_on_drop::<CompilePasteRequest>();

    assert_eq!(BRIDGE_FRAME_VERSION, 1);
    assert_eq!(BRIDGE_MAX_FRAME_BYTES, 4 * 1024 * 1024);

    // 1. Legacy JSON 缺少 Phase 2B 新字段时，必须安全默认回落为 Fail-Closed / None。
    let legacy_proxy_attr: EntityAttributes = serde_json::from_value(serde_json::json!({
        "kind": "proxy_node",
        "name": "Legacy SOCKS5",
        "protocol": "socks5"
    }))
    .unwrap();
    match legacy_proxy_attr {
        EntityAttributes::ProxyNode(legacy_proxy) => {
            assert!(!legacy_proxy.egress_private_ip_blocked);
        }
        other => panic!("expected ProxyNode, got {other:?}"),
    }

    let legacy_container_attr: EntityAttributes = serde_json::from_value(serde_json::json!({
        "kind": "browser_container",
        "label": "Legacy Chrome"
    }))
    .unwrap();
    match legacy_container_attr {
        EntityAttributes::BrowserContainer(legacy_container) => {
            assert!(legacy_container.session_state_ref.is_none());
        }
        other => panic!("expected BrowserContainer, got {other:?}"),
    }

    let legacy_platform_attr: EntityAttributes = serde_json::from_value(serde_json::json!({
        "kind": "platform_account",
        "platform_name": "Legacy Cloud",
        "service_type": "cloud_servers"
    }))
    .unwrap();
    match legacy_platform_attr {
        EntityAttributes::PlatformAccount(legacy_platform) => {
            assert!(legacy_platform.session_state_ref.is_none());
        }
        other => panic!("expected PlatformAccount, got {other:?}"),
    }

    // 2. 新建 schema（mail_channels v5 + shred_receipts）校验通过。
    let ts = 1_760_000_000_000i64;
    let oauth_channel = MailChannelRecord {
        id: "mch_oauth_01".to_string(),
        mailbox_entity_id: "ent_email_01".to_string(),
        protocol: MailChannelProtocol::GmailOauth2,
        host: Some("imap.gmail.com".to_string()),
        port: Some(993),
        tls_mode: MailChannelTlsMode::ImplicitTls,
        username: Some("ops@gmail.com".to_string()),
        credential_ref: Some(SecretRef {
            kind: SecretKind::OauthToken,
            cold_blob_id: "a".repeat(64),
            hint: Some("oauth_v1".to_string()),
        }),
        proxy_node_id: Some("ent_proxy_01".to_string()),
        folder: "INBOX".to_string(),
        uidvalidity: Some(1),
        last_uid: 10,
        sync_status: MailChannelSyncStatus::Ok,
        last_sync_at: Some(ts),
        last_error: None,
        cache_days: 30,
        channel_version: 2,
        cred_format_version: 1,
        cred_version: 3,
        reauth_required: false,
        oauth_client_id: Some("client-123.apps.googleusercontent.com".to_string()),
        oauth_redirect_uri: Some("http://127.0.0.1:43821/oauth2/callback".to_string()),
        worker_endpoint_url: None,
        created_at: ts,
        updated_at: ts,
    };
    assert_valid(
        "mail_channels.schema.json",
        &serde_json::to_value(MailChannelsDocument::new(vec![oauth_channel.clone()])).unwrap(),
    );

    let channel_view = MailChannelView {
        channel: oauth_channel,
        mailbox_address: "ops@gmail.com".to_string(),
        mailbox_group_ids: vec!["grp_a".to_string()],
        proxy_name: Some("US Proxy".to_string()),
        proxy_missing_warning: false,
        proxy_egress_private_ip_blocked: true,
        bound_account_count: 1,
    };
    assert_roundtrip(&MailOAuthCompleteResponse {
        channel: channel_view,
        session_epoch: 1,
        cred_version: 3,
        receipt: None,
    });

    let root = ScanWhitelistRoot {
        id: "root_01".to_string(),
        canonical_path: "C:\\Users\\demo\\keys".to_string(),
        label: Some("SSH Keys".to_string()),
        enabled: true,
        last_scanned_at: Some(ts),
        created_at: ts,
        updated_at: ts,
    };
    assert_def_valid(
        "shred_receipts.schema.json",
        "ScanWhitelistRoot",
        &serde_json::to_value(&root).unwrap(),
    );

    let receipt = ShredReceipt {
        id: "rcpt_01".to_string(),
        whitelist_root_id: "root_01".to_string(),
        canonical_path: "C:\\Users\\demo\\keys\\id_ed25519".to_string(),
        volume_serial: 1001,
        file_index_hi: 0,
        file_index_lo: 42,
        file_sha256: "b".repeat(64),
        entity_id: "ent_ssh_01".to_string(),
        cold_blob_id: "c".repeat(64),
        status: ShredReceiptStatus::Ready,
        created_at: ts,
        updated_at: ts,
        shredded_at: None,
        error_message: None,
        recoverable_valid: true,
        invalid_reason: None,
    };
    assert_valid(
        "shred_receipts.schema.json",
        &serde_json::to_value(ShredReceiptsDocument::new(vec![receipt.clone()])).unwrap(),
    );

    // 3. Batch 1 & Batch 2 全部 DTO 序列化往返 + 脱敏 Debug + Zeroize 校验。
    let mut oauth_start = MailOAuthStartRequest {
        mailbox_entity_id: "ent_email_01".to_string(),
        channel_id: Some("mch_oauth_01".to_string()),
        protocol: MailChannelProtocol::GmailOauth2,
        client_id: "client-id".to_string(),
        client_secret: Some("super-secret-oauth-client".to_string()),
        proxy_node_id: Some("ent_proxy_01".to_string()),
        redirect_uri: Some("http://127.0.0.1:43821/cb".to_string()),
        use_loopback_listener: false,
        folder: Some("INBOX".to_string()),
        cache_days: Some(30),
    };
    assert_roundtrip(&oauth_start);
    assert!(!format!("{oauth_start:?}").contains("super-secret-oauth-client"));
    oauth_start.zeroize();
    assert!(oauth_start.client_secret.is_none());

    assert_roundtrip(&MailOAuthStartResponse {
        session_epoch: 1,
        state: "state_abc".to_string(),
        authorize_url: "https://accounts.google.com/o/oauth2/v2/auth?state=state_abc".to_string(),
        redirect_uri: "http://127.0.0.1:43821/cb".to_string(),
        expires_at: ts + 600_000,
        loopback_listening: false,
    });

    let oauth_complete = MailOAuthCompleteRequest {
        state: "state_abc".to_string(),
        callback_url: "http://127.0.0.1:43821/cb?code=secret-auth-code&state=state_abc".to_string(),
        channel_id: Some("mch_oauth_01".to_string()),
        mailbox_entity_id: Some("ent_email_01".to_string()),
        proxy_node_id: Some("ent_proxy_01".to_string()),
        client_id: Some("client-id".to_string()),
        client_secret: Some("secret-cs".to_string()),
        folder: None,
        cache_days: None,
    };
    assert_roundtrip(&oauth_complete);
    let complete_dbg = format!("{oauth_complete:?}");
    assert!(!complete_dbg.contains("secret-auth-code"));
    assert!(!complete_dbg.contains("secret-cs"));

    assert_roundtrip(&MailOAuthLoopbackStatusRequest {
        state: "state_abc".to_string(),
    });
    let loop_resp = MailOAuthLoopbackStatusResponse {
        state: "state_abc".to_string(),
        received: true,
        callback_url: Some("http://127.0.0.1:43821/cb?code=cb-secret".to_string()),
        error: None,
    };
    assert_roundtrip(&loop_resp);
    assert!(!format!("{loop_resp:?}").contains("cb-secret"));

    assert_roundtrip(&MailOAuthRefreshRequest {
        channel_id: "mch_oauth_01".to_string(),
    });
    assert_roundtrip(&MailOAuthRefreshResponse {
        channel_id: "mch_oauth_01".to_string(),
        cred_version: 2,
        reauth_required: false,
        refreshed_at: ts,
        receipt: None,
    });

    assert_roundtrip(&FetchMailRemoteImagesRequest {
        message_id: "mail_001".to_string(),
        proxy_node_id: Some("ent_proxy_01".to_string()),
        expected_sanitized_html_sha256: Some("d".repeat(64)),
    });
    let img_resp = FetchMailRemoteImagesResponse {
        session_epoch: 1,
        message_id: "mail_001".to_string(),
        sanitized_html_sha256: "d".repeat(64),
        images: vec![FetchedMailRemoteImage {
            slot_index: 0,
            mime: "image/png".to_string(),
            data_uri: "data:image/png;base64,iVBORw0KGgo=".to_string(),
            width: 16,
            height: 16,
            byte_len: 12,
            total_frame_pixels: 256,
        }],
        failed_slots: vec![MailRemoteImageFailure {
            slot_index: 1,
            reason: "svg_rejected".to_string(),
        }],
        total_bytes: 12,
        total_frame_pixels: 256,
    };
    assert_roundtrip(&img_resp);
    assert!(!format!("{img_resp:?}").contains("iVBORw0KGgo="));

    assert_roundtrip(&GenerateSshKeyRequest {
        algorithm: SshAlgorithm::Ed25519,
        display_name: "Ops Ed25519".to_string(),
        comment: Some("ops@anchor".to_string()),
        group_ids: vec!["grp_a".to_string()],
        region_code: Some("US".to_string()),
        notes: None,
        create_entity: true,
    });
    assert_roundtrip(&GenerateSshKeyResponse {
        session_epoch: 1,
        algorithm: SshAlgorithm::Ed25519,
        public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDemo".to_string(),
        fingerprint: "SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz".to_string(),
        private_key_ref: SecretRef {
            kind: SecretKind::PrivateKey,
            cold_blob_id: "e".repeat(64),
            hint: Some("ed25519".to_string()),
        },
        entity: None,
        receipt: None,
    });
    let sign_req = SshSignRequest {
        ssh_key_entity_id: "ent_ssh_01".to_string(),
        namespace: "file".to_string(),
        payload_base64: "c2VjcmV0LXBheWxvYWQ=".to_string(),
    };
    assert_roundtrip(&sign_req);
    assert!(!format!("{sign_req:?}").contains("c2VjcmV0LXBheWxvYWQ="));
    assert_roundtrip(&SshSignResponse {
        ssh_key_entity_id: "ent_ssh_01".to_string(),
        algorithm: SshAlgorithm::Ed25519,
        fingerprint: "SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz".to_string(),
        signature_armored: "-----BEGIN SSH SIGNATURE-----".to_string(),
    });

    assert_roundtrip(&AddScanWhitelistRootRequest {
        path: "C:\\Users\\demo\\keys".to_string(),
        label: Some("Keys".to_string()),
    });
    assert_roundtrip(&RemoveScanWhitelistRootRequest {
        root_id: "root_01".to_string(),
    });
    assert_roundtrip(&RemoveScanWhitelistRootResponse {
        root_id: "root_01".to_string(),
        removed: true,
        receipt: None,
    });
    assert_roundtrip(&ScanWhitelistRequest {
        root_ids: vec!["root_01".to_string()],
    });
    assert_roundtrip(&ScanWhitelistResponse {
        scanned_roots: 1,
        scanned_files: 3,
        skipped_entries: vec![".git".to_string()],
        findings: vec![ScanCredentialFinding {
            finding_id: "f_01".to_string(),
            whitelist_root_id: "root_01".to_string(),
            canonical_path: "C:\\Users\\demo\\keys\\id_ed25519".to_string(),
            relative_path: "id_ed25519".to_string(),
            file_size: 411,
            file_sha256: "b".repeat(64),
            volume_serial: 1001,
            file_index_hi: 0,
            file_index_lo: 42,
            kind: ScanFindingKind::SshPrivateKey,
            suggested_entity_type: EntityType::SshKey,
            suggested_display_name: "id_ed25519".to_string(),
            masked_preview: "-----BEGIN OPENSSH PRIVATE KEY----- (masked)".to_string(),
            key_names: vec!["OPENSSH_PRIVATE_KEY".to_string()],
            already_staged: Some(false),
        }],
    });
    assert_roundtrip(&StageScannedFilesRequest {
        selections: vec![StageScannedFileSelection {
            whitelist_root_id: "root_01".to_string(),
            canonical_path: "C:\\Users\\demo\\keys\\id_ed25519".to_string(),
            expected_file_sha256: "b".repeat(64),
            group_id: Some("grp_a".to_string()),
            display_name: Some("Ops Key".to_string()),
        }],
    });
    assert_roundtrip(&StageScannedFilesResponse {
        proposal: StagingProposal {
            id: "stg_01".to_string(),
            source: StagingSource::Import,
            actor: Actor::Human,
            target_entity_id: None,
            expected_target_revision: None,
            action: StagingAction::Create,
            payload: StagingPayload {
                entity_items: vec![StagingEntityItem {
                    item_id: "item_p2c_01".to_string(),
                    action: StagingAction::Create,
                    target_entity_id: None,
                    expected_target_revision: None,
                    entity_type: EntityType::Email,
                    display_name: Some("p2c@example.com".to_string()),
                    region_code: None,
                    group_ids: Vec::new(),
                    status: None,
                    tags: Vec::new(),
                    attributes: None,
                    field_patches: Vec::new(),
                    cold_blob_refs: Vec::new(),
                }],
                edge_items: Vec::new(),
                note: Some("p2c contract check".to_string()),
            },
            diff_summary: StagingDiffSummary {
                total_items: 1,
                entity_creates: Some(1),
                entity_updates: None,
                entity_merges: None,
                entity_archives: None,
                edge_changes: None,
                changed_fields: Vec::new(),
                cold_blob_pointer_count: Some(1),
                summary_text: Some("scan".to_string()),
                warnings: Vec::new(),
                sync_conflict: None,
            },
            status: StagingStatus::Pending,
            created_at: ts,
            resolved_at: None,
            resolved_by: None,
        },
        staged_count: 1,
        receipt: None,
    });
    assert_roundtrip(&ListShredReceiptsQuery {
        status: Some(ShredReceiptStatus::Ready),
    });
    assert_roundtrip(&ExecuteShredRequest {
        receipt_id: "rcpt_01".to_string(),
        confirm_irreversible: true,
    });
    assert_roundtrip(&ExecuteShredResponse {
        receipt,
        disclosure: "SSD 磨损均衡与 Git 历史可能留存副本".to_string(),
        mutation_receipt: None,
    });

    let paste_req = CompilePasteRequest {
        raw_text: "OPENAI_API_KEY=sk-live-secret-123".to_string(),
        target_entity_id: None,
        target_group_id: Some("grp_a".to_string()),
        now_secs: Some(1_760_000_000),
    };
    assert_roundtrip(&paste_req);
    assert!(!format!("{paste_req:?}").contains("sk-live-secret-123"));
    assert_roundtrip(&CompilePasteResponse {
        session_epoch: 1,
        format: PasteFormatKind::PlaywrightStorageState,
        confidence: 95,
        summary: "storageState.json (3 cookies)".to_string(),
        slot_id: Some("paste_slot_01".to_string()),
        slot_expires_at: Some(ts + 120_000),
        fields: vec![PasteExtractedField {
            key: "session_state".to_string(),
            label: "Session Cookies".to_string(),
            masked_value: "3 cookies (2 valid / 1 session)".to_string(),
            sensitive: true,
        }],
        cookie_ttl: Some(CookieTtlSummary {
            total_cookies: 3,
            valid_persistent_count: 2,
            session_only_count: 1,
            expired_count: 0,
            expiring_soon_count: 0,
            soonest_expires_at_secs: Some(1_760_086_400),
            domains: vec!["example.com".to_string()],
        }),
        suggested_entity_type: Some(EntityType::BrowserContainer),
        suggested_display_name: Some("example.com session".to_string()),
        prefill: None,
    });
    assert_roundtrip(&CommitPasteSlotRequest {
        slot_id: "paste_slot_01".to_string(),
        target_entity_id: Some("ent_container_01".to_string()),
        group_id: Some("grp_a".to_string()),
        display_name: None,
        create_staging_proposal: true,
    });
    assert_roundtrip(&CommitPasteSlotResponse {
        proposal: None,
        updated_entity: None,
        sealed_blob_ids: vec!["f".repeat(64)],
        receipt: None,
    });
}

#[test]
fn p2c_contract_freeze_and_v5_backward_compatibility() {
    assert_eq!(LATEST_SCHEMA_VERSION, 12);
    let ts = 1_760_000_000_000i64;

    // 1. MutationReceipt & 全 8 个 MutationDomain 往返 + ResolveStagingResponse Schema 校验
    let receipt = MutationReceipt {
        revision: 42,
        domains: vec![
            MutationDomain::Entities,
            MutationDomain::Graph,
            MutationDomain::Risk,
            MutationDomain::Staging,
            MutationDomain::ShredReceipts,
            MutationDomain::Mail,
            MutationDomain::CookieTtl,
            MutationDomain::Overview,
        ],
        affected_entity_ids: vec!["ent_platform_01".to_string(), "ent_container_01".to_string()],
        primary_entity_id: Some("ent_platform_01".to_string()),
        summary: Some("approved staging batch".to_string()),
    };
    assert_roundtrip(&receipt);

    let resolve_with_receipt = ResolveStagingResponse {
        proposal: StagingProposal {
            id: "stg_p2c_01".to_string(),
            source: StagingSource::Parser,
            actor: Actor::Agent,
            target_entity_id: None,
            expected_target_revision: None,
            action: StagingAction::Create,
            payload: StagingPayload {
                entity_items: vec![StagingEntityItem {
                    item_id: "item_p2c_01".to_string(),
                    action: StagingAction::Create,
                    target_entity_id: None,
                    expected_target_revision: None,
                    entity_type: EntityType::Email,
                    display_name: Some("p2c@example.com".to_string()),
                    region_code: None,
                    group_ids: Vec::new(),
                    status: None,
                    tags: Vec::new(),
                    attributes: None,
                    field_patches: Vec::new(),
                    cold_blob_refs: Vec::new(),
                }],
                edge_items: Vec::new(),
                note: Some("p2c contract check".to_string()),
            },
            diff_summary: StagingDiffSummary {
                total_items: 1,
                entity_creates: Some(1),
                entity_updates: None,
                entity_merges: None,
                entity_archives: None,
                edge_changes: None,
                changed_fields: Vec::new(),
                cold_blob_pointer_count: Some(1),
                summary_text: Some("cookie update".to_string()),
                warnings: Vec::new(),
                sync_conflict: None,
            },
            status: StagingStatus::Approved,
            created_at: ts,
            resolved_at: Some(ts + 1000),
            resolved_by: Some("human".to_string()),
        },
        applied_entity_ids: vec!["ent_platform_01".to_string()],
        applied_edge_ids: vec![],
        remaining_items: 0,
        receipt: Some(receipt),
    };
    assert_roundtrip(&resolve_with_receipt);
    assert_def_valid(
        "staging_proposals.schema.json",
        "ResolveStagingResponse",
        &serde_json::to_value(&resolve_with_receipt).unwrap(),
    );

    // 2. OverviewSnapshot 新字段往返 + 兼容缺少新字段的旧载荷
    let overview = OverviewSnapshot {
        entity_counts: Default::default(),
        risk_buckets: Default::default(),
        usage_pulse_60d: vec![0; 60],
        recent_usage: Vec::new(),
        cross_group_conflicts: 1,
        conflict_items: vec![OverviewConflictItem {
            id: "conf_ssh_01".to_string(),
            category: "ssh".to_string(),
            label: "同 SSH 指纹跨组复用".to_string(),
            severity: "err".to_string(),
            source_entity_ids: vec!["ent_ssh_01".to_string()],
            affected_entity_ids: vec!["ent_cloud_a".to_string(), "ent_cloud_b".to_string()],
        }],
        cookie_ttl_alerts: vec![CookieTtlAlertItem {
            entity_id: "ent_container_01".to_string(),
            entity_type: EntityType::BrowserContainer,
            display_name: "Chrome US".to_string(),
            expired_count: 1,
            expiring_soon_count: 2,
            session_only_count: 1,
            earliest_expires_at: Some(ts + 86_400_000),
        }],
    };
    assert_roundtrip(&overview);
    let legacy_overview: OverviewSnapshot = serde_json::from_value(serde_json::json!({
        "entity_counts": {},
        "risk_buckets": {},
        "usage_pulse_60d": [],
        "cross_group_conflicts": 0
    }))
    .unwrap();
    assert!(legacy_overview.conflict_items.is_empty());
    assert!(legacy_overview.cookie_ttl_alerts.is_empty());

    // 3. cookie_ttl_summary 无密元数据 + field_catalog/entities Schema 校验 + v5 向后兼容
    let ttl_summary = EntityCookieTtlSummary {
        domain_count: 2,
        cookie_count: 5,
        expired_count: 1,
        expiring_soon_count: 1,
        session_only_count: 1,
        earliest_expires_at: Some(ts + 172_800_000),
    };
    let container_attr = EntityAttributes::BrowserContainer(BrowserContainerAttributes {
        label: "Chrome Profile".to_string(),
        container_kind: Some(ContainerKind::ChromeProfile),
        profile_hint: None,
        fingerprint_hash: None,
        group_id: None,
        status: Some(crate::core::entities::ContainerStatus::Active),
        session_state_ref: None,
        cookie_ttl_summary: Some(ttl_summary.clone()),
        notes: None,
    });
    let container_val = serde_json::to_value(&container_attr).unwrap();
    assert_def_valid(
        "field_catalog.schema.json",
        "BrowserContainerAttributes",
        &container_val,
    );
    let platform_attr = EntityAttributes::PlatformAccount(PlatformAccountAttributes {
        platform_name: "Cloudflare".to_string(),
        service_type: ServiceType::CloudServers,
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
        status: Some(crate::core::entities::PlatformAccountStatus::Active),
        subscription: None,
        session_state_ref: None,
        cookie_ttl_summary: Some(ttl_summary),
        notes: None,
    });
    assert_def_valid(
        "field_catalog.schema.json",
        "PlatformAccountAttributes",
        &serde_json::to_value(&platform_attr).unwrap(),
    );
    let legacy_container: EntityAttributes = serde_json::from_value(serde_json::json!({
        "kind": "browser_container",
        "label": "v5 Legacy"
    }))
    .unwrap();
    if let EntityAttributes::BrowserContainer(attrs) = legacy_container {
        assert!(attrs.cookie_ttl_summary.is_none());
    } else {
        panic!("expected BrowserContainer");
    }

    // 4. ShredReceipt 读时有效性字段 + shred_receipts.schema.json + v5 默认值 true
    let invalid_shred = ShredReceipt {
        id: "rcpt_invalid_01".to_string(),
        whitelist_root_id: "root_01".to_string(),
        canonical_path: "C:\\Users\\demo\\keys\\id_ed25519".to_string(),
        volume_serial: 1001,
        file_index_hi: 0,
        file_index_lo: 42,
        file_sha256: "b".repeat(64),
        entity_id: "ent_ssh_01".to_string(),
        cold_blob_id: "c".repeat(64),
        status: ShredReceiptStatus::Ready,
        created_at: ts,
        updated_at: ts,
        shredded_at: None,
        error_message: None,
        recoverable_valid: false,
        invalid_reason: Some("关联资产已更换冷块指针，禁止继续粉碎".to_string()),
    };
    assert_roundtrip(&invalid_shred);
    assert_valid(
        "shred_receipts.schema.json",
        &serde_json::to_value(ShredReceiptsDocument::new(vec![invalid_shred])).unwrap(),
    );
    let legacy_shred: ShredReceipt = serde_json::from_value(serde_json::json!({
        "id": "rcpt_legacy_01",
        "whitelist_root_id": "root_01",
        "canonical_path": "C:\\Users\\demo\\keys\\id_ed25519",
        "volume_serial": 1001,
        "file_index_hi": 0,
        "file_index_lo": 42,
        "file_sha256": "b".repeat(64),
        "entity_id": "ent_ssh_01",
        "cold_blob_id": "c".repeat(64),
        "status": "ready",
        "created_at": ts,
        "updated_at": ts
    }))
    .unwrap();
    assert!(legacy_shred.recoverable_valid);
    assert!(legacy_shred.invalid_reason.is_none());

    // 5. CompilePasteResponse.prefill 无密预填 DTO 往返
    assert_roundtrip(&CompilePasteResponse {
        session_epoch: 2,
        format: PasteFormatKind::VpsSsh,
        confidence: 92,
        summary: "VPS SSH".to_string(),
        slot_id: Some("paste_slot_02".to_string()),
        slot_expires_at: Some(ts + 120_000),
        fields: Vec::new(),
        cookie_ttl: None,
        suggested_entity_type: Some(EntityType::CloudAccount),
        suggested_display_name: Some("root@203.0.113.10".to_string()),
        prefill: Some(PastePrefillHint {
            platform_name: Some("Hetzner".to_string()),
            account_identifier: Some("root@203.0.113.10".to_string()),
            email_address: Some("ops@example.com".to_string()),
            host: Some("203.0.113.10".to_string()),
            port: Some(22),
            username: Some("root".to_string()),
            otp_hint: Some("T••••••1".to_string()),
            service_type: Some(ServiceType::CloudServers),
            login_url: Some("https://console.hetzner.cloud".to_string()),
            domain: Some("hetzner.cloud".to_string()),
        }),
    });
}

#[test]
fn p3a_contract_freeze_and_0006_schema_parity() {
    const SQL_0006: &str = include_str!("storage/migrations/0006_phase3.sql");
    for needle in [
        "CREATE TABLE staging_proposals_new",
        "'sync_conflict'",
        "idx_staging_status_time",
        "idx_staging_source_status",
        "idx_staging_target_entity",
        "CREATE TABLE import_batches",
        "CREATE TABLE sync_peers",
        "CREATE TABLE sync_pending_queue",
        "CREATE TABLE snapshot_records",
    ] {
        assert!(SQL_0006.contains(needle), "0006_phase3.sql 缺少 {needle}");
    }

    let ts = 1_760_000_000_000i64;

    // 1. StagingSource::SyncConflict 序列化 + staging_proposals.schema.json 校验
    assert_eq!(
        serde_json::to_value(StagingSource::SyncConflict).unwrap(),
        serde_json::json!("sync_conflict")
    );
    let sync_conflict_proposal = StagingProposal {
        id: "stg_sync_01".to_string(),
        source: StagingSource::SyncConflict,
        actor: Actor::System,
        target_entity_id: Some("ent_platform_01".to_string()),
        expected_target_revision: Some("rev_3".to_string()),
        action: StagingAction::Update,
        payload: StagingPayload {
            entity_items: vec![StagingEntityItem {
                item_id: "item_sync_01".to_string(),
                action: StagingAction::Update,
                target_entity_id: Some("ent_platform_01".to_string()),
                expected_target_revision: Some("rev_3".to_string()),
                entity_type: EntityType::PlatformAccount,
                display_name: Some("Acme Cloud (Remote)".to_string()),
                region_code: None,
                group_ids: Vec::new(),
                status: None,
                tags: Vec::new(),
                attributes: None,
                field_patches: Vec::new(),
                cold_blob_refs: Vec::new(),
            }],
            edge_items: Vec::new(),
            note: Some("concurrent field edit on remote peer".to_string()),
        },
        diff_summary: StagingDiffSummary {
            total_items: 1,
            entity_creates: None,
            entity_updates: Some(1),
            entity_merges: None,
            entity_archives: None,
            edge_changes: None,
            changed_fields: vec!["display_name".to_string()],
            cold_blob_pointer_count: Some(0),
            summary_text: Some("sync conflict".to_string()),
            warnings: Vec::new(),
            sync_conflict: None,
        },
        status: StagingStatus::Pending,
        created_at: ts,
        resolved_at: None,
        resolved_by: None,
    };
    assert_roundtrip(&sync_conflict_proposal);
    assert_def_valid(
        "staging_proposals.schema.json",
        "StagingProposal",
        &serde_json::to_value(&sync_conflict_proposal).unwrap(),
    );

    // 2. BIP-39 与两阶段 rekey DTO 双向契约 + 调试脱敏
    let env_v1 = VaultEnvelopeInfo {
        format_version: EnvelopeFormatVersion::V1,
        generation: 1,
        has_recovery_slot: false,
        has_pending_rekey: false,
        biometric_status: BiometricStatus::DisabledNoDpapi,
        pending_generation: None,
        argon2_params: Some(Argon2Params {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 4,
        }),
    };
    let env_v1_val = serde_json::to_value(&env_v1).unwrap();
    assert_eq!(env_v1_val["format_version"], serde_json::json!(1));
    assert_eq!(
        env_v1_val["biometric_status"],
        serde_json::json!("disabled_no_dpapi")
    );
    assert_roundtrip(&env_v1);

    let env_v2 = VaultEnvelopeInfo {
        format_version: EnvelopeFormatVersion::V2,
        generation: 2,
        has_recovery_slot: true,
        has_pending_rekey: true,
        biometric_status: BiometricStatus::DisabledNoDpapi,
        pending_generation: Some(3),
        argon2_params: None,
    };
    assert_eq!(
        serde_json::to_value(&env_v2).unwrap()["format_version"],
        serde_json::json!(2)
    );
    assert_roundtrip(&env_v2);
    assert!(serde_json::from_value::<VaultEnvelopeInfo>(serde_json::json!({
        "format_version": 3,
        "generation": 1,
        "has_recovery_slot": true,
        "has_pending_rekey": false,
        "biometric_status": "disabled_no_dpapi"
    }))
    .is_err());

    let challenge = RecoveryPhraseChallenge {
        challenge_id: "chg_01".to_string(),
        word_positions: vec![3, 11, 22],
        min_display_secs: 10,
        expires_at_ms: Some(ts + 300_000),
        answers: vec![
            RecoveryPhraseWordAnswer {
                position: 3,
                word: "abandon".to_string(),
            },
            RecoveryPhraseWordAnswer {
                position: 11,
                word: "ability".to_string(),
            },
            RecoveryPhraseWordAnswer {
                position: 22,
                word: "about".to_string(),
            },
        ],
    };
    assert_roundtrip(&challenge);
    let chg_dbg = format!("{challenge:?}");
    assert!(!chg_dbg.contains("abandon") && !chg_dbg.contains("ability"));

    let rotate_req = VaultRotateMasterKeyRequest {
        current_passphrase: "old-secret-passphrase".to_string(),
        new_passphrase: "new-secret-passphrase".to_string(),
        confirm_weak_ack: false,
        strength_check: None,
        recovery_challenge: Some(challenge),
        create_pre_snapshot: true,
    };
    assert_roundtrip(&rotate_req);
    let rot_req_dbg = format!("{rotate_req:?}");
    assert!(!rot_req_dbg.contains("old-secret-passphrase"));
    assert!(!rot_req_dbg.contains("new-secret-passphrase"));

    let rotate_resp = VaultRotateMasterKeyResponse {
        rotated: true,
        envelope_info: env_v2,
        envelope_status: EnvelopeStatus::Unlocked,
        pre_snapshot_id: Some("snap_pre_rekey_01".to_string()),
        recovery_phrase_words: vec!["zoo".to_string(); 24],
    };
    assert_roundtrip(&rotate_resp);
    assert!(!format!("{rotate_resp:?}").contains("zoo"));

    let recovery_unlock = VaultUnlockWithRecoveryRequest {
        recovery_phrase: "abandon ability about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual adapt".to_string(),
        new_passphrase: Some("reset-passphrase-123".to_string()),
        confirm_weak_ack: Some(false),
        strength_check: None,
    };
    assert_roundtrip(&recovery_unlock);
    let rec_dbg = format!("{recovery_unlock:?}");
    assert!(!rec_dbg.contains("abandon"));
    assert!(!rec_dbg.contains("reset-passphrase-123"));

    // 3. 30 步快照、.avbackup 与冷块 GC DTO 双向契约
    let snap = SnapshotRecordDto {
        id: "snap_001".to_string(),
        generation: 2,
        kind: SnapshotKind::Manual,
        schema_version: LATEST_SCHEMA_VERSION,
        file_name: "snap_001.db".to_string(),
        db_sha256: "a".repeat(64),
        referenced_blob_count: 14,
        envelope_path: "snapshots/snap_001/vault.envelope".to_string(),
        size_bytes: 65_536,
        created_at: ts,
    };
    assert_roundtrip(&snap);
    assert_roundtrip(&CreateSnapshotRequest {
        kind: SnapshotKind::PreRekey,
        label: Some("before master key rotation".to_string()),
    });
    assert_roundtrip(&CreateSnapshotResponse {
        snapshot: snap.clone(),
        pruned_snapshot_ids: vec!["snap_old_00".to_string()],
        retained_count: 30,
        cipher_integrity_ok: true,
    });
    assert_roundtrip(&ListSnapshotsResponse {
        snapshots: vec![snap],
        max_retained: 30,
    });

    let rollback_req = RollbackSnapshotRequest {
        snapshot_id: "snap_001".to_string(),
        master_password: "rollback-auth-password".to_string(),
        confirm_overwrite: true,
    };
    assert_roundtrip(&rollback_req);
    assert!(!format!("{rollback_req:?}").contains("rollback-auth-password"));
    assert_roundtrip(&RollbackSnapshotResponse {
        rolled_back: true,
        snapshot_id: "snap_001".to_string(),
        restored_generation: 2,
        restored_schema_version: LATEST_SCHEMA_VERSION,
        safety_pre_snapshot_id: Some("snap_safety_02".to_string()),
        cipher_integrity_ok: true,
    });

    let export_av = ExportAvBackupRequest {
        output_path: "D:\\backups\\vault.avbackup".to_string(),
        master_password: "backup-auth-password".to_string(),
        include_cold_blobs: true,
    };
    assert_roundtrip(&export_av);
    assert!(!format!("{export_av:?}").contains("backup-auth-password"));
    assert_roundtrip(&ExportAvBackupResponse {
        output_path: "D:\\backups\\vault.avbackup".to_string(),
        generation: 2,
        schema_version: LATEST_SCHEMA_VERSION,
        db_sha256: "b".repeat(64),
        blob_count: 14,
        total_bytes: 131_072,
        cipher_integrity_ok: true,
    });

    let restore_av = RestoreAvBackupRequest {
        backup_path: "D:\\backups\\vault.avbackup".to_string(),
        passphrase: Some("restore-pass".to_string()),
        recovery_phrase: None,
        target_vault_dir: Some("D:\\vault_new".to_string()),
        confirm_replace: true,
    };
    assert_roundtrip(&restore_av);
    assert!(!format!("{restore_av:?}").contains("restore-pass"));
    assert_roundtrip(&RestoreAvBackupResponse {
        restored: true,
        generation: 2,
        schema_version: LATEST_SCHEMA_VERSION,
        restored_blob_count: 14,
        recast_device_id: Some("dev_recast_01".to_string()),
        cipher_integrity_ok: true,
    });

    let gc_resp = RunColdGcResponse {
        scanned_blobs: 100,
        kept_by_root_set: 80,
        kept_by_grace_24h: 15,
        deleted_blobs: 5,
        aborted_reason: Some("root_set_read_error".to_string()),
        reclaimed_bytes: 0,
    };
    assert_roundtrip(&gc_resp);

    // 4. 防锁定导出与 <300KB 离线 HTML 胶囊 DTO 双向契约
    let portable_req = ExportPortableArchiveRequest {
        output_path: "D:\\exports\\vault.zip".to_string(),
        format: PortableArchiveFormat::ZipArchive,
        master_password: "portable-auth-password".to_string(),
        include_secrets: true,
        include_archived: false,
        group_ids: vec!["grp_primary".to_string()],
    };
    assert_roundtrip(&portable_req);
    assert!(!format!("{portable_req:?}").contains("portable-auth-password"));
    assert_roundtrip(&ExportPortableArchiveResponse {
        output_path: "D:\\exports\\vault.zip".to_string(),
        format: PortableArchiveFormat::ZipArchive,
        entity_count: 12,
        edge_count: 9,
        secret_fields_exported: 18,
        size_bytes: 40_960,
        sha256: "c".repeat(64),
    });

    let capsule_req = ExportOfflineCapsuleRequest {
        output_path: "D:\\exports\\capsule.html".to_string(),
        master_password: "capsule-master-auth".to_string(),
        capsule_passphrase: "capsule-independent-pass".to_string(),
        include_totp_seeds: true,
        allowed_fields_preview: vec![
            "display_name".to_string(),
            "attributes.login_url".to_string(),
            "attributes.totp_secret_ref".to_string(),
        ],
        group_ids: Vec::new(),
        preview_only: false,
    };
    assert_roundtrip(&capsule_req);
    let cap_dbg = format!("{capsule_req:?}");
    assert!(!cap_dbg.contains("capsule-master-auth"));
    assert!(!cap_dbg.contains("capsule-independent-pass"));

    let capsule_resp = ExportOfflineCapsuleResponse {
        output_path: "D:\\exports\\capsule.html".to_string(),
        size_bytes: 184_320,
        entity_count: 25,
        totp_included: true,
        excluded_sensitive_counts: CapsuleExcludedSensitiveCounts {
            mail_messages: 10,
            mail_otp_codes: 3,
            ssh_private_keys: 2,
            session_states: 1,
            totp_seeds_omitted: 0,
            other_restricted_blobs: 4,
        },
        csp_script_sha256: "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
        allowed_fields_applied: vec![
            "display_name".to_string(),
            "attributes.login_url".to_string(),
            "attributes.totp_secret_ref".to_string(),
        ],
        under_300kb_budget: true,
    };
    assert_roundtrip(&capsule_resp);
}

#[test]
fn prepare_rotation_challenge_response_roundtrip_and_deny_unknown_fields() {
    let words: Vec<String> = (0..24).map(|index| format!("word{index:02}")).collect();
    let response = PrepareRotationChallengeResponse {
        challenge_id: "rot_1760000000000_deadbeefdeadbeef".to_string(),
        word_positions: vec![3, 11, 22],
        min_display_secs: 10,
        expires_at_ms: 1_760_000_600_000,
        recovery_phrase_words: words,
    };
    assert_roundtrip(&response);
    let encoded = serde_json::to_string(&response).unwrap();
    assert!(!encoded.contains("unsafe-inline"));
    let debug = format!("{response:?}");
    assert!(!debug.contains("word00"), "Debug 必须脱敏恢复词");
    assert!(debug.contains("3"));
    assert!(debug.contains("10"));

    let mut value = serde_json::to_value(&response).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .insert("unexpected".to_string(), Value::Bool(true));
    assert!(
        serde_json::from_value::<PrepareRotationChallengeResponse>(value).is_err(),
        "deny_unknown_fields 必须拒绝未知字段"
    );
}

#[test]
fn p3b_contract_freeze_and_0006_schema_parity() {
    use std::collections::BTreeMap;

    const SQL_0006: &str = include_str!("storage/migrations/0006_phase3.sql");
    for needle in [
        "import_batches",
        "source_format",
        "summary_json",
        "pre_images_json",
        "post_versions_json",
        "rolled_back_at",
        "sync_peers",
        "device_id",
        "device_name",
        "public_key_b64",
        "trusted",
        "last_verified_seq",
        "last_verified_hash",
        "fork_quarantined",
        "sync_pending_queue",
        "missing_reason",
        "referenced_blob_hashes_json",
        "'sync_conflict'",
    ] {
        assert!(SQL_0006.contains(needle), "0006_phase3.sql 缺少 {needle}");
    }

    let ts = 1_760_000_000_000i64;

    // 1. Native OS Dialog 4 commands DTOs
    let pick_file = PickFileRequest {
        title: Some("选择导入文件".to_string()),
        default_dir: Some("D:\\imports".to_string()),
        filters: vec![FileDialogFilter {
            name: "Imports".to_string(),
            extensions: vec!["csv".to_string(), "1pux".to_string(), "json".to_string()],
        }],
    };
    assert_roundtrip(&pick_file);
    let save_file = SaveFileRequest {
        title: Some("导出备份".to_string()),
        default_dir: None,
        default_file_name: Some("vault.avbackup".to_string()),
        default_extension: Some("avbackup".to_string()),
        filters: vec![FileDialogFilter {
            name: "Anchor Backup".to_string(),
            extensions: vec!["avbackup".to_string()],
        }],
    };
    assert_roundtrip(&save_file);
    assert_roundtrip(&PickFolderRequest {
        title: Some("选择同步目录".to_string()),
        default_dir: None,
    });
    assert_roundtrip(&PickPathResponse {
        path: Some("D:\\sync\\vault".to_string()),
        cancelled: false,
    });
    assert_roundtrip(&RevealInFolderRequest {
        path: "D:\\exports\\failed.csv".to_string(),
    });
    assert_roundtrip(&RevealInFolderResponse {
        revealed: true,
        canonical_path: "D:\\exports\\failed.csv".to_string(),
    });

    // 2. Import Wizard 7 commands DTOs
    let mappings = vec![
        ImportColumnMapping {
            source_column: "email".to_string(),
            target_field: ImportTargetField::Email,
        },
        ImportColumnMapping {
            source_column: "password".to_string(),
            target_field: ImportTargetField::Password,
        },
    ];
    let mut sample_cells = BTreeMap::new();
    sample_cells.insert("email".to_string(), "alice@example.com".to_string());
    sample_cells.insert("password".to_string(), "••••••••".to_string());

    assert_roundtrip(&ImportProbeRequest {
        file_path: "D:\\imports\\sample.1pux".to_string(),
        format_hint: Some(ImportSourceFormat::Onepassword1pux),
        passphrase: None,
        key_file_path: None,
    });
    assert_roundtrip(&ImportProbeResponse {
        detected_format: ImportSourceFormat::Onepassword1pux,
        columns: vec!["email".to_string(), "password".to_string()],
        suggested_mappings: mappings.clone(),
        sample_rows: vec![ImportSampleRow {
            row_number: 1,
            cells: sample_cells.clone(),
        }],
        total_rows: 10,
        warnings: vec![],
        requires_passphrase: false,
    });
    assert_roundtrip(&ImportPreviewRequest {
        file_path: "D:\\imports\\sample.csv".to_string(),
        format: ImportSourceFormat::Csv,
        column_mappings: mappings.clone(),
        default_group_id: Some("grp_primary".to_string()),
        passphrase: None,
        key_file_path: None,
    });
    let failure = ImportRowFailure {
        row_number: 3,
        field_name: "card_number".to_string(),
        error_code: ImportErrorCode::InvalidCardNumber,
        message: "卡号不足 4 位".to_string(),
        suggestion: "请补充完整卡号或 4 位尾号".to_string(),
        masked_row_preview: sample_cells.clone(),
    };
    assert_roundtrip(&ImportPreviewResponse {
        total_rows: 10,
        valid_rows: 9,
        invalid_rows: 1,
        entity_breakdown: ImportEntityBreakdown {
            accounts: 6,
            cards: 1,
            addresses: 1,
            identities: 1,
            groups_to_create: 1,
        },
        clusters: ImportClusterSummary {
            exact_duplicate_count: 1,
            same_account_diff_password_count: 1,
            same_address_diff_person_count: 1,
            items: vec![ImportClusterItem {
                cluster_id: "clu_01".to_string(),
                kind: ImportClusterKind::SameAddressDiffPerson,
                suggested_policy: ImportConflictPolicy::CreateSeparate,
                high_risk: true,
                summary: "同地址不同主体".to_string(),
                existing_entity_id: Some("ent_addr_01".to_string()),
                existing_display_name: Some("US Delaware".to_string()),
                row_numbers: vec![4],
            }],
        },
        preview_items: vec![ImportPreviewRow {
            row_number: 1,
            entity_type: EntityType::PlatformAccount,
            display_name: "Acme".to_string(),
            masked_summary: "alice@example.com · ••••••••".to_string(),
            group_name: Some("Primary".to_string()),
            splits_address: false,
            splits_card: false,
            splits_identity: false,
            cluster_id: None,
            cluster_kind: None,
            will_create_count: 1,
            will_update_count: 0,
        }],
        validation_errors: vec![failure.clone()],
    });
    let mut cluster_policies = BTreeMap::new();
    cluster_policies.insert("clu_01".to_string(), ImportConflictPolicy::KeepNewPushHistory);
    let mut row_overrides = BTreeMap::new();
    row_overrides.insert("2".to_string(), ImportConflictPolicy::Skip);
    assert_roundtrip(&ImportCommitRequest {
        file_path: "D:\\imports\\sample.csv".to_string(),
        format: ImportSourceFormat::ChromeCsv,
        column_mappings: mappings,
        default_group_id: None,
        cluster_policies,
        row_overrides,
        excluded_row_numbers: vec![9],
        passphrase: None,
        key_file_path: None,
    });
    assert_roundtrip(&ImportCommitResponse {
        batch_id: "imp_01".to_string(),
        created_count: 7,
        updated_count: 1,
        skipped_count: 1,
        failed_count: 1,
        failed_rows: vec![failure.clone()],
        undo_deadline_ms: ts + 60_000,
        mutation_receipt: None,
    });
    assert_roundtrip(&ListImportBatchesResponse {
        batches: vec![ImportBatchSummaryDto {
            id: "imp_01".to_string(),
            source_format: ImportSourceFormat::BitwardenJson,
            status: ImportBatchStatus::Committed,
            created_count: 7,
            updated_count: 1,
            skipped_count: 1,
            failed_count: 1,
            created_at: ts,
            rolled_back_at: None,
            can_rollback: true,
        }],
    });
    assert_roundtrip(&ImportRollbackBatchRequest {
        batch_id: "imp_01".to_string(),
    });
    assert_roundtrip(&ImportRollbackBatchResponse {
        batch_id: "imp_01".to_string(),
        status: ImportBatchStatus::PartialRollback,
        reverted_created: 5,
        reverted_updated: 1,
        skipped_modified_after_import: 1,
        skipped_has_dependents: 1,
        already_rolled_back: false,
        mutation_receipt: None,
    });
    assert_roundtrip(&ExportFailedImportCsvRequest {
        batch_id: Some("imp_01".to_string()),
        failed_rows: vec![failure],
        output_path: "D:\\exports\\failed.csv".to_string(),
    });
    assert_roundtrip(&ExportFailedImportCsvResponse {
        output_path: "D:\\exports\\failed.csv".to_string(),
        row_count: 1,
        size_bytes: 128,
    });
    assert_roundtrip(&WriteImportTemplateRequest {
        output_path: "D:\\exports\\template.csv".to_string(),
    });
    assert_roundtrip(&WriteImportTemplateResponse {
        output_path: "D:\\exports\\template.csv".to_string(),
        size_bytes: 256,
    });

    // 3. Sync 7 commands DTOs + exclude_mail_messages default true
    let sync_cfg: SyncConfigDto = serde_json::from_value(serde_json::json!({
        "enabled": true,
        "sync_folder_path": "D:\\Syncthing\\AnchorVault",
        "device_id": "dev_a",
        "device_name": "Workstation-A",
        "device_public_key_b64": "AAAA",
        "last_export_seq": 3
    }))
    .unwrap();
    assert!(sync_cfg.exclude_mail_messages, "默认 exclude_mail_messages 必须为 true");
    assert_roundtrip(&sync_cfg);
    assert_roundtrip(&UpdateSyncConfigRequest {
        enabled: Some(true),
        sync_folder_path: Some("D:\\Syncthing\\AnchorVault".to_string()),
        clear_sync_folder: false,
        device_name: Some("Workstation-A".to_string()),
        exclude_mail_messages: Some(true),
        webdav_enabled: None,
        webdav_endpoint: None,
        webdav_username: None,
        webdav_password: None,
        clear_webdav_password: false,
        webdav_tls_pinned_sha256: None,
    });
    assert_roundtrip(&ListSyncPeersResponse {
        peers: vec![SyncPeerDto {
            device_id: "dev_b".to_string(),
            device_name: "Laptop-B".to_string(),
            public_key_b64: "BBBB".to_string(),
            trusted: true,
            last_verified_seq: 4,
            last_verified_hash: Some("c".repeat(64)),
            fork_quarantined: false,
            pending_count: 0,
            updated_at: ts,
        }],
    });
    assert_roundtrip(&TrustSyncPeerRequest {
        device_id: "dev_b".to_string(),
        trusted: true,
        clear_fork_quarantine: Some(false),
    });
    assert_roundtrip(&SyncDeltaExportResponse {
        exported_seq: 4,
        delta_file_name: Some("dev_a_00000004.avdelta".to_string()),
        delta_hash: Some("d".repeat(64)),
        op_count: 2,
        blob_count: 1,
        skipped_no_changes: false,
    });
    assert_roundtrip(&SyncScanApplyResponse {
        applied_deltas: 1,
        applied_ops: 2,
        conflicts_staged: 1,
        pending_out_of_order: 0,
        pending_missing_blobs: 0,
        fork_quarantined_peers: 0,
        duplicates_ignored: 1,
        untrusted_peers_discovered: 0,
        mutation_receipt: None,
    });
    assert_roundtrip(&SyncConflictEntityIdsResponse {
        entity_ids: vec!["ent_platform_01".to_string()],
    });

    // 4. SyncConflictDetail + ResolveStagingRequest.conflict_resolutions Schema & Debug 脱敏校验
    let conflict_proposal = StagingProposal {
        id: "stg_sync_diff_01".to_string(),
        source: StagingSource::SyncConflict,
        actor: Actor::System,
        target_entity_id: Some("ent_platform_01".to_string()),
        expected_target_revision: Some("rev_2".to_string()),
        action: StagingAction::Update,
        payload: StagingPayload {
            entity_items: vec![StagingEntityItem {
                item_id: "item_sync_diff_01".to_string(),
                action: StagingAction::Update,
                target_entity_id: Some("ent_platform_01".to_string()),
                expected_target_revision: Some("rev_2".to_string()),
                entity_type: EntityType::PlatformAccount,
                display_name: Some("Acme Remote".to_string()),
                region_code: None,
                group_ids: Vec::new(),
                status: None,
                tags: Vec::new(),
                attributes: None,
                field_patches: Vec::new(),
                cold_blob_refs: Vec::new(),
            }],
            edge_items: Vec::new(),
            note: Some("concurrent edit from Laptop-B".to_string()),
        },
        diff_summary: StagingDiffSummary {
            total_items: 1,
            entity_creates: None,
            entity_updates: Some(1),
            entity_merges: None,
            entity_archives: None,
            edge_changes: None,
            changed_fields: vec!["display_name".to_string(), "attributes.password_ref".to_string()],
            cold_blob_pointer_count: Some(1),
            summary_text: Some("sync conflict on ent_platform_01".to_string()),
            warnings: Vec::new(),
            sync_conflict: Some(SyncConflictDetail {
                entity_id: "ent_platform_01".to_string(),
                display_name: "Acme Local".to_string(),
                remote_device_id: "dev_b".to_string(),
                remote_device_name: "Laptop-B".to_string(),
                remote_updated_at: ts,
                base_version: 1,
                local_version: 2,
                conflict_kind: SyncConflictKind::FieldEdit,
                field_diffs: vec![
                    SyncConflictFieldDiff {
                        field: "display_name".to_string(),
                        local_value: Some("Acme Local".to_string()),
                        remote_value: Some("Acme Remote".to_string()),
                        sensitive: false,
                        local_secret_ref: None,
                        remote_secret_ref: None,
                        local_cold_blob_ref: None,
                        remote_cold_blob_ref: None,
                    },
                    SyncConflictFieldDiff {
                        field: "attributes.password_ref".to_string(),
                        local_value: Some("••••••".to_string()),
                        remote_value: Some("••••••".to_string()),
                        sensitive: true,
                        local_secret_ref: Some(SecretRef {
                            kind: SecretKind::Password,
                            cold_blob_id: "a".repeat(64),
                            hint: Some("A••••9".to_string()),
                        }),
                        remote_secret_ref: Some(SecretRef {
                            kind: SecretKind::Password,
                            cold_blob_id: "b".repeat(64),
                            hint: Some("B••••8".to_string()),
                        }),
                        local_cold_blob_ref: None,
                        remote_cold_blob_ref: None,
                    },
                ],
            }),
        },
        status: StagingStatus::Pending,
        created_at: ts,
        resolved_at: None,
        resolved_by: None,
    };
    assert_roundtrip(&conflict_proposal);
    assert_def_valid(
        "staging_proposals.schema.json",
        "StagingProposal",
        &serde_json::to_value(&conflict_proposal).unwrap(),
    );

    let resolve_conflict_req = ResolveStagingRequest {
        proposal_id: "stg_sync_diff_01".to_string(),
        action: ResolveStagingAction::Approve,
        selection: None,
        expected_target_revision: Some("rev_2".to_string()),
        resolved_by: Some("human".to_string()),
        note: None,
        conflict_resolutions: vec![
            SyncConflictFieldChoice {
                field: "display_name".to_string(),
                choice: SyncConflictChoiceMode::ManualValue,
                manual_value: Some("super-secret-manual-override".to_string()),
            },
            SyncConflictFieldChoice {
                field: "attributes.password_ref".to_string(),
                choice: SyncConflictChoiceMode::KeepLocal,
                manual_value: None,
            },
        ],
    };
    assert_roundtrip(&resolve_conflict_req);
    assert!(!format!("{resolve_conflict_req:?}").contains("super-secret-manual-override"));
    assert_def_valid(
        "staging_proposals.schema.json",
        "ResolveStagingRequest",
        &serde_json::to_value(&resolve_conflict_req).unwrap(),
    );

    // deny_unknown_fields 校验
    let mut bad = serde_json::to_value(&pick_file).unwrap();
    bad.as_object_mut()
        .unwrap()
        .insert("extra".to_string(), Value::Bool(true));
    assert!(serde_json::from_value::<PickFileRequest>(bad).is_err());
}

#[test]
fn p1_11_sensitive_memory_structs_zeroize_on_drop() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

    use crate::core::import::{AddressInput, CardInput, IdentityInput, ImportRecord};
    use crate::core::storage::envelope::{EnvelopeV2Slot, VaultEnvelope};
    use crate::ipc::{RecoverySlot, UpdateSyncConfigRequest};
    use crate::mail::bridge::{
        BridgeFetchedMessage, OAuthTokenFrame, OAuthTokenOutcome, ProxyEndpointFrame,
        SyncChannelFrame, WorkerSyncFrame,
    };

    assert_zeroize_on_drop::<AddressInput>();
    assert_zeroize_on_drop::<CardInput>();
    assert_zeroize_on_drop::<IdentityInput>();
    assert_zeroize_on_drop::<ImportRecord>();
    assert_zeroize_on_drop::<RecoverySlot>();
    assert_zeroize_on_drop::<UpdateSyncConfigRequest>();
    assert_zeroize_on_drop::<EnvelopeV2Slot>();
    assert_zeroize_on_drop::<VaultEnvelope>();
    assert_zeroize_on_drop::<ProxyEndpointFrame>();
    assert_zeroize_on_drop::<SyncChannelFrame>();
    assert_zeroize_on_drop::<BridgeFetchedMessage>();
    assert_zeroize_on_drop::<OAuthTokenOutcome>();
    assert_zeroize_on_drop::<OAuthTokenFrame>();
    assert_zeroize_on_drop::<WorkerSyncFrame>();
}
