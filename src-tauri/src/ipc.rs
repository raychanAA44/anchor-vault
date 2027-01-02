//! CH-02 IPC 请求/响应 DTO。
//!
//! 命名与 `schemas/ch02/*.schema.json` 保持一致；命令层只依赖本文件，
//! 前端不得直接读取 SQLite 或冷块文件。Phase 1A 查询与核心写入已接入
//! SQLCipher 单真源；批 2 暂存闸/风险/图谱入口暂返 `IpcErrorCode::NotImplemented`。

#![allow(dead_code)] // P1A/P1B 契约先行冻结：实现接入前允许未使用 DTO 零告警。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::core::entities::{
    Actor, AppealLogType, AppealStatus, ChangeSource, Checklist, ColdBlobRef, DraftField,
    DraftStatus, Edge, EdgeMetadata, EdgeRelation, Entity, EntityAttributes, EntityType, FormMode,
    MailChannelProtocol, MailChannelRecord, MailChannelSyncStatus, MailChannelTlsMode,
    MailEventClass, MailLinkStatus, PasswordPolicy, Receipt, RiskPropagation, RiskStatus,
    RiskTier, SecretKind, SecretRef, ServiceType, ShredReceiptStatus, SshAlgorithm, TempAsset,
    UsageAction, UsageContext, UsageKind,
};

#[allow(unused_imports)]
pub use crate::core::entities::{
    AppealLog, CookieTtlSummary as EntityCookieTtlSummary, FieldHistoryEntry, Group, IpSnapshot,
    MailMessage, RegistrationDraft, ScanWhitelistRoot, ShredReceipt, UsageEvent,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MutationDomain {
    Entities,
    Graph,
    Risk,
    Staging,
    ShredReceipts,
    Mail,
    CookieTtl,
    Overview,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutationReceipt {
    pub revision: u64,
    #[serde(default)]
    pub domains: Vec<MutationDomain>,
    #[serde(default)]
    pub affected_entity_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

fn default_page_limit() -> u16 {
    50
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default = "default_page_limit")]
    pub limit: u16,
}

impl Default for PageRequest {
    fn default() -> Self {
        Self {
            cursor: None,
            limit: default_page_limit(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page<T> {
    #[serde(default)]
    pub items: Vec<T>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    #[serde(default)]
    pub total: u64,
}

impl<T> Page<T> {
    pub fn empty() -> Self {
        Self {
            items: Vec::new(),
            next_cursor: None,
            total: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntityQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_type: Option<EntityType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<RiskStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_archived: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub only_archived: Option<bool>,
    #[serde(default)]
    pub page: PageRequest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeQuery {
    pub entity_id: String,
    #[serde(default = "default_depth")]
    pub depth: u8,
    #[serde(default)]
    pub relations: Vec<EdgeRelation>,
    #[serde(default)]
    pub page: PageRequest,
}

fn default_depth() -> u8 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailMessageQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mailbox_entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_status: Option<MailLinkStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_class: Option<MailEventClass>,
    #[serde(default)]
    pub page: PageRequest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpSnapshotQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cidr: Option<String>,
    #[serde(default)]
    pub page: PageRequest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageEventQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<UsageAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<UsageKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<UsageContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<i64>,
    #[serde(default)]
    pub page: PageRequest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldHistoryQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_path: Option<String>,
    #[serde(default)]
    pub page: PageRequest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppealLogQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<AppealStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_type: Option<AppealLogType>,
    #[serde(default)]
    pub page: PageRequest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrationDraftQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<DraftStatus>,
    #[serde(default)]
    pub page: PageRequest,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntitySummary {
    pub id: String,
    pub entity_type: EntityType,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_code: Option<String>,
    pub status: RiskStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_ids: Vec<String>,
    pub risk_weight_max: f64,
    pub updated_at: i64,
    /// 仅表示是否存在非空 TOTP 冷块引用，绝不携带 secret / code 明文。
    #[serde(default)]
    pub has_totp: bool,
    /// 非敏主登录标识 / 网址域 / 末 4 位摘要，全量脱敏安全。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskSummary {
    pub max_weight: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<RiskPropagation>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntityDetail {
    pub entity: Entity,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edges: Vec<Edge>,
    pub risk: RiskSummary,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeNeighborhood {
    pub center_id: String,
    pub depth: u8,
    #[serde(default)]
    pub entities: Vec<EntitySummary>,
    #[serde(default)]
    pub edges: Vec<Edge>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskBuckets {
    #[serde(default)]
    pub normal: u64,
    #[serde(default)]
    pub expiring: u64,
    #[serde(default)]
    pub appealing: u64,
    #[serde(default)]
    pub banned: u64,
    #[serde(default)]
    pub risk_hold: u64,
    #[serde(default)]
    pub archived: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverviewConflictItem {
    pub id: String,
    pub category: String,
    pub label: String,
    pub severity: String,
    #[serde(default)]
    pub source_entity_ids: Vec<String>,
    #[serde(default)]
    pub affected_entity_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CookieTtlAlertItem {
    pub entity_id: String,
    pub entity_type: EntityType,
    pub display_name: String,
    #[serde(default)]
    pub expired_count: u32,
    #[serde(default)]
    pub expiring_soon_count: u32,
    #[serde(default)]
    pub session_only_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_expires_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverviewSnapshot {
    #[serde(default)]
    pub entity_counts: BTreeMap<String, u64>,
    #[serde(default)]
    pub risk_buckets: RiskBuckets,
    #[serde(default)]
    pub usage_pulse_60d: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_usage: Vec<UsageEvent>,
    #[serde(default)]
    pub cross_group_conflicts: u64,
    #[serde(default)]
    pub conflict_items: Vec<OverviewConflictItem>,
    #[serde(default)]
    pub cookie_ttl_alerts: Vec<CookieTtlAlertItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailHubSnapshot {
    #[serde(default)]
    pub mailbox_count: u64,
    #[serde(default)]
    pub unread_count: u64,
    #[serde(default)]
    pub pending_link_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultSecurityStatus {
    pub contract_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sqlcipher_version: Option<String>,
    pub sqlite_version: String,
    /// `Some(true)` = 完整通过；`Some(false)` = 校验异常；`None` = 锁屏未开库未检查（`IntegrityUnchecked`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cipher_integrity: Option<bool>,
    pub hot_store: String,
    pub cold_store: String,
    pub locked: bool,
    pub dev_mode: bool,
    pub sqlcipher_wal: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argon2_params: Option<Argon2Params>,
    pub outbound_connections: u32,
    pub envelope_status: EnvelopeStatus,
    pub csp_connect_src: String,
    pub network_policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background_blur_shield: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_on_minimize: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sound_enabled: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseInitResult {
    pub schema_version: i64,
    pub sqlcipher_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressFingerprintRequest {
    pub country_code: String,
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressFingerprintResponse {
    pub algo: String,
    pub normalized: String,
    pub fingerprint: String,
}

// ---------------------------------------------------------------------------
// P1A · 写入 / 暂存 / 风险 / 图谱契约（S0-CONTRACT 冻结）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertEntityRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_code: Option<String>,
    #[serde(default)]
    pub group_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<RiskStatus>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub attributes: EntityAttributes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_source: Option<ChangeSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteEntityRequest {
    pub entity_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard_delete: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteEntityResponse {
    pub entity_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<i64>,
    pub purged: bool,
    pub affected_edge_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<MutationReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreEntityRequest {
    pub entity_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_status: Option<RiskStatus>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertEdgeRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub from_entity_id: String,
    pub to_entity_id: String,
    pub relation: EdgeRelation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<EdgeMetadata>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteEdgeRequest {
    pub edge_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteEdgeResponse {
    pub edge_id: String,
    pub deleted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<MutationReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RebindEdgeRequest {
    pub edge_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_from_entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_to_entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_relation: Option<EdgeRelation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RebindEdgeResponse {
    pub edge: Edge,
    pub history_entry: FieldHistoryEntry,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<MutationReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackFieldRequest {
    pub history_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackFieldResponse {
    pub entity: Entity,
    pub history_entry: FieldHistoryEntry,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<MutationReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveRegistrationDraftRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub title: String,
    pub target_platform_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<DraftStatus>,
    pub checklist: Checklist,
    pub form_mode: FormMode,
    #[serde(default)]
    pub fields: Vec<DraftField>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_policy: Option<PasswordPolicy>,
    #[serde(default)]
    pub temp_assets: Vec<TempAsset>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<Receipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_tier: Option<RiskTier>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrationWaiverToken {
    pub kind: String,
    pub hold_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitRegistrationRequest {
    pub draft_id: String,
    #[serde(default)]
    pub promote_temp_asset_ids: Vec<String>,
    pub archive_remaining_temp_assets: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_snapshot: Option<IpSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub waiver_tokens: Vec<RegistrationWaiverToken>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitRegistrationResponse {
    pub draft: RegistrationDraft,
    pub platform_entity: Entity,
    #[serde(default)]
    pub created_edges: Vec<Edge>,
    #[serde(default)]
    pub archived_temp_entity_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<MutationReceipt>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StagingSource {
    Parser,
    Imap,
    Mcp,
    Ide,
    Import,
    SyncConflict,
    CodingShield,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StagingAction {
    Create,
    Update,
    Merge,
    Archive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StagingStatus {
    Pending,
    Approved,
    Rejected,
}

/// 提案 JSON 中唯一允许承载敏感原文引用的冷块/密料指针白名单字段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColdBlobPointerField {
    PanRef,
    CvvRef,
    PasswordRef,
    TotpSecretRef,
    BackupCodesRef,
    SessionStateRef,
    PrivateKeyRef,
    RootCredentialRef,
    IamCredentialRef,
    MfaRecoveryRef,
    ApiExportRef,
    MailCredentialRef,
    ProxyUsernameRef,
    ProxyPasswordRef,
    ProxyFullUriRef,
    IdentityScanRef,
    SecurityAnswerRef,
    VerificationCodeRef,
    RawEmlRef,
    BodyTextRef,
    AttachmentContentRef,
}

/// 提案字段补丁白名单路径（仅非密元数据，严禁任何明文密码/卡号/CVV/私钥/验证码）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AllowedMetadataFieldPath {
    #[serde(rename = "display_name")]
    DisplayName,
    #[serde(rename = "region_code")]
    RegionCode,
    #[serde(rename = "status")]
    Status,
    #[serde(rename = "tags")]
    Tags,
    #[serde(rename = "group_ids")]
    GroupIds,
    #[serde(rename = "attributes.label")]
    AttributesLabel,
    #[serde(rename = "attributes.notes")]
    AttributesNotes,
    #[serde(rename = "attributes.chinese_name")]
    AttributesChineseName,
    #[serde(rename = "attributes.first_name")]
    AttributesFirstName,
    #[serde(rename = "attributes.last_name")]
    AttributesLastName,
    #[serde(rename = "attributes.subject_type")]
    AttributesSubjectType,
    #[serde(rename = "attributes.date_of_birth")]
    AttributesDateOfBirth,
    #[serde(rename = "attributes.incorporation_date")]
    AttributesIncorporationDate,
    #[serde(rename = "attributes.nationality")]
    AttributesNationality,
    #[serde(rename = "attributes.primary_address_id")]
    AttributesPrimaryAddressId,
    #[serde(rename = "attributes.country_code")]
    AttributesCountryCode,
    #[serde(rename = "attributes.region_code")]
    AttributesRegionCode,
    #[serde(rename = "attributes.admin_area")]
    AttributesAdminArea,
    #[serde(rename = "attributes.city")]
    AttributesCity,
    #[serde(rename = "attributes.line1")]
    AttributesLine1,
    #[serde(rename = "attributes.line2")]
    AttributesLine2,
    #[serde(rename = "attributes.postal_code")]
    AttributesPostalCode,
    #[serde(rename = "attributes.is_default_billing")]
    AttributesIsDefaultBilling,
    #[serde(rename = "attributes.holder_identity_id")]
    AttributesHolderIdentityId,
    #[serde(rename = "attributes.brand")]
    AttributesBrand,
    #[serde(rename = "attributes.last4")]
    AttributesLast4,
    #[serde(rename = "attributes.expiry_month")]
    AttributesExpiryMonth,
    #[serde(rename = "attributes.expiry_year")]
    AttributesExpiryYear,
    #[serde(rename = "attributes.billing_address_id")]
    AttributesBillingAddressId,
    #[serde(rename = "attributes.bin_country")]
    AttributesBinCountry,
    #[serde(rename = "attributes.currency")]
    AttributesCurrency,
    #[serde(rename = "attributes.status")]
    AttributesStatus,
    #[serde(rename = "attributes.number_digits")]
    AttributesNumberDigits,
    #[serde(rename = "attributes.number_formatted")]
    AttributesNumberFormatted,
    #[serde(rename = "attributes.carrier")]
    AttributesCarrier,
    #[serde(rename = "attributes.line_type")]
    AttributesLineType,
    #[serde(rename = "attributes.owner_identity_id")]
    AttributesOwnerIdentityId,
    #[serde(rename = "attributes.address")]
    AttributesAddress,
    #[serde(rename = "attributes.provider")]
    AttributesProvider,
    #[serde(rename = "attributes.login_method")]
    AttributesLoginMethod,
    #[serde(rename = "attributes.recovery_email")]
    AttributesRecoveryEmail,
    #[serde(rename = "attributes.recovery_phone")]
    AttributesRecoveryPhone,
    #[serde(rename = "attributes.mail_channel.protocol")]
    AttributesMailChannelProtocol,
    #[serde(rename = "attributes.mail_channel.proxy_node_id")]
    AttributesMailChannelProxyNodeId,
    #[serde(rename = "attributes.mail_channel.online_status")]
    AttributesMailChannelOnlineStatus,
    #[serde(rename = "attributes.name")]
    AttributesName,
    #[serde(rename = "attributes.host")]
    AttributesHost,
    #[serde(rename = "attributes.port")]
    AttributesPort,
    #[serde(rename = "attributes.protocol")]
    AttributesProtocol,
    #[serde(rename = "attributes.asn")]
    AttributesAsn,
    #[serde(rename = "attributes.asn_org")]
    AttributesAsnOrg,
    #[serde(rename = "attributes.target_postal_code")]
    AttributesTargetPostalCode,
    #[serde(rename = "attributes.group_id")]
    AttributesGroupId,
    #[serde(rename = "attributes.container_kind")]
    AttributesContainerKind,
    #[serde(rename = "attributes.profile_hint")]
    AttributesProfileHint,
    #[serde(rename = "attributes.fingerprint_hash")]
    AttributesFingerprintHash,
    #[serde(rename = "attributes.platform_name")]
    AttributesPlatformName,
    #[serde(rename = "attributes.service_type")]
    AttributesServiceType,
    #[serde(rename = "attributes.login_url")]
    AttributesLoginUrl,
    #[serde(rename = "attributes.primary_email_id")]
    AttributesPrimaryEmailId,
    #[serde(rename = "attributes.handle")]
    AttributesHandle,
    #[serde(rename = "attributes.password_hint")]
    AttributesPasswordHint,
    #[serde(rename = "attributes.registration_identity_id")]
    AttributesRegistrationIdentityId,
    #[serde(rename = "attributes.registration_postal_code")]
    AttributesRegistrationPostalCode,
    #[serde(rename = "attributes.registration_ip_snapshot_id")]
    AttributesRegistrationIpSnapshotId,
    #[serde(rename = "attributes.registered_at")]
    AttributesRegisteredAt,
    #[serde(rename = "attributes.container_id")]
    AttributesContainerId,
    #[serde(rename = "attributes.console_url")]
    AttributesConsoleUrl,
    #[serde(rename = "attributes.account_id")]
    AttributesAccountId,
    #[serde(rename = "attributes.tenancy_id")]
    AttributesTenancyId,
    #[serde(rename = "attributes.api_export_format")]
    AttributesApiExportFormat,
    #[serde(rename = "attributes.algorithm")]
    AttributesAlgorithm,
    #[serde(rename = "attributes.public_key")]
    AttributesPublicKey,
    #[serde(rename = "attributes.fingerprint")]
    AttributesFingerprint,
    #[serde(rename = "attributes.comment")]
    AttributesComment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StagingFieldPatchOp {
    Set,
    Clear,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum MetadataPatchValue {
    Bool(bool),
    Integer(i64),
    Text(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagingFieldPatch {
    pub field_path: AllowedMetadataFieldPath,
    pub op: StagingFieldPatchOp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<MetadataPatchValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagingColdBlobSlot {
    pub pointer_field: ColdBlobPointerField,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cold_blob_ref: Option<ColdBlobRef>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagingEntityItem {
    pub item_id: String,
    pub action: StagingAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_target_revision: Option<String>,
    pub entity_type: EntityType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_code: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<RiskStatus>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<EntityAttributes>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub field_patches: Vec<StagingFieldPatch>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cold_blob_refs: Vec<StagingColdBlobSlot>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagingEdgeItem {
    pub item_id: String,
    pub action: StagingAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_edge_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_target_revision: Option<String>,
    pub from_entity_id: String,
    pub to_entity_id: String,
    pub relation: EdgeRelation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<EdgeMetadata>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagingPayload {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entity_items: Vec<StagingEntityItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edge_items: Vec<StagingEdgeItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagingDiffSummary {
    pub total_items: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_creates: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_updates: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_merges: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_archives: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge_changes: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cold_blob_pointer_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_text: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_conflict: Option<SyncConflictDetail>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagingProposal {
    pub id: String,
    pub source: StagingSource,
    pub actor: Actor,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_target_revision: Option<String>,
    pub action: StagingAction,
    pub payload: StagingPayload,
    pub diff_summary: StagingDiffSummary,
    pub status: StagingStatus,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListStagingQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<StagingStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<StagingSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_entity_id: Option<String>,
    #[serde(default)]
    pub page: PageRequest,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagingSelection {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entity_item_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edge_item_ids: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolveStagingAction {
    Approve,
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveStagingRequest {
    pub proposal_id: String,
    pub action: ResolveStagingAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<StagingSelection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_target_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflict_resolutions: Vec<SyncConflictFieldChoice>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveStagingResponse {
    pub proposal: StagingProposal,
    #[serde(default)]
    pub applied_entity_ids: Vec<String>,
    #[serde(default)]
    pub applied_edge_ids: Vec<String>,
    pub remaining_items: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<MutationReceipt>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskSeverityTier {
    Ok,
    Warn,
    Err,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskPropagationReport {
    pub target_entity_id: String,
    pub max_weight: f64,
    pub tier: RiskSeverityTier,
    pub cross_group_conflict: bool,
    pub implicit_link_count: u64,
    #[serde(default)]
    pub sources: Vec<RiskPropagation>,
    #[serde(default)]
    pub affected_entity_ids: Vec<String>,
    #[serde(default)]
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreflightScoreRequest {
    pub target_platform_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default)]
    pub candidate_entity_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cidr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_fingerprint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreflightCandidateScore {
    pub entity_id: String,
    pub entity_type: EntityType,
    pub tier: RiskSeverityTier,
    pub score: u8,
    pub linked_count: u64,
    pub cross_group_conflict: bool,
    #[serde(default)]
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreflightScoreResponse {
    pub overall_tier: RiskSeverityTier,
    pub overall_score: u8,
    #[serde(default)]
    pub candidates: Vec<PreflightCandidateScore>,
    #[serde(default)]
    pub blocked_reasons: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphNodeRiskState {
    Ok,
    Taint,
    Shadow,
    Conflict,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphProjectionNode {
    pub id: String,
    pub label: String,
    pub entity_type: EntityType,
    pub status: RiskStatus,
    pub risk_state: GraphNodeRiskState,
    pub risk_weight: f64,
    #[serde(default)]
    pub group_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_code: Option<String>,
    pub degree: u32,
    pub sensitive: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphProjectionEdge {
    pub id: String,
    pub source: String,
    pub target: String,
    pub relation: EdgeRelation,
    pub risk_state: GraphNodeRiskState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    pub cross_group_conflict: bool,
    pub implicit_link: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphProjectionGroup {
    pub id: String,
    pub name: String,
    pub cross_group_isolation: bool,
    pub member_count: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphProjectionResponse {
    #[serde(default)]
    pub nodes: Vec<GraphProjectionNode>,
    #[serde(default)]
    pub edges: Vec<GraphProjectionEdge>,
    #[serde(default)]
    pub groups: Vec<GraphProjectionGroup>,
    pub tainted_node_count: u64,
    pub shadow_edge_count: u64,
    pub conflict_edge_count: u64,
}

// ---------------------------------------------------------------------------
// P1B · 信封 / 锁屏 / 安全状态契约（S0-CONTRACT 冻结）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvelopeStatus {
    Uninitialized,
    DevMigrationNeeded,
    Locked,
    Unlocked,
    /// 锁屏态 / 尚未打开 SQLCipher 库前，未执行 `PRAGMA cipher_integrity_check`。
    IntegrityUnchecked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct Argon2Params {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PassphraseStrengthLevel {
    Weak,
    Medium,
    Strong,
    VeryStrong,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassphraseStrengthReport {
    pub level: PassphraseStrengthLevel,
    pub score: u8,
    pub length: usize,
    pub char_classes: u8,
    pub meets_minimum: bool,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct RecoverySlot {
    pub slot_id: String,
    pub kind: String,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapped_root_key_b64: Option<String>,
}

impl std::fmt::Debug for RecoverySlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoverySlot")
            .field("slot_id", &self.slot_id)
            .field("kind", &self.kind)
            .field("enabled", &self.enabled)
            .field(
                "wrapped_root_key_b64",
                &self.wrapped_root_key_b64.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct CheckPassphraseStrengthRequest {
    pub passphrase: String,
}

impl std::fmt::Debug for CheckPassphraseStrengthRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckPassphraseStrengthRequest")
            .field("passphrase", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckPassphraseStrengthResponse {
    pub report: PassphraseStrengthReport,
    pub requires_weak_ack: bool,
    pub min_length_met: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ForgeMasterKeyRequest {
    pub passphrase: String,
    #[zeroize(skip)]
    pub confirm_weak_ack: bool,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strength_check: Option<PassphraseStrengthReport>,
    #[zeroize(skip)]
    pub migrate_dev_vault: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_slot: Option<RecoverySlot>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argon2_params: Option<Argon2Params>,
}

impl std::fmt::Debug for ForgeMasterKeyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForgeMasterKeyRequest")
            .field("passphrase", &"<redacted>")
            .field("confirm_weak_ack", &self.confirm_weak_ack)
            .field("strength_check", &self.strength_check)
            .field("migrate_dev_vault", &self.migrate_dev_vault)
            .field("recovery_slot", &self.recovery_slot)
            .field("argon2_params", &self.argon2_params)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ForgeMasterKeyResponse {
    #[zeroize(skip)]
    pub forged: bool,
    #[zeroize(skip)]
    pub envelope_version: u32,
    #[zeroize(skip)]
    pub envelope_status: EnvelopeStatus,
    #[zeroize(skip)]
    pub argon2_params: Argon2Params,
    #[zeroize(skip)]
    pub migrated_from_dev: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovery_phrase_words: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovery_slots: Vec<RecoverySlot>,
}

impl std::fmt::Debug for ForgeMasterKeyResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForgeMasterKeyResponse")
            .field("forged", &self.forged)
            .field("envelope_version", &self.envelope_version)
            .field("envelope_status", &self.envelope_status)
            .field("argon2_params", &self.argon2_params)
            .field("migrated_from_dev", &self.migrated_from_dev)
            .field(
                "recovery_phrase_words",
                &format!("<redacted {} words>", self.recovery_phrase_words.len()),
            )
            .field("recovery_slots", &self.recovery_slots)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct UnlockVaultRequest {
    pub passphrase: String,
}

impl std::fmt::Debug for UnlockVaultRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockVaultRequest")
            .field("passphrase", &"<redacted>")
            .finish()
    }
}

/// 锁屏态无开库探测响应：供前端在不打开 SQLCipher 库的前提下区分
/// `Uninitialized` / `DevMigrationNeeded` / `Locked` / `Unlocked` / `IntegrityUnchecked`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultEnvelopeProbeResponse {
    pub envelope_status: EnvelopeStatus,
    pub locked: bool,
    pub dev_mode: bool,
    pub db_exists: bool,
    pub envelope_exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argon2_params: Option<Argon2Params>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovery_slot_kinds: Vec<String>,
    pub failed_attempts: u32,
    pub retry_after_secs: u64,
    pub cipher_integrity_checked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity_detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnlockVaultResult {
    pub unlocked: bool,
    pub envelope_status: EnvelopeStatus,
    pub failed_attempts: u32,
    pub retry_after_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockVaultResult {
    pub locked: bool,
    pub envelope_status: EnvelopeStatus,
    pub zeroized: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpcErrorCode {
    NotImplemented,
    InvalidArgument,
    NotFound,
    Conflict,
    CryptoLocked,
    RateLimited,
    ValidationFailed,
    /// 唯一规范存储错误线码 `"storage"`（反序列化兼容历史别名 `"storage_error"` 并归一为 `Storage`）。
    #[serde(alias = "storage_error")]
    Storage,
    Forbidden,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcError {
    pub code: IpcErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl IpcError {
    pub fn new(code: IpcErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            detail: None,
        }
    }

    pub fn not_implemented(command: &str) -> Self {
        Self::new(
            IpcErrorCode::NotImplemented,
            format!("{command} 尚未接入基线轨 Phase 1 查询实现"),
        )
    }

    pub fn storage(message: impl Into<String>) -> Self {
        Self::new(IpcErrorCode::Storage, message)
    }

    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new(IpcErrorCode::InvalidArgument, message)
    }

    pub fn crypto_locked(message: impl Into<String>) -> Self {
        Self::new(IpcErrorCode::CryptoLocked, message)
    }

    pub fn rate_limited(message: impl Into<String>) -> Self {
        Self::new(IpcErrorCode::RateLimited, message)
    }

    pub fn validation_failed(message: impl Into<String>) -> Self {
        Self::new(IpcErrorCode::ValidationFailed, message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(IpcErrorCode::Conflict, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(IpcErrorCode::NotFound, message)
    }
}

impl std::fmt::Display for IpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for IpcError {}

// 让 Page<T> 在命令层可推导 Default（前端空态首屏）。
impl<T> Default for Page<T> {
    fn default() -> Self {
        Self::empty()
    }
}

// ---------------------------------------------------------------------------
// P1A 闭环增量契约（只增不改既有 29 个命令与 DTO 形状）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordUsageEventRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<UsageAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<UsageKind>,
    pub target_entity_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    pub context: UsageContext,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occurred_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SealSecretRequest {
    #[zeroize(skip)]
    pub kind: SecretKind,
    pub plaintext: String,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

impl std::fmt::Debug for SealSecretRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealSecretRequest")
            .field("kind", &self.kind)
            .field("plaintext", &"<redacted>")
            .field("hint", &self.hint)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevealSecretRequest {
    pub cold_blob_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_field: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct RevealSecretResponse {
    pub cold_blob_id: String,
    pub plaintext: String,
}

impl std::fmt::Debug for RevealSecretResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevealSecretResponse")
            .field("cold_blob_id", &self.cold_blob_id)
            .field("plaintext", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertGroupRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    pub cross_group_isolation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort_order: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateStagingProposalRequest {
    pub source: StagingSource,
    pub actor: Actor,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_target_revision: Option<String>,
    pub action: StagingAction,
    pub payload: StagingPayload,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_summary: Option<StagingDiffSummary>,
}

// ---------------------------------------------------------------------------
// P1B 锁屏 / 口令轮换 / 隐私剪贴板 / 空闲安全偏好
// ---------------------------------------------------------------------------

/// 口令轮换请求：仅重新包裹同一 `RootKey`，绝不重写 `vault.db` 或冷块。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct RotatePassphraseRequest {
    pub current_passphrase: String,
    pub new_passphrase: String,
    #[zeroize(skip)]
    pub confirm_weak_ack: bool,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strength_check: Option<PassphraseStrengthReport>,
}

impl std::fmt::Debug for RotatePassphraseRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RotatePassphraseRequest")
            .field("current_passphrase", &"<redacted>")
            .field("new_passphrase", &"<redacted>")
            .field("confirm_weak_ack", &self.confirm_weak_ack)
            .field("strength_check", &self.strength_check)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotatePassphraseResponse {
    pub rotated: bool,
    pub envelope_version: u32,
    pub envelope_status: EnvelopeStatus,
    pub failed_attempts: u32,
    pub retry_after_secs: u64,
}

/// 非密安全偏好：空闲锁定时长、剪贴板私有拷贝 TTL、挂起自动锁定。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityPrefs {
    pub idle_lock_minutes: u32,
    pub clipboard_ttl_secs: u64,
    pub lock_on_suspend: bool,
}

impl Default for SecurityPrefs {
    fn default() -> Self {
        Self {
            idle_lock_minutes: 15,
            clipboard_ttl_secs: 30,
            lock_on_suspend: true,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PrivateCopyRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cold_blob_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_field: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<UsageAction>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<UsageKind>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<UsageContext>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
}

impl std::fmt::Debug for PrivateCopyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateCopyRequest")
            .field("text", &self.text.as_ref().map(|_| "<redacted>"))
            .field("cold_blob_id", &self.cold_blob_id)
            .field("target_entity_id", &self.target_entity_id)
            .field("target_field", &self.target_field)
            .field("action", &self.action)
            .field("kind", &self.kind)
            .field("context", &self.context)
            .field("ttl_secs", &self.ttl_secs)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateCopyResponse {
    pub copied: bool,
    /// 仅回传 SHA-256（十六进制），绝不回传明文。
    pub sha256: String,
    pub ttl_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_event_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivityHeartbeatResponse {
    pub last_activity_ms: i64,
    pub idle_lock_minutes: u32,
    pub locked: bool,
}

// ---------------------------------------------------------------------------
// Phase 2A · 批 1（邮箱中枢 / 隔离 Sidecar / 零追踪阅读 / 零明文 OTP）
// ---------------------------------------------------------------------------

pub const MAIL_BRIDGE_BIN_STEM: &str = "mail-bridge";
pub const BRIDGE_FRAME_VERSION: u32 = 1;
pub const BRIDGE_MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// 校验并返回当前目标三元组下的 Tauri externalBin sidecar 文件名，禁止相对 PATH 查找。
pub fn mail_bridge_sidecar_filename(target_triple: &str) -> Result<String, IpcError> {
    let trimmed = target_triple.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    {
        return Err(IpcError::invalid_argument(
            "sidecar target_triple 非法，拒绝构造可执行路径",
        ));
    }
    let ext = if trimmed.contains("windows") { ".exe" } else { "" };
    Ok(format!("{MAIL_BRIDGE_BIN_STEM}-{trimmed}{ext}"))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailChannelView {
    pub channel: MailChannelRecord,
    pub mailbox_address: String,
    #[serde(default)]
    pub mailbox_group_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_name: Option<String>,
    pub proxy_missing_warning: bool,
    #[serde(default)]
    pub proxy_egress_private_ip_blocked: bool,
    pub bound_account_count: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct UpsertMailChannelRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub mailbox_entity_id: String,
    #[zeroize(skip)]
    pub protocol: MailChannelProtocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[zeroize(skip)]
    pub tls_mode: MailChannelTlsMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_plaintext: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_days: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_channel_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_client_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_redirect_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_endpoint_url: Option<String>,
}

impl std::fmt::Debug for UpsertMailChannelRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpsertMailChannelRequest")
            .field("id", &self.id)
            .field("mailbox_entity_id", &self.mailbox_entity_id)
            .field("protocol", &self.protocol)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls_mode", &self.tls_mode)
            .field("username", &self.username)
            .field(
                "secret_plaintext",
                &self.secret_plaintext.as_ref().map(|_| "<redacted>"),
            )
            .field("credential_ref", &self.credential_ref)
            .field("proxy_node_id", &self.proxy_node_id)
            .field("folder", &self.folder)
            .field("cache_days", &self.cache_days)
            .field("expected_channel_version", &self.expected_channel_version)
            .field("oauth_client_id", &self.oauth_client_id)
            .field(
                "oauth_client_secret",
                &self.oauth_client_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("oauth_redirect_uri", &self.oauth_redirect_uri)
            .field("worker_endpoint_url", &self.worker_endpoint_url)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteMailChannelRequest {
    pub channel_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_channel_version: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteMailChannelResponse {
    pub deleted: bool,
    pub channel_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<MutationReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncMailChannelRequest {
    pub channel_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_messages: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncMailChannelResponse {
    pub channel_id: String,
    pub channel_version: u64,
    pub fetched_count: u32,
    pub inserted_count: u32,
    pub uidvalidity_reset: bool,
    pub sync_status: MailChannelSyncStatus,
    pub last_sync_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<MutationReceipt>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ImportEmlRequest {
    pub mailbox_entity_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_eml_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_eml_base64: Option<String>,
}

impl std::fmt::Debug for ImportEmlRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportEmlRequest")
            .field("mailbox_entity_id", &self.mailbox_entity_id)
            .field("channel_id", &self.channel_id)
            .field("filename", &self.filename)
            .field(
                "raw_eml_text",
                &self.raw_eml_text.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "raw_eml_base64",
                &self.raw_eml_base64.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportEmlResponse {
    pub message: MailMessage,
    pub blocked_resource_count: u32,
    pub has_otp: bool,
    pub duplicate: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<MutationReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailSearchQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mailbox_entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_status: Option<MailLinkStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_class: Option<MailEventClass>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otp_within_hours: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_marketing: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_deleted: Option<bool>,
    #[serde(default)]
    pub page: PageRequest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailMessageListItem {
    pub message: MailMessage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<String>,
    pub blocked_resource_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<i64>,
    pub otp_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otp_masked_hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetMailSanitizedBodyRequest {
    pub message_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailBlockedResource {
    pub kind: String,
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailExtractedSignals {
    pub otp_present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otp_blob_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otp_expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otp_masked_hint: Option<String>,
    #[serde(default)]
    pub confirm_links_redacted: Vec<String>,
    #[serde(default)]
    pub ticket_numbers: Vec<String>,
    #[serde(default)]
    pub error_codes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merchant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_minor: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_domain: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailSanitizedBodyResponse {
    pub message_id: String,
    pub sanitized_html: String,
    pub plain_preview: String,
    pub blocked_resource_count: u32,
    #[serde(default)]
    pub blocked_items: Vec<MailBlockedResource>,
    pub extracted_signals: MailExtractedSignals,
    #[serde(default)]
    pub sanitized_html_sha256: String,
    #[serde(default)]
    pub remote_image_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarkMailReadRequest {
    pub message_id: String,
    pub is_read: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SoftDeleteMailRequest {
    pub message_id: String,
    pub deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SoftDeleteMailResponse {
    pub message_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<MutationReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateAppealFromMailRequest {
    pub message_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_no: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoverUnmanagedMailRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mailbox_entity_id: Option<String>,
    pub create_proposals: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnmanagedMailCandidate {
    pub message_id: String,
    pub mailbox_entity_id: String,
    pub detected_domain: String,
    pub suggested_platform_name: String,
    pub event_class: MailEventClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merchant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_minor: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_text: Option<String>,
    pub already_staged: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoverUnmanagedMailResponse {
    #[serde(default)]
    pub candidates: Vec<UnmanagedMailCandidate>,
    #[serde(default)]
    pub created_proposals: Vec<StagingProposal>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetActiveMailOtpRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mailbox_entity_id: Option<String>,
}

/// 零明文被动验证码横幅/事件 DTO（`vault://mail-otp` 与 `vault_get_active_mail_otp` 共用）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailOtpBannerDto {
    pub session_epoch: u64,
    pub message_id: String,
    pub mailbox_entity_id: String,
    pub mailbox_address: String,
    pub from_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_name: Option<String>,
    pub masked_code: String,
    pub cold_blob_id: String,
    pub received_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListMailboxAccountsRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mailbox_entity_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxBoundAccountSummary {
    pub entity_id: String,
    pub display_name: String,
    pub entity_type: EntityType,
    pub status: RiskStatus,
    #[serde(default)]
    pub group_ids: Vec<String>,
    pub risk_weight_max: f64,
    pub updated_at: i64,
    pub relation_kind: String,
}

// ---------------------------------------------------------------------------
// Phase 2A · 批 2（本地工具 / Ollama 探活 / 习惯公式与抗撞库校验）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalToolKind {
    Audit,
    Ip,
    History,
    Risk,
    MailScan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalToolSeverity {
    Ok,
    Warn,
    Err,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalToolRequest {
    pub tool: LocalToolKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argument: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub create_proposals: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalToolFinding {
    pub dimension: String,
    pub title: String,
    pub detail: String,
    pub severity: LocalToolSeverity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_type: Option<EntityType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jump_page: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalToolResponse {
    pub tool: LocalToolKind,
    pub latency_ms: u64,
    pub summary: String,
    #[serde(default)]
    pub findings: Vec<LocalToolFinding>,
    #[serde(default)]
    pub created_proposal_ids: Vec<String>,
    #[serde(default)]
    pub raw_lines: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OllamaProbeStatus {
    Online,
    Offline,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeOllamaResponse {
    pub status: OllamaProbeStatus,
    pub endpoint: String,
    pub latency_ms: u64,
    pub fallback_mode: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsoleDegradeTier {
    LocalRules,
    TemplateFallback,
    HitlGuided,
    Refused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsoleActionKind {
    PrefillRegister,
    DiagnoseError,
    PreflightGuidance,
    SecurityAudit,
    IsolationAdvisory,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleRunRequest {
    pub prompt: String,
    /// WO-AG-02：可选会话续接 ID（前端生成并复用；缺省沿用既有无状态行为）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_platform_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_slots: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleDiffItem {
    pub slot_key: String,
    pub label: String,
    pub old_value: String,
    pub new_value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_entity_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleRunResponse {
    pub schema_version: String,
    pub action: ConsoleActionKind,
    pub degrade_tier: ConsoleDegradeTier,
    pub ollama_status: OllamaProbeStatus,
    pub redacted_count: u32,
    pub airgap_payload_preview: String,
    #[serde(default)]
    pub trace_steps: Vec<String>,
    pub summary: String,
    #[serde(default)]
    pub diffs: Vec<ConsoleDiffItem>,
    pub can_inject: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordPatternSummary {
    pub id: String,
    pub name: String,
    pub template_ref: SecretRef,
    pub template_masked_hint: String,
    pub is_default: bool,
    pub min_length: u8,
    pub min_char_classes: u8,
    pub hmac_version: String,
    pub backfill_completed: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct UpsertPasswordPatternRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    pub template_plaintext: String,
    pub is_default: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_length: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_char_classes: Option<u8>,
}

impl std::fmt::Debug for UpsertPasswordPatternRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpsertPasswordPatternRequest")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("template_plaintext", &"<redacted>")
            .field("is_default", &self.is_default)
            .field("min_length", &self.min_length)
            .field("min_char_classes", &self.min_char_classes)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneratePatternPasswordRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern_id: Option<String>,
    pub site_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_to_cold: Option<bool>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct GeneratePatternPasswordResponse {
    pub generated_password: String,
    pub length: u8,
    pub char_classes: u8,
    pub collision_rerolls: u32,
    pub hmac_version: String,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_ref: Option<SecretRef>,
}

impl std::fmt::Debug for GeneratePatternPasswordResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratePatternPasswordResponse")
            .field("generated_password", &"<redacted>")
            .field("length", &self.length)
            .field("char_classes", &self.char_classes)
            .field("collision_rerolls", &self.collision_rerolls)
            .field("hmac_version", &self.hmac_version)
            .field("sealed_ref", &self.sealed_ref)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct CheckPasswordCollisionRequest {
    pub candidate_password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_entity_id: Option<String>,
}

impl std::fmt::Debug for CheckPasswordCollisionRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckPasswordCollisionRequest")
            .field("candidate_password", &"<redacted>")
            .field("exclude_entity_id", &self.exclude_entity_id)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckPasswordCollisionResponse {
    pub collides: bool,
    #[serde(default)]
    pub matched_entity_ids: Vec<String>,
    pub hmac_version: String,
    pub backfill_completed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackfillPasswordHmacResponse {
    pub scanned_blobs: u64,
    pub inserted_fingerprints: u64,
    pub backfill_completed: bool,
    pub hmac_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<MutationReceipt>,
}

// ---------------------------------------------------------------------------
// Phase 2B · Batch 1（OAuth2 邮箱授权与刷新 / 单次受控代理远图拉取）
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct MailOAuthStartRequest {
    pub mailbox_entity_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<String>,
    #[zeroize(skip)]
    pub protocol: MailChannelProtocol,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uri: Option<String>,
    #[zeroize(skip)]
    #[serde(default)]
    pub use_loopback_listener: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_days: Option<u16>,
}

impl std::fmt::Debug for MailOAuthStartRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailOAuthStartRequest")
            .field("mailbox_entity_id", &self.mailbox_entity_id)
            .field("channel_id", &self.channel_id)
            .field("protocol", &self.protocol)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("proxy_node_id", &self.proxy_node_id)
            .field("redirect_uri", &self.redirect_uri)
            .field("use_loopback_listener", &self.use_loopback_listener)
            .field("folder", &self.folder)
            .field("cache_days", &self.cache_days)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailOAuthStartResponse {
    pub session_epoch: u64,
    pub state: String,
    pub authorize_url: String,
    pub redirect_uri: String,
    pub expires_at: i64,
    pub loopback_listening: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct MailOAuthCompleteRequest {
    pub state: String,
    pub callback_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mailbox_entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_days: Option<u16>,
}

impl std::fmt::Debug for MailOAuthCompleteRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailOAuthCompleteRequest")
            .field("state", &self.state)
            .field("callback_url", &"<redacted>")
            .field("channel_id", &self.channel_id)
            .field("mailbox_entity_id", &self.mailbox_entity_id)
            .field("proxy_node_id", &self.proxy_node_id)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("folder", &self.folder)
            .field("cache_days", &self.cache_days)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailOAuthCompleteResponse {
    pub channel: MailChannelView,
    pub session_epoch: u64,
    pub cred_version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<MutationReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailOAuthLoopbackStatusRequest {
    pub state: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct MailOAuthLoopbackStatusResponse {
    pub state: String,
    #[zeroize(skip)]
    pub received: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl std::fmt::Debug for MailOAuthLoopbackStatusResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailOAuthLoopbackStatusResponse")
            .field("state", &self.state)
            .field("received", &self.received)
            .field(
                "callback_url",
                &self.callback_url.as_ref().map(|_| "<redacted>"),
            )
            .field("error", &self.error)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailOAuthRefreshRequest {
    pub channel_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailOAuthRefreshResponse {
    pub channel_id: String,
    pub cred_version: u64,
    pub reauth_required: bool,
    pub refreshed_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<MutationReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchMailRemoteImagesRequest {
    pub message_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sanitized_html_sha256: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct FetchedMailRemoteImage {
    pub slot_index: u32,
    pub mime: String,
    pub data_uri: String,
    pub width: u32,
    pub height: u32,
    pub byte_len: u64,
    pub total_frame_pixels: u64,
}

impl std::fmt::Debug for FetchedMailRemoteImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FetchedMailRemoteImage")
            .field("slot_index", &self.slot_index)
            .field("mime", &self.mime)
            .field("data_uri", &format!("<data_uri {}B>", self.data_uri.len()))
            .field("width", &self.width)
            .field("height", &self.height)
            .field("byte_len", &self.byte_len)
            .field("total_frame_pixels", &self.total_frame_pixels)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailRemoteImageFailure {
    pub slot_index: u32,
    pub reason: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct FetchMailRemoteImagesResponse {
    #[zeroize(skip)]
    pub session_epoch: u64,
    pub message_id: String,
    pub sanitized_html_sha256: String,
    #[serde(default)]
    pub images: Vec<FetchedMailRemoteImage>,
    #[zeroize(skip)]
    #[serde(default)]
    pub failed_slots: Vec<MailRemoteImageFailure>,
    #[zeroize(skip)]
    pub total_bytes: u64,
    #[zeroize(skip)]
    pub total_frame_pixels: u64,
}

impl std::fmt::Debug for FetchMailRemoteImagesResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FetchMailRemoteImagesResponse")
            .field("session_epoch", &self.session_epoch)
            .field("message_id", &self.message_id)
            .field("sanitized_html_sha256", &self.sanitized_html_sha256)
            .field("images", &self.images)
            .field("failed_slots", &self.failed_slots)
            .field("total_bytes", &self.total_bytes)
            .field("total_frame_pixels", &self.total_frame_pixels)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Phase 2B · Batch 2（无盘 SSH 工坊 / 白名单扫盘与防 TOCTOU 粉碎 / 全局粘贴编译）
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct GenerateSshKeyRequest {
    #[zeroize(skip)]
    pub algorithm: SshAlgorithm,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(default)]
    pub group_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[zeroize(skip)]
    #[serde(default)]
    pub create_entity: bool,
}

impl std::fmt::Debug for GenerateSshKeyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GenerateSshKeyRequest")
            .field("algorithm", &self.algorithm)
            .field("display_name", &self.display_name)
            .field("comment", &self.comment)
            .field("group_ids", &self.group_ids)
            .field("region_code", &self.region_code)
            .field("create_entity", &self.create_entity)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerateSshKeyResponse {
    pub session_epoch: u64,
    pub algorithm: SshAlgorithm,
    pub public_key: String,
    pub fingerprint: String,
    pub private_key_ref: SecretRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity: Option<Entity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<MutationReceipt>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SshSignRequest {
    pub ssh_key_entity_id: String,
    pub namespace: String,
    pub payload_base64: String,
}

impl std::fmt::Debug for SshSignRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshSignRequest")
            .field("ssh_key_entity_id", &self.ssh_key_entity_id)
            .field("namespace", &self.namespace)
            .field("payload_base64", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshSignResponse {
    pub ssh_key_entity_id: String,
    pub algorithm: SshAlgorithm,
    pub fingerprint: String,
    pub signature_armored: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddScanWhitelistRootRequest {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveScanWhitelistRootRequest {
    pub root_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveScanWhitelistRootResponse {
    pub root_id: String,
    pub removed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<MutationReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanWhitelistRequest {
    #[serde(default)]
    pub root_ids: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanFindingKind {
    SshPrivateKey,
    EnvSecret,
    JsonCredential,
    StorageState,
    PemKey,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanCredentialFinding {
    pub finding_id: String,
    pub whitelist_root_id: String,
    pub canonical_path: String,
    pub relative_path: String,
    pub file_size: u64,
    pub file_sha256: String,
    pub volume_serial: u64,
    pub file_index_hi: u64,
    pub file_index_lo: u64,
    pub kind: ScanFindingKind,
    pub suggested_entity_type: EntityType,
    pub suggested_display_name: String,
    pub masked_preview: String,
    #[serde(default)]
    pub key_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub already_staged: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanWhitelistResponse {
    pub scanned_roots: u32,
    pub scanned_files: u32,
    #[serde(default)]
    pub skipped_entries: Vec<String>,
    #[serde(default)]
    pub findings: Vec<ScanCredentialFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageScannedFileSelection {
    pub whitelist_root_id: String,
    pub canonical_path: String,
    pub expected_file_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageScannedFilesRequest {
    pub selections: Vec<StageScannedFileSelection>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageScannedFilesResponse {
    pub proposal: StagingProposal,
    pub staged_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<MutationReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListShredReceiptsQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<ShredReceiptStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecuteShredRequest {
    pub receipt_id: String,
    pub confirm_irreversible: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecuteShredResponse {
    pub receipt: ShredReceipt,
    pub disclosure: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutation_receipt: Option<MutationReceipt>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct CompilePasteRequest {
    pub raw_text: String,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_entity_id: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_group_id: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now_secs: Option<i64>,
}

impl std::fmt::Debug for CompilePasteRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompilePasteRequest")
            .field("raw_text", &format!("<redacted {}B>", self.raw_text.len()))
            .field("target_entity_id", &self.target_entity_id)
            .field("target_group_id", &self.target_group_id)
            .field("now_secs", &self.now_secs)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasteFormatKind {
    MailOnboarding,
    VpsSsh,
    EnvSecrets,
    JsonCredentials,
    PlaywrightStorageState,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasteExtractedField {
    pub key: String,
    pub label: String,
    pub masked_value: String,
    pub sensitive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CookieTtlSummary {
    pub total_cookies: u32,
    pub valid_persistent_count: u32,
    pub session_only_count: u32,
    pub expired_count: u32,
    #[serde(default)]
    pub expiring_soon_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soonest_expires_at_secs: Option<i64>,
    #[serde(default)]
    pub domains: Vec<String>,
}

/// 粘贴编译器结构化无密预填提示（严禁回传密码/私钥/Token 明文）。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PastePrefillHint {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otp_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_type: Option<ServiceType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompilePasteResponse {
    pub session_epoch: u64,
    pub format: PasteFormatKind,
    pub confidence: u8,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_expires_at: Option<i64>,
    #[serde(default)]
    pub fields: Vec<PasteExtractedField>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie_ttl: Option<CookieTtlSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_entity_type: Option<EntityType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefill: Option<PastePrefillHint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitPasteSlotRequest {
    pub slot_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default)]
    pub create_staging_proposal: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitPasteSlotResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal: Option<StagingProposal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_entity: Option<Entity>,
    #[serde(default)]
    pub sealed_blob_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<MutationReceipt>,
}

// ---------------------------------------------------------------------------
// Phase 3A · 主权密钥（BIP-39 / 两阶段 rekey）、30 步快照、.avbackup、GC、
// 防锁定导出与 <300KB 纯离线 HTML 胶囊冻结 DTO
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeFormatVersion {
    V1 = 1,
    V2 = 2,
}

impl serde::Serialize for EnvelopeFormatVersion {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(*self as u8)
    }
}

impl<'de> serde::Deserialize<'de> for EnvelopeFormatVersion {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match u8::deserialize(deserializer)? {
            1 => Ok(Self::V1),
            2 => Ok(Self::V2),
            other => Err(serde::de::Error::custom(format!(
                "unsupported envelope format_version: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BiometricStatus {
    AvailableEnrolled,
    AvailableNotEnrolled,
    HardwareUnavailable,
    DisabledNoDpapi,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BiometricStatusDto {
    pub status: BiometricStatus,
    pub enrolled: bool,
    pub generation: u64,
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct VerifyReauthRequest {
    #[zeroize(skip)]
    pub method: String,
    #[serde(default)]
    pub passphrase: Option<String>,
    #[zeroize(skip)]
    #[serde(default)]
    pub reason: Option<String>,
}

impl std::fmt::Debug for VerifyReauthRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyReauthRequest")
            .field("method", &self.method)
            .field("passphrase", &self.passphrase.as_ref().map(|_| "<redacted>"))
            .field("reason", &self.reason)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyReauthResponse {
    pub ok: bool,
    pub method: String,
    pub verified_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultEnvelopeInfo {
    pub format_version: EnvelopeFormatVersion,
    pub generation: u64,
    pub has_recovery_slot: bool,
    pub has_pending_rekey: bool,
    pub biometric_status: BiometricStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argon2_params: Option<Argon2Params>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct RecoveryPhraseWordAnswer {
    #[zeroize(skip)]
    pub position: u8,
    pub word: String,
}

impl std::fmt::Debug for RecoveryPhraseWordAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryPhraseWordAnswer")
            .field("position", &self.position)
            .field("word", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct RecoveryPhraseChallenge {
    #[zeroize(skip)]
    pub challenge_id: String,
    #[zeroize(skip)]
    #[serde(default)]
    pub word_positions: Vec<u8>,
    #[zeroize(skip)]
    pub min_display_secs: u32,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    #[serde(default)]
    pub answers: Vec<RecoveryPhraseWordAnswer>,
}

impl std::fmt::Debug for RecoveryPhraseChallenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryPhraseChallenge")
            .field("challenge_id", &self.challenge_id)
            .field("word_positions", &self.word_positions)
            .field("min_display_secs", &self.min_display_secs)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("answers", &format!("<redacted {} answers>", self.answers.len()))
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct VaultRotateMasterKeyRequest {
    pub current_passphrase: String,
    pub new_passphrase: String,
    #[zeroize(skip)]
    pub confirm_weak_ack: bool,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strength_check: Option<PassphraseStrengthReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_challenge: Option<RecoveryPhraseChallenge>,
    #[zeroize(skip)]
    pub create_pre_snapshot: bool,
}

impl std::fmt::Debug for VaultRotateMasterKeyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultRotateMasterKeyRequest")
            .field("current_passphrase", &"<redacted>")
            .field("new_passphrase", &"<redacted>")
            .field("confirm_weak_ack", &self.confirm_weak_ack)
            .field("strength_check", &self.strength_check)
            .field("recovery_challenge", &self.recovery_challenge)
            .field("create_pre_snapshot", &self.create_pre_snapshot)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct VaultRotateMasterKeyResponse {
    #[zeroize(skip)]
    pub rotated: bool,
    #[zeroize(skip)]
    pub envelope_info: VaultEnvelopeInfo,
    #[zeroize(skip)]
    pub envelope_status: EnvelopeStatus,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_snapshot_id: Option<String>,
    #[serde(default)]
    pub recovery_phrase_words: Vec<String>,
}

impl std::fmt::Debug for VaultRotateMasterKeyResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultRotateMasterKeyResponse")
            .field("rotated", &self.rotated)
            .field("envelope_info", &self.envelope_info)
            .field("envelope_status", &self.envelope_status)
            .field("pre_snapshot_id", &self.pre_snapshot_id)
            .field(
                "recovery_phrase_words",
                &format!("<redacted {} words>", self.recovery_phrase_words.len()),
            )
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PrepareRotationChallengeResponse {
    #[zeroize(skip)]
    pub challenge_id: String,
    #[zeroize(skip)]
    pub word_positions: Vec<u8>,
    #[zeroize(skip)]
    pub min_display_secs: u32,
    #[zeroize(skip)]
    pub expires_at_ms: i64,
    #[serde(default)]
    pub recovery_phrase_words: Vec<String>,
}

impl std::fmt::Debug for PrepareRotationChallengeResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrepareRotationChallengeResponse")
            .field("challenge_id", &self.challenge_id)
            .field("word_positions", &self.word_positions)
            .field("min_display_secs", &self.min_display_secs)
            .field("expires_at_ms", &self.expires_at_ms)
            .field(
                "recovery_phrase_words",
                &format!("<redacted {} words>", self.recovery_phrase_words.len()),
            )
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct VaultUnlockWithRecoveryRequest {
    pub recovery_phrase: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_passphrase: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_weak_ack: Option<bool>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strength_check: Option<PassphraseStrengthReport>,
}

impl std::fmt::Debug for VaultUnlockWithRecoveryRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultUnlockWithRecoveryRequest")
            .field("recovery_phrase", &"<redacted>")
            .field(
                "new_passphrase",
                &self.new_passphrase.as_ref().map(|_| "<redacted>"),
            )
            .field("confirm_weak_ack", &self.confirm_weak_ack)
            .field("strength_check", &self.strength_check)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotKind {
    Manual,
    Auto,
    PreMigration,
    PreRekey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotRecordDto {
    pub id: String,
    pub generation: u64,
    pub kind: SnapshotKind,
    pub schema_version: i64,
    pub file_name: String,
    pub db_sha256: String,
    pub referenced_blob_count: u64,
    pub envelope_path: String,
    pub size_bytes: u64,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSnapshotRequest {
    pub kind: SnapshotKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSnapshotResponse {
    pub snapshot: SnapshotRecordDto,
    #[serde(default)]
    pub pruned_snapshot_ids: Vec<String>,
    pub retained_count: u64,
    pub cipher_integrity_ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListSnapshotsResponse {
    #[serde(default)]
    pub snapshots: Vec<SnapshotRecordDto>,
    pub max_retained: u32,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct RollbackSnapshotRequest {
    #[zeroize(skip)]
    pub snapshot_id: String,
    pub master_password: String,
    #[zeroize(skip)]
    pub confirm_overwrite: bool,
}

impl std::fmt::Debug for RollbackSnapshotRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RollbackSnapshotRequest")
            .field("snapshot_id", &self.snapshot_id)
            .field("master_password", &"<redacted>")
            .field("confirm_overwrite", &self.confirm_overwrite)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackSnapshotResponse {
    pub rolled_back: bool,
    pub snapshot_id: String,
    pub restored_generation: u64,
    pub restored_schema_version: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safety_pre_snapshot_id: Option<String>,
    pub cipher_integrity_ok: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ExportAvBackupRequest {
    #[zeroize(skip)]
    pub output_path: String,
    pub master_password: String,
    #[zeroize(skip)]
    pub include_cold_blobs: bool,
}

impl std::fmt::Debug for ExportAvBackupRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportAvBackupRequest")
            .field("output_path", &self.output_path)
            .field("master_password", &"<redacted>")
            .field("include_cold_blobs", &self.include_cold_blobs)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportAvBackupResponse {
    pub output_path: String,
    pub generation: u64,
    pub schema_version: i64,
    pub db_sha256: String,
    pub blob_count: u64,
    pub total_bytes: u64,
    pub cipher_integrity_ok: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct RestoreAvBackupRequest {
    #[zeroize(skip)]
    pub backup_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_phrase: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_vault_dir: Option<String>,
    #[zeroize(skip)]
    pub confirm_replace: bool,
}

impl std::fmt::Debug for RestoreAvBackupRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestoreAvBackupRequest")
            .field("backup_path", &self.backup_path)
            .field("passphrase", &self.passphrase.as_ref().map(|_| "<redacted>"))
            .field(
                "recovery_phrase",
                &self.recovery_phrase.as_ref().map(|_| "<redacted>"),
            )
            .field("target_vault_dir", &self.target_vault_dir)
            .field("confirm_replace", &self.confirm_replace)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreAvBackupResponse {
    pub restored: bool,
    pub generation: u64,
    pub schema_version: i64,
    pub restored_blob_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recast_device_id: Option<String>,
    pub cipher_integrity_ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunColdGcResponse {
    pub scanned_blobs: u64,
    pub kept_by_root_set: u64,
    pub kept_by_grace_24h: u64,
    pub deleted_blobs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aborted_reason: Option<String>,
    pub reclaimed_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortableArchiveFormat {
    JsonBundle,
    CsvTable,
    ZipArchive,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ExportPortableArchiveRequest {
    #[zeroize(skip)]
    pub output_path: String,
    #[zeroize(skip)]
    pub format: PortableArchiveFormat,
    pub master_password: String,
    #[zeroize(skip)]
    pub include_secrets: bool,
    #[zeroize(skip)]
    pub include_archived: bool,
    #[zeroize(skip)]
    #[serde(default)]
    pub group_ids: Vec<String>,
}

impl std::fmt::Debug for ExportPortableArchiveRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportPortableArchiveRequest")
            .field("output_path", &self.output_path)
            .field("format", &self.format)
            .field("master_password", &"<redacted>")
            .field("include_secrets", &self.include_secrets)
            .field("include_archived", &self.include_archived)
            .field("group_ids", &self.group_ids)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportPortableArchiveResponse {
    pub output_path: String,
    pub format: PortableArchiveFormat,
    pub entity_count: u64,
    pub edge_count: u64,
    pub secret_fields_exported: u64,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapsuleExcludedSensitiveCounts {
    pub mail_messages: u64,
    pub mail_otp_codes: u64,
    pub ssh_private_keys: u64,
    pub session_states: u64,
    pub totp_seeds_omitted: u64,
    pub other_restricted_blobs: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ExportOfflineCapsuleRequest {
    #[zeroize(skip)]
    pub output_path: String,
    pub master_password: String,
    pub capsule_passphrase: String,
    #[zeroize(skip)]
    pub include_totp_seeds: bool,
    #[zeroize(skip)]
    #[serde(default)]
    pub allowed_fields_preview: Vec<String>,
    #[zeroize(skip)]
    #[serde(default)]
    pub group_ids: Vec<String>,
    #[zeroize(skip)]
    pub preview_only: bool,
}

impl std::fmt::Debug for ExportOfflineCapsuleRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportOfflineCapsuleRequest")
            .field("output_path", &self.output_path)
            .field("master_password", &"<redacted>")
            .field("capsule_passphrase", &"<redacted>")
            .field("include_totp_seeds", &self.include_totp_seeds)
            .field("allowed_fields_preview", &self.allowed_fields_preview)
            .field("group_ids", &self.group_ids)
            .field("preview_only", &self.preview_only)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportOfflineCapsuleResponse {
    pub output_path: String,
    pub size_bytes: u64,
    pub entity_count: u64,
    pub totp_included: bool,
    pub excluded_sensitive_counts: CapsuleExcludedSensitiveCounts,
    pub csp_script_sha256: String,
    #[serde(default)]
    pub allowed_fields_applied: Vec<String>,
    pub under_300kb_budget: bool,
}

// ---------------------------------------------------------------------------
// Phase 3B · 原生系统文件/目录对话框 + 5 步导入向导 + 零外连 .avdelta 增量同步与冲突 Diff
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncConflictKind {
    FieldEdit,
    DeleteVsEdit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncConflictFieldDiff {
    pub field: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_value: Option<String>,
    #[serde(default)]
    pub sensitive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_secret_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_secret_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_cold_blob_ref: Option<ColdBlobRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_cold_blob_ref: Option<ColdBlobRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncConflictDetail {
    pub entity_id: String,
    pub display_name: String,
    pub remote_device_id: String,
    pub remote_device_name: String,
    pub remote_updated_at: i64,
    pub base_version: u64,
    pub local_version: u64,
    pub conflict_kind: SyncConflictKind,
    #[serde(default)]
    pub field_diffs: Vec<SyncConflictFieldDiff>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncConflictChoiceMode {
    KeepLocal,
    UseRemote,
    ManualValue,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SyncConflictFieldChoice {
    pub field: String,
    #[zeroize(skip)]
    pub choice: SyncConflictChoiceMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manual_value: Option<String>,
}

impl std::fmt::Debug for SyncConflictFieldChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncConflictFieldChoice")
            .field("field", &self.field)
            .field("choice", &self.choice)
            .field(
                "manual_value",
                &self.manual_value.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileDialogFilter {
    pub name: String,
    #[serde(default)]
    pub extensions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PickFileRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_dir: Option<String>,
    #[serde(default)]
    pub filters: Vec<FileDialogFilter>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveFileRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_file_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_extension: Option<String>,
    #[serde(default)]
    pub filters: Vec<FileDialogFilter>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PickFolderRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_dir: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PickPathResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub cancelled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevealInFolderRequest {
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevealInFolderResponse {
    pub revealed: bool,
    pub canonical_path: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportSourceFormat {
    Csv,
    #[serde(rename = "onepassword_1pux")]
    Onepassword1pux,
    BitwardenJson,
    ChromeCsv,
    KeepassKdbx,
    ProtonPassJson,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportTargetField {
    Ignore,
    EntityType,
    DisplayName,
    PlatformName,
    LoginUrl,
    Username,
    Email,
    Password,
    TotpSecret,
    Notes,
    GroupName,
    CardBrand,
    CardNumber,
    CardLast4,
    CardExpiry,
    CardCvv,
    HolderName,
    AddressCountry,
    AddressRegion,
    AddressCity,
    AddressLine1,
    AddressLine2,
    AddressPostalCode,
    IdentityName,
    IdentityFirstName,
    IdentityLastName,
    IdentityDob,
    IdentityNationality,
    PhoneNumber,
    StatusHint,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportColumnMapping {
    pub source_column: String,
    pub target_field: ImportTargetField,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportSampleRow {
    pub row_number: u64,
    #[serde(default)]
    pub cells: BTreeMap<String, String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportProbeRequest {
    pub file_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format_hint: Option<ImportSourceFormat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file_path: Option<String>,
}

impl std::fmt::Debug for ImportProbeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportProbeRequest")
            .field("file_path", &self.file_path)
            .field("format_hint", &self.format_hint)
            .field("passphrase", &self.passphrase.as_ref().map(|_| "<redacted>"))
            .field("key_file_path", &self.key_file_path)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportProbeResponse {
    pub detected_format: ImportSourceFormat,
    #[serde(default)]
    pub columns: Vec<String>,
    #[serde(default)]
    pub suggested_mappings: Vec<ImportColumnMapping>,
    #[serde(default)]
    pub sample_rows: Vec<ImportSampleRow>,
    pub total_rows: u64,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub requires_passphrase: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportPreviewRequest {
    pub file_path: String,
    pub format: ImportSourceFormat,
    #[serde(default)]
    pub column_mappings: Vec<ImportColumnMapping>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file_path: Option<String>,
}

impl std::fmt::Debug for ImportPreviewRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportPreviewRequest")
            .field("file_path", &self.file_path)
            .field("format", &self.format)
            .field("column_mappings", &self.column_mappings)
            .field("default_group_id", &self.default_group_id)
            .field("passphrase", &self.passphrase.as_ref().map(|_| "<redacted>"))
            .field("key_file_path", &self.key_file_path)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportEntityBreakdown {
    pub accounts: u64,
    pub cards: u64,
    pub addresses: u64,
    pub identities: u64,
    pub groups_to_create: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportClusterKind {
    ExactDuplicate,
    SameAccountDiffPassword,
    SameAddressDiffPerson,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportConflictPolicy {
    Skip,
    KeepNewPushHistory,
    CreateSeparate,
    Overwrite,
    Merge,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportClusterItem {
    pub cluster_id: String,
    pub kind: ImportClusterKind,
    pub suggested_policy: ImportConflictPolicy,
    pub high_risk: bool,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_display_name: Option<String>,
    #[serde(default)]
    pub row_numbers: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportClusterSummary {
    pub exact_duplicate_count: u64,
    pub same_account_diff_password_count: u64,
    pub same_address_diff_person_count: u64,
    #[serde(default)]
    pub items: Vec<ImportClusterItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportPreviewRow {
    pub row_number: u64,
    pub entity_type: EntityType,
    pub display_name: String,
    pub masked_summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_name: Option<String>,
    pub splits_address: bool,
    pub splits_card: bool,
    pub splits_identity: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_kind: Option<ImportClusterKind>,
    pub will_create_count: u32,
    pub will_update_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportErrorCode {
    MissingRequiredField,
    InvalidCardNumber,
    InvalidExpiry,
    InvalidEmail,
    InvalidAddress,
    UnsupportedRecord,
    ConflictRejected,
    ValidationFailed,
    StorageError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportRowFailure {
    pub row_number: u64,
    pub field_name: String,
    pub error_code: ImportErrorCode,
    pub message: String,
    pub suggestion: String,
    #[serde(default)]
    pub masked_row_preview: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportPreviewResponse {
    pub total_rows: u64,
    pub valid_rows: u64,
    pub invalid_rows: u64,
    pub entity_breakdown: ImportEntityBreakdown,
    pub clusters: ImportClusterSummary,
    #[serde(default)]
    pub preview_items: Vec<ImportPreviewRow>,
    #[serde(default)]
    pub validation_errors: Vec<ImportRowFailure>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportCommitRequest {
    pub file_path: String,
    pub format: ImportSourceFormat,
    #[serde(default)]
    pub column_mappings: Vec<ImportColumnMapping>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_group_id: Option<String>,
    #[serde(default)]
    pub cluster_policies: BTreeMap<String, ImportConflictPolicy>,
    #[serde(default)]
    pub row_overrides: BTreeMap<String, ImportConflictPolicy>,
    #[serde(default)]
    pub excluded_row_numbers: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file_path: Option<String>,
}

impl std::fmt::Debug for ImportCommitRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportCommitRequest")
            .field("file_path", &self.file_path)
            .field("format", &self.format)
            .field("column_mappings", &self.column_mappings)
            .field("default_group_id", &self.default_group_id)
            .field("cluster_policies", &self.cluster_policies)
            .field("row_overrides", &self.row_overrides)
            .field("excluded_row_numbers", &self.excluded_row_numbers)
            .field("passphrase", &self.passphrase.as_ref().map(|_| "<redacted>"))
            .field("key_file_path", &self.key_file_path)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportCommitResponse {
    pub batch_id: String,
    pub created_count: u64,
    pub updated_count: u64,
    pub skipped_count: u64,
    pub failed_count: u64,
    #[serde(default)]
    pub failed_rows: Vec<ImportRowFailure>,
    pub undo_deadline_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutation_receipt: Option<MutationReceipt>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportBatchStatus {
    Committed,
    RolledBack,
    PartialRollback,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportBatchSummaryDto {
    pub id: String,
    pub source_format: ImportSourceFormat,
    pub status: ImportBatchStatus,
    pub created_count: u64,
    pub updated_count: u64,
    pub skipped_count: u64,
    pub failed_count: u64,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rolled_back_at: Option<i64>,
    pub can_rollback: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListImportBatchesResponse {
    #[serde(default)]
    pub batches: Vec<ImportBatchSummaryDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportRollbackBatchRequest {
    pub batch_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportRollbackBatchResponse {
    pub batch_id: String,
    pub status: ImportBatchStatus,
    pub reverted_created: u64,
    pub reverted_updated: u64,
    pub skipped_modified_after_import: u64,
    pub skipped_has_dependents: u64,
    pub already_rolled_back: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutation_receipt: Option<MutationReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportFailedImportCsvRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_id: Option<String>,
    #[serde(default)]
    pub failed_rows: Vec<ImportRowFailure>,
    pub output_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportFailedImportCsvResponse {
    pub output_path: String,
    pub row_count: u64,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteImportTemplateRequest {
    pub output_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteImportTemplateResponse {
    pub output_path: String,
    pub size_bytes: u64,
}

fn default_exclude_mail_messages() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncConfigDto {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_folder_path: Option<String>,
    pub device_id: String,
    pub device_name: String,
    pub device_public_key_b64: String,
    #[serde(default = "default_exclude_mail_messages")]
    pub exclude_mail_messages: bool,
    pub last_export_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync_at_ms: Option<i64>,
    #[serde(default)]
    pub webdav_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webdav_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webdav_username: Option<String>,
    #[serde(default)]
    pub webdav_has_password: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webdav_tls_pinned_sha256: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct UpdateSyncConfigRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_folder_path: Option<String>,
    #[serde(default)]
    pub clear_sync_folder: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_mail_messages: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webdav_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webdav_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webdav_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webdav_password: Option<String>,
    #[serde(default)]
    pub clear_webdav_password: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webdav_tls_pinned_sha256: Option<String>,
}

impl std::fmt::Debug for UpdateSyncConfigRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateSyncConfigRequest")
            .field("enabled", &self.enabled)
            .field("sync_folder_path", &self.sync_folder_path)
            .field("clear_sync_folder", &self.clear_sync_folder)
            .field("device_name", &self.device_name)
            .field("exclude_mail_messages", &self.exclude_mail_messages)
            .field("webdav_enabled", &self.webdav_enabled)
            .field("webdav_endpoint", &self.webdav_endpoint)
            .field("webdav_username", &self.webdav_username)
            .field(
                "webdav_password",
                &self.webdav_password.as_ref().map(|_| "<redacted>"),
            )
            .field("clear_webdav_password", &self.clear_webdav_password)
            .field("webdav_tls_pinned_sha256", &self.webdav_tls_pinned_sha256)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncPeerDto {
    pub device_id: String,
    pub device_name: String,
    pub public_key_b64: String,
    pub trusted: bool,
    pub last_verified_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_verified_hash: Option<String>,
    pub fork_quarantined: bool,
    pub pending_count: u64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListSyncPeersResponse {
    #[serde(default)]
    pub peers: Vec<SyncPeerDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustSyncPeerRequest {
    pub device_id: String,
    pub trusted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clear_fork_quarantine: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncDeltaExportResponse {
    pub exported_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_file_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_hash: Option<String>,
    pub op_count: u64,
    pub blob_count: u64,
    pub skipped_no_changes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncScanApplyResponse {
    pub applied_deltas: u64,
    pub applied_ops: u64,
    pub conflicts_staged: u64,
    pub pending_out_of_order: u64,
    pub pending_missing_blobs: u64,
    pub fork_quarantined_peers: u64,
    pub duplicates_ignored: u64,
    pub untrusted_peers_discovered: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutation_receipt: Option<MutationReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncConflictEntityIdsResponse {
    #[serde(default)]
    pub entity_ids: Vec<String>,
}

/// Wave R3-3 · 局域网离线扫码配对一次性会话 DTO（严禁携带主口令/MasterKey/db_key/cold_root_key/sync_key）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LanPairSessionDto {
    pub pair_token: String,
    pub device_id: String,
    pub device_name: String,
    pub public_key_b64: String,
    pub public_key_fingerprint: String,
    pub pairing_uri: String,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub ttl_secs: u64,
}

/// Wave R3-3 · 局域网扫码配对人工核对指纹并建立信任请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmLanPairRequest {
    pub pair_token: String,
    pub peer_device_id: String,
    pub peer_device_name: String,
    pub peer_public_key_b64: String,
    pub verified_fingerprint: String,
}

/// Wave R3-3 · 移动端 `< 10 MiB` 零 Argon2id AutoFill 加密增量索引导出请求。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportAutofillIndexRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
}

/// Wave R3-3 · 移动端 AutoFill 加密增量索引导出回执。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportAutofillIndexResponse {
    pub output_path: String,
    pub vault_id: String,
    pub generation: u64,
    pub entry_count: u64,
    pub size_bytes: u64,
    pub max_bytes: u64,
    pub exported_at_ms: i64,
}

/// Wave R4-1 · 本地 OS SSH Agent 传输服务状态 DTO（默认关闭，锁屏自动停止）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshAgentStatusDto {
    pub enabled: bool,
    pub endpoint: String,
    pub transport: String,
    pub vault_locked: bool,
    pub active_connections: u32,
}

/// Wave R4-1 · 显式启停本地 OS SSH Agent 传输服务请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetSshAgentEnabledRequest {
    pub enabled: bool,
}

/// Wave R4-1 · 脱敏诊断包导出请求（output_path 留空时走默认安全路径）。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportDiagnosticBundleRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
}

/// Wave R4-1 · 脱敏诊断包导出回执（零明文凭据与路径脱敏校验）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportDiagnosticBundleResponse {
    pub output_path: String,
    pub size_bytes: u64,
    pub redacted_items_count: u32,
    pub zero_secret_verified: bool,
    pub exported_at_ms: i64,
    pub schema_version: i64,
    pub entity_count: u64,
}

/// Wave R4-2 · 外向 MCP Server 内存审计日志条。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpAuditEntryDto {
    pub timestamp_ms: i64,
    pub client_id: String,
    pub action: String,
    pub outcome: String,
    pub detail: String,
}

/// Wave R4-7 / R4-9 · 外向 MCP 客户端最小权限 Profile（默认最小权限 `ReadonlyAudit`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpClientProfile {
    #[default]
    ReadonlyAudit,
    DevBlindExec,
    AdminCurator,
}

/// Wave R4-2 · 信任 MCP 客户端白名单项（仅暴露指纹，绝不回显明文握手令牌）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpClientWhitelistItemDto {
    pub client_id: String,
    pub client_name: String,
    pub token_fingerprint: String,
    pub added_at_ms: i64,
    #[serde(default)]
    pub profile: McpClientProfile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_project_scope: Option<String>,
}

/// Wave R4-2 · 挂起的人工盲句柄授权请求（供 R4-3 38px 授权条与管理面板消费）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpPendingAuthDto {
    pub request_id: String,
    pub client_id: String,
    pub client_name: String,
    pub entity_id: String,
    pub target_entity_label: String,
    pub secret_kind: SecretKind,
    pub env_var_name: String,
    pub allowed_program: String,
    pub action_summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_payload_json: Option<String>,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
}

/// Wave R4-2 · `vault://mcp-auth-requested` 事件载荷。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpAuthRequestedEvent {
    pub request_id: String,
    pub client_name: String,
    pub action_summary: String,
    pub target_entity_label: String,
    pub expires_at_ms: i64,
}

/// Wave R4-2 / R4-9 · 外向 MCP Server 宿主状态 DTO（亦作 `vault://mcp-status-changed` 事件载荷）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpHostStatusDto {
    pub enabled: bool,
    pub transport: String,
    pub vault_locked: bool,
    pub whitelisted_clients_count: u32,
    pub pending_auth_count: u32,
    pub active_blind_handles_count: u32,
    #[serde(default)]
    pub active_leases_count: u32,
    #[serde(default)]
    pub active_register_sessions_count: u32,
    #[serde(default)]
    pub bridge_executable_path: String,
    #[serde(default)]
    pub recent_audit: Vec<McpAuditEntryDto>,
}

/// Wave R4-9 · 外向 MCP Per-Client 作用域短时租约 DTO。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpLeaseDto {
    pub lease_id: String,
    pub client_id: String,
    pub scope: String,
    pub delivery_level: String,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
}

/// Wave R4-9 · 一键吊销全部 MCP 租约、注册会话与活跃子进程响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeMcpLeasesResponse {
    pub revoked_leases_count: u32,
    pub revoked_register_sessions_count: u32,
    pub killed_children_count: u32,
}

/// Wave R4-2 · 显式启停外向 MCP Server 宿主请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetMcpEnabledRequest {
    pub enabled: bool,
}

/// Wave R4-2 · MCP 白名单管理操作枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpWhitelistAction {
    List,
    Add,
    Remove,
}

/// Wave R4-2 · 管理信任 MCP 客户端白名单请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManageMcpWhitelistRequest {
    pub action: McpWhitelistAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    #[serde(default)]
    pub profile: McpClientProfile,
}

/// Wave R4-2 · 管理信任 MCP 客户端白名单响应（新增时一次性返回握手令牌，Debug 脱敏）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManageMcpWhitelistResponse {
    pub clients: Vec<McpClientWhitelistItemDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_handshake_token: Option<String>,
}

impl std::fmt::Debug for ManageMcpWhitelistResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManageMcpWhitelistResponse")
            .field("clients", &self.clients)
            .field(
                "issued_handshake_token",
                &self
                    .issued_handshake_token
                    .as_ref()
                    .map(|_| "[REDACTED:MCP_HANDSHAKE_TOKEN]"),
            )
            .finish()
    }
}

/// Wave R4-2 · 桌面端人工审批/拒绝挂起授权请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveMcpAuthRequest {
    pub request_id: String,
    pub approve: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_lease_minutes: Option<u32>,
}

/// Wave R4-2 · 批准后签发的 60s 一次性盲句柄回执（Debug 脱敏）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlindHandleReceiptDto {
    pub handle_token: String,
    pub client_id: String,
    pub entity_id: String,
    pub secret_kind: SecretKind,
    pub env_var_name: String,
    pub allowed_program: String,
    pub expires_at_ms: i64,
}

impl std::fmt::Debug for BlindHandleReceiptDto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlindHandleReceiptDto")
            .field("handle_token", &"[REDACTED:BLIND_HANDLE]")
            .field("client_id", &self.client_id)
            .field("entity_id", &self.entity_id)
            .field("secret_kind", &self.secret_kind)
            .field("env_var_name", &self.env_var_name)
            .field("allowed_program", &self.allowed_program)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

/// Wave R4-2 · 人工审批授权响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveMcpAuthResponse {
    pub request_id: String,
    pub approved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blind_handle: Option<BlindHandleReceiptDto>,
}

/// Wave R4-2 · 执行 60s 一次性盲句柄请求（Debug 脱敏）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecBlindHandleRequest {
    pub handle_token: String,
    pub client_id: String,
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
}

impl std::fmt::Debug for ExecBlindHandleRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecBlindHandleRequest")
            .field("handle_token", &"[REDACTED:BLIND_HANDLE]")
            .field("client_id", &self.client_id)
            .field("program", &self.program)
            .field("args_len", &self.args.len())
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

/// Wave R4-2 · 执行 60s 一次性盲句柄后的脱敏输出回执。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecBlindHandleResponse {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub redacted_count: u32,
    pub timed_out: bool,
    pub executed_at_ms: i64,
}

// =============================================================================
// Wave R4-4 · 独立 IP 健康探测沙盒与内向受控 Search MCP（纯加性 DTO）
// =============================================================================

/// Wave R4-4 · 独立 IP 健康探测沙盒状态快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetProbeStatusDto {
    pub enabled: bool,
    pub vault_locked: bool,
    pub last_probe_at_ms: Option<i64>,
    pub last_status_code: Option<u16>,
}

/// Wave R4-4 · 开关独立 IP 健康探测沙盒请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetNetProbeEnabledRequest {
    pub enabled: bool,
}

/// Wave R4-4 · 执行单次公网 HTTPS 健康探测请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetProbeRunRequest {
    pub url: String,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

/// Wave R4-4 · 单次公网 HTTPS 健康探测结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetProbeRunResponse {
    pub url: String,
    pub resolved_ip: String,
    pub status_code: u16,
    pub latency_ms: u64,
    pub bytes_read: usize,
    pub tls_protocol: String,
    pub probed_at_ms: i64,
}

/// Wave R4-4 · 内向受控 Search MCP 客户端状态快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InwardSearchStatusDto {
    pub enabled: bool,
    pub vault_locked: bool,
    pub endpoint_url: String,
    pub last_query_at_ms: Option<i64>,
}

/// Wave R4-4 · 开关内向受控 Search MCP 客户端请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetInwardSearchEnabledRequest {
    pub enabled: bool,
    #[serde(default)]
    pub endpoint_url: Option<String>,
}

/// Wave R4-4 · 内向受控 Search MCP 只读查询请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InwardSearchQueryRequest {
    pub query: String,
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub endpoint_url: Option<String>,
}

/// Wave R4-4 · 内向受控 Search MCP 单条检索结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InwardSearchHitDto {
    pub title: String,
    pub url: String,
    pub snippet: String,
}

/// Wave R4-4 · 内向受控 Search MCP 只读查询响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InwardSearchQueryResponse {
    pub endpoint_url: String,
    pub sanitized_query: String,
    pub redacted_count: u32,
    pub status_code: u16,
    pub hits: Vec<InwardSearchHitDto>,
    pub queried_at_ms: i64,
}

/// Wave R4-8 · 统一 AI Provider 协议枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiProviderProtocol {
    OllamaNative,
    OpenaiCompat,
    Anthropic,
    Gemini,
}

impl AiProviderProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::OllamaNative => "ollama_native",
            Self::OpenaiCompat => "openai_compat",
            Self::Anthropic => "anthropic",
            Self::Gemini => "gemini",
        }
    }

    pub fn parse_db(raw: &str) -> Option<Self> {
        match raw {
            "ollama_native" => Some(Self::OllamaNative),
            "openai_compat" => Some(Self::OpenaiCompat),
            "anthropic" => Some(Self::Anthropic),
            "gemini" => Some(Self::Gemini),
            _ => None,
        }
    }
}

/// Wave R4-8 · AI Provider 出网代理模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiProxyMode {
    #[default]
    Direct,
    HttpConnect,
}

impl AiProxyMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::HttpConnect => "http_connect",
        }
    }

    pub fn parse_db(raw: &str) -> Self {
        match raw {
            "http_connect" => Self::HttpConnect,
            _ => Self::Direct,
        }
    }
}

/// Wave R4-8 · AI Provider 同步作用域。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiProviderSyncScope {
    #[default]
    LocalOnly,
    VaultSynced,
}

impl AiProviderSyncScope {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LocalOnly => "local_only",
            Self::VaultSynced => "vault_synced",
        }
    }

    pub fn parse_db(raw: &str) -> Self {
        match raw {
            "vault_synced" => Self::VaultSynced,
            _ => Self::LocalOnly,
        }
    }
}

/// Wave R4-8 · 统一 AI Provider 配置 DTO（仅保存凭据实体指针，绝不含明文 API Key）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiProviderDto {
    pub id: String,
    pub name: String,
    pub protocol: AiProviderProtocol,
    pub base_url: String,
    pub model_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fast_model_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_entity_id: Option<String>,
    #[serde(default)]
    pub proxy_mode: AiProxyMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_url: Option<String>,
    pub timeout_ms: u64,
    pub max_tokens: u32,
    pub daily_token_limit: u64,
    pub is_default: bool,
    pub enabled: bool,
    #[serde(default)]
    pub sync_scope: AiProviderSyncScope,
    pub updated_at: i64,
}

/// Wave R4-8 · 新增/更新 AI Provider 请求（严禁接收明文 Key，仅接收 `credential_entity_id` 指针）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertAiProviderRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    pub protocol: AiProviderProtocol,
    pub base_url: String,
    pub model_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fast_model_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_entity_id: Option<String>,
    #[serde(default)]
    pub proxy_mode: AiProxyMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_url: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub max_tokens: Option<u32>,
    #[serde(default)]
    pub daily_token_limit: Option<u64>,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default = "default_true_flag")]
    pub enabled: bool,
    #[serde(default)]
    pub sync_scope: AiProviderSyncScope,
}

fn default_true_flag() -> bool {
    true
}

/// Wave R4-8 · 删除 AI Provider 请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteAiProviderRequest {
    pub id: String,
}

/// Wave R4-8 · 删除 AI Provider 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteAiProviderResponse {
    pub id: String,
    pub deleted: bool,
}

/// Wave R4-8 · 测试 AI Provider 连通性请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestAiProviderRequest {
    pub id: String,
}

/// Wave R4-8 · 测试 AI Provider 连通性响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestAiProviderResponse {
    pub provider_id: String,
    pub protocol: AiProviderProtocol,
    pub model_id: String,
    pub ok: bool,
    pub latency_ms: u64,
    pub total_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cred_sha256_prefix: Option<String>,
    pub detail: String,
}

/// Wave R4-8 · 持久化脱敏 AI 会话 DTO。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiSessionDto {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
    pub message_count: u32,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Wave R4-8 · 持久化 AI Trace 审计记录 DTO。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiTraceDto {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    pub protocol: String,
    pub model_id: String,
    pub route_tier: String,
    pub outcome: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cred_sha256_prefix: Option<String>,
    pub airlock_redacted_count: u32,
    pub detail: String,
    pub created_at: i64,
}

/// Wave R4-8 · 查询脱敏 AI 会话列表入参。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListAiSessionsQuery {
    #[serde(default)]
    pub limit: Option<u32>,
}

/// Wave R4-8 · 查询 AI Trace 列表入参。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListAiTracesQuery {
    #[serde(default)]
    pub provider_id: Option<String>,
    #[serde(default)]
    pub limit: Option<u32>,
}

// ---------------------------------------------------------------------------
// Wave R4-11 · 平台政策动态更新引擎（Platform Policy Engine）DTO
// ---------------------------------------------------------------------------

/// 政策字段级变更证据记录（防幻觉硬校验载体）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyEvidenceItemDto {
    pub field: String,
    pub source_url: String,
    pub evidence_quote: String,
    pub published_date: String,
}

/// 平台政策合并视图 DTO（物理分离 `official_fact` 与 `user_override`）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformPolicyViewDto {
    pub platform_id: String,
    pub display_name: String,
    pub domains: Vec<String>,
    pub official_fact: serde_json::Value,
    pub user_override: serde_json::Value,
    pub merged_fact: serde_json::Value,
    pub field_provenance: std::collections::BTreeMap<String, String>,
    pub evidence: Vec<PolicyEvidenceItemDto>,
    pub published_date: String,
    pub last_verified_at: i64,
    pub ttl_days: i64,
    pub is_stale: bool,
    pub updated_at: i64,
}

/// 获取单个平台政策入参。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetPlatformPolicyRequest {
    pub platform_id: String,
}

/// 写入用户实测经验覆写层入参（永不改动 `official_fact_json`）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetPolicyUserOverrideRequest {
    pub platform_id: String,
    pub overrides: serde_json::Value,
    #[serde(default)]
    pub merge: bool,
}

/// 单条候选政策字段变更（用于受控刷新、Diff 预览与人工确认合并）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCandidateChangeDto {
    pub field: String,
    pub new_value: serde_json::Value,
    pub source_url: String,
    pub evidence_quote: String,
    pub published_date: String,
}

/// 字段级 Diff 项。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyFieldDiffDto {
    pub field: String,
    pub old_official_value: serde_json::Value,
    pub new_official_value: serde_json::Value,
    pub has_user_override: bool,
    pub source_url: String,
    pub evidence_quote: String,
    pub published_date: String,
}

/// 被防幻觉校验层拒收的候选变更项。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRejectedChangeDto {
    pub field: String,
    pub reason_code: String,
    pub reason: String,
}

/// 受控刷新 Diff 预览结果。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRefreshDiffResponse {
    pub platform_id: String,
    pub tier_used: String,
    pub current_published_date: String,
    pub diffs: Vec<PolicyFieldDiffDto>,
    pub rejected: Vec<PolicyRejectedChangeDto>,
    pub detail: String,
}

/// 确认合并字段级 Diff 入参（只更新 `official_fact_json`，永不覆盖 `user_override_json`）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyPolicyDiffRequest {
    pub platform_id: String,
    pub changes: Vec<PolicyCandidateChangeDto>,
}

/// 确认合并字段级 Diff 响应。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyPolicyDiffResponse {
    pub policy: PlatformPolicyViewDto,
    pub applied_fields: Vec<String>,
    pub rejected: Vec<PolicyRejectedChangeDto>,
}

/// 反查受平台政策影响的存量实体入参。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListPolicyImpactedQuery {
    #[serde(default)]
    pub platform_id: Option<String>,
}

/// 受平台政策规则影响的存量实体命中项（零密料）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyImpactedEntityDto {
    pub entity_id: String,
    pub entity_type: String,
    pub display_name: String,
    pub platform_id: String,
    pub platform_name: String,
    pub severity: String,
    pub reasons: Vec<String>,
    pub recommended_action: String,
}

/// 离线政策包单条平台条目。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyPackItemDto {
    pub platform_id: String,
    pub display_name: String,
    pub domains: Vec<String>,
    pub official_fact: serde_json::Value,
    pub evidence: Vec<PolicyEvidenceItemDto>,
    pub published_date: String,
    pub ttl_days: i64,
}

/// Tier 3 离线政策包（带 SHA-256 完整性校验）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyPackEnvelopeDto {
    pub format_version: u32,
    pub exported_at_ms: i64,
    pub sha256: String,
    pub policies: Vec<PolicyPackItemDto>,
}

/// 导入离线政策包入参。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportPolicyPackRequest {
    pub pack_json: String,
}

/// 导入离线政策包响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportPolicyPackResponse {
    pub imported_count: u32,
    pub skipped_count: u32,
    pub platform_ids: Vec<String>,
    pub sha256: String,
}

/// 导出离线政策包入参。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportPolicyPackRequest {
    #[serde(default)]
    pub platform_ids: Option<Vec<String>>,
}

/// 导出离线政策包响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportPolicyPackResponse {
    pub pack_json: String,
    pub sha256: String,
    pub policy_count: u32,
}

// ---------------------------------------------------------------------------
// Wave R6-2A · 原生 Passkey / FIDO CXF v1.0 IPC DTO
// ---------------------------------------------------------------------------

/// 创建并绑定原生 Passkey 的入参。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyCreateRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<String>,
    pub rp_id: String,
    #[serde(default)]
    pub rp_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_handle_b64u: Option<String>,
    #[serde(default)]
    pub user_name: String,
    /// `-7` = ES256（默认），`-8` = EdDSA（Ed25519）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cose_alg: Option<i16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_eligible: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_state: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aaguid: Option<String>,
    #[serde(default)]
    pub transports: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}

/// Passkey 非敏元数据视图（绝不返回私钥材料）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyDto {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<String>,
    pub credential_id_b64u: String,
    pub rp_id: String,
    pub rp_name: String,
    pub user_handle_b64u: String,
    pub user_name: String,
    pub cose_alg: i16,
    pub sign_count: u32,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub aaguid: String,
    #[serde(default)]
    pub transports: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Passkey 列表过滤入参（均可选）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyListRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rp_id: Option<String>,
}

/// 请求签发标准 WebAuthn 断言的入参。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeySignAssertionRequest {
    pub passkey_id: String,
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rp_id: Option<String>,
    pub challenge: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_present: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_verified: Option<bool>,
}

/// 标准 WebAuthn 断言响应（单调 `sign_count` + 审计链锚点）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyAssertionDto {
    pub passkey_id: String,
    pub credential_id_b64u: String,
    pub rp_id: String,
    pub authenticator_data_b64u: String,
    pub client_data_json_b64u: String,
    pub signature_b64u: String,
    pub sign_count: u32,
    pub cose_alg: i16,
    pub flags: u8,
    pub signed_at: i64,
    pub audit_seq: u64,
    pub audit_entry_hash: String,
}

/// 删除 Passkey 入参（先写审计链、后删记录）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyDeleteRequest {
    pub passkey_id: String,
}

/// 删除 Passkey 回执。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyDeleteResponse {
    pub passkey_id: String,
    pub deleted: bool,
    pub audit_seq: u64,
    pub audit_entry_hash: String,
}

/// 加密导出 FIDO CXF v1.0 归档入参。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CxfExportRequest {
    pub passphrase: String,
}

/// 加密导出 FIDO CXF v1.0 归档响应（仅返回加密信封，零明文落盘）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CxfExportResponse {
    pub encrypted_archive: String,
    pub accounts_exported: u32,
    pub items_exported: u32,
    pub passkeys_exported: u32,
    pub audit_seq: u64,
    pub audit_entry_hash: String,
    pub generated_at: i64,
}

/// 导入标准或加密 FIDO CXF v1.0 归档入参。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CxfImportRequest {
    pub payload: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
}

/// CXF 导入统计响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CxfImportResponse {
    pub accounts_imported: u32,
    pub items_imported: u32,
    pub passkeys_imported: u32,
    pub passwords_imported: u32,
    pub totp_imported: u32,
    pub notes_imported: u32,
    pub custom_fields_imported: u32,
    pub entities_created: u32,
    pub audit_seq: u64,
    pub audit_entry_hash: String,
}

// ---------------------------------------------------------------------------
// Wave R6-3A · `http_acl_rules` 持久化三维 ACL IPC DTO
// ---------------------------------------------------------------------------

/// 持久化 `exec.http` 三维 ACL 规则 DTO（零密料字段）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpAclRuleDto {
    pub id: String,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<String>,
    pub allowed_methods: Vec<String>,
    pub allowed_path_prefixes: Vec<String>,
    /// 数据库映射值：`each` / `session` / `auto_readonly`。
    pub approval_mode: String,
    pub updated_at: i64,
}

/// 新增或更新持久化 HTTP ACL 规则入参（支持按 `id` 更新或按 `(client_id, entity_id)` 唯一收敛）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertHttpAclRuleRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<String>,
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    #[serde(default)]
    pub allowed_path_prefixes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_mode: Option<String>,
}

/// 列出持久化 HTTP ACL 规则过滤入参。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListHttpAclRulesQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<String>,
}

/// 删除持久化 HTTP ACL 规则入参。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteHttpAclRuleRequest {
    pub id: String,
}

/// 删除持久化 HTTP ACL 规则响应（附哈希链审计回执）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteHttpAclRuleResponse {
    pub id: String,
    pub deleted: bool,
    pub audit_seq: u64,
    pub audit_entry_hash: String,
}

// ---------------------------------------------------------------------------
// Wave R6-2C · 离线高 ROI（Shamir / Travel / ShareGroup / Spend Guard / 隐私工具箱）IPC DTO
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShamirSplitRequest {
    /// 待分片秘密的 Base64 编码（建议 32 字节根熵）。
    pub secret_b64: String,
    pub threshold: u8,
    pub total_shares: u8,
    #[serde(default)]
    pub vault_id_prefix: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShamirShareDto {
    pub version: u8,
    pub threshold: u8,
    pub total_shares: u8,
    pub share_index: u8,
    pub vault_id_prefix: String,
    pub share_b64: String,
    pub paper_card: String,
    pub sha256_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShamirSplitResponse {
    pub shares: Vec<ShamirShareDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShamirRecoverRequest {
    pub shares_b64: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShamirRecoverResponse {
    pub secret_b64: String,
    pub threshold: u8,
    pub total_shares: u8,
    pub share_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TravelSetGroupSafeRequest {
    pub group_id: String,
    pub travel_safe: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TravelSetGroupSafeResponse {
    pub group_id: String,
    pub travel_safe: bool,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TravelActivateRequest {
    pub backup_anchor_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TravelActivateResponse {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareGroupRoleDto {
    Owner,
    Editor,
    Viewer,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareGroupMemberInput {
    pub member_id: String,
    pub role: ShareGroupRoleDto,
    pub recipient_pubkey_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareGroupCreateRequest {
    pub share_group_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    pub members: Vec<ShareGroupMemberInput>,
    pub hkdf_salt_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareGroupMemberEnvelopeDto {
    pub share_group_id: String,
    pub member_id: String,
    pub role: ShareGroupRoleDto,
    pub key_epoch: u64,
    pub kem_alg: String,
    pub recipient_pubkey_b64: String,
    pub ephemeral_pubkey_b64: String,
    pub nonce_b64: String,
    pub wrapped_key_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc_kem_ciphertext_b64: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareGroupCreateResponse {
    pub share_group_id: String,
    pub key_epoch: u64,
    pub kem_alg: String,
    pub key_cold_blob_id: String,
    pub envelopes: Vec<ShareGroupMemberEnvelopeDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareGroupRotateKeyRequest {
    pub share_group_id: String,
    pub current_key_cold_blob_id: String,
    pub removed_member_id: String,
    pub remaining_members: Vec<ShareGroupMemberInput>,
    pub hkdf_salt_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareGroupRotateKeyResponse {
    pub share_group_id: String,
    pub previous_key_epoch: u64,
    pub key_epoch: u64,
    pub kem_alg: String,
    pub key_cold_blob_id: String,
    pub removed_member_id: String,
    pub envelopes: Vec<ShareGroupMemberEnvelopeDto>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpendExecutionModeDto {
    BrowserAutofill,
    VirtualCard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpendResolveDecisionDto {
    Approve,
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendGuardLimitsDto {
    pub single_tx_limit_minor: i64,
    pub daily_limit_minor: i64,
    pub currency: String,
    pub allowed_merchant_origins: Vec<String>,
    pub blocked_merchant_origins: Vec<String>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendGuardGetLimitsResponse {
    pub configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<SpendGuardLimitsDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendGuardSetLimitsRequest {
    pub single_tx_limit_minor: i64,
    pub daily_limit_minor: i64,
    pub currency: String,
    #[serde(default)]
    pub allowed_merchant_origins: Vec<String>,
    #[serde(default)]
    pub blocked_merchant_origins: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendGuardSetLimitsResponse {
    pub limits: SpendGuardLimitsDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendGuardSubmitRequest {
    pub idempotency_key: String,
    pub actor_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment_entity_id: Option<String>,
    pub merchant_name: String,
    pub merchant_origin: String,
    pub amount_minor: i64,
    pub currency: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recurring_interval: Option<String>,
    pub execution_mode: SpendExecutionModeDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendRequestDto {
    pub id: String,
    pub idempotency_key: String,
    pub actor_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment_entity_id: Option<String>,
    pub merchant_name: String,
    pub merchant_origin: String,
    pub amount_minor: i64,
    pub currency: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recurring_interval: Option<String>,
    pub execution_mode: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendGuardSubmitResponse {
    pub request: SpendRequestDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendGuardResolveRequest {
    pub request_id: String,
    pub decision: SpendResolveDecisionDto,
    pub actor_id: String,
    #[serde(default)]
    pub create_reconciliation_bill: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendAuthorizationReceiptDto {
    pub receipt_id: String,
    pub request_id: String,
    pub execution_mode: String,
    pub merchant_name: String,
    pub merchant_origin: String,
    pub amount_minor: i64,
    pub currency: String,
    pub approved_by: String,
    pub approved_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment_entity_id: Option<String>,
    pub contains_card_data: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendReconciliationBillDto {
    pub bill_id: String,
    pub spend_request_id: String,
    pub merchant_name: String,
    pub merchant_origin: String,
    pub amount_minor: i64,
    pub currency: String,
    pub status: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendGuardResolveResponse {
    pub request: SpendRequestDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<SpendAuthorizationReceiptDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconciliation_bill: Option<SpendReconciliationBillDto>,
    pub audit_seq: u64,
    pub audit_entry_hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpendReconcileActionKindDto {
    Reconcile,
    Void,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendReconcileBillActionDto {
    pub kind: SpendReconcileActionKindDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cycle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment_method_id: Option<String>,
    #[serde(default)]
    pub create_subscription: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendGuardListBillsRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_filter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendGuardListBillsResponse {
    pub bills: Vec<SpendReconciliationBillDto>,
    pub pending_count: usize,
    pub reconciled_count: usize,
    pub void_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendGuardReconcileBillRequest {
    pub bill_id: String,
    pub action: SpendReconcileBillActionDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendGuardReconcileBillResponse {
    pub bill: SpendReconciliationBillDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_subscription_id: Option<String>,
    pub audit_seq: u64,
    pub audit_entry_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivacyStripImageMetadataRequest {
    pub image_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivacyStripImageMetadataResponse {
    pub format: String,
    pub original_byte_len: u64,
    pub stripped_byte_len: u64,
    pub stripped_image_b64: String,
    pub removed_items: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatermarkOutputFormat {
    Png,
    Bmp,
    Svg,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivacyApplyWatermarkRequest {
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay_png_b64: Option<String>,
    pub output_format: WatermarkOutputFormat,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivacyApplyWatermarkResponse {
    pub format: WatermarkOutputFormat,
    pub width: u32,
    pub height: u32,
    pub sha256_hex: String,
    pub modified_pixels: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub svg: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivacyDecodeSdJwtRequest {
    pub token: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SdJwtDisclosureDto {
    pub index: u32,
    pub digest_b64u: String,
    pub matched: bool,
    pub salt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_name: Option<String>,
    pub claim_value: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivacyDecodeSdJwtResponse {
    pub issuer_header: serde_json::Value,
    pub issuer_payload: serde_json::Value,
    pub disclosures: Vec<SdJwtDisclosureDto>,
    pub expected_digests: Vec<String>,
    pub unmatched_digests: Vec<String>,
    pub matched_disclosure_count: u32,
    pub unmatched_disclosure_count: u32,
    pub all_disclosures_matched: bool,
    pub all_digests_matched: bool,
    pub key_binding_present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_binding_header: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_binding_payload: Option<serde_json::Value>,
    pub sd_alg: String,
    pub signature_checked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerParseStatementRequest {
    pub content_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency_hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParsedStatementTxDto {
    pub date: String,
    pub amount_minor: i64,
    pub currency: String,
    pub description: String,
    pub merchant_normalized: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fit_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_bill_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatementRecurringCandidateDto {
    pub merchant: String,
    pub amount_minor: i64,
    pub currency: String,
    pub occurrence_count: u32,
    pub inferred_cycle: String,
    pub median_interval_days: u32,
    pub first_date: String,
    pub last_date: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_bill_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerParseStatementResponse {
    pub format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_currency: Option<String>,
    pub transaction_count: u32,
    pub totals_by_currency: BTreeMap<String, i64>,
    pub transactions: Vec<ParsedStatementTxDto>,
    pub recurring_candidates: Vec<StatementRecurringCandidateDto>,
    #[serde(default)]
    pub skipped_duplicates: u32,
    #[serde(default)]
    pub skipped_rows: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}
