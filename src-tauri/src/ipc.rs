//! CH-02 IPC 请求/响应 DTO。
//!
//! 命名与 `schemas/ch02/*.schema.json` 保持一致；命令层只依赖本文件，
//! 前端不得直接读取 SQLite 或冷块文件。Phase 1 查询命令返回
//! `IpcErrorCode::NotImplemented`，由基线轨后续切片接入真实查询。

#![allow(dead_code)] // P1A/P1B 契约先行冻结：实现接入前允许未使用 DTO 零告警。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::core::entities::{
    Actor, AppealLogType, AppealStatus, ChangeSource, Checklist, DraftField, DraftStatus, Edge,
    EdgeMetadata, EdgeRelation, Entity, EntityAttributes, EntityType, FormMode, MailEventClass,
    MailLinkStatus, PasswordPolicy, Receipt, RiskPropagation, RiskStatus, RiskTier, TempAsset,
    UsageAction, UsageContext,
};

pub use crate::core::entities::{
    AppealLog, FieldHistoryEntry, IpSnapshot, MailMessage, RegistrationDraft, UsageEvent,
};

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
    pub schema_version: i64,
    pub sqlcipher_version: String,
    pub sqlite_version: String,
    pub cipher_integrity: bool,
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StagingSource {
    Parser,
    Imap,
    Mcp,
    Ide,
    Import,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagingProposal {
    pub id: String,
    pub source: StagingSource,
    pub actor: Actor,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_entity_id: Option<String>,
    pub action: StagingAction,
    pub payload_json: String,
    pub diff_summary_json: String,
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
    pub resolved_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveStagingResponse {
    pub proposal: StagingProposal,
    #[serde(default)]
    pub applied_entity_ids: Vec<String>,
    #[serde(default)]
    pub applied_edge_ids: Vec<String>,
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoverySlot {
    pub slot_id: String,
    pub kind: String,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapped_root_key_b64: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForgeMasterKeyRequest {
    pub passphrase: String,
    pub confirm_weak_ack: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strength_check: Option<PassphraseStrengthReport>,
    pub migrate_dev_vault: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_slot: Option<RecoverySlot>,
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

impl Drop for ForgeMasterKeyRequest {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.passphrase.zeroize();
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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

impl Drop for UnlockVaultRequest {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.passphrase.zeroize();
    }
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
    Storage,
    StorageError,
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
