//! CH-02 IPC 请求/响应 DTO。
//!
//! 命名与 `schemas/ch02/*.schema.json` 保持一致；命令层只依赖本文件，
//! 前端不得直接读取 SQLite 或冷块文件。Phase 1 查询命令返回
//! `IpcErrorCode::NotImplemented`，由基线轨后续切片接入真实查询。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::core::entities::{
    AppealLogType, AppealStatus, DraftStatus, Edge, EdgeRelation, Entity, EntityType,
    MailEventClass, MailLinkStatus, RiskPropagation, RiskStatus, UsageAction, UsageContext,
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
    pub dev_key_mode: bool,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpcErrorCode {
    NotImplemented,
    InvalidArgument,
    NotFound,
    Conflict,
    CryptoLocked,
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
        Self::new(IpcErrorCode::StorageError, message)
    }

    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new(IpcErrorCode::InvalidArgument, message)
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
