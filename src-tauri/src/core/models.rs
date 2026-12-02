//! WO-002 冻结数据契约的 Rust 真源镜像。
//!
//! 字段与 `schemas/graph.schema.json`、`src/lib/types.ts` 逐项对齐；
//! `additionalProperties: false` 的契约对象一律使用强类型结构体，
//! 可空可选字段使用 `Option` 并在序列化时省略 `None`，避免写入 `null` 破坏 schema。
//!
//! V0.1 冻结夹具：生产启动路径不引用本模块，仅保留 V0.1 契约镜像回归。

#![allow(dead_code)] // 冻结测试夹具：保留 V0.1 契约镜像回归，生产启动路径不引用。

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// 轴心资产类型（schema `$defs.NodeType`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeType {
    Email,
    Phone,
    Card,
    Identity,
    Proxy,
    Server,
    SshKey,
    Person,
    Platform,
}

/// 账号生命周期状态（schema `$defs.AccountStatus`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountStatus {
    Active,
    Cooldown,
    Appealing,
    Out,
    Migrated,
}

impl AccountStatus {
    /// 严重度：合并时只升不降，避免已 `out` 的账号被普通行静默覆盖。
    pub fn severity(self) -> u8 {
        match self {
            AccountStatus::Migrated => 1,
            AccountStatus::Active => 2,
            AccountStatus::Cooldown => 3,
            AccountStatus::Appealing => 4,
            AccountStatus::Out => 5,
        }
    }

    pub fn keep_worst(self, other: AccountStatus) -> AccountStatus {
        if self.severity() >= other.severity() {
            self
        } else {
            other
        }
    }
}

/// 冷资产分块类型（schema `$defs.ColdBlobMeta.kind`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColdBlobKind {
    SessionJson,
    SshKey,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ColdBlobMeta {
    pub kind: ColdBlobKind,
    pub size_bytes: u64,
    pub sha256: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultMeta {
    pub version: String,
    pub vault_id: String,
    pub updated_at: i64,
    pub cold_blobs_index: HashMap<String, ColdBlobMeta>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultNode {
    pub id: String,
    #[serde(rename = "type")]
    pub node_type: NodeType,
    pub label: String,
    pub alias_l0: String,
    pub status: AccountStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_tag: Option<String>,
    pub attrs: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cold_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentRecord {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_id: Option<String>,
    pub trigger_tags: Vec<String>,
    pub opened_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub followup_due: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

/// 运行时凭据类型（schema `$defs.RuntimeSecretRef.kind`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeSecretKind {
    ApiKey,
    McpToken,
    Oauth,
    Webhook,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeSecretRef {
    pub id: String,
    pub kind: RuntimeSecretKind,
    pub name: String,
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvLock {
    pub proxy_node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ua_hash: Option<String>,
    pub browser_profile: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionBinding {
    pub cold_blob_id: String,
    pub env_lock: EnvLock,
    pub captured_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registered_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub common_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kyc_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultEdge {
    pub id: String,
    pub source_hub_id: String,
    pub platform_id: String,
    pub linked_asset_ids: Vec<String>,
    pub status: AccountStatus,
    pub account_meta: AccountMeta,
    #[serde(default)]
    pub incidents: Vec<IncidentRecord>,
    #[serde(default)]
    pub runtime_secrets: Vec<RuntimeSecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_binding: Option<SessionBinding>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultDocument {
    pub meta: VaultMeta,
    pub nodes: Vec<VaultNode>,
    pub edges: Vec<VaultEdge>,
}

// --- 轴心投影 ---

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatrixRow {
    pub hub: VaultNode,
    /// key = platform_id；未建立账号的单元格显式为 `None`（JSON `null`）。
    pub cells: HashMap<String, Option<VaultEdge>>,
    pub linked_users: Vec<VaultNode>,
    pub linked_cards: Vec<VaultNode>,
    pub is_out: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatrixProjection {
    pub pivot_type: NodeType,
    pub columns: Vec<VaultNode>,
    pub rows: Vec<MatrixRow>,
}

// --- 单条详情 ---

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeDetail {
    pub node: VaultNode,
    pub edges: Vec<VaultEdge>,
    pub connected_nodes: Vec<VaultNode>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeDetail {
    pub edge: VaultEdge,
    pub source_hub: VaultNode,
    pub platform: VaultNode,
    pub linked_assets: Vec<VaultNode>,
}

// --- 删除与搜索 ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeleteEntityKind {
    Node,
    Edge,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteEntityResult {
    pub deleted_edge_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchHitKind {
    Node,
    Edge,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchHit {
    pub kind: SearchHitKind,
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub status: AccountStatus,
    pub copy_value: String,
}

// --- WO-003 离线导入与暂存箱 ---

/// 表头自动嗅探推荐列类型（`V01Commands.ingest_preview_table`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuggestedColumnKind {
    Email,
    User,
    Card,
    Platform,
    Ignore,
}

/// 表格预览：表头、样例行、数据行总数与列类型推荐。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TablePreview {
    pub headers: Vec<String>,
    pub sample_rows: Vec<Vec<String>>,
    pub total_rows: usize,
    pub suggested_mapping: HashMap<String, SuggestedColumnKind>,
}

/// 提案来源（schema `MutationProposal.source`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalSource {
    ExcelImport,
    SmartPaste,
    ManualBatch,
}

/// 待人类审核的变更提案：AI/解析器只写这里，绝不直写主库。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutationProposal {
    pub id: String,
    pub source: ProposalSource,
    pub summary: String,
    pub created_at: i64,
    pub add_nodes: Vec<VaultNode>,
    pub update_nodes: Vec<VaultNode>,
    pub add_edges: Vec<VaultEdge>,
    pub update_edges: Vec<VaultEdge>,
    pub warnings: Vec<String>,
}

/// `ingest_create_proposal` 参数（`mode` 内部标签联合）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum CreateProposalArgs {
    Table {
        file_path: String,
        mapping: HashMap<String, String>,
    },
    Paste {
        raw_text: String,
    },
}

/// 暂存箱裁决动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StagingResolveAction {
    Commit,
    Discard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagingResolveResult {
    pub merged: bool,
    /// 本次实际写入的节点条目数（`add_nodes + update_nodes`，更新也计入）。
    #[serde(default)]
    pub applied_nodes: usize,
    /// 本次实际写入的边条目数（`add_edges + update_edges`，更新也计入）。
    #[serde(default)]
    pub applied_edges: usize,
    /// 提交后仍留在原提案槽位的残余条目数；`0` 表示已出箱。
    #[serde(default)]
    pub remaining_items: usize,
}

/// 幽灵行选择性提交的 ID 选集（去重后参与校验与计数）。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemSelection {
    #[serde(default)]
    pub node_ids: Vec<String>,
    #[serde(default)]
    pub edge_ids: Vec<String>,
}
