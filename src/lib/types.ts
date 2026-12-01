// Anchor Vault V0.1 冻结契约类型（前端真源镜像）。
// 双真源：schemas/graph.schema.json + Phase1 V0.1 §3 V01Commands。
// UX-ALIGN-V01 加性契约：contracts/UX-ALIGN-V01.ipc.contract.json。
// WO-001 阶段仅做类型对齐，不发起任何网络与持久化调用。

export type NodeType =
  | "email"
  | "phone"
  | "card"
  | "identity"
  | "proxy"
  | "server"
  | "ssh_key"
  | "person"
  | "platform";

export type AccountStatus =
  | "active"
  | "cooldown"
  | "appealing"
  | "out"
  | "migrated";

export interface ColdBlobMeta {
  kind: "session_json" | "ssh_key";
  size_bytes: number;
  sha256: string;
  updated_at: number;
}

export interface VaultMeta {
  version: "1.0";
  vault_id: string;
  updated_at: number;
  cold_blobs_index: Record<string, ColdBlobMeta>;
}

export interface VaultNode {
  id: string;
  type: NodeType;
  label: string;
  alias_l0: string;
  status: AccountStatus;
  isolation_group?: string | null;
  region_tag?: string | null;
  attrs: Record<string, string>;
  cold_ref?: string | null;
}

export interface IncidentRecord {
  id: string;
  error_id?: string | null;
  case_id?: string | null;
  trigger_tags: string[];
  opened_at: number;
  followup_due?: number | null;
  summary?: string | null;
}

export interface RuntimeSecretRef {
  id: string;
  kind: "api_key" | "mcp_token" | "oauth" | "webhook";
  name: string;
  scopes: string[];
  secret_hint?: string | null;
  local_paths?: string[];
  expires_at?: string | null;
}

export interface SessionBinding {
  cold_blob_id: string;
  env_lock: {
    host_fingerprint: string;
  };
}

export interface VaultEdge {
  id: string;
  source_hub_id: string;
  platform_id: string;
  linked_asset_ids: string[];
  status: AccountStatus;
  account_meta: {
    username?: string;
    registered_at?: string;
    common_ip?: string;
    kyc_status?: string;
    notes?: string;
  };
  incidents?: IncidentRecord[];
  runtime_secrets?: RuntimeSecretRef[];
  session_binding?: SessionBinding | null;
}

export interface VaultDocument {
  meta: VaultMeta;
  nodes: VaultNode[];
  edges: VaultEdge[];
}

export interface MatrixProjection {
  pivot_type: NodeType;
  columns: VaultNode[];
  rows: Array<{
    hub: VaultNode;
    cells: Record<string, VaultEdge | null>;
    linked_users: VaultNode[];
    linked_cards: VaultNode[];
    is_out: boolean;
  }>;
}

export interface MutationProposal {
  id: string;
  source: "excel_import" | "smart_paste" | "manual_batch";
  summary: string;
  created_at: number;
  add_nodes: VaultNode[];
  update_nodes: VaultNode[];
  add_edges: VaultEdge[];
  update_edges: VaultEdge[];
  warnings: string[];
}

/**
 * UX-ALIGN-V01 加性契约 · 按项提交选择集。
 * - 省略 / null 等价全量提交（旧行为逐字节保持）。
 * - commit 携带非空 selection 走子集提交 + 依赖闭包 + 残余收缩。
 * - discard 携带非空 selection 直接报错 selection_not_supported_for_discard。
 */
export interface ItemSelection {
  node_ids: string[];
  edge_ids: string[];
}

/**
 * UX-ALIGN-V01 加性契约 · 暂存决议结果。
 * applied_nodes = narrowed.add_nodes + narrowed.update_nodes（更新也计入）；
 * applied_edges 同理；remaining_items = 成功后残余四表总条目数（0 表示已出箱）。
 */
export interface StagingResolveResult {
  merged: boolean;
  applied_nodes: number;
  applied_edges: number;
  remaining_items: number;
}

/**
 * ingest_create_proposal 参数（对齐 Rust CreateProposalArgs）。
 * - table 模式走 { file_path + mapping }；paste 模式走 { raw_text }，绝不要求先调 ingest_preview_table。
 * - 空单元格绑定走 merge_existing:true，禁前端自铸 edge.id（后端用 unique_edge_id 确定性铸造）。
 */
export type CreateProposalArgs =
  | { mode: "table"; file_path: string; mapping: Record<string, string> }
  | { mode: "paste"; raw_text: string };

/** draft_id 格式约定：ghost:<session>:<n>（session 1-24 位 [A-Za-z0-9_-]，n 1-6 位数字，总长 <= 40）。 */
export type GhostDraftId = `ghost:${string}:${string}`;

export interface V01Commands {
  vault_get_matrix: (args: {
    pivot_type: NodeType;
    include_out: boolean;
  }) => Promise<MatrixProjection>;
  vault_get_node_detail: (args: { node_id: string }) => Promise<{
    node: VaultNode;
    edges: VaultEdge[];
    connected_nodes: VaultNode[];
  }>;
  vault_get_edge_detail: (args: { edge_id: string }) => Promise<{
    edge: VaultEdge;
    source_hub: VaultNode;
    platform: VaultNode;
    linked_assets: VaultNode[];
  }>;
  vault_upsert_node: (args: { node: VaultNode }) => Promise<VaultNode>;
  vault_upsert_edge: (args: {
    edge: VaultEdge;
    /** 省略/null/false=旧整条 upsert；true=按 (source_hub_id, platform_id) 先查后并，仅 linked_asset_ids 追加生效。 */
    merge_existing?: boolean | null;
  }) => Promise<VaultEdge>;
  vault_delete_entity: (args: {
    kind: "node" | "edge";
    id: string;
  }) => Promise<{ deleted_edge_count: number }>;
  vault_search: (args: { query: string; limit?: number }) => Promise<
    Array<{
      kind: "node" | "edge";
      id: string;
      title: string;
      subtitle: string;
      status: AccountStatus;
      copy_value: string;
    }>
  >;
  ingest_preview_table: (args: { file_path: string }) => Promise<{
    headers: string[];
    sample_rows: string[][];
    total_rows: number;
    suggested_mapping: Record<
      string,
      "email" | "user" | "card" | "platform" | "ignore"
    >;
  }>;
  ingest_create_proposal: (
    args: CreateProposalArgs,
    /** None/省略=服务端分配新 id；Some=覆写指定槽位并校验 ^ghost:… 格式与 sealed 台账。 */
    draft_id?: string | null,
  ) => Promise<MutationProposal>;
  staging_list: () => Promise<MutationProposal[]>;
  staging_resolve: (args: {
    proposal_id: string;
    action: "commit" | "discard";
    /** 省略/null=全量；commit 非空走子集提交；discard 非空直接报错。 */
    selection?: ItemSelection | null;
  }) => Promise<StagingResolveResult>;
}

// maskMode 为显示层防肩窥 + 剪贴板防泄密闸，非加密存储；开启时所有复制入口先拦截后写脱敏值。
