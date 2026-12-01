// Anchor Vault V0.1 · 前端唯一 IPC 桥接通道（WO-008 + UX-ALIGN-V01 加性契约）。
// Tauri 环境（isTauri() === true）全部 11 个方法走真实 `invoke`，
// 参数名逐一对齐 src-tauri/src/commands.rs（snake_case）；
// 纯浏览器/无头预览时透明委托给 mockAdapter（保留 CSV 文本直传等预览能力）。
// 错误一律包装为 Error 抛出，绝不吞异常。

import { invoke, isTauri } from "@tauri-apps/api/core";
import type {
  CreateProposalArgs,
  ItemSelection,
  MatrixProjection,
  MutationProposal,
  StagingResolveResult,
  VaultEdge,
  VaultNode,
} from "./types";
import * as mock from "./mockAdapter";
import type { IngestPreview } from "./mockAdapter";

export type { IngestPreview, SearchHit } from "./mockAdapter";
export type { PasteProposalArgs, TableProposalArgs } from "./mockAdapter";
export type { PivotType } from "./mockAdapter";
export type { CreateProposalArgs, ItemSelection, StagingResolveResult } from "./types";
export { isTauri } from "@tauri-apps/api/core";

type RevisionListener = (rev: number) => void;

/** Tauri 模式本地矩阵版本号（后端无推送，写成功后本地 bump 驱动重投影）。 */
let tauriRevisionValue = 0;
const tauriRevisionListeners = new Set<RevisionListener>();

function bumpTauriRevision(): void {
  tauriRevisionValue += 1;
  const rev = tauriRevisionValue;
  for (const fn of tauriRevisionListeners) {
    try {
      fn(rev);
    } catch {
      // 监听器异常不得打断 IPC 主流程。
    }
  }
}

function toError(err: unknown): Error {
  if (err instanceof Error) return err;
  if (typeof err === "string") return new Error(err);
  try {
    return new Error(JSON.stringify(err) ?? "未知后端错误");
  } catch {
    return new Error("未知后端错误");
  }
}

async function callTauri<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
  try {
    return await invoke<T>(cmd, args);
  } catch (err) {
    throw toError(err);
  }
}

export function getMatrixRevision(): number {
  return isTauri() ? tauriRevisionValue : mock.getMatrixRevision();
}

export function onMatrixRevision(fn: RevisionListener): () => void {
  if (!isTauri()) return mock.onMatrixRevision(fn);
  tauriRevisionListeners.add(fn);
  return () => {
    tauriRevisionListeners.delete(fn);
  };
}

export async function vault_get_matrix(args: {
  pivot_type: mock.PivotType;
  include_out: boolean;
}): Promise<MatrixProjection> {
  if (!isTauri()) return mock.vault_get_matrix(args);
  return callTauri<MatrixProjection>("vault_get_matrix", {
    pivot_type: args.pivot_type,
    include_out: args.include_out,
  });
}

export async function vault_get_node_detail(args: { node_id: string }): Promise<{
  node: VaultNode;
  edges: VaultEdge[];
  connected_nodes: VaultNode[];
}> {
  if (!isTauri()) return mock.vault_get_node_detail(args);
  return callTauri("vault_get_node_detail", { node_id: args.node_id });
}

export async function vault_get_edge_detail(args: { edge_id: string }): Promise<{
  edge: VaultEdge;
  source_hub: VaultNode;
  platform: VaultNode;
  linked_assets: VaultNode[];
}> {
  if (!isTauri()) return mock.vault_get_edge_detail(args);
  return callTauri("vault_get_edge_detail", { edge_id: args.edge_id });
}

export async function vault_upsert_node(args: { node: VaultNode }): Promise<VaultNode> {
  if (!isTauri()) return mock.vault_upsert_node(args);
  const saved = await callTauri<VaultNode>("vault_upsert_node", { node: args.node });
  bumpTauriRevision();
  return saved;
}

export async function vault_upsert_edge(args: {
  edge: VaultEdge;
  /** 空单元格绑定走 merge_existing:true；禁前端自铸 edge.id。 */
  merge_existing?: boolean | null;
}): Promise<VaultEdge> {
  if (!isTauri()) return mock.vault_upsert_edge(args);
  const payload: Record<string, unknown> = { edge: args.edge };
  if (args.merge_existing !== undefined) payload.merge_existing = args.merge_existing;
  const saved = await callTauri<VaultEdge>("vault_upsert_edge", payload);
  bumpTauriRevision();
  return saved;
}

export async function vault_delete_entity(args: {
  kind: "node" | "edge";
  id: string;
}): Promise<{ deleted_edge_count: number }> {
  if (!isTauri()) {
    throw new Error(`预览环境不支持删除（${args.kind}:${args.id}），请在 Tauri 应用内操作`);
  }
  return callTauri("vault_delete_entity", { kind: args.kind, id: args.id });
}

export async function vault_search(args: {
  query: string;
  limit?: number;
}): Promise<mock.SearchHit[]> {
  if (!isTauri()) return mock.vault_search(args);
  const payload: Record<string, unknown> = { query: args.query };
  if (args.limit !== undefined) payload.limit = args.limit;
  return callTauri("vault_search", payload);
}

/** 磁盘表格预览数据（不含 fileName；调用方补 basename + file_path）。 */
export interface TablePreviewData {
  headers: string[];
  sample_rows: string[][];
  total_rows: number;
  suggested_mapping: Record<string, string>;
}

export async function ingest_preview_table(args: {
  file_path: string;
}): Promise<TablePreviewData> {
  if (!isTauri()) return mock.ingest_preview_table(args);
  return callTauri<TablePreviewData>("ingest_preview_table", {
    file_path: args.file_path,
  });
}

/** 浏览器预览兼容：CSV 文本直传（Tauri 磁盘路径模式不经过此函数）。 */
export async function ingest_preview_from_content(
  fileName: string,
  content: string,
): Promise<IngestPreview> {
  return mock.ingest_preview_from_content(fileName, content);
}

export async function ingest_create_proposal(
  args: mock.TableProposalArgs | mock.PasteProposalArgs | CreateProposalArgs,
  draft_id?: string | null,
): Promise<MutationProposal> {
  if (!isTauri()) {
    const compat = args as mock.TableProposalArgs | mock.PasteProposalArgs;
    return mock.ingest_create_proposal(compat, draft_id ?? null);
  }
  // Rust 签名 ingest_create_proposal(state, args: CreateProposalArgs, draft_id: Option<String>)：
  // invoke 第二参必须按 { args, draft_id } 双键包裹，draft_id 省略/null 走服务端分配。
  const payload: Record<string, unknown> = {};
  if ((args as { mode: string }).mode === "paste") {
    payload.args = { mode: "paste", raw_text: (args as unknown as { raw_text: string }).raw_text };
  } else {
    const table = args as unknown as { file_path: string; mapping: Record<string, string> };
    if (!table.file_path) {
      throw new Error("Tauri 表格导入需要真实磁盘路径（file_path），请经文件拖拽重新预览");
    }
    payload.args = { mode: "table", file_path: table.file_path, mapping: table.mapping };
  }
  if (draft_id !== undefined) payload.draft_id = draft_id;
  return callTauri<MutationProposal>("ingest_create_proposal", payload);
}

export async function staging_list(): Promise<MutationProposal[]> {
  if (!isTauri()) return mock.staging_list();
  return callTauri<MutationProposal[]>("staging_list");
}

export async function staging_resolve(args: {
  proposal_id: string;
  action: "commit" | "discard";
  selection?: ItemSelection | null;
}): Promise<StagingResolveResult> {
  if (!isTauri()) return mock.staging_resolve(args);
  const payload: Record<string, unknown> = {
    proposal_id: args.proposal_id,
    action: args.action,
  };
  if (args.selection !== undefined) payload.selection = args.selection;
  const result = await callTauri<StagingResolveResult>("staging_resolve", payload);
  if (result.merged) bumpTauriRevision();
  return result;
}
