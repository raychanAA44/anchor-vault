// Anchor Vault V0.1 · 纯离线内存 Mock 适配器（WO-004）。
// 唯一数据源：静态导入的 mock 夹具，零网络、零持久化、不写盘。
// 真实 Tauri invoke 替换点：WO-008 联调时将本文件 5 个方法逐一切到后端。

import type {
  MatrixProjection,
  MutationProposal,
  VaultDocument,
  VaultEdge,
  VaultNode,
} from "./types";
import fixture from "../../schemas/fixtures/mock_vault_v01.json";

export type PivotType = "email" | "phone" | "card" | "person";

const doc = fixture as unknown as VaultDocument;
const allNodes: VaultNode[] = doc.nodes;
const allEdges: VaultEdge[] = doc.edges;
const nodeById = new Map<string, VaultNode>(allNodes.map((n) => [n.id, n]));

/**
 * UX-ALIGN-V01 Mock 台账（对齐 Rust staging.rs sealed + recent 语义，仅内存）。
 * - sealed：任何 resolve 成功后封存 proposal_id；后续 ingest_create_proposal 复用旧 draft_id 即报 draft_sealed。
 * - recent：上限 256 的 (proposal_id, action, fingerprint, result) 台账，用于幂等重放与 [committed|discarded|unknown] 三分支区分。
 * - 夹具现况：edge_01（email_01×aws↔card_01）与 edge_09（email_04×aws↔card_01）即「1 卡关联同平台 2 邮箱」，
 *   卡轴该平台格应计 2（.mono-num），两邮箱轴该平台格各计 1；前端须经 vault_get_node_detail 统计，不得只用代表边硬猜。
 */
const sealedIds = new Set<string>();
interface ResolutionRecord {
  proposal_id: string;
  action: "commit" | "discard";
  fingerprint: string;
  result: { merged: boolean; applied_nodes: number; applied_edges: number; remaining_items: number };
}
const recentResolutions: ResolutionRecord[] = [];

const DRAFT_ID_RE = /^ghost:[A-Za-z0-9_-]{1,24}:[0-9]{1,6}$/;
function assertDraftId(id: string): void {
  if (id.length > 40 || !DRAFT_ID_RE.test(id)) throw new Error(`draft_id_invalid:${id}`);
  if (sealedIds.has(id)) throw new Error(`draft_sealed:${id}`);
}

/** 与 Rust ingest::unique_edge_id 同约定的确定性边 ID（Mock 兼容实现：pair 拼接规范化）。 */
export function unique_edge_id(source_hub_id: string, platform_id: string): string {
  const norm = (s: string): string => s.replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 48);
  return `edge_${norm(source_hub_id)}__${norm(platform_id)}`;
}

function fingerprintOf(sel: { node_ids: string[]; edge_ids: string[] } | null | undefined): string {
  if (!sel) return "full";
  const n = [...new Set(sel.node_ids ?? [])].sort();
  const e = [...new Set(sel.edge_ids ?? [])].sort();
  if (n.length === 0 && e.length === 0) return "full";
  return `nodes:${n.join(",")}|edges:${e.join(",")}`;
}

function pushRecent(rec: ResolutionRecord): void {
  recentResolutions.push(rec);
  if (recentResolutions.length > 256) recentResolutions.splice(0, recentResolutions.length - 256);
}

function lastResolutionFor(id: string): ResolutionRecord | undefined {
  for (let i = recentResolutions.length - 1; i >= 0; i--) {
    if (recentResolutions[i].proposal_id === id) return recentResolutions[i];
  }
  return undefined;
}

/** WO-005 · 矩阵版本号（内存写操作的唯一真源，订阅制通知）。 */
let matrixRevisionValue = 0;
type RevisionListener = (rev: number) => void;
const revisionListeners = new Set<RevisionListener>();

function bumpMatrixRevision(): void {
  matrixRevisionValue += 1;
  for (const fn of revisionListeners) {
    try {
      fn(matrixRevisionValue);
    } catch {
      // 监听异常不打断写链路。
    }
  }
}

/** 读取当前矩阵版本号。 */
export function getMatrixRevision(): number {
  return matrixRevisionValue;
}

/** 订阅矩阵变更；返回取消订阅函数。 */
export function onMatrixRevision(fn: RevisionListener): () => void {
  revisionListeners.add(fn);
  return () => {
    revisionListeners.delete(fn);
  };
}

/** 与某轴心节点相关的边：正向（作为 source_hub）与反向（被 link 进边）都算。 */
function relatedEdges(hubId: string): VaultEdge[] {
  return allEdges.filter(
    (e) => e.source_hub_id === hubId || e.linked_asset_ids.includes(hubId),
  );
}

function collectLinked(
  hubId: string,
  rel: VaultEdge[],
  type: VaultNode["type"],
): VaultNode[] {
  const seen = new Map<string, VaultNode>();
  for (const e of rel) {
    const ids = [e.source_hub_id, ...e.linked_asset_ids];
    for (const id of ids) {
      if (id === hubId) continue;
      const n = nodeById.get(id);
      if (n && n.type === type && !seen.has(n.id)) seen.set(n.id, n);
    }
  }
  return [...seen.values()];
}

/**
 * 按轴心类型动态投影矩阵：
 * - 列 = 全部平台节点；行 = 该轴心类型节点；
 * - 单元格 = 同平台的首条相关边（无则 null）；
 * - OUT 行自动沉底；include_out 为 false 时直接过滤。
 */
export async function vault_get_matrix(args: {
  pivot_type: PivotType;
  include_out: boolean;
}): Promise<MatrixProjection> {
  const columns = allNodes.filter((n) => n.type === "platform");
  const rows = allNodes
    .filter((n) => n.type === args.pivot_type)
    .map((hub) => {
      const rel = relatedEdges(hub.id);
      const cells: Record<string, VaultEdge | null> = {};
      for (const col of columns) {
        cells[col.id] = rel.find((e) => e.platform_id === col.id) ?? null;
      }
      const is_out =
        hub.status === "out" ||
        (rel.length > 0 && rel.every((e) => e.status === "out"));
      return {
        hub,
        cells,
        linked_users: collectLinked(hub.id, rel, "person"),
        linked_cards: collectLinked(hub.id, rel, "card"),
        is_out,
      };
    })
    .filter((r) => args.include_out || !r.is_out)
    .sort((a, b) => Number(a.is_out) - Number(b.is_out));
  return { pivot_type: args.pivot_type, columns, rows };
}

export async function vault_get_node_detail(args: { node_id: string }): Promise<{
  node: VaultNode;
  edges: VaultEdge[];
  connected_nodes: VaultNode[];
}> {
  const node = nodeById.get(args.node_id);
  if (!node) throw new Error(`节点不存在：${args.node_id}`);
  const edges = relatedEdges(node.id);
  const seen = new Map<string, VaultNode>();
  for (const e of edges) {
    for (const id of [e.source_hub_id, e.platform_id, ...e.linked_asset_ids]) {
      if (id === node.id) continue;
      const n = nodeById.get(id);
      if (n && !seen.has(n.id)) seen.set(n.id, n);
    }
  }
  return { node, edges, connected_nodes: [...seen.values()] };
}

export async function vault_get_edge_detail(args: { edge_id: string }): Promise<{
  edge: VaultEdge;
  source_hub: VaultNode;
  platform: VaultNode;
  linked_assets: VaultNode[];
}> {
  const edge = allEdges.find((e) => e.id === args.edge_id);
  if (!edge) throw new Error(`关联边不存在：${args.edge_id}`);
  const source_hub = nodeById.get(edge.source_hub_id);
  const platform = nodeById.get(edge.platform_id);
  if (!source_hub || !platform) throw new Error(`关联边数据缺损：${args.edge_id}`);
  const linked_assets: VaultNode[] = [];
  for (const id of edge.linked_asset_ids) {
    const n = nodeById.get(id);
    if (n) linked_assets.push(n);
  }
  return { edge, source_hub, platform, linked_assets };
}

export interface SearchHit {
  kind: "node" | "edge";
  id: string;
  title: string;
  subtitle: string;
  status: VaultNode["status"];
  copy_value: string;
}

function tail4(text: string): string | null {
  const m = text.match(/(\d{4})(?!.*\d)/);
  return m ? m[1] : null;
}

/**
 * 大小写不敏感的全局极速模糊搜索：
 * 命中邮箱 / 标签 / alias_l0 / 卡尾号 / 备注 / 用户名；卡尾号精准命中排前。
 */
export async function vault_search(args: {
  query: string;
  limit?: number;
}): Promise<SearchHit[]> {
  const q = args.query.trim().toLowerCase();
  if (!q) return [];
  const limit = args.limit ?? 8;
  const scored: Array<{ hit: SearchHit; rank: number }> = [];

  for (const n of allNodes) {
    const hay = [n.label, n.alias_l0, n.attrs["notes"] ?? "", n.status, n.type]
      .join(" ")
      .toLowerCase();
    if (!hay.includes(q)) continue;
    const t4 = tail4(n.label);
    const rank = t4 && q.length >= 3 && `*${t4}`.includes(q) ? 0 : 1;
    scored.push({
      hit: {
        kind: "node",
        id: n.id,
        title: n.label,
        subtitle: `${n.alias_l0} · ${n.type} · ${n.status}`,
        status: n.status,
        copy_value: t4 ?? n.label,
      },
      rank,
    });
  }

  for (const e of allEdges) {
    const meta = e.account_meta ?? {};
    const hay = [e.id, meta.username ?? "", meta.notes ?? "", e.status]
      .join(" ")
      .toLowerCase();
    if (!hay.includes(q)) continue;
    const hub = nodeById.get(e.source_hub_id);
    const plat = nodeById.get(e.platform_id);
    scored.push({
      hit: {
        kind: "edge",
        id: e.id,
        title: meta.username ?? e.id,
        subtitle: `${hub?.label ?? "?"} → ${plat?.label ?? "?"} · ${e.status}`,
        status: e.status,
        copy_value: meta.username ?? e.id,
      },
      rank: 2,
    });
  }

  return scored
    .sort((a, b) => a.rank - b.rank)
    .slice(0, limit)
    .map((s) => s.hit);
}

/** WO-007 · 导入列映射取值（与 V01Commands 契约一致）。 */
export type IngestMappingValue = "email" | "user" | "card" | "platform" | "ignore";

export interface IngestPreview {
  fileName: string;
  headers: string[];
  sample_rows: string[][];
  total_rows: number;
  suggested_mapping: Record<string, IngestMappingValue>;
}

/** WO-007 · 内存 Staging Inbox：提案仅驻留内存，commit 前主图零变更。 */
const stagingProposals: MutationProposal[] = [];
let proposalSeq = 0;

function nextProposalId(): string {
  proposalSeq += 1;
  return `prop-${Date.now().toString(36)}-${proposalSeq}`;
}

function stripBom(text: string): string {
  return text.replace(/^﻿/, "");
}

/** RFC 4180 最小 CSV 解析：引号转义 ""、逗号/换行容忍、\r\n 归一。 */
function parseCsvRows(content: string): string[][] {
  const text = stripBom(content).replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = "";
  let inQuotes = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          cell += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        cell += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      row.push(cell);
      cell = "";
    } else if (ch === "\n") {
      row.push(cell);
      rows.push(row);
      row = [];
      cell = "";
    } else {
      cell += ch;
    }
  }
  row.push(cell);
  rows.push(row);
  // 裁掉末尾全空行（文件末换行符引入的伪行）。
  while (rows.length > 0 && rows[rows.length - 1].every((c) => c.trim() === "")) {
    rows.pop();
  }
  return rows;
}

function sniffMapping(header: string): IngestMappingValue {
  const h = header.trim().toLowerCase();
  if (!h) return "ignore";
  if (h.includes("邮箱") || h.includes("email") || h.includes("mail")) return "email";
  if (h.includes("user") || h.includes("使用者") || h.includes("谁在用") || h === "人") return "user";
  if (h.includes("银行卡") || h.includes("card") || h.includes("尾号") || h.includes("bank")) return "card";
  return "platform";
}

function baseNameOf(path: string): string {
  return path.split(/[\\/]/).pop() ?? path;
}

/**
 * WO-007 · 由文件内容生成导入预览（拖拽 `.csv` 经 `File.text()` 后调用）。
 * `.xlsx` 无原生后端时不伪造行数据，交由 ingest_preview_table 给出元数据提示。
 */
export async function ingest_preview_from_content(
  fileName: string,
  content: string,
): Promise<IngestPreview> {
  if (fileName.toLowerCase().endsWith(".xlsx")) {
    throw new Error(`"${fileName}" 为 .xlsx：离线 Mock 不伪造解析，等待 WO-008 真实 Tauri invoke 接管`);
  }
  const rows = parseCsvRows(content);
  if (rows.length === 0) throw new Error(`"${fileName}" 为空文件，无可预览行`);
  const headers = rows[0].map((h) => h.trim());
  if (headers.every((h) => h === "")) throw new Error(`"${fileName}" 表头为空，无法建立列映射`);
  const dataRows = rows.slice(1);
  const suggested_mapping: Record<string, IngestMappingValue> = {};
  for (const h of headers) suggested_mapping[h] = sniffMapping(h);
  return {
    fileName,
    headers,
    sample_rows: dataRows.slice(0, 3),
    total_rows: dataRows.length,
    suggested_mapping,
  };
}

/**
 * WO-007 · 契约方法：按路径预览。离线 Mock 无法直读磁盘路径——
 * `.csv` 请先经拖拽读取内容后走 ingest_preview_from_content；
 * `.xlsx` 返回文件元数据占位（total_rows 0），由 WO-008 真实解析接管，不伪造行。
 */
export async function ingest_preview_table(args: { file_path: string }): Promise<{
  headers: string[];
  sample_rows: string[][];
  total_rows: number;
  suggested_mapping: Record<string, IngestMappingValue>;
}> {
  const name = baseNameOf(args.file_path);
  if (args.file_path.toLowerCase().endsWith(".xlsx")) {
    return {
      headers: ["文件", "说明"],
      sample_rows: [[name, ".xlsx 离线预览由 WO-008 真实 Tauri 解析接管，此处不伪造行数据"]],
      total_rows: 0,
      suggested_mapping: { 文件: "ignore", 说明: "ignore" },
    };
  }
  throw new Error(
    `离线 Mock 无法按路径直读 "${name}"：请经拖拽/选择文件读取内容后调用 ingest_preview_from_content`,
  );
}

function slugOf(label: string): string {
  const s = label.toLowerCase().replace(/[^a-z0-9\u4e00-\u9fa5]+/g, "-").replace(/^-+|-+$/g, "");
  return s.slice(0, 24) || "row";
}

function labelIndex(): Map<string, VaultNode> {
  const m = new Map<string, VaultNode>();
  for (const n of allNodes) {
    if (!m.has(n.label)) m.set(n.label, n);
  }
  return m;
}

function edgePairIndex(): Map<string, VaultEdge> {
  const m = new Map<string, VaultEdge>();
  for (const e of allEdges) m.set(`${e.source_hub_id}|${e.platform_id}`, e);
  return m;
}

/** 邮箱尾缀 OUT（大小写不敏感）识别：返回清理后标签与是否 OUT。 */
function splitOutSuffix(raw: string): { clean: string; isOut: boolean } {
  const m = raw.match(/\s+OUT\s*$/i);
  if (m) return { clean: raw.slice(0, raw.length - m[0].length).trim(), isOut: true };
  return { clean: raw.trim(), isOut: false };
}

export type TableProposalArgs = {
  mode: "table";
  mapping: Record<string, string>;
  file_path?: string;
  raw_csv?: string;
  file_name?: string;
};

export type PasteProposalArgs = { mode: "paste"; raw_text: string };

/**
 * WO-007 · 生成暂存提案：只推进内存 stagingProposals，主库与矩阵版本纹丝不动。
 * 表格模式支持 raw_csv / file_path + mapping；粘贴模式纯前端正则离线提取。
 * UX-ALIGN-V01：可选 draft_id（ghost:<session>:<n>）覆写槽位；非法格式报 draft_id_invalid，
 * 已封存报 draft_sealed；合法则 proposal.id=draft_id 后覆写推送入箱。
 */
export async function ingest_create_proposal(
  args: TableProposalArgs | PasteProposalArgs,
  draft_id?: string | null,
): Promise<MutationProposal> {
  if (draft_id !== undefined && draft_id !== null) assertDraftId(draft_id);
  let proposal: MutationProposal;
  if (args.mode === "paste") {
    proposal = await createPasteProposal(args.raw_text);
  } else {
    const csvText = args.raw_csv;
    if (typeof csvText !== "string" || csvText.length === 0) {
      const hint = args.file_path ? baseNameOf(args.file_path) : "未知文件";
      throw new Error(
        `表格提案缺少可解析内容（${hint}）：.csv 请经拖拽读取内容传入 raw_csv；.xlsx 等待 WO-008 真实解析`,
      );
    }
    proposal = await createTableProposal(csvText, args.mapping, args.file_name ?? args.file_path ?? "拖入表格");
  }
  if (draft_id !== undefined && draft_id !== null) {
    proposal.id = draft_id;
    const at = stagingProposals.findIndex((p) => p.id === draft_id);
    if (at >= 0) stagingProposals.splice(at, 1);
    stagingProposals.push(proposal);
  }
  return proposal;
}

function createTableProposal(
  csvText: string,
  mapping: Record<string, string>,
  fileName: string,
): MutationProposal {
  const rows = parseCsvRows(csvText);
  if (rows.length < 2) throw new Error(`"${fileName}" 无数据行，无法生成提案`);
  const headers = rows[0].map((h) => h.trim());
  const dataRows = rows.slice(1);
  const normMapping = (h: string): IngestMappingValue => {
    const v = (mapping[h] ?? mapping[h.trim()] ?? "platform").toLowerCase();
    return v === "email" || v === "user" || v === "card" || v === "platform" || v === "ignore"
      ? (v as IngestMappingValue)
      : "platform";
  };

  const existingByLabel = labelIndex();
  const existingEdgeByPair = edgePairIndex();
  const seenLabel = new Map<string, VaultNode>();
  const seenPair = new Map<string, VaultEdge>();
  const add_nodes: VaultNode[] = [];
  const update_nodes: VaultNode[] = [];
  const add_edges: VaultEdge[] = [];
  const update_edges: VaultEdge[] = [];
  const warnings: string[] = [];

  const rememberNode = (node: VaultNode, isUpdate: boolean): VaultNode => {
    if (isUpdate) {
      if (!seenLabel.has(node.label)) {
        seenLabel.set(node.label, node);
        update_nodes.push(node);
      }
      return seenLabel.get(node.label) ?? node;
    }
    if (existingByLabel.has(node.label) || seenLabel.has(node.label)) {
      const base = existingByLabel.get(node.label) ?? seenLabel.get(node.label);
      if (base && !seenLabel.has(node.label)) {
        seenLabel.set(node.label, base);
        update_nodes.push(base);
      }
      return base ?? node;
    }
    seenLabel.set(node.label, node);
    add_nodes.push(node);
    return node;
  };

  let seq = 0;
  const makeNodeId = (type: string, label: string): string => {
    seq += 1;
    let id = `imp-${type}-${slugOf(label)}-${seq}`;
    while (nodeById.has(id) || seenLabel.has(id)) {
      seq += 1;
      id = `imp-${type}-${slugOf(label)}-${seq}`;
    }
    return id;
  };

  dataRows.forEach((cells, rowIdx) => {
    const record: Record<string, string> = {};
    headers.forEach((h, i) => {
      record[h] = (cells[i] ?? "").trim();
    });
    if (Object.values(record).every((v) => v === "")) return; // 跳过全空行
    const lineNo = rowIdx + 2;

    let emailRaw = "";
    let userVal = "";
    let cardVal = "";
    const platformVals: Array<{ header: string; value: string }> = [];
    for (const h of headers) {
      const role = normMapping(h);
      const v = record[h];
      if (!v) continue;
      if (role === "email" && !emailRaw) emailRaw = v;
      else if (role === "user" && !userVal) userVal = v;
      else if (role === "card" && !cardVal) cardVal = v;
      else if (role === "platform") platformVals.push({ header: h, value: v });
    }

    let hub: VaultNode | null = null;
    let rowIsOut = false;
    if (emailRaw) {
      const { clean, isOut } = splitOutSuffix(emailRaw);
      rowIsOut = isOut;
      const label = clean || emailRaw.trim();
      if (isOut) warnings.push(`第 ${lineNo} 行 "${emailRaw}" 识别为 OUT，已标 status=out`);
      const base = existingByLabel.get(label) ?? seenLabel.get(label);
      if (base) {
        hub = base;
        if (!seenLabel.has(label)) {
          seenLabel.set(label, base);
          update_nodes.push(base);
        }
        if (isOut && base.status !== "out") {
          const upd: VaultNode = { ...base, status: "out" };
          seenLabel.set(label, upd);
          update_nodes.push(upd);
          hub = upd;
        } else {
          hub = seenLabel.get(label) ?? base;
        }
      } else {
        hub = {
          id: makeNodeId("email", label),
          type: "email",
          label,
          alias_l0: "",
          status: isOut ? "out" : "active",
          isolation_group: null,
          region_tag: null,
          attrs: {},
          cold_ref: null,
        };
        rememberNode(hub, false);
      }
    } else {
      warnings.push(`第 ${lineNo} 行缺少邮箱列，仅建关联节点未建边`);
    }

    let userNode: VaultNode | null = null;
    if (userVal) {
      const base = existingByLabel.get(userVal) ?? seenLabel.get(userVal);
      if (base) {
        userNode = base;
        rememberNode(base, true);
      } else {
        userNode = {
          id: makeNodeId("person", userVal),
          type: "person",
          label: userVal,
          alias_l0: "",
          status: "active",
          isolation_group: null,
          region_tag: null,
          attrs: {},
          cold_ref: null,
        };
        rememberNode(userNode, false);
      }
    }

    let cardNode: VaultNode | null = null;
    if (cardVal) {
      const base = existingByLabel.get(cardVal) ?? seenLabel.get(cardVal);
      if (base) {
        cardNode = base;
        rememberNode(base, true);
      } else {
        cardNode = {
          id: makeNodeId("card", cardVal),
          type: "card",
          label: cardVal,
          alias_l0: "",
          status: "active",
          isolation_group: null,
          region_tag: null,
          attrs: {},
          cold_ref: null,
        };
        rememberNode(cardNode, false);
      }
    }

    for (const { header, value } of platformVals) {
      // 平台列：列头即平台名（微软/AWS/…），单元格为该平台上的账号状态备注。
      const platLabel = header;
      const platBase = existingByLabel.get(platLabel) ?? seenLabel.get(platLabel);
      let plat: VaultNode;
      if (platBase) {
        plat = platBase;
        rememberNode(platBase, true);
      } else {
        plat = {
          id: makeNodeId("platform", platLabel),
          type: "platform",
          label: platLabel,
          alias_l0: "",
          status: "active",
          isolation_group: null,
          region_tag: null,
          attrs: { 来源列: "导入表头" },
          cold_ref: null,
        };
        rememberNode(plat, false);
        plat = seenLabel.get(platLabel) ?? plat;
      }
      if (!hub) continue;
      const hubNode = seenLabel.get(hub.label) ?? hub;
      const platNode = seenLabel.get(plat.label) ?? plat;
      const pairKey = `${hubNode.id}|${platNode.id}`;
      const linked = [userNode, cardNode].filter((n): n is VaultNode => n !== null).map((n) => {
        const canonical = seenLabel.get(n.label) ?? n;
        return canonical.id;
      });
      // 单元格状态文本（已注册/申诉中…）与卡信息写入边备注，不另建平台节点。
      const cellNotes = [value, cardVal ? `卡 ${cardVal}` : ""].filter(Boolean).join(" / ");
      const incomingMeta: Record<string, string> = {
        ...(userVal ? { username: userVal } : {}),
        ...(cellNotes ? { notes: cellNotes } : {}),
      };
      const existingEdge =
        existingEdgeByPair.get(pairKey) ??
        [...existingEdgeByPair.entries()].find(
          ([, e]) =>
            (e.source_hub_id === hubNode.label || allNodes.find((n) => n.id === e.source_hub_id)?.label === hubNode.label) &&
            (e.platform_id === platNode.label || allNodes.find((n) => n.id === e.platform_id)?.label === platNode.label),
        )?.[1] ??
        seenPair.get(pairKey);
      if (existingEdge) {
        if (!seenPair.has(pairKey)) {
          const upd: VaultEdge = {
            ...existingEdge,
            status: rowIsOut ? "out" : existingEdge.status,
            account_meta: { ...existingEdge.account_meta, ...incomingMeta },
            linked_asset_ids: [...new Set([...existingEdge.linked_asset_ids, ...linked])],
          };
          seenPair.set(pairKey, upd);
          update_edges.push(upd);
        }
      } else {
        const edge: VaultEdge = {
          id: `imp-edge-${slugOf(hubNode.label)}-${slugOf(platNode.label)}-${lineNo}-${platNode.id.slice(-4)}`,
          source_hub_id: hubNode.id,
          platform_id: platNode.id,
          linked_asset_ids: linked,
          status: rowIsOut ? "out" : "active",
          account_meta: { ...incomingMeta },
        };
        seenPair.set(pairKey, edge);
        add_edges.push(edge);
      }
    }
  });

  if (add_nodes.length === 0 && update_nodes.length === 0 && add_edges.length === 0 && update_edges.length === 0) {
    throw new Error(`"${fileName}" 未解析出有效节点/边，请检查列映射`);
  }
  const proposal: MutationProposal = {
    id: nextProposalId(),
    source: "excel_import",
    summary: `导入 ${baseNameOf(fileName)}：${dataRows.length} 行 → 新增节点 ${add_nodes.length} / 更新 ${update_nodes.length} / 新增边 ${add_edges.length} / 更新 ${update_edges.length}`,
    created_at: Date.now(),
    add_nodes,
    update_nodes,
    add_edges,
    update_edges,
    warnings,
  };
  stagingProposals.push(proposal);
  return proposal;
}

function createPasteProposal(rawText: string): MutationProposal {
  const text = stripBom(rawText ?? "");
  if (!text.trim()) throw new Error("粘贴内容为空，未生成提案");
  const emails = [...new Set(text.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) ?? [])];
  const phoneHits = text.match(/(?:\+?86[-\s]?)?1[3-9]\d{9}|\d{3,4}[-\s]?\d{7,8}/g) ?? [];
  const phones = [...new Set(phoneHits.map((p) => p.trim()).filter((p) => p.length >= 7))];
  const cardHits = text.match(/(?:\d[ -]?){13,19}|\*[0-9]{4}/g) ?? [];
  const cards = [
    ...new Set(
      cardHits
        .map((c) => c.trim())
        .filter((c) => {
          const digits = c.replace(/\D/g, "");
          return c.startsWith("*") || (digits.length >= 13 && digits.length <= 19);
        }),
    ),
  ];
  const ipHits = text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? [];
  const ips = [
    ...new Set(
      ipHits.filter((ip) => ip.split(".").every((part) => Number(part) >= 0 && Number(part) <= 255)),
    ),
  ];
  if (emails.length === 0 && phones.length === 0 && cards.length === 0 && ips.length === 0) {
    throw new Error("未从文本中提取到邮箱/手机/卡号/IP，未生成提案");
  }
  const existingByLabel = labelIndex();
  const add_nodes: VaultNode[] = [];
  const update_nodes: VaultNode[] = [];
  const warnings: string[] = [];
  let seq = 0;
  const push = (type: VaultNode["type"], label: string, extraAttrs: Record<string, string> = {}): void => {
    seq += 1;
    const base = existingByLabel.get(label);
    if (base) {
      if (!update_nodes.some((n) => n.label === label)) update_nodes.push(base);
      return;
    }
    if (add_nodes.some((n) => n.label === label)) return;
    add_nodes.push({
      id: `imp-paste-${type}-${slugOf(label)}-${seq}`,
      type,
      label,
      alias_l0: "",
      status: "active",
      isolation_group: null,
      region_tag: null,
      attrs: { 来源: "smart_paste", ...extraAttrs },
      cold_ref: null,
    });
  };
  emails.forEach((e) => push("email", e));
  phones.forEach((p) => push("phone", p));
  cards.forEach((c) => push("card", c));
  ips.forEach((ip) => push("server", ip, { common_ip: ip }));
  if (ips.length > 0) warnings.push(`提取到 ${ips.length} 个 IPv4，已暂存为 server 节点待人工确认归属`);
  const proposal: MutationProposal = {
    id: nextProposalId(),
    source: "smart_paste",
    summary: `粘贴导入：邮箱 ${emails.length} / 手机 ${phones.length} / 银行卡 ${cards.length} / IP ${ips.length} → 新增节点 ${add_nodes.length} / 命中已有 ${update_nodes.length}`,
    created_at: Date.now(),
    add_nodes,
    update_nodes,
    add_edges: [],
    update_edges: [],
    warnings,
  };
  stagingProposals.push(proposal);
  return proposal;
}

/** 暂存箱读取：返回内存提案快照（WO-007 接管右上角气泡计数）。 */
export async function staging_list(): Promise<MutationProposal[]> {
  return [...stagingProposals];
}

/**
 * WO-007 · 暂存决议：commit 时才合并入内存主图并刷新矩阵版本号；
 * discard 仅移出暂存箱，主图纹丝不动。
 */
export async function staging_resolve(args: {
  proposal_id: string;
  action: "commit" | "discard";
  selection?: { node_ids?: string[]; edge_ids?: string[] } | null;
}): Promise<{ merged: boolean; applied_nodes: number; applied_edges: number; remaining_items: number }> {
  const selRaw = args.selection ?? null;
  const normSel = selRaw
    ? { node_ids: [...new Set(selRaw.node_ids ?? [])], edge_ids: [...new Set(selRaw.edge_ids ?? [])] }
    : null;
  const fingerprint = fingerprintOf(normSel);
  const idx = stagingProposals.findIndex((p) => p.id === args.proposal_id);
  if (idx < 0) {
    const replay = recentResolutions.find(
      (r) => r.proposal_id === args.proposal_id && r.action === args.action && r.fingerprint === fingerprint,
    );
    if (replay) return { ...replay.result };
    const last = lastResolutionFor(args.proposal_id);
    const branch = last ? (last.action === "commit" ? "committed" : "discarded") : "unknown";
    throw new Error(`proposal not found: ${args.proposal_id} [${branch}]`);
  }
  const proposal = stagingProposals[idx];
  if (args.action === "discard") {
    if (normSel && (normSel.node_ids.length > 0 || normSel.edge_ids.length > 0)) {
      throw new Error("selection_not_supported_for_discard");
    }
    stagingProposals.splice(idx, 1);
    sealedIds.add(args.proposal_id);
    const result = { merged: false, applied_nodes: 0, applied_edges: 0, remaining_items: 0 };
    pushRecent({ proposal_id: args.proposal_id, action: "discard", fingerprint, result });
    return result;
  }
  if (selRaw !== null && selRaw !== undefined) {
    const empty = (normSel?.node_ids.length ?? 0) === 0 && (normSel?.edge_ids.length ?? 0) === 0;
    if (empty) throw new Error("selection_empty");
  }
  const useFull = normSel === null;
  let narrowNodes: VaultNode[];
  let narrowEdges: VaultEdge[];
  if (useFull) {
    narrowNodes = [...proposal.add_nodes, ...proposal.update_nodes];
    narrowEdges = [...proposal.add_edges, ...proposal.update_edges];
  } else {
    const nodePool = new Map<string, VaultNode>();
    for (const n of [...proposal.add_nodes, ...proposal.update_nodes]) nodePool.set(n.id, n);
    const edgePool = new Map<string, VaultEdge>();
    for (const e of [...proposal.add_edges, ...proposal.update_edges]) edgePool.set(e.id, e);
    for (const id of normSel!.node_ids) {
      if (!nodePool.has(id)) throw new Error(`selection_unknown:node:${id}`);
    }
    for (const id of normSel!.edge_ids) {
      if (!edgePool.has(id)) throw new Error(`selection_unknown:edge:${id}`);
    }
    const needNodeIds = new Set<string>(normSel!.node_ids);
    const needEdgeIds = new Set<string>(normSel!.edge_ids);
    for (const eid of needEdgeIds) {
      const e = edgePool.get(eid)!;
      for (const ref of [e.source_hub_id, e.platform_id, ...e.linked_asset_ids]) {
        if (nodePool.has(ref)) needNodeIds.add(ref);
      }
    }
    narrowNodes = [...needNodeIds].map((id) => nodePool.get(id)!);
    narrowEdges = [...needEdgeIds].map((id) => edgePool.get(id)!);
    const narrowedIds = new Set(narrowNodes.map((n) => n.id));
    for (const e of narrowEdges) {
      for (const ref of [e.source_hub_id, e.platform_id, ...e.linked_asset_ids]) {
        if (ref && !narrowedIds.has(ref) && !nodeById.has(ref)) {
          throw new Error(`selection_dangling_ref:edge:${e.id}:${ref}`);
        }
      }
    }
  }
  const applied_nodes = narrowNodes.length;
  const applied_edges = narrowEdges.length;
  const committedNodeIds = new Set(narrowNodes.map((n) => n.id));
  const committedEdgeIds = new Set(narrowEdges.map((e) => e.id));
  for (const n of narrowNodes) {
    const byId = nodeById.get(n.id);
    const byLabel = allNodes.find((x) => x.label === n.label);
    const target = byId ?? byLabel;
    if (target) {
      const merged: VaultNode = {
        ...target,
        status: n.status !== "active" ? n.status : target.status,
        attrs: { ...target.attrs, ...n.attrs },
      };
      const at = allNodes.findIndex((x) => x.id === target.id);
      allNodes[at] = merged;
      nodeById.set(merged.id, merged);
    } else {
      allNodes.push(n);
      nodeById.set(n.id, n);
    }
  }
  for (const e of narrowEdges) {
    const at = allEdges.findIndex((x) => x.id === e.id);
    if (at >= 0) {
      const prev = allEdges[at];
      allEdges[at] = {
        ...prev,
        status: e.status !== "active" ? e.status : prev.status,
        account_meta: { ...prev.account_meta, ...e.account_meta },
        linked_asset_ids: [...new Set([...prev.linked_asset_ids, ...e.linked_asset_ids])],
      };
    } else {
      const dup = allEdges.find(
        (x) => x.source_hub_id === e.source_hub_id && x.platform_id === e.platform_id,
      );
      if (dup) {
        dup.status = e.status !== "active" ? e.status : dup.status;
        dup.account_meta = { ...dup.account_meta, ...e.account_meta };
        dup.linked_asset_ids = [...new Set([...dup.linked_asset_ids, ...e.linked_asset_ids])];
      } else {
        allEdges.push(e);
      }
    }
  }
  bumpMatrixRevision();
  const rest: MutationProposal = {
    ...proposal,
    add_nodes: proposal.add_nodes.filter((n) => !committedNodeIds.has(n.id)),
    update_nodes: proposal.update_nodes.filter((n) => !committedNodeIds.has(n.id)),
    add_edges: proposal.add_edges.filter((e) => !committedEdgeIds.has(e.id)),
    update_edges: proposal.update_edges.filter((e) => !committedEdgeIds.has(e.id)),
  };
  const remaining_items =
    rest.add_nodes.length + rest.update_nodes.length + rest.add_edges.length + rest.update_edges.length;
  if (remaining_items === 0) {
    stagingProposals.splice(idx, 1);
  } else {
    stagingProposals[idx] = rest;
  }
  sealedIds.add(args.proposal_id);
  const result = { merged: true, applied_nodes, applied_edges, remaining_items };
  pushRecent({ proposal_id: args.proposal_id, action: "commit", fingerprint, result });
  return result;
}

/**
 * WO-005 · 新增或更新节点（人类显式单条编辑允许直写内存）。
 * 矩阵最右侧 `+` 新建平台列走此入口；合并同 id，同步内存并 bump 版本号。
 */
export async function vault_upsert_node(args: {
  node: VaultNode;
}): Promise<VaultNode> {
  const incoming = args.node;
  // 先校验再落内存：非法载荷在触碰状态前抛出，避免半写污染。
  if (!incoming || typeof incoming.id !== "string" || !incoming.id) {
    throw new Error("节点数据缺损：缺少 id");
  }
  const existing = nodeById.get(incoming.id);
  if (existing) {
    const merged: VaultNode = {
      ...existing,
      ...incoming,
      attrs: { ...existing.attrs, ...incoming.attrs },
    };
    const idx = allNodes.findIndex((n) => n.id === incoming.id);
    if (idx >= 0) allNodes[idx] = merged;
    nodeById.set(incoming.id, merged);
    bumpMatrixRevision();
    return merged;
  }
  const stored: VaultNode = { ...incoming, attrs: { ...incoming.attrs } };
  allNodes.push(stored);
  nodeById.set(stored.id, stored);
  bumpMatrixRevision();
  return stored;
}

function dedupeIds(ids: readonly string[] | undefined): string[] {
  return ids ? [...new Set(ids)] : [];
}

/**
 * WO-005 · 新增或更新交叉边（点击空白单元格 `+` 即建边）。
 * 按 id 幂等合并；同一「轴心 × 平台」单元格再命中时并入既有边，防幽灵重复。
 * 同步内存并 bump 版本号。
 */
export async function vault_upsert_edge(args: {
  edge: VaultEdge;
  merge_existing?: boolean | null;
}): Promise<VaultEdge> {
  // UX-ALIGN-V01 · merge_existing:true 走 Email 锚点绑边：仅 linked_asset_ids 追加生效，
  // 禁前端自铸 edge.id（后端/兼容层用 unique_edge_id 确定性铸造）。
  if (args.merge_existing === true) {
    const rawM = args.edge;
    if (!rawM || !rawM.source_hub_id || !rawM.platform_id) {
      throw new Error(`关联边数据缺损：${rawM?.id ?? "?"}`);
    }
    const hub = nodeById.get(rawM.source_hub_id);
    if (!hub || hub.type !== "email") throw new Error(`source_hub_not_email:${rawM.source_hub_id}`);
    const plat = nodeById.get(rawM.platform_id);
    if (!plat || plat.type !== "platform") throw new Error(`platform_not_platform:${rawM.platform_id}`);
    const pairHits = allEdges.filter(
      (e) => e.source_hub_id === rawM.source_hub_id && e.platform_id === rawM.platform_id,
    );
    if (pairHits.length > 1) {
      throw new Error(`pair_edge_duplicate:${rawM.source_hub_id}:${rawM.platform_id}:${pairHits.length}`);
    }
    if (pairHits.length === 1) {
      const hit = pairHits[0];
      hit.linked_asset_ids = [...new Set([...hit.linked_asset_ids, ...dedupeIds(rawM.linked_asset_ids)])];
      bumpMatrixRevision();
      return hit;
    }
    const freshId = unique_edge_id(rawM.source_hub_id, rawM.platform_id);
    const clash = allEdges.find((e) => e.id === freshId);
    if (clash && (clash.source_hub_id !== rawM.source_hub_id || clash.platform_id !== rawM.platform_id)) {
      throw new Error(`edge_id_collision:${freshId}`);
    }
    const fresh: VaultEdge = {
      ...rawM,
      id: freshId,
      linked_asset_ids: dedupeIds(rawM.linked_asset_ids),
    };
    allEdges.push(fresh);
    bumpMatrixRevision();
    return fresh;
  }
  const raw = args.edge;
  // 先校验再落内存：非法载荷在触碰状态前抛出，避免半写污染。
  if (!raw || typeof raw.id !== "string" || !raw.id) {
    throw new Error("关联边数据缺损：缺少 id");
  }
  if (!raw.source_hub_id || !raw.platform_id) {
    throw new Error(`关联边数据缺损：${raw.id}`);
  }
  const hasAssetIds = Array.isArray(raw.linked_asset_ids);
  const incoming: VaultEdge = {
    ...raw,
    linked_asset_ids: dedupeIds(raw.linked_asset_ids),
  };
  // 先按 id 命中；否则按 source_hub_id + platform_id 归一，避免换 id 后
  // 同一单元格出现不可见的第二条边（矩阵投影只取首条）。
  const idx = allEdges.findIndex(
    (e) =>
      e.id === incoming.id ||
      (e.source_hub_id === incoming.source_hub_id &&
        e.platform_id === incoming.platform_id),
  );
  if (idx >= 0) {
    const existing = allEdges[idx];
    const sameId = existing.id === incoming.id;
    const merged: VaultEdge = {
      ...existing,
      ...incoming,
      id: existing.id,
      account_meta: { ...existing.account_meta, ...incoming.account_meta },
      linked_asset_ids: hasAssetIds
        ? sameId
          ? incoming.linked_asset_ids
          : [
              ...new Set([
                ...dedupeIds(existing.linked_asset_ids),
                ...incoming.linked_asset_ids,
              ]),
            ]
        : dedupeIds(existing.linked_asset_ids),
    };
    allEdges[idx] = merged;
    bumpMatrixRevision();
    return merged;
  }
  allEdges.push(incoming);
  bumpMatrixRevision();
  return incoming;
}
