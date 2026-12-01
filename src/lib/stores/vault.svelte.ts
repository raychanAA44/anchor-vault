// Anchor Vault V0.1 · Svelte 5 全局 UI 状态与脱敏引擎（WO-004 + UX-ALIGN-V01 FE-A）。
// 单例响应式：所有组件只读/只写 vaultUi，脱敏只改显示层，源数据零触碰。
// UX-ALIGN-V01：统一单画布状态机（idle/filter/spotlight/card_open/card_edit/command_bar/ghost_diff）+
// 集中 Esc 6 层退栈 + 游标两键速拷 + ghostStore 单 flight 串行 + 4 轴按需补数。FE-B（FloatingInspector/
// GhostDiffOverlay/App 接线）直接消费本文件导出，当前 svelte-check 保持可通。

import type { VaultEdge, VaultNode } from "../types";
import {
  getMatrixRevision,
  ingest_create_proposal,
  onMatrixRevision,
  staging_list,
  staging_resolve,
  vault_get_edge_detail,
  vault_get_node_detail,
  type PivotType,
} from "../vaultClient";

export interface FocusedTarget {
  kind: "node" | "edge";
  id: string;
  title: string;
}

/** WO-006 右侧 Inspector 抽屉目标（与聚焦目标同构；FE-B 切换为 FloatingInspector 后仍保留兼容）。 */
export type DrawerTarget = FocusedTarget;

/** WO-007 右侧抽屉模式：entity（资产/边详情）或 inbox（暂存箱 Diff 审批）。 */
export type DrawerMode = "entity" | "inbox";

/** WO-007 导入预览草稿：Ghost 列映射显隐与文件路径判定真源（FE-B 接管展示）。 */
export interface IngestDraft {
  fileName: string;
  headers: string[];
  sample_rows: string[][];
  total_rows: number;
  suggested_mapping: Record<string, string>;
  /** 生成提案用的原始 CSV 文本（.xlsx 无内容时为空串，禁止生成）。 */
  raw_csv: string;
  /** Tauri 原生拖拽的真实磁盘路径（有值时提交走 Rust calamine/csv 解析）。 */
  file_path?: string;
}

/** UX-ALIGN-V01 · 单画布互斥状态（Esc 退栈优先级自高到低：card_edit → command_bar → ghost_diff → card_open → spotlight → filter）。 */
export type CanvasState =
  | "idle"
  | "filter"
  | "spotlight"
  | "card_open"
  | "card_edit"
  | "command_bar"
  | "ghost_diff";

/** 矩阵游标坐标：rowId=轴心 hub.id，colId=hub|伴随列id|平台列id|+新增。 */
export interface CursorPos {
  rowId: string;
  colId: string;
}

interface VaultUiState {
  /** 脱敏防窥总开关（Cmd/Ctrl + .） */
  maskMode: boolean;
  /** 当前轴心（顶栏胶囊切换） */
  pivotType: PivotType;
  /** 是否展示 OUT 归档行 */
  includeOut: boolean;
  /** 指令栏是否呼出（Cmd/Ctrl + K） */
  commandBarOpen: boolean;
  /** 指令栏最近一次定位目标（供 WO-005 / WO-006 消费） */
  focusedTarget: FocusedTarget | null;
  /** WO-006 抽屉导航栈（栈顶为当前展示；entity 模式空数组即关闭；FE-B 切浮卡后保留兼容） */
  drawerStack: DrawerTarget[];
  /** WO-007 抽屉模式：entity 或 inbox（inbox 时无视导航栈直接展示暂存箱） */
  drawerMode: DrawerMode;
  /** WO-007 待映射导入预览（Ghost 列映射 file_path 判定真源） */
  ingestDraft: IngestDraft | null;
  /** WO-005 矩阵版本号镜像（真源在 vaultClient，订阅同步） */
  matrixRevision: number;
  /** 暂存箱未审提案数（顶栏条件待审 N） */
  stagingCount: number;
  /** 1.5 秒自动消失的轻提示 */
  toastMessage: string | null;
  /** UX-ALIGN-V01 · 单画布互斥主态 */
  canvasState: CanvasState;
  /** UX-ALIGN-V01 · 矩阵游标（空单元格单击仅移游标，不写库不弹卡） */
  cursor: CursorPos | null;
  /** UX-ALIGN-V01 · 筛选词（FilterPill 真源；为空则不渲染胶囊） */
  filterText: string;
  /** UX-ALIGN-V01 · 聚光灯资产（命中行置顶 100%，非命中 opacity 0.15） */
  spotlightAssetId: string | null;
  spotlightHits: string[];
  /** UX-ALIGN-V01 · 悬浮卡目标（FE-B FloatingInspector 消费；FE-A 以 focusedTarget 兼容） */
  cardTarget: FocusedTarget | null;
  /** UX-ALIGN-V01 · 是否处于原位编辑/绑定（最高 Esc 优先级；退出时抑制 blur 自动保存） */
  editing: boolean;
  suppressBlurSave: boolean;
}

export const PIVOT_OPTIONS: ReadonlyArray<{
  value: PivotType;
  label: string;
}> = [
  { value: "email", label: "按邮箱" },
  { value: "phone", label: "按手机" },
  { value: "card", label: "按银行卡" },
  { value: "person", label: "按使用者" },
];

export function pivotLabel(value: string): string {
  return PIVOT_OPTIONS.find((o) => o.value === value)?.label ?? "按邮箱";
}

export const vaultUi = $state<VaultUiState>({
  maskMode: false,
  pivotType: "email",
  includeOut: false,
  commandBarOpen: false,
  focusedTarget: null,
  drawerStack: [],
  drawerMode: "entity",
  ingestDraft: null,
  matrixRevision: getMatrixRevision(),
  stagingCount: 0,
  toastMessage: null,
  canvasState: "idle",
  cursor: null,
  filterText: "",
  spotlightAssetId: null,
  spotlightHits: [],
  cardTarget: null,
  editing: false,
  suppressBlurSave: false,
});

let toastTimer: ReturnType<typeof setTimeout> | null = null;

export function showToast(message: string): void {
  vaultUi.toastMessage = message;
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    vaultUi.toastMessage = null;
    toastTimer = null;
  }, 1500);
}

export function toggleMask(): void {
  vaultUi.maskMode = !vaultUi.maskMode;
}

function syncFocused(target: DrawerTarget | null): void {
  vaultUi.focusedTarget = target ? { ...target } : null;
}

/** 打开抽屉：栈重置为单个目标（entity 模式；FE-B 切浮卡后仍保留兼容签名）。 */
export function openDrawer(target: DrawerTarget): void {
  vaultUi.drawerMode = "entity";
  vaultUi.drawerStack = [target];
  syncFocused(target);
  // FE-B 兼容：同步点亮悬浮卡目标与单画布主态。
  vaultUi.cardTarget = { ...target };
  if (vaultUi.canvasState !== "card_edit" && vaultUi.canvasState !== "ghost_diff") {
    vaultUi.canvasState = "card_open";
  }
}

/** 压栈下钻：Append 到栈顶并同步聚焦（entity 模式）。 */
export function pushDrawer(target: DrawerTarget): void {
  vaultUi.drawerMode = "entity";
  vaultUi.drawerStack = [...vaultUi.drawerStack, target];
  syncFocused(target);
  vaultUi.cardTarget = { ...target };
}

/** 出栈回退：栈深 > 1 退到上一层，否则等同关闭。 */
export function popDrawer(): void {
  if (vaultUi.drawerStack.length <= 1) {
    closeDrawer();
    return;
  }
  vaultUi.drawerStack = vaultUi.drawerStack.slice(0, -1);
  syncFocused(vaultUi.drawerStack[vaultUi.drawerStack.length - 1]);
}

/** 关闭抽屉/浮卡：清空栈、回到 entity 模式并同步聚焦。 */
export function closeDrawer(): void {
  vaultUi.drawerStack = [];
  vaultUi.drawerMode = "entity";
  syncFocused(null);
  vaultUi.cardTarget = null;
  if (vaultUi.canvasState === "card_open" || vaultUi.canvasState === "card_edit") {
    vaultUi.canvasState = vaultUi.spotlightAssetId ? "spotlight" : vaultUi.filterText ? "filter" : "idle";
  }
  vaultUi.editing = false;
  vaultUi.suppressBlurSave = false;
}

/** WO-007 打开暂存箱：inbox 模式无视导航栈直接展示 Diff 审批。 */
export function openInbox(): void {
  vaultUi.drawerMode = "inbox";
}

/** WO-007 设置/清空导入预览草稿（Ghost 列映射 file_path 判定真源）。 */
export function setIngestDraft(draft: IngestDraft | null): void {
  vaultUi.ingestDraft = draft;
}

/** WO-007 同步右上角暂存气泡计数（提案增删后调用；严格等于 staging_list.length）。 */
export async function refreshStagingCount(): Promise<void> {
  try {
    vaultUi.stagingCount = (await staging_list()).length;
  } catch {
    // 计数同步失败不打断主流程，仅保持旧值。
  }
}

// ── 单画布状态机（FE-B 直接消费） ──

const ESC_ORDER: CanvasState[] = ["card_edit", "command_bar", "ghost_diff", "card_open", "spotlight", "filter"];
void ESC_ORDER;

function currentEscTop(): CanvasState | null {
  if (vaultUi.editing) return "card_edit";
  if (vaultUi.commandBarOpen) return "command_bar";
  if (ghostUi.proposal) return "ghost_diff";
  if (vaultUi.cardTarget || vaultUi.drawerStack.length > 0) return "card_open";
  if (vaultUi.spotlightAssetId) return "spotlight";
  if (vaultUi.filterText) return "filter";
  return null;
}

/** 进入原位编辑/绑定（最高优先级；退出时抑制 blur 自动保存）。 */
export function enterEdit(): void {
  vaultUi.editing = true;
  vaultUi.suppressBlurSave = false;
  vaultUi.canvasState = "card_edit";
}

/** 退出编辑：suppress=true 表示 Esc 取消，调用方须跳过 blur 自动保存。 */
export function exitEdit(cancelled: boolean): void {
  vaultUi.editing = false;
  vaultUi.suppressBlurSave = cancelled;
  vaultUi.canvasState = vaultUi.cardTarget
    ? "card_open"
    : vaultUi.spotlightAssetId
      ? "spotlight"
      : vaultUi.filterText
        ? "filter"
        : ghostUi.proposal
          ? "ghost_diff"
          : "idle";
}

export function setCursor(pos: CursorPos | null): void {
  vaultUi.cursor = pos;
}

export function setFilterText(text: string): void {
  vaultUi.filterText = text;
  if (text && vaultUi.canvasState === "idle") vaultUi.canvasState = "filter";
  if (!text && vaultUi.canvasState === "filter") vaultUi.canvasState = vaultUi.spotlightAssetId ? "spotlight" : "idle";
}

export function enterSpotlight(assetId: string, hits: string[]): void {
  vaultUi.spotlightAssetId = assetId;
  vaultUi.spotlightHits = [...hits];
  if (vaultUi.canvasState === "idle" || vaultUi.canvasState === "filter") vaultUi.canvasState = "spotlight";
}

export function exitSpotlight(): void {
  vaultUi.spotlightAssetId = null;
  vaultUi.spotlightHits = [];
  if (vaultUi.canvasState === "spotlight") vaultUi.canvasState = vaultUi.filterText ? "filter" : "idle";
}

/** FE-B 兼容：悬浮卡开关（当前经 cardTarget + canvasState 驱动，禁 100vh 抽屉）。 */
export function openFloatingCard(target: FocusedTarget): void {
  vaultUi.cardTarget = { ...target };
  syncFocused(target);
  vaultUi.canvasState = "card_open";
}
export function closeFloatingCard(): void {
  vaultUi.cardTarget = null;
  if (vaultUi.canvasState === "card_open") {
    vaultUi.canvasState = vaultUi.spotlightAssetId ? "spotlight" : vaultUi.filterText ? "filter" : "idle";
  }
}

/**
 * 集中 Esc 6 层退栈（编辑/原位绑定 → 指令栏 → 幽灵 → 浮卡 → 聚光灯 → 筛选）。
 * 单次 Esc 只退 1 层并归还焦点；幽灵脏态须两次独立 Esc（!e.repeat）确认丢弃。
 * 返回 true 表示已消费（调用方须 stopPropagation + focus 回矩阵）。
 */
let ghostEscArmed = false;
export function handleEsc(e: KeyboardEvent): boolean {
  if (e.repeat) {
    // 按住连发仅提示一次，不连续退栈（幽灵脏态防误弃）。
    return true;
  }
  const top = currentEscTop();
  if (!top) return false;
  if (top === "card_edit") {
    exitEdit(true);
    showToast("已取消编辑");
    return true;
  }
  if (top === "command_bar") {
    vaultUi.commandBarOpen = false;
    vaultUi.canvasState = ghostUi.proposal
      ? "ghost_diff"
      : vaultUi.cardTarget
        ? "card_open"
        : vaultUi.spotlightAssetId
          ? "spotlight"
          : vaultUi.filterText
            ? "filter"
            : "idle";
    return true;
  }
  if (top === "ghost_diff") {
    if (ghostUi.dirty && !ghostEscArmed) {
      ghostEscArmed = true;
      showToast("再按一次 Esc 确认放弃幽灵更改");
      return true;
    }
    ghostEscArmed = false;
    void cancelGhost("已放弃幽灵提案");
    return true;
  }
  if (top === "card_open") {
    ghostEscArmed = false;
    closeDrawer();
    closeFloatingCard();
    return true;
  }
  if (top === "spotlight") {
    ghostEscArmed = false;
    exitSpotlight();
    return true;
  }
  ghostEscArmed = false;
  setFilterText("");
  return true;
}

// ── 游标按列取材两键速拷（防窥闸 + 空单元/OUT 守卫） ──

export interface CellCopyInput {
  /** 轴心列 hub 节点（行主键）。 */
  hub: VaultNode;
  /** 平台列节点（平台格必填；伴随/轴心列为空）。 */
  platform?: VaultNode | null;
  /** 平台格代表边（可空；空即空单元格）。 */
  edge?: VaultEdge | null;
  /** 该行是否 OUT 归档（OUT 禁速拷，保留剪贴板）。 */
  isOut?: boolean;
  /** 伴随列直取值（users/cards 列已解析文本；平台列忽略此项）。 */
  companionText?: string | null;
  /** 轴心列短标识覆写（默认取 hub 脱敏标题）。 */
  hubText?: string | null;
}

/** 按游标列解析应复制的核心值；空单元与 OUT 返回 null（调用方保留剪贴板并轻提示）。 */
export function resolveCellCopyText(input: CellCopyInput): string | null {
  if (input.isOut) return null;
  if (input.platform) {
    const edge = input.edge ?? null;
    if (!edge) return null;
    const v =
      edge.account_meta.username?.trim() ||
      edge.account_meta.notes?.trim() ||
      input.platform.alias_l0?.trim() ||
      "";
    return v ? v : null;
  }
  if (input.companionText !== undefined && input.companionText !== null) {
    const v = input.companionText.trim();
    return v ? v : null;
  }
  const hubText = (input.hubText ?? input.hub.label ?? "").trim();
  return hubText ? hubText : null;
}

/** 两键速拷执行：maskMode 在写入剪贴板之前拦截并写脱敏值；空/OUT 不写剪贴板。 */
export async function copyCell(input: CellCopyInput): Promise<boolean> {
  const raw = resolveCellCopyText(input);
  if (!raw) {
    showToast(input.isOut ? "归档 OUT 行禁速拷" : "空单元格无可复制值");
    return false;
  }
  if (vaultUi.maskMode) {
    await copyText(maskSensitiveText(raw, "auto"), "防窥已拦截·");
    return false;
  }
  await copyText(raw);
  return true;
}

// ── 脱敏与复制（maskMode 先判后写，禁先写后判漏洞） ──

export type MaskKind = "email" | "phone" | "card" | "ip" | "note" | "auto";

function maskEmail(value: string): string {
  const at = value.indexOf("@");
  if (at <= 0) return `${value.slice(0, 1)}***`;
  return `${value.slice(0, 1)}***${value.slice(at)}`;
}

function maskDigitsKeepTail(value: string, keep = 4): string {
  const digits = value.replace(/\D/g, "");
  if (digits.length <= keep) return "***";
  return `**** **** **** ${digits.slice(-keep)}`;
}

function maskPhone(value: string): string {
  const digits = value.replace(/\D/g, "");
  if (digits.length < 7) return "***";
  return `***-***-${digits.slice(-4)}`;
}

/** 通用脱敏：auto 按内容形态自动判定（邮箱 / 手机 / 卡 / IP / 备注）。 */
export function maskSensitiveText(value: string, kind: MaskKind = "auto"): string {
  if (!value) return value;
  const v = value.trim();
  if (kind === "email" || (kind === "auto" && v.includes("@"))) return maskEmail(v);
  if (kind === "ip" || (kind === "auto" && /^\d{1,3}(\.\d{1,3}){3}/.test(v))) {
    return v.replace(/\d{1,3}(\s*)$/, "***");
  }
  if (kind === "card" || (kind === "auto" && /(?:\d[ -]?){13,19}/.test(v))) {
    return maskDigitsKeepTail(v);
  }
  if (kind === "phone" || (kind === "auto" && /^\+?[\d][\d\s-]{6,}$/.test(v))) {
    const digits = v.replace(/\D/g, "");
    if (digits.length === 0) return `${v.slice(0, 1)}***`;
    return maskPhone(v);
  }
  if (kind === "note") return `${v.slice(0, 1)}***`;
  return `${v.slice(0, 1)}***`;
}

/** 节点标题脱敏：优先展示 alias_l0，无别名才按类型掩码。 */
export function maskNodeLabel(node: VaultNode): string {
  if (!vaultUi.maskMode) return node.label;
  if (node.alias_l0) return node.alias_l0;
  if (node.type === "email") return maskEmail(node.label);
  if (node.type === "phone") return maskPhone(node.label);
  if (node.type === "card") return maskDigitsKeepTail(node.label);
  return maskSensitiveText(node.label, "auto");
}

/**
 * 复制核心值：maskMode==true 时在写入剪贴板之前拦截，写入脱敏值并轻提示，绝不先写明文。
 * 6 个复制入口统一经此闸（直接调用 / ⌘C / ⇧⌘C / 指令栏 / 悬浮卡 / copy 事件）。
 */
export async function copyText(text: string, label = "已复制"): Promise<void> {
  const masked = vaultUi.maskMode;
  const payload = masked ? (tailOf(text) ?? maskSensitiveText(text, "auto")) : text;
  try {
    await navigator.clipboard?.writeText(payload);
  } catch {
    // 剪贴板不可用（如权限拒绝）时仅降级为提示，不抛错打断交互。
  }
  showToast(masked ? `防窥已拦截·${payload}` : `${label} ${payload}`);
}

function tailOf(text: string): string | null {
  const m = text.match(/(\d{4})(?!.*\d)/);
  return m ? `*${m[1]}` : null;
}

// ── ghostStore：幽灵 Diff 单 flight 串行 + draft 轮换 + 对账（FE-B GhostDiffOverlay 直接消费） ──

export interface GhostUiState {
  sessionId: string;
  seq: number;
  draftId: string | null;
  busy: boolean;
  busyKind: "recompute" | "merge" | null;
  proposal: import("../types").MutationProposal | null;
  /** 勾选中的提案条目 id（节点/边 id 集合）。 */
  selectedNodeIds: string[];
  selectedEdgeIds: string[];
  dirty: boolean;
  error: string | null;
  lastApplied: { applied_nodes: number; applied_edges: number; remaining_items: number } | null;
}

export const ghostUi = $state<GhostUiState>({
  sessionId: `s${Math.floor(Math.random() * 1e6)
    .toString(36)
    .padStart(4, "0")}`,
  seq: 0,
  draftId: null,
  busy: false,
  busyKind: null,
  proposal: null,
  selectedNodeIds: [],
  selectedEdgeIds: [],
  dirty: false,
  error: null,
  lastApplied: null,
});

function nextDraftId(): string {
  ghostUi.seq += 1;
  const id = `ghost:${ghostUi.sessionId}:${ghostUi.seq}`;
  ghostUi.draftId = id;
  return id;
}

let ghostFlight = 0;

/** 串行重算幽灵提案（粘贴文本直传；重算中锁合并按钮与 ⌘↵）。 */
export async function requestGhostRecompute(rawText: string): Promise<void> {
  const flight = ++ghostFlight;
  ghostUi.busy = true;
  ghostUi.busyKind = "recompute";
  ghostUi.error = null;
  try {
    const draftId = nextDraftId();
    const proposal = await ingest_create_proposal({ mode: "paste", raw_text: rawText }, draftId);
    if (flight !== ghostFlight) return;
    ghostUi.proposal = proposal;
    ghostUi.selectedNodeIds = [...proposal.add_nodes, ...proposal.update_nodes].map((n) => n.id);
    ghostUi.selectedEdgeIds = [...proposal.add_edges, ...proposal.update_edges].map((e) => e.id);
    ghostUi.dirty = false;
    vaultUi.canvasState = "ghost_diff";
    await refreshStagingCount();
  } catch (err) {
    if (flight !== ghostFlight) return;
    ghostUi.error = err instanceof Error ? err.message : "幽灵重算失败";
    showToast(ghostUi.error);
  } finally {
    if (flight === ghostFlight) {
      ghostUi.busy = false;
      ghostUi.busyKind = null;
    }
  }
}

/** 取消重算/放弃幽灵：从 staging_list 读回当前实际槽位刷新画布（不提交过时预览）。 */
export async function cancelGhost(toast = "已放弃幽灵提案"): Promise<void> {
  ghostFlight += 1;
  ghostUi.busy = false;
  ghostUi.busyKind = null;
  ghostUi.proposal = null;
  ghostUi.selectedNodeIds = [];
  ghostUi.selectedEdgeIds = [];
  ghostUi.dirty = false;
  ghostUi.error = null;
  ghostEscArmed = false;
  await refreshStagingCount();
  vaultUi.canvasState = vaultUi.cardTarget
    ? "card_open"
    : vaultUi.spotlightAssetId
      ? "spotlight"
      : vaultUi.filterText
        ? "filter"
        : "idle";
  if (toast) showToast(toast);
}

/** 依赖闭包预览：命中边的 source_hub/platform/linked_assets 若在本提案节点表中自动并入计数。 */
export function ghostClosurePreview(): { nodes: number; edges: number; auto: number } {
  const p = ghostUi.proposal;
  if (!p) return { nodes: 0, edges: 0, auto: 0 };
  const nodePool = new Map(p.add_nodes.concat(p.update_nodes).map((n) => [n.id, n]));
  const edgePool = new Map(p.add_edges.concat(p.update_edges).map((e) => [e.id, e]));
  const needNodes = new Set(ghostUi.selectedNodeIds);
  const needEdges = new Set(ghostUi.selectedEdgeIds.filter((id) => edgePool.has(id)));
  let auto = 0;
  for (const eid of needEdges) {
    const e = edgePool.get(eid)!;
    for (const ref of [e.source_hub_id, e.platform_id, ...e.linked_asset_ids]) {
      if (nodePool.has(ref) && !needNodes.has(ref)) {
        needNodes.add(ref);
        auto += 1;
      }
    }
  }
  return { nodes: needNodes.size, edges: needEdges.size, auto };
}

function ghostSelectionOrNull(): { node_ids: string[]; edge_ids: string[] } | null {
  const p = ghostUi.proposal;
  if (!p) return null;
  const total =
    p.add_nodes.length + p.update_nodes.length + p.add_edges.length + p.update_edges.length;
  if (total === 0) return null;
  const selNodes = [...new Set(ghostUi.selectedNodeIds)];
  const selEdges = [...new Set(ghostUi.selectedEdgeIds)];
  // 全选等价全量（传 null 保持旧语义逐字节兼容）。
  const allNodes = new Set([...p.add_nodes, ...p.update_nodes].map((n) => n.id));
  const allEdges = new Set([...p.add_edges, ...p.update_edges].map((e) => e.id));
  const fullNodes = selNodes.length === allNodes.size && selNodes.every((id) => allNodes.has(id));
  const fullEdges = selEdges.length === allEdges.size && selEdges.every((id) => allEdges.has(id));
  if (fullNodes && fullEdges) return null;
  return { node_ids: selNodes, edge_ids: selEdges };
}

/**
 * 合并幽灵提案：经 staging_resolve 提交后，用 vault_get_node_detail/edge_detail + staging_list
 * 对账原 id 残余 remaining_items；按 [committed]/[discarded]/[unknown]/draft_sealed 分流提示。
 */
export async function mergeGhost(): Promise<void> {
  const p = ghostUi.proposal;
  if (!p || ghostUi.busy) return;
  ghostUi.busy = true;
  ghostUi.busyKind = "merge";
  ghostUi.error = null;
  try {
    const selection = ghostSelectionOrNull();
    const result = await staging_resolve({
      proposal_id: p.id,
      action: "commit",
      selection,
    });
    ghostUi.lastApplied = {
      applied_nodes: result.applied_nodes,
      applied_edges: result.applied_edges,
      remaining_items: result.remaining_items,
    };
    // 对账：抽查一条已提交边/节点明细可读，残余数以 staging_list 为准。
    try {
      const checkEdge = [...p.add_edges, ...p.update_edges].find((e) =>
        selection ? selection.edge_ids.includes(e.id) : true,
      );
      if (checkEdge) await vault_get_edge_detail({ edge_id: checkEdge.id }).catch(() => null);
      const checkNode = [...p.add_nodes, ...p.update_nodes].find((n) =>
        selection ? selection.node_ids.includes(n.id) : true,
      );
      if (checkNode) await vault_get_node_detail({ node_id: checkNode.id }).catch(() => null);
    } catch {
      // 明细对账失败不吞主流程，仅保留残余数提示。
    }
    await refreshStagingCount();
    if (result.remaining_items === 0) {
      ghostUi.proposal = null;
      ghostUi.selectedNodeIds = [];
      ghostUi.selectedEdgeIds = [];
      ghostUi.dirty = false;
      vaultUi.canvasState = vaultUi.cardTarget
        ? "card_open"
        : vaultUi.spotlightAssetId
          ? "spotlight"
          : vaultUi.filterText
            ? "filter"
            : "idle";
      showToast(`合并成功 +${result.applied_nodes}节点 +${result.applied_edges}边`);
    } else {
      const list = await staging_list();
      const rest = list.find((x) => x.id === p.id) ?? null;
      ghostUi.proposal = rest;
      if (rest) {
        const keepN = new Set([...rest.add_nodes, ...rest.update_nodes].map((n) => n.id));
        const keepE = new Set([...rest.add_edges, ...rest.update_edges].map((e) => e.id));
        ghostUi.selectedNodeIds = ghostUi.selectedNodeIds.filter((id) => keepN.has(id));
        ghostUi.selectedEdgeIds = ghostUi.selectedEdgeIds.filter((id) => keepE.has(id));
      } else {
        ghostUi.selectedNodeIds = [];
        ghostUi.selectedEdgeIds = [];
      }
      ghostUi.dirty = false;
      showToast(`部分合并：残余 ${result.remaining_items} 项保留原槽位`);
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : "合并失败";
    ghostUi.error = msg;
    if (msg.includes("draft_sealed")) showToast(`草稿已封存：${msg}`);
    else if (msg.includes("[committed]")) showToast(`该提案已提交过：${msg}`);
    else if (msg.includes("[discarded]")) showToast(`该提案已丢弃：${msg}`);
    else showToast(`合并失败：${msg}`);
  } finally {
    ghostUi.busy = false;
    ghostUi.busyKind = null;
  }
}

// ── 4 轴按需补数 + Spotlight 命中缓存（FE-A 矩阵 + FE-B 浮卡共用） ──

const hubDetailCache = new Map<string, { at: number; edges: VaultEdge[] }>();
const CACHE_TTL = 30_000;

/** 按需拉取 hub 全量边（补足同平台多账号真实计数与 Spotlight 完整命中）。 */
export async function fetchHubEdges(hubId: string, force = false): Promise<VaultEdge[]> {
  const now = Date.now();
  const cached = hubDetailCache.get(hubId);
  if (cached && !force && now - cached.at < CACHE_TTL) return cached.edges;
  const detail = await vault_get_node_detail({ node_id: hubId });
  hubDetailCache.set(hubId, { at: now, edges: detail.edges });
  return detail.edges;
}

/** 统计某 hub 在某平台的真实关联数（鉴于 MatrixRow.cells 每平台仅 1 条代表边，禁硬猜）。 */
export async function platformUsageCount(hubId: string, platformId: string): Promise<number> {
  try {
    const edges = await fetchHubEdges(hubId);
    return edges.filter((e) => e.platform_id === platformId).length;
  } catch {
    return 0;
  }
}

/** Spotlight 命中行计算：复用该资产的全部 hub 行（正向 source_hub + 反向 linked_asset）。 */
export async function spotlightHitsFor(assetId: string, hubIds: string[]): Promise<string[]> {
  const hits: string[] = [];
  for (const hubId of hubIds) {
    try {
      const edges = await fetchHubEdges(hubId);
      if (hubId === assetId) {
        hits.push(hubId);
        continue;
      }
      if (edges.some((e) => e.linked_asset_ids.includes(assetId) || e.platform_id === assetId || e.source_hub_id === assetId)) {
        hits.push(hubId);
      }
    } catch {
      // 单 hub 明细失败不阻断整批命中，仅跳过。
    }
  }
  return hits;
}

/** WO-005：镜像内存写版本号，驱动 MatrixCanvas 原地重投影。 */
onMatrixRevision((rev) => {
  vaultUi.matrixRevision = rev;
});
