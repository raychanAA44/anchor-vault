/**
 * Anchor Vault v4.4 · 关联图谱投影与布局（P1A-FE-WIRE）
 *
 * 纯确定性算法模块：无任何硬编码假拓扑。数据一律来自后端
 * `vault_get_graph_projection` 经 `projectFromBackend` 投影。
 * 力导向 / 分层 / 星阵布局、命中索引全部自实现，不依赖第三方库。
 */
import type {
  GraphProjectionResponse,
} from "../types";
import { entityStatusLabel, entityTypeLabel, normalizeEntityType } from "../i18n";

export type EntityKind =
  | "identity"
  | "email"
  | "phone"
  | "address"
  | "card"
  | "account"
  | "proxy"
  | "ip"
  | "container"
  | "key";

export type RiskKind = "ok" | "taint" | "shadow" | "conflict";
export type EdgeKind = "ok" | "taint" | "shadow" | "conflict";
export type GraphFilter = "all" | "taint" | "shadow" | "conflict";
export type LayoutMode = "force" | "layered" | "wells";

export interface GraphNode {
  id: string;
  label: string;
  kind: EntityKind;
  risk: RiskKind;
  group: string;
  layer: 0 | 1 | 2 | 3;
  mass: number;
  detail: string;
  vaultId?: string;
  sensitive?: boolean;
  pinned?: boolean;
  // 物理状态
  x: number;
  y: number;
  vx: number;
  vy: number;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  kind: EdgeKind;
  relation: string;
}

export interface GraphGroup {
  id: string;
  label: string;
  cx: number;
  cy: number;
}

export interface ActiveSet {
  nodes: Set<string>;
  edges: Set<string>;
  depth: Map<string, number>;
  roots: string[];
  desc: string;
}

function toKind(entityType: string): EntityKind {
  switch (entityType) {
    case "identity": return "identity";
    case "email": return "email";
    case "phone": return "phone";
    case "address": return "address";
    case "card": return "card";
    case "platform_account":
    case "cloud_account": return "account";
    case "proxy_node": return "proxy";
    case "browser_container": return "container";
    case "ssh_key": return "key";
    default: return "account";
  }
}

function toRisk(state: string): RiskKind {
  if (state === "taint" || state === "shadow" || state === "conflict") return state;
  return "ok";
}

function layerFor(kind: EntityKind, degree: number): 0 | 1 | 2 | 3 {
  if (kind === "identity" || kind === "account") return 0;
  if (degree >= 4) return 1;
  if (kind === "ip" || kind === "container" || kind === "key" || kind === "proxy") return 3;
  return 2;
}

/** 后端投影 → 前端可物理模拟节点/边/分组（确定性，无随机）。 */
export function projectFromBackend(resp: GraphProjectionResponse): {
  nodes: GraphNode[];
  edges: GraphEdge[];
  groups: GraphGroup[];
} {
  const rawNodes = resp.nodes ?? [];
  const rawEdges = resp.edges ?? [];
  const rawGroups = resp.groups ?? [];

  // 分组按成员数排序，确定性排布引力井（2x2 网格，可扩展）。
  const sortedGroups = [...rawGroups].sort((a, b) => a.id.localeCompare(b.id));
  const groups: GraphGroup[] = sortedGroups.map((g, i) => {
    const col = i % 2 === 0 ? -1 : 1;
    const row = Math.floor(i / 2) % 2 === 0 ? -1 : 1;
    const tier = Math.floor(i / 4);
    return {
      id: g.id,
      label: g.name,
      cx: col * 620,
      cy: row * 240 + tier * 120,
    };
  });
  const groupById = new Map(groups.map((g) => [g.id, g.label]));

  const degree = new Map<string, number>();
  const resolveEnd = (e: Record<string, unknown>, primary: string, alt1: string, alt2: string): string => {
    const v = e[primary] ?? e[alt1] ?? e[alt2];
    return typeof v === "string" ? v : "";
  };
  for (const rawE of rawEdges) {
    const rec = rawE as unknown as Record<string, unknown>;
    const s = resolveEnd(rec, "source", "source_id", "from_entity_id");
    const t0 = resolveEnd(rec, "target", "target_id", "to_entity_id");
    if (s) degree.set(s, (degree.get(s) ?? 0) + 1);
    if (t0) degree.set(t0, (degree.get(t0) ?? 0) + 1);
  }

  const nodes: GraphNode[] = rawNodes.map((n, idx) => {
    const rec = n as unknown as Record<string, unknown>;
    const normType = normalizeEntityType(n.entity_type);
    const kind = toKind(normType);
    const deg = degree.get(n.id) ?? n.degree ?? 0;
    const groupLabel = (n.group_ids?.[0] && groupById.get(n.group_ids[0])) ?? groups[0]?.label ?? "";
    const displayLabel =
      (typeof n.label === "string" && n.label.trim()) ||
      (typeof rec["display_name"] === "string" && (rec["display_name"] as string).trim()) ||
      entityTypeLabel(normType);
    // 确定性初始位置：按分组黄金角散布（无 Math.random）。
    const gi = Math.max(0, groups.findIndex((g) => g.label === groupLabel));
    const golden = Math.PI * (3 - Math.sqrt(5));
    const r = 60 + ((idx * 37) % 220);
    const a = idx * golden + gi * 1.7;
    const cx = groups[gi]?.cx ?? 0;
    const cy = groups[gi]?.cy ?? 0;
    return {
      id: n.id,
      label: displayLabel,
      kind,
      risk: toRisk(n.risk_state),
      group: groupLabel,
      layer: layerFor(kind, deg),
      mass: Number((1 + 0.35 * deg).toFixed(2)),
      detail: n.detail || `${entityTypeLabel(normType)} · ${entityStatusLabel(n.status)}`,
      vaultId: n.id,
      sensitive: Boolean(n.sensitive),
      x: cx + Math.cos(a) * r,
      y: cy + Math.sin(a) * r,
      vx: 0,
      vy: 0,
    };
  });

  const nodeIds = new Set(nodes.map((n) => n.id));
  const seen = new Set<string>();
  const edges: GraphEdge[] = [];
  for (const rawE of rawEdges) {
    const rec = rawE as unknown as Record<string, unknown>;
    const s = resolveEnd(rec, "source", "source_id", "from_entity_id");
    const t0 = resolveEnd(rec, "target", "target_id", "to_entity_id");
    if (!nodeIds.has(s) || !nodeIds.has(t0)) continue;
    const eid = rawE.id || `${s}->${t0}`;
    if (seen.has(eid)) continue;
    seen.add(eid);
    edges.push({
      id: eid,
      source: s,
      target: t0,
      kind: toRisk(rawE.risk_state),
      relation: rawE.relation || (typeof rec["relation_type"] === "string" ? (rec["relation_type"] as string) : "linked"),
    });
  }

  return { nodes, edges, groups };
}

/** 四类透视滤镜：all/taint/shadow 语义不变；conflict 为「零扩散」硬隔离（仅冲突节点 + 冲突边及其直接端点）。 */
export function computeActiveSet(
  nodes: GraphNode[],
  edges: GraphEdge[],
  filter: GraphFilter,
): ActiveSet {
  const activeNodes = new Set<string>();
  const activeEdges = new Set<string>();
  const depth = new Map<string, number>();
  const roots: string[] = [];

  if (filter === "all") {
    for (const n of nodes) activeNodes.add(n.id);
    for (const e of edges) activeEdges.add(e.id);
    return { nodes: activeNodes, edges: activeEdges, depth, roots, desc: "all" };
  }

  if (filter === "conflict") {
    // 冲突透视：仅保留后端标记的冲突节点与冲突边，严禁沿普通边扩散。
    const known = new Set(nodes.map((n) => n.id));
    for (const n of nodes) {
      if (n.risk !== "conflict") continue;
      roots.push(n.id);
      depth.set(n.id, 0);
      activeNodes.add(n.id);
    }
    for (const e of edges) {
      if (e.kind !== "conflict") continue;
      activeEdges.add(e.id);
      for (const endpointId of [e.source, e.target]) {
        if (activeNodes.has(endpointId) || !known.has(endpointId)) continue;
        activeNodes.add(endpointId);
        depth.set(endpointId, 1);
      }
    }
    return { nodes: activeNodes, edges: activeEdges, depth, roots, desc: "conflict" };
  }

  const adj = new Map<string, GraphEdge[]>();
  for (const e of edges) {
    if (!adj.has(e.source)) adj.set(e.source, []);
    if (!adj.has(e.target)) adj.set(e.target, []);
    adj.get(e.source)!.push(e);
    adj.get(e.target)!.push(e);
  }

  const seeds = nodes.filter((n) => n.risk === filter);
  for (const s of seeds) {
    roots.push(s.id);
    depth.set(s.id, 0);
    activeNodes.add(s.id);
  }
  // BFS 两跳
  const queue = [...seeds];
  while (queue.length > 0) {
    const cur = queue.shift()!;
    const d = depth.get(cur.id) ?? 0;
    if (d >= 2) continue;
    for (const e of adj.get(cur.id) ?? []) {
      activeEdges.add(e.id);
      const otherId = e.source === cur.id ? e.target : e.source;
      if (!activeNodes.has(otherId)) {
        activeNodes.add(otherId);
        depth.set(otherId, d + 1);
        const other = nodes.find((n) => n.id === otherId);
        if (other) queue.push(other);
      }
    }
  }
  if (filter === "taint") return { nodes: activeNodes, edges: activeEdges, depth, roots, desc: "taint" };
  return { nodes: activeNodes, edges: activeEdges, depth, roots, desc: "shadow" };
}

/** 力导向：Velocity Verlet + 分组引力井（确定性，调用方传入分组）。 */
export function computeForceLayout(
  source: GraphNode[],
  linkList: GraphEdge[],
  groups: GraphGroup[],
  iterations = 320,
): Map<string, { x: number; y: number }> {
  const sim = source.map((n) => ({ ...n, vx: 0, vy: 0 }));
  const byId = new Map(sim.map((n) => [n.id, n]));
  const groupCenter = new Map(groups.map((g) => [g.label, g]));
  const degree = new Map<string, number>();
  for (const e of linkList) {
    degree.set(e.source, (degree.get(e.source) ?? 0) + 1);
    degree.set(e.target, (degree.get(e.target) ?? 0) + 1);
  }

  const repulsion = 2600;
  const springK = 0.012;
  const gravity = 0.008;
  const damping = 0.86;

  for (let it = 0; it < iterations; it++) {
    // 斥力（O(n^2)，前端图规模 <1500 时可接受；更大走 WebGL 渐进增强）
    for (let i = 0; i < sim.length; i++) {
      for (let j = i + 1; j < sim.length; j++) {
        const a = sim[i];
        const b = sim[j];
        let dx = a.x - b.x;
        let dy = a.y - b.y;
        let d2 = dx * dx + dy * dy;
        if (d2 < 1) { dx = (i - j) * 0.7 + 0.5; dy = (j - i) * 0.7 - 0.5; d2 = dx * dx + dy * dy; }
        const d = Math.sqrt(d2);
        const f = repulsion / d2;
        const fx = (dx / d) * f;
        const fy = (dy / d) * f;
        a.vx += fx; a.vy += fy;
        b.vx -= fx; b.vy -= fy;
      }
    }
    // 弹簧 + 分组引力
    for (const e of linkList) {
      const a = byId.get(e.source);
      const b = byId.get(e.target);
      if (!a || !b) continue;
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const d = Math.max(1, Math.hypot(dx, dy));
      const rest = 120;
      const f = (d - rest) * springK;
      const fx = (dx / d) * f;
      const fy = (dy / d) * f;
      a.vx += fx; a.vy += fy;
      b.vx -= fx; b.vy -= fy;
    }
    for (const n of sim) {
      const c = groupCenter.get(n.group);
      if (!c) continue;
      n.vx += (c.cx - n.x) * gravity;
      n.vy += (c.cy - n.y) * gravity;
      n.vx *= damping; n.vy *= damping;
      n.x += n.vx; n.y += n.vy;
    }
  }

  return new Map(sim.map((n) => [n.id, { x: n.x, y: n.y }]));
}

/** 分层拓扑：按 layer 分行，行内按 id 确定性排序。 */
export function computeLayeredLayout(source: GraphNode[]): Map<string, { x: number; y: number }> {
  const out = new Map<string, { x: number; y: number }>();
  const rows = new Map<number, GraphNode[]>();
  for (const n of source) {
    if (!rows.has(n.layer)) rows.set(n.layer, []);
    rows.get(n.layer)!.push(n);
  }
  for (const [layer, list] of rows) {
    list.sort((a, b) => a.id.localeCompare(b.id));
    list.forEach((n, i) => {
      out.set(n.id, { x: (i - (list.length - 1) / 2) * 170, y: (layer - 1.5) * 220 });
    });
  }
  return out;
}

/** 星阵：按分组聚拢为引力井圆环。 */
export function computeWellLayout(source: GraphNode[], groups: GraphGroup[]): Map<string, { x: number; y: number }> {
  const out = new Map<string, { x: number; y: number }>();
  const byGroup = new Map<string, GraphNode[]>();
  for (const n of source) {
    if (!byGroup.has(n.group)) byGroup.set(n.group, []);
    byGroup.get(n.group)!.push(n);
  }
  for (const group of groups) {
    const list = (byGroup.get(group.label) ?? []).sort((a, b) => a.id.localeCompare(b.id));
    list.forEach((n, i) => {
      const a = (i / Math.max(1, list.length)) * Math.PI * 2;
      const r = 90 + (i % 3) * 46;
      out.set(n.id, { x: group.cx + Math.cos(a) * r, y: group.cy + Math.sin(a) * r });
    });
  }
  // 无分组归属节点兜底原点环
  const known = new Set(out.keys());
  const rest = source.filter((n) => !known.has(n.id)).sort((a, b) => a.id.localeCompare(b.id));
  rest.forEach((n, i) => {
    out.set(n.id, { x: Math.cos(i * 2.1) * 80, y: Math.sin(i * 2.1) * 80 });
  });
  return out;
}

export function boundsOf(source: GraphNode[]): { minX: number; minY: number; maxX: number; maxY: number } {
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  for (const n of source) {
    minX = Math.min(minX, n.x); minY = Math.min(minY, n.y);
    maxX = Math.max(maxX, n.x); maxY = Math.max(maxY, n.y);
  }
  if (!Number.isFinite(minX)) return { minX: -400, minY: -300, maxX: 400, maxY: 300 };
  return { minX, minY, maxX, maxY };
}

class QuadNode {
  children: QuadNode[] | null = null;
  points: { x: number; y: number; id: string }[] = [];
  constructor(
    public x: number,
    public y: number,
    public w: number,
    public h: number,
  ) {}

  private subdivide(): void {
    const hw = this.w / 2;
    const hh = this.h / 2;
    this.children = [
      new QuadNode(this.x, this.y, hw, hh),
      new QuadNode(this.x + hw, this.y, hw, hh),
      new QuadNode(this.x, this.y + hh, hw, hh),
      new QuadNode(this.x + hw, this.y + hh, hw, hh),
    ];
    const pts = this.points;
    this.points = [];
    for (const p of pts) this.insert(p);
  }

  insert(p: { x: number; y: number; id: string }): void {
    if (!this.contains(p.x, p.y)) return;
    if (this.points.length < 4 && !this.children) {
      this.points.push(p);
      return;
    }
    if (!this.children) this.subdivide();
    for (const c of this.children!) c.insert(p);
  }

  private contains(x: number, y: number): boolean {
    return x >= this.x && x <= this.x + this.w && y >= this.y && y <= this.y + this.h;
  }

  query(x: number, y: number, radius: number, out: string[]): void {
    if (
      x + radius < this.x || x - radius > this.x + this.w ||
      y + radius < this.y || y - radius > this.y + this.h
    ) return;
    for (const p of this.points) {
      const dx = p.x - x;
      const dy = p.y - y;
      if (dx * dx + dy * dy <= radius * radius) out.push(p.id);
    }
    if (this.children) for (const c of this.children) c.query(x, y, radius, out);
  }
}

export class GraphHitIndex {
  private root: QuadNode | null = null;
  private coords = new Map<string, { x: number; y: number }>();

  rebuild(source: GraphNode[]): void {
    this.coords.clear();
    if (source.length === 0) { this.root = null; return; }
    const b = boundsOf(source);
    const pad = 40;
    this.root = new QuadNode(b.minX - pad, b.minY - pad, b.maxX - b.minX + pad * 2, b.maxY - b.minY + pad * 2);
    for (const n of source) {
      this.coords.set(n.id, { x: n.x, y: n.y });
      this.root.insert({ x: n.x, y: n.y, id: n.id });
    }
  }

  hit(x: number, y: number, radius: number): string | null {
    if (!this.root) return null;
    const out: string[] = [];
    this.root.query(x, y, radius, out);
    if (out.length === 0) return null;
    let best = out[0];
    let bestDist = Infinity;
    for (const id of out) {
      const p = this.coords.get(id);
      if (!p) continue;
      const d = (p.x - x) ** 2 + (p.y - y) ** 2;
      if (d < bestDist) { bestDist = d; best = id; }
    }
    return best;
  }
}
