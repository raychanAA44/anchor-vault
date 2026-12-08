<!-- Anchor Vault v4.4 · 关联图谱视图（S4）
     视觉权威源：mm4.4..html Graph 段 · 规格书 CH-03 §3.5

     - Retina Canvas 2D 渲染（devicePixelRatio 适配）
     - 自实现 Velocity Verlet 力导向 + 按分组聚拢 + 分层拓扑
     - 四类透视滤镜：全部脉络 / 风险传导 / 隐性关联 / 跨组冲突
     - 450ms 布局平滑变形 · 三阶语义变焦 · 四叉树命中
     - 悬停 200ms 定向光流 · 逐跳涟漪 · 指针中心缩放 · 惯性平移
     - Alt+单击锁定位置 / Shift+拖拽改绑（须先在 Inspector 选定具体边与端点）/ 双击直达资产库
     - >1500 节点 WebGL 降级为渐进增强目标（本阶段不实现）
-->
<script lang="ts">
  import { onMount, onDestroy, untrack } from "svelte";
  import { appState, showToast } from "../stores/appState.svelte";
  import { openTarget, registerEscHandler } from "../stores/navigationStore.svelte";
  import { t } from "../i18n";
  import {
    projectFromBackend,
    computeActiveSet,
    computeForceLayout,
    computeLayeredLayout,
    computeWellLayout,
    boundsOf,
    GraphHitIndex,
    type GraphFilter,
    type LayoutMode,
    type GraphNode,
    type GraphEdge,
    type GraphGroup,
  } from "../graph/graphModel";
  import {
    hasTauriRuntime,
    refreshGraphProjection,
    rebindEdge,
    getRiskPropagation,
    privateCopy,
  } from "../stores/vaultStore.svelte";

  type Palette = {
    gold: string; err: string; warn: string; ok: string;
    t1: string; t2: string; t3: string; t4: string;
    bg0: string; bg1: string; line: string; lineGold: string;
  };

  let nodes: GraphNode[] = $state([]);
  let edges: GraphEdge[] = $state([]);
  let groups: GraphGroup[] = $state([]);
  let graphEmpty = $state(false);
  let graphError: string | null = $state(null);
  let riskInfo: string | null = $state(null);
  const hitIndex = new GraphHitIndex();

  const degree = $derived.by(() => {
    const m = new Map<string, number>();
    for (const e of edges) {
      m.set(e.source, (m.get(e.source) ?? 0) + 1);
      m.set(e.target, (m.get(e.target) ?? 0) + 1);
    }
    return m;
  });

  async function loadProjection() {
    graphError = null;
    riskInfo = null;
    if (!hasTauriRuntime()) {
      nodes = [];
      edges = [];
      groups = [];
      graphEmpty = true;
      return;
    }
    try {
      const resp = await refreshGraphProjection();
      if (!resp) {
        nodes = [];
        edges = [];
        groups = [];
        graphEmpty = true;
        return;
      }
      const proj = projectFromBackend(resp);
      nodes = proj.nodes;
      edges = proj.edges;
      groups = proj.groups;
      resizePhysics();
      graphEmpty = nodes.length === 0;
      if (!graphEmpty) {
        const initial = computeForceLayout(nodes, edges, groups, 300);
        for (const n of nodes) {
          const q = initial.get(n.id);
          if (q) { n.x = q.x; n.y = q.y; }
        }
        computeAccelerations();
        hitIndex.rebuild(nodes);
        fitView(false);
      }
    } catch (raw) {
      const msg = raw && typeof raw === "object" && "message" in raw
        ? String((raw as { message?: unknown }).message ?? "")
        : String(raw ?? "");
      graphError = msg;
      nodes = [];
      edges = [];
      groups = [];
      graphEmpty = true;
    }
  }

  // ---- UI 状态 ----
  let filter = $state<GraphFilter>("all");
  let layout = $state<LayoutMode>("force");
  let selectedId = $state<string | null>(null);
  let hoverId = $state<string | null>(null);
  let inspectorOpen = $state(false);
  let paused = $state(false);
  let zoomPct = $state(100);
  let hoverScreen = $state({ x: 0, y: 0 });
  let fps = $state(60);

  const activeSet = $derived(computeActiveSet(nodes, edges, filter));
  const selectedNode = $derived(nodes.find((n) => n.id === selectedId) ?? null);
  $effect(() => {
    const id = selectedNode?.vaultId ?? selectedNode?.id;
    if (!id || !hasTauriRuntime()) {
      riskInfo = null;
      return;
    }
    let cancelled = false;
    void getRiskPropagation(id)
      .then((rep) => {
        if (cancelled || !rep) return;
        const tierLabel = rep.tier === "err"
          ? (appState.lang === "zh" ? "封禁风险源" : "High risk")
          : rep.tier === "warn"
            ? (appState.lang === "zh" ? "观察警戒" : "Watch")
            : (appState.lang === "zh" ? "隔离合规" : "Isolated");
        riskInfo = `${tierLabel} · ${appState.lang === "zh" ? "传导权重" : "Weight"} ${rep.max_weight}` +
          (rep.cross_group_conflict ? (appState.lang === "zh" ? " · 跨组冲突" : " · cross-group") : "") +
          (rep.implicit_link_count ? (appState.lang === "zh" ? ` · 隐性关联 ${rep.implicit_link_count}` : ` · implicit ${rep.implicit_link_count}`) : "");
      })
      .catch(() => {
        if (!cancelled) riskInfo = null;
      });
    return () => { cancelled = true; };
  });

  // ---- 跨视图焦点交接（Vault → Graph）：消费 appState.focusVaultId 定位节点 ----
  const focusVaultId = $derived(appState.focusVaultId);
  $effect(() => {
    const fid = focusVaultId;
    if (!fid || nodes.length === 0) return;
    const hit = nodes.find((n) => n.vaultId === fid || n.id === fid);
    if (!hit) return;
    untrack(() => {
      selectedId = hit.id;
      inspectorOpen = true;
      centerOnNode(hit);
    });
  });
  const hoverNode = $derived(nodes.find((n) => n.id === hoverId) ?? null);
  const selectedEdges = $derived(
    selectedNode
      ? edges.filter((e) => e.source === selectedNode.id || e.target === selectedNode.id)
      : [],
  );
  const filterCount = $derived.by(() => ({
    all: nodes.length,
    taint: computeActiveSet(nodes, edges, "taint").nodes.size,
    shadow: computeActiveSet(nodes, edges, "shadow").nodes.size,
    conflict: computeActiveSet(nodes, edges, "conflict").nodes.size,
  }));

  // ---- Canvas / 相机 ----
  let canvasEl: HTMLCanvasElement | null = null;
  let wrapEl: HTMLDivElement | null = null;
  let rafId: number | null = null;
  let resizeObserver: ResizeObserver | null = null;
  let themeObserver: MutationObserver | null = null;

  let viewW = 800;
  let viewH = 600;
  const cam = { x: 0, y: 0, scale: 1 };
  let camAnim: { fx: number; fy: number; fs: number; tx: number; ty: number; ts: number; start: number; dur: number } | null = null;
  let inertia = { x: 0, y: 0 };

  // ---- 交互 ----
  let pointer = { x: 0, y: 0, downX: 0, downY: 0, lastX: 0, lastY: 0, moved: false };
  let panning = false;
  let dragNode: GraphNode | null = null;
  let dragPrev = { x: 0, y: 0 };
  let rewireFrom: GraphNode | null = null;
  let rewireTo: string | null = null;
  let rewirePointer = { x: 0, y: 0 };
  let hoverNodeId: string | null = null;
  let focusStrength = 0;

  // ---- 显式换绑（禁止盲取第一条边）----
  // 用户必须在 Inspector 明确选中「具体边 + 改起点/改终点」，Shift+拖拽仅提交被选中的那一端。
  let pendingRebindEdgeId = $state<string | null>(null);
  let pendingRebindEnd = $state<"from" | "to" | null>(null);
  const pendingRebindEdge = $derived(
    pendingRebindEdgeId ? edges.find((e) => e.id === pendingRebindEdgeId) ?? null : null,
  );
  const pendingRebindEndNodeLabel = $derived.by(() => {
    const edge = pendingRebindEdge;
    if (!edge || !pendingRebindEnd) return "";
    const id = pendingRebindEnd === "from" ? edge.source : edge.target;
    const node = nodes.find((n) => n.id === id);
    return node ? maskLabel(node) : id;
  });

  function setPendingRebind(edgeId: string, end: "from" | "to") {
    const same = pendingRebindEdgeId === edgeId && pendingRebindEnd === end;
    pendingRebindEdgeId = same ? null : edgeId;
    pendingRebindEnd = same ? null : end;
  }

  function clearPendingRebind() {
    pendingRebindEdgeId = null;
    pendingRebindEnd = null;
  }

  // ---- 布局变形 ----
  let morph: {
    start: number;
    dur: number;
    from: Map<string, { x: number; y: number }>;
    to: Map<string, { x: number; y: number }>;
  } | null = null;

  // ---- 物理 ----
  let alpha = 1;
  let ax = new Float64Array(0);
  let ay = new Float64Array(0);
  let indexOf = new Map<string, number>();
  function resizePhysics() {
    ax = new Float64Array(nodes.length);
    ay = new Float64Array(nodes.length);
    indexOf = new Map(nodes.map((n, i) => [n.id, i]));
  }
  let lastFrame = 0;
  let lastFpsAt = 0;
  let frameAvg = 16.7;

  // ---- 微距卡片命中区 ----
  let copyHotspots: Array<{ id: string; x: number; y: number; w: number; h: number }> = [];

  let palette: Palette = {
    gold: "#CAA862", err: "#D45B5B", warn: "#DDA03B", ok: "#4AA678",
    t1: "#F0ECE3", t2: "#C8C2B6", t3: "#8D877B", t4: "#5C574E",
    bg0: "#0A0908", bg1: "#100F0D",
    line: "rgba(240,235,226,0.075)", lineGold: "rgba(202,168,98,0.45)",
  };

  let lastPaletteTheme = "";

  function readPalette() {
    const el = wrapEl ?? document.documentElement;
    const cs = getComputedStyle(el);
    const rootCs = getComputedStyle(document.documentElement);
    const isLight = (document.documentElement.getAttribute("data-theme") || appState.theme) === "light";
    const v = (name: string, fallback: string) =>
      cs.getPropertyValue(name).trim() || rootCs.getPropertyValue(name).trim() || fallback;
    palette = {
      gold: v("--gold", isLight ? "#735112" : "#CAA862"),
      err: v("--err", isLight ? "#A32828" : "#E06B6B"),
      warn: v("--warn", isLight ? "#754403" : "#DDA03B"),
      ok: v("--ok", isLight ? "#146B40" : "#52B784"),
      t1: v("--t-1", isLight ? "#1C1A16" : "#F0ECE3"),
      t2: v("--t-2", isLight ? "#3A352D" : "#CFC9BD"),
      t3: v("--t-3", isLight ? "#575045" : "#ACA598"),
      t4: v("--t-4", isLight ? "#60584B" : "#90897D"),
      bg0: v("--bg-0", isLight ? "#F4F0E7" : "#0A0908"),
      bg1: v("--bg-1", isLight ? "#ECE7DC" : "#100F0D"),
      line: v("--l-1", isLight ? "rgba(28,24,18,0.12)" : "rgba(240,235,226,0.10)"),
      lineGold: v("--l-g", isLight ? "rgba(128,90,22,0.75)" : "rgba(202,168,98,0.55)"),
    };
    lastPaletteTheme = isLight ? "light" : "dark";
  }

  // 主题热切换时强制同步 Canvas 色板（彻底消除宣纸亮色黑底割裂）
  $effect(() => {
    const _theme = appState.theme;
    requestAnimationFrame(() => readPalette());
  });

  function riskColor(risk: string): string {
    if (risk === "taint" || risk === "conflict") return palette.err;
    if (risk === "shadow") return palette.warn;
    return palette.ok;
  }

  function edgeColor(kind: string): string {
    if (kind === "taint" || kind === "conflict") return palette.err;
    if (kind === "shadow") return palette.warn;
    return palette.gold;
  }

  function maskLabel(node: GraphNode): string {
    if (!appState.mask || !node.sensitive) return node.label;
    if (node.kind === "card") return `•••• ${node.label.slice(-4)}`;
    if (node.kind === "email") return "••••••@••••";
    if (node.kind === "phone") return "••• ••• ••••";
    if (node.kind === "identity" || node.kind === "address") return "••••••••";
    return "••••••";
  }

  function kindLabel(kind: string): string {
    return t(`gr_kind_${kind}`);
  }

  function riskLabel(risk: string): string {
    return t(`gr_status_${risk}`);
  }

  function layoutLabel(mode: string): string {
    return mode === "force" ? t("gr_force") : mode === "layered" ? t("gr_layer") : t("gr_wells");
  }

  // ---- 坐标 ----
  function toScreen(x: number, y: number): { x: number; y: number } {
    return {
      x: viewW / 2 + (x - cam.x) * cam.scale,
      y: viewH / 2 + (y - cam.y) * cam.scale,
    };
  }

  function toWorld(sx: number, sy: number): { x: number; y: number } {
    return {
      x: cam.x + (sx - viewW / 2) / cam.scale,
      y: cam.y + (sy - viewH / 2) / cam.scale,
    };
  }

  function nodeScreenRadius(node: GraphNode): number {
    const base = node.kind === "identity" ? 10 : node.kind === "account" || node.kind === "card" ? 8 : 7;
    const zoomK = cam.scale < 0.65 ? 0.85 : cam.scale > 1.35 ? 1.22 : 1;
    return base * zoomK;
  }

  // ---- 物理求解（Velocity Verlet） ----
  const DT = 1 / 60;
  const REPEL = 17000;
  const SPRING = 0.024;
  const REST = 122;
  const CENTER = 0.0012;
  const GROUP_GRAVITY = 0.0075;
  const DAMP = 0.986;

  function computeAccelerations() {
    ax.fill(0);
    ay.fill(0);
    if (nodes.length === 0) return;

    for (let i = 0; i < nodes.length; i++) {
      const a = nodes[i];
      if (a.pinned) continue;
      for (let j = i + 1; j < nodes.length; j++) {
        const b = nodes[j];
        let dx = a.x - b.x;
        let dy = a.y - b.y;
        let d2 = dx * dx + dy * dy;
        if (d2 < 1) { dx = (i % 2 === 0 ? 1 : -1) * 0.8; dy = 0.8; d2 = dx * dx + dy * dy; }
        const d = Math.sqrt(d2);
        const f = (REPEL * alpha) / d2;
        const fx = (f * dx) / d;
        const fy = (f * dy) / d;
        ax[i] += fx / a.mass;
        ay[i] += fy / a.mass;
        if (!b.pinned) {
          ax[j] -= fx / b.mass;
          ay[j] -= fy / b.mass;
        }
      }
    }

    for (const e of edges) {
      const ia = indexOf.get(e.source);
      const ib = indexOf.get(e.target);
      if (ia === undefined || ib === undefined) continue;
      const a = nodes[ia];
      const b = nodes[ib];
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const d = Math.sqrt(dx * dx + dy * dy) + 0.01;
      const degA = degree.get(a.id) ?? 0;
      const degB = degree.get(b.id) ?? 0;
      const rest = REST + Math.min(70, degA * 4 + degB * 4);
      const force = SPRING * (d - rest) * alpha;
      const fx = (force * dx) / d;
      const fy = (force * dy) / d;
      if (!a.pinned) { ax[ia] += fx / a.mass; ay[ia] += fy / a.mass; }
      if (!b.pinned) { ax[ib] -= fx / b.mass; ay[ib] -= fy / b.mass; }
    }

    const groupCenter = new Map(groups.map((g) => [g.label, g]));
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      if (n.pinned) continue;
      const g = groupCenter.get(n.group);
      if (g) {
        ax[i] += (g.cx - n.x) * GROUP_GRAVITY * alpha;
        ay[i] += (g.cy - n.y) * GROUP_GRAVITY * alpha;
      }
      ax[i] -= n.x * CENTER * alpha;
      ay[i] -= n.y * CENTER * alpha;
    }
  }

  function stepPhysics() {
    if (layout !== "force" || paused || morph) return;

    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      if (n.pinned || n === dragNode) continue;
      n.x += n.vx * DT + 0.5 * ax[i] * DT * DT;
      n.y += n.vy * DT + 0.5 * ay[i] * DT * DT;
      n.vx += 0.5 * ax[i] * DT;
      n.vy += 0.5 * ay[i] * DT;
      n.vx *= DAMP;
      n.vy *= DAMP;
      const limit = 6;
      if (n.vx > limit) n.vx = limit;
      if (n.vx < -limit) n.vx = -limit;
      if (n.vy > limit) n.vy = limit;
      if (n.vy < -limit) n.vy = -limit;
    }

    computeAccelerations();

    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      if (n.pinned || n === dragNode) continue;
      n.vx += 0.5 * ax[i] * DT;
      n.vy += 0.5 * ay[i] * DT;
    }

    alpha = Math.max(0.12, alpha * 0.996);
  }

  // ---- 布局切换（450ms 物理插值） ----
  function capturePositions(): Map<string, { x: number; y: number }> {
    return new Map(nodes.map((n) => [n.id, { x: n.x, y: n.y }]));
  }

  function applyLayout(next: LayoutMode, dur = 450) {
    const from = capturePositions();
    let to: Map<string, { x: number; y: number }>;
    if (next === "layered") to = computeLayeredLayout(nodes);
    else if (next === "wells") to = computeWellLayout(nodes, groups);
    else to = computeForceLayout(nodes, edges, groups, 280);

    layout = next;
    alpha = next === "force" ? 0.9 : 0.12;
    morph = { start: performance.now(), dur, from, to };
    if (next === "force") {
      // 让预计算后的物理速度归零，避免形变结束后突跳。
      for (const n of nodes) { n.vx = 0; n.vy = 0; }
    }
    paused = false;
  }

  function advanceMorph(now: number) {
    if (!morph) return;
    const p = Math.min(1, (now - morph.start) / morph.dur);
    const e = p < 0.5 ? 4 * p * p * p : 1 - Math.pow(-2 * p + 2, 3) / 2; // easeInOutCubic
    for (const n of nodes) {
      const a = morph.from.get(n.id);
      const b = morph.to.get(n.id);
      if (!a || !b) continue;
      n.x = a.x + (b.x - a.x) * e;
      n.y = a.y + (b.y - a.y) * e;
      n.vx = 0;
      n.vy = 0;
    }
    if (p >= 1) {
      morph = null;
      computeAccelerations();
      hitIndex.rebuild(nodes);
      fitView(true);
    }
  }

  // ---- 相机 ----
  function clampScale(s: number) { return Math.min(2.4, Math.max(0.35, s)); }

  function animateCamera(tx: number, ty: number, ts: number, dur = 350) {
    camAnim = { fx: cam.x, fy: cam.y, fs: cam.scale, tx, ty, ts, start: performance.now(), dur };
  }

  function fitView(animate = true) {
    if (!wrapEl || nodes.length === 0) return;
    viewW = Math.max(1, wrapEl.clientWidth);
    viewH = Math.max(1, wrapEl.clientHeight);
    const b = boundsOf(nodes);
    const w = Math.max(200, b.maxX - b.minX);
    const h = Math.max(200, b.maxY - b.minY);
    const target = clampScale(Math.min((viewW - 140) / w, (viewH - 110) / h, 1.25));
    const cx = (b.minX + b.maxX) / 2;
    const cy = (b.minY + b.maxY) / 2;
    if (animate) animateCamera(cx, cy, target, 380);
    else { cam.x = cx; cam.y = cy; cam.scale = target; zoomPct = Math.round(target * 100); }
  }

  /** 聚焦视角：动画平移到指定节点并保证可读缩放。 */
  function centerOnNode(node: GraphNode, minScale = 1.15) {
    if (!wrapEl) return;
    viewW = Math.max(1, wrapEl.clientWidth);
    viewH = Math.max(1, wrapEl.clientHeight);
    animateCamera(node.x, node.y, clampScale(Math.max(cam.scale, minScale)), 380);
  }

  /** 消费跨视图交接焦点（不清空 focusVaultId，保持可重复定位）。 */
  function focusFromHandoff(): boolean {
    const fid = appState.focusVaultId;
    if (!fid || nodes.length === 0) return false;
    const hit = nodes.find((n) => n.vaultId === fid || n.id === fid);
    if (!hit) return false;
    selectedId = hit.id;
    inspectorOpen = true;
    centerOnNode(hit);
    return true;
  }

  function advanceCamera(now: number) {
    if (camAnim) {
      const p = Math.min(1, (now - camAnim.start) / camAnim.dur);
      const e = 1 - Math.pow(1 - p, 3);
      cam.x = camAnim.fx + (camAnim.tx - camAnim.fx) * e;
      cam.y = camAnim.fy + (camAnim.ty - camAnim.fy) * e;
      cam.scale = camAnim.fs + (camAnim.ts - camAnim.fs) * e;
      zoomPct = Math.round(cam.scale * 100);
      if (p >= 1) camAnim = null;
    }
    if (Math.abs(inertia.x) > 0.02 || Math.abs(inertia.y) > 0.02) {
      cam.x += inertia.x;
      cam.y += inertia.y;
      inertia.x *= 0.92;
      inertia.y *= 0.92;
    }
  }

  function zoomBy(factor: number, mx = viewW / 2, my = viewH / 2) {
    camAnim = null;
    const ns = clampScale(cam.scale * factor);
    const wx = cam.x + (mx - viewW / 2) / cam.scale;
    const wy = cam.y + (my - viewH / 2) / cam.scale;
    cam.scale = ns;
    cam.x = wx - (mx - viewW / 2) / ns;
    cam.y = wy - (my - viewH / 2) / ns;
    zoomPct = Math.round(ns * 100);
  }

  // ---- 绘制 ----
  function drawBackdrop(ctx: CanvasRenderingContext2D, now: number) {
    ctx.fillStyle = palette.bg0;
    ctx.fillRect(0, 0, viewW, viewH);

    // 极淡点阵（画布坐标系，不做世界缩放，避免摩尔纹）
    const gap = 96;
    ctx.fillStyle = palette.line;
    for (let x = gap / 2; x < viewW; x += gap) {
      for (let y = gap / 2; y < viewH; y += gap) {
        ctx.fillRect(x, y, 1, 1);
      }
    }

    // 原点十字与同心刻度
    const o = toScreen(0, 0);
    ctx.strokeStyle = palette.line;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(0, Math.round(o.y) + 0.5);
    ctx.lineTo(viewW, Math.round(o.y) + 0.5);
    ctx.moveTo(Math.round(o.x) + 0.5, 0);
    ctx.lineTo(Math.round(o.x) + 0.5, viewH);
    ctx.stroke();

    ctx.strokeStyle = palette.lineGold;
    ctx.globalAlpha = 0.12;
    for (const r of [120, 260, 420]) {
      ctx.beginPath();
      ctx.arc(o.x, o.y, r * cam.scale, 0, Math.PI * 2);
      ctx.stroke();
    }
    ctx.globalAlpha = 1;

    // 星尘（确定性伪随机，无呼吸动画）
    ctx.fillStyle = palette.t4;
    ctx.globalAlpha = 0.35;
    for (let i = 0; i < 70; i++) {
      const x = ((i * 1973 + 311) % 1000) / 1000 * viewW;
      const y = ((i * 1249 + 733) % 1000) / 1000 * viewH;
      ctx.fillRect(x, y, 1, 1);
    }
    ctx.globalAlpha = 1;
  }

  function drawEdge(
    ctx: CanvasRenderingContext2D,
    e: GraphEdge,
    active: boolean,
    focused: boolean,
    now: number,
  ) {
    const ia = indexOf.get(e.source);
    const ib = indexOf.get(e.target);
    if (ia === undefined || ib === undefined) return;
    const a = nodes[ia];
    const b = nodes[ib];
    const p1 = toScreen(a.x, a.y);
    const p2 = toScreen(b.x, b.y);
    const hash = (e.id.charCodeAt(0) + e.id.length * 7) % 13;
    const bend = ((hash - 6) / 6) * 0.08;
    const mx = (p1.x + p2.x) / 2 - (p2.y - p1.y) * bend;
    const my = (p1.y + p2.y) / 2 + (p2.x - p1.x) * bend;

    const col = edgeColor(e.kind);
    let alpha = active ? 0.52 : 0.04;
    if (focused) alpha = 0.95;
    else if (focusStrength > 0.01 && (hoverId || selectedId)) alpha *= 1 - focusStrength * 0.75;

    ctx.save();
    ctx.globalAlpha = Math.max(0.02, alpha);
    ctx.strokeStyle = col;
    ctx.lineWidth = focused ? 1.8 : active ? 1.15 : 1;
    if (e.kind === "shadow") ctx.setLineDash([4, 3]);
    if (e.kind === "conflict") ctx.setLineDash([1, 3]);
    ctx.beginPath();
    ctx.moveTo(p1.x, p1.y);
    ctx.quadraticCurveTo(mx, my, p2.x, p2.y);
    ctx.stroke();
    ctx.setLineDash([]);

    // 语义冗余标记：朱红三角箭头 / 琥珀菱形
    if (active) {
      const ang = Math.atan2(p2.y - my, p2.x - mx);
      const tipX = p2.x - Math.cos(ang) * (nodeScreenRadius(b) + 4);
      const tipY = p2.y - Math.sin(ang) * (nodeScreenRadius(b) + 4);
      if (e.kind === "taint" || e.kind === "conflict") {
        ctx.globalAlpha = Math.min(1, alpha + 0.15);
        ctx.fillStyle = col;
        ctx.beginPath();
        ctx.moveTo(tipX, tipY);
        ctx.lineTo(tipX - Math.cos(ang - 0.5) * 6, tipY - Math.sin(ang - 0.5) * 6);
        ctx.lineTo(tipX - Math.cos(ang + 0.5) * 6, tipY - Math.sin(ang + 0.5) * 6);
        ctx.closePath();
        ctx.fill();
      } else if (e.kind === "shadow") {
        ctx.globalAlpha = Math.min(1, alpha + 0.2);
        ctx.fillStyle = col;
        ctx.beginPath();
        ctx.moveTo(tipX, tipY - 4);
        ctx.lineTo(tipX + 4, tipY);
        ctx.lineTo(tipX, tipY + 4);
        ctx.lineTo(tipX - 4, tipY);
        ctx.closePath();
        ctx.fill();
      }
    }

    // 定向光流：仅活跃边，200ms 聚焦时增强为双向脉冲
    if (active && (filter !== "all" || focused)) {
      const speed = focused ? 0.00042 : 0.00022;
      const phase = (now * speed + hash * 0.13) % 1;
      const t = focused ? phase : (phase + hash * 0.07) % 1;
      const qx = (1 - t) * (1 - t) * p1.x + 2 * (1 - t) * t * mx + t * t * p2.x;
      const qy = (1 - t) * (1 - t) * p1.y + 2 * (1 - t) * t * my + t * t * p2.y;
      ctx.globalAlpha = focused ? 0.95 : 0.55;
      ctx.fillStyle = col;
      ctx.beginPath();
      ctx.arc(qx, qy, focused ? 1.8 : 1.2, 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.restore();
  }

  function drawNodeShape(
    ctx: CanvasRenderingContext2D,
    node: GraphNode,
    x: number,
    y: number,
    r: number,
    col: string,
  ) {
    ctx.beginPath();
    switch (node.kind) {
      case "identity":
        ctx.moveTo(x, y - r - 1);
        ctx.lineTo(x + r + 1, y);
        ctx.lineTo(x, y + r + 1);
        ctx.lineTo(x - r - 1, y);
        ctx.closePath();
        break;
      case "card":
        ctx.roundRect(x - r - 2, y - r * 0.75, (r + 2) * 2, r * 1.5, 2);
        break;
      case "email":
        ctx.arc(x, y, r, 0, Math.PI * 2);
        ctx.moveTo(x - r * 0.55, y - r * 0.35);
        ctx.lineTo(x, y + r * 0.1);
        ctx.lineTo(x + r * 0.55, y - r * 0.35);
        break;
      case "phone":
        ctx.roundRect(x - r * 0.7, y - r, r * 1.4, r * 2, 2);
        break;
      case "address":
        for (let i = 0; i < 6; i++) {
          const ang = (Math.PI / 3) * i - Math.PI / 2;
          const px = x + Math.cos(ang) * (r + 1);
          const py = y + Math.sin(ang) * (r + 1);
          if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
        }
        ctx.closePath();
        break;
      case "proxy":
        ctx.moveTo(x, y - r - 1);
        ctx.lineTo(x + r + 1, y + r * 0.8);
        ctx.lineTo(x - r - 1, y + r * 0.8);
        ctx.closePath();
        break;
      case "ip":
        ctx.rect(x - r, y - r, r * 2, r * 2);
        break;
      case "container":
        ctx.rect(x - r, y - r, r * 2, r * 2);
        ctx.rect(x - r * 0.45, y - r * 0.45, r * 0.9, r * 0.9);
        break;
      case "key":
        ctx.arc(x, y, r, 0, Math.PI * 2);
        ctx.moveTo(x + r * 0.4, y + r * 0.4);
        ctx.lineTo(x + r * 1.2, y + r * 1.2);
        break;
      default:
        ctx.arc(x, y, r, 0, Math.PI * 2);
        break;
    }
    ctx.fillStyle = palette.bg1;
    ctx.save();
    ctx.globalAlpha *= 0.9;
    ctx.fill();
    ctx.restore();
    ctx.strokeStyle = col;
    ctx.lineWidth = node.risk === "ok" ? 1.3 : 1.6;
    ctx.stroke();
  }

  function drawStatusMark(ctx: CanvasRenderingContext2D, node: GraphNode, x: number, y: number, r: number, col: string) {
    const mx = x + r + 4;
    const my = y - r - 4;
    ctx.save();
    ctx.fillStyle = palette.bg0;
    ctx.beginPath();
    ctx.arc(mx, my, 4.2, 0, Math.PI * 2);
    ctx.fill();
    ctx.strokeStyle = col;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.arc(mx, my, 4.2, 0, Math.PI * 2);
    ctx.stroke();

    if (node.risk === "taint" || node.risk === "conflict") {
      ctx.fillStyle = col;
      ctx.beginPath();
      ctx.moveTo(mx, my - 2.6);
      ctx.lineTo(mx + 2.4, my + 1.8);
      ctx.lineTo(mx - 2.4, my + 1.8);
      ctx.closePath();
      ctx.fill();
    } else if (node.risk === "shadow") {
      ctx.fillStyle = col;
      ctx.beginPath();
      ctx.moveTo(mx, my - 2.8);
      ctx.lineTo(mx + 2.8, my);
      ctx.lineTo(mx, my + 2.8);
      ctx.lineTo(mx - 2.8, my);
      ctx.closePath();
      ctx.fill();
    } else {
      ctx.strokeStyle = col;
      ctx.lineWidth = 1.2;
      ctx.beginPath();
      ctx.moveTo(mx - 2.4, my);
      ctx.lineTo(mx - 0.6, my + 2);
      ctx.lineTo(mx + 2.5, my - 2.2);
      ctx.stroke();
    }
    ctx.restore();
  }

  function drawMicroCard(
    ctx: CanvasRenderingContext2D,
    node: GraphNode,
    x: number,
    y: number,
    col: string,
    placed: Array<{ x: number; y: number; w: number; h: number }>,
  ) {
    const w = 148;
    const h = 38;
    const left = x + 12;
    const top = y - h / 2;
    if (left + w > viewW - 12 || top < 8 || top + h > viewH - 8) return;
    for (const r of placed) {
      if (left < r.x + r.w && left + w > r.x && top < r.y + r.h && top + h > r.y) return;
    }
    placed.push({ x: left, y: top, w, h });

    ctx.save();
    ctx.fillStyle = palette.bg1;
    ctx.globalAlpha = 0.94;
    ctx.beginPath();
    ctx.roundRect(left, top, w, h, 2);
    ctx.fill();
    ctx.globalAlpha = 1;
    ctx.strokeStyle = col;
    ctx.lineWidth = 1;
    ctx.stroke();

    ctx.fillStyle = palette.t1;
    ctx.font = '600 11.5px "Noto Serif SC", "Songti SC", serif';
    ctx.textAlign = "left";
    ctx.textBaseline = "middle";
    ctx.fillText(truncate(maskLabel(node), 20), left + 8, top + 13);

    ctx.fillStyle = palette.t4;
    ctx.font = '9.5px "JetBrains Mono", monospace';
    ctx.fillText(`${kindLabel(node.kind).toUpperCase()} · ${node.group}`, left + 8, top + 27);

    // 隐私复制 micro 按钮
    ctx.strokeStyle = palette.lineGold;
    ctx.strokeRect(left + w - 34, top + 9, 26, 18);
    ctx.fillStyle = palette.gold;
    ctx.font = '8.5px "JetBrains Mono", monospace';
    ctx.textAlign = "center";
    ctx.fillText("COPY", left + w - 21, top + 19);
    ctx.restore();

    copyHotspots.push({ id: node.id, x: left + w - 34, y: top + 9, w: 26, h: 18 });
  }

  function truncate(s: string, max: number): string {
    return s.length > max ? s.slice(0, max - 1) + "…" : s;
  }

  function drawLabels(ctx: CanvasRenderingContext2D) {
    const macro = cam.scale < 0.55;
    const micro = cam.scale > 1.45;
    const placed: Array<{ x: number; y: number; w: number; h: number }> = [];
    copyHotspots = [];

    for (const node of nodes) {
      if (!activeSet.nodes.has(node.id)) continue;
      const focused = node.id === hoverId || node.id === selectedId;
      const deg = degree.get(node.id) ?? 0;
      if (macro && !focused && node.risk === "ok" && deg < 3 && nodes.length > 24) continue;
      const p = toScreen(node.x, node.y);
      const r = nodeScreenRadius(node);
      const col = riskColor(node.risk);

      if (micro) {
        drawMicroCard(ctx, node, p.x, p.y, col, placed);
        continue;
      }

      const fontPx = macro ? 11.5 : 12;
      ctx.font = `${focused ? "600 " : ""}${fontPx}px "Noto Serif SC", "Songti SC", serif`;
      const label = truncate(maskLabel(node), macro ? 14 : 20);
      const tw = ctx.measureText(label).width;
      const h = 16;
      const candidates = [
        { x: p.x - tw / 2 - 5, y: p.y + r + 6 },
        { x: p.x - tw / 2 - 5, y: p.y - r - h - 6 },
      ];
      let chosen: { x: number; y: number } | null = null;
      for (const c of candidates) {
        let overlap = false;
        for (const rect of placed) {
          if (c.x < rect.x + rect.w && c.x + tw + 10 > rect.x && c.y < rect.y + rect.h && c.y + h > rect.y) {
            overlap = true;
            break;
          }
        }
        if (!overlap) { chosen = c; break; }
      }
      if (!chosen) {
        if (!focused) continue;
        chosen = candidates[0];
      }
      placed.push({ x: chosen.x, y: chosen.y, w: tw + 10, h });

      ctx.fillStyle = palette.bg0;
      ctx.globalAlpha = 0.88;
      ctx.fillRect(chosen.x, chosen.y - 1, tw + 10, h);
      ctx.globalAlpha = 1;
      ctx.fillStyle = focused ? palette.t1 : palette.t2;
      ctx.textAlign = "center";
      ctx.textBaseline = "top";
      ctx.fillText(label, chosen.x + tw / 2 + 5, chosen.y + 1);
    }
  }

  function draw(now: number) {
    if (!canvasEl || !wrapEl) return;
    const curTheme = document.documentElement.getAttribute("data-theme") || appState.theme;
    if (curTheme !== lastPaletteTheme) readPalette();
    const rect = wrapEl.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    viewW = Math.max(1, rect.width);
    viewH = Math.max(1, rect.height);
    const pw = Math.round(viewW * dpr);
    const ph = Math.round(viewH * dpr);
    if (canvasEl.width !== pw || canvasEl.height !== ph) {
      canvasEl.width = pw;
      canvasEl.height = ph;
    }
    const ctx = canvasEl.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, viewW, viewH);

    drawBackdrop(ctx, now);

    const focusedId = hoverId ?? selectedId;
    const focusTarget = focusedId ? 1 : 0;
    focusStrength += (focusTarget - focusStrength) * 0.18;

    // 边
    for (const e of edges) {
      const active = filter === "all" || activeSet.edges.has(e.id);
      const focused = !!focusedId && (e.source === focusedId || e.target === focusedId);
      drawEdge(ctx, e, active, focused, now);
    }

    // 逐跳涟漪（风险传导）
    if (filter === "taint" && !paused) {
      const cycle = 2400;
      const wave = (now % cycle) / cycle;
      for (const node of nodes) {
        const depth = activeSet.depth.get(node.id);
        if (depth === undefined) continue;
        const p = toScreen(node.x, node.y);
        for (let k = 0; k < 2; k++) {
          const local = (wave - depth * 0.075 + k * 0.5 + 1) % 1;
          if (local > 0.42) continue;
          const rr = nodeScreenRadius(node) + 5 + local * 110;
          ctx.globalAlpha = (1 - local / 0.42) * 0.32;
          ctx.strokeStyle = palette.err;
          ctx.lineWidth = 1;
          ctx.beginPath();
          ctx.arc(p.x, p.y, rr, 0, Math.PI * 2);
          ctx.stroke();
        }
      }
      ctx.globalAlpha = 1;
    }

    // 节点
    for (const node of nodes) {
      const active = activeSet.nodes.has(node.id);
      if (!active) ctx.globalAlpha = 0.18;
      const p = toScreen(node.x, node.y);
      const r = nodeScreenRadius(node);
      const col = riskColor(node.risk);
      const focused = node.id === hoverId || node.id === selectedId;

      if (focused) {
        ctx.save();
        ctx.globalAlpha = 0.55;
        ctx.strokeStyle = col;
        ctx.lineWidth = 1.2;
        ctx.beginPath();
        ctx.arc(p.x, p.y, r + 8, 0, Math.PI * 2);
        ctx.stroke();
        ctx.globalAlpha = 0.16;
        ctx.beginPath();
        ctx.arc(p.x, p.y, r + 13, 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
      }

      if (node.pinned) {
        ctx.save();
        ctx.strokeStyle = palette.gold;
        ctx.globalAlpha = 0.8;
        ctx.strokeRect(p.x - r - 3, p.y - r - 3, (r + 3) * 2, (r + 3) * 2);
        ctx.restore();
      }

      if ((degree.get(node.id) ?? 0) >= 5 && !focused) {
        ctx.save();
        ctx.strokeStyle = col;
        ctx.globalAlpha = 0.2;
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.arc(p.x, p.y, r + 4, 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
      }

      drawNodeShape(ctx, node, p.x, p.y, r, col);
      drawStatusMark(ctx, node, p.x, p.y, r, col);
      ctx.globalAlpha = 1;
    }

    drawLabels(ctx);

    // 换绑拖拽线
    if (rewireFrom) {
      const a = toScreen(rewireFrom.x, rewireFrom.y);
      ctx.save();
      ctx.strokeStyle = rewireTo ? palette.gold : palette.t3;
      ctx.lineWidth = 1.4;
      ctx.setLineDash([5, 4]);
      ctx.beginPath();
      ctx.moveTo(a.x, a.y);
      ctx.lineTo(rewirePointer.x, rewirePointer.y);
      ctx.stroke();
      ctx.setLineDash([]);
      if (rewireTo) {
        const target = nodes.find((n) => n.id === rewireTo);
        if (target) {
          const b = toScreen(target.x, target.y);
          ctx.strokeStyle = palette.gold;
          ctx.beginPath();
          ctx.arc(b.x, b.y, nodeScreenRadius(target) + 6, 0, Math.PI * 2);
          ctx.stroke();
        }
      }
      ctx.restore();
    }
  }

  // ---- RAF ----
  function loop(now: number) {
    const dt = lastFrame ? Math.min(50, now - lastFrame) : 16.7;
    lastFrame = now;
    frameAvg = frameAvg * 0.92 + dt * 0.08;
    if (now - lastFpsAt > 500) {
      fps = Math.round(1000 / Math.max(1, frameAvg));
      lastFpsAt = now;
    }

    advanceCamera(now);
    advanceMorph(now);
    stepPhysics();
    // 命中索引仅在活跃物理 tick 重建（指针移动路径零重建，60fps 上限）
    if (layout === "force" && !paused && !morph && (alpha > 0.13 || dragNode)) hitIndex.rebuild(nodes);
    draw(now);
    rafId = requestAnimationFrame(loop);
  }

  // ---- 指针 ----
  function localPointer(e: PointerEvent | WheelEvent | MouseEvent): { x: number; y: number } {
    if (!wrapEl) return { x: 0, y: 0 };
    const rect = wrapEl.getBoundingClientRect();
    return { x: e.clientX - rect.left, y: e.clientY - rect.top };
  }

  function nodeAt(sx: number, sy: number): GraphNode | null {
    const w = toWorld(sx, sy);
    const id = hitIndex.hit(w.x, w.y, 13 / cam.scale + 3);
    return id ? nodes.find((n) => n.id === id) ?? null : null;
  }

  function onPointerDown(e: PointerEvent) {
    if (!canvasEl) return;
    const p = localPointer(e);
    pointer = { ...pointer, x: p.x, y: p.y, downX: p.x, downY: p.y, lastX: p.x, lastY: p.y, moved: false };
    canvasEl.setPointerCapture(e.pointerId);
    inertia = { x: 0, y: 0 };
    camAnim = null;
    const hit = nodeAt(p.x, p.y);

    if (hit) {
      if (e.altKey) {
        hit.pinned = !hit.pinned;
        showToast(hit.pinned ? t("gr_pinned") : t("gr_unpinned"));
        return;
      }
      if (e.shiftKey) {
        const pending = pendingRebindEdge;
        if (!pending || !pendingRebindEnd) {
          selectedId = hit.id;
          inspectorOpen = true;
          showToast(appState.lang === "zh"
            ? "拖拽改绑需先选定：请在关系明细中选择关联边与要改绑的一端"
            : "Pick an edge and endpoint in the inspector first");
          return;
        }
        const pendingEndNodeId = pendingRebindEnd === "from" ? pending.source : pending.target;
        if (pendingEndNodeId !== hit.id) {
          showToast(appState.lang === "zh"
            ? "待改绑端点不属于该节点，请在关系明细中重新选择"
            : "Pending endpoint does not belong to this node");
          return;
        }
        rewireFrom = hit;
        rewireTo = null;
        rewirePointer = p;
        return;
      }
      dragNode = hit;
      dragPrev = { x: hit.x, y: hit.y };
      hit.vx = 0;
      hit.vy = 0;
      alpha = Math.max(alpha, 0.45);
    } else {
      panning = true;
    }
  }

  function onPointerMove(e: PointerEvent) {
    const p = localPointer(e);
    pointer.x = p.x;
    pointer.y = p.y;
    if (Math.abs(p.x - pointer.downX) + Math.abs(p.y - pointer.downY) > 3) pointer.moved = true;

    if (dragNode) {
      const w = toWorld(p.x, p.y);
      dragPrev = { x: dragNode.x, y: dragNode.y };
      dragNode.x = w.x;
      dragNode.y = w.y;
      alpha = Math.max(alpha, 0.35);
      hoverNodeId = dragNode.id;
      return;
    }

    if (rewireFrom) {
      rewirePointer = p;
      const target = nodeAt(p.x, p.y);
      rewireTo = target && target.id !== rewireFrom.id ? target.id : null;
      return;
    }

    if (panning) {
      const dx = p.x - pointer.lastX;
      const dy = p.y - pointer.lastY;
      cam.x -= dx / cam.scale;
      cam.y -= dy / cam.scale;
      inertia = { x: -dx / cam.scale * 0.55, y: -dy / cam.scale * 0.55 };
      pointer.lastX = p.x;
      pointer.lastY = p.y;
      return;
    }

    const hit = nodeAt(p.x, p.y);
    hoverNodeId = hit?.id ?? null;
    hoverId = hoverNodeId;
    if (hit) hoverScreen = { x: p.x, y: p.y };
    pointer.lastX = p.x;
    pointer.lastY = p.y;
  }

  async function onPointerUp(e: PointerEvent) {
    if (canvasEl?.hasPointerCapture(e.pointerId)) canvasEl.releasePointerCapture(e.pointerId);

    if (rewireFrom) {
      const from = rewireFrom;
      const to = rewireTo;
      rewireFrom = null;
      rewireTo = null;
      const pending = pendingRebindEdge;
      const end = pendingRebindEnd;
      if (!to || !pending || !end) {
        if (to) {
          showToast(appState.lang === "zh"
            ? "未选具体边与端点，改绑已取消"
            : "No edge/endpoint selected, rebind cancelled");
        }
        return;
      }
      const anchorId = end === "from" ? pending.target : pending.source;
      const keeperId = end === "from" ? pending.source : pending.target;
      if (keeperId !== from.id) {
        showToast(appState.lang === "zh"
          ? "拖拽起点与待改绑端点不匹配，已取消"
          : "Drag origin does not match the pending endpoint");
        return;
      }
      if (to === anchorId) {
        showToast(t("gr_rewire_exists"));
        return;
      }
      const exists = edges.some(
        (x) => x.id !== pending.id &&
          ((x.source === anchorId && x.target === to) || (x.source === to && x.target === anchorId)),
      );
      if (exists) {
        showToast(t("gr_rewire_exists"));
      } else {
        try {
          // 仅提交被选中的那一端，另一端保持原值（绝不盲改未选端点）
          await rebindEdge(
            end === "from"
              ? { edge_id: pending.id, new_from_entity_id: to }
              : { edge_id: pending.id, new_to_entity_id: to },
          );
          clearPendingRebind();
          await loadProjection();
          const targetLabel = nodes.find((n) => n.id === to)?.label ?? to;
          appState.consoleDraft = appState.lang === "zh"
            ? `为 ${from.label} 与 ${targetLabel} 建立隐性关联复核`
            : `Review implicit link between ${from.label} and ${targetLabel}`;
          appState.consoleDraftSeq++;
          showToast(t("gr_rewire_done"));
        } catch {
          showToast(appState.lang === "zh" ? "改绑失败" : "Rebind failed");
        }
      }
      return;
    }

    if (dragNode) {
      const node = dragNode;
      dragNode = null;
      node.vx = (node.x - dragPrev.x) * 0.4;
      node.vy = (node.y - dragPrev.y) * 0.4;
      hitIndex.rebuild(nodes);
      if (!pointer.moved) {
        selectedId = node.id;
        inspectorOpen = true;
      }
      return;
    }

    if (panning) {
      panning = false;
      if (!pointer.moved) {
        selectedId = null;
        inspectorOpen = false;
      }
      return;
    }
  }

  function onDoubleClick(e: MouseEvent) {
    const p = localPointer(e);
    const hit = nodeAt(p.x, p.y);
    if (hit) {
      if (hit.vaultId) {
        openTarget({ view: "vault", entityId: hit.vaultId });
        showToast(t("gr_open_vault"));
      } else {
        selectedId = hit.id;
        inspectorOpen = true;
        showToast(t("gr_no_vault"));
      }
    } else {
      fitView();
    }
  }

  function onWheel(e: WheelEvent) {
    e.preventDefault();
    const p = localPointer(e);
    zoomBy(Math.exp(-e.deltaY * 0.0013), p.x, p.y);
  }

  async function copyField(node: GraphNode, text: string) {
    if (appState.mask && node.sensitive) {
      showToast(t("mask_blocked"));
      return;
    }
    await privateCopy({ text, target_entity_id: node.id, target_field: "detail", action: "private_copy", context: "graph" }, t("copied"));
  }

  function copyFromHotspot(sx: number, sy: number): boolean {
    for (const spot of copyHotspots) {
      if (sx >= spot.x && sx <= spot.x + spot.w && sy >= spot.y && sy <= spot.y + spot.h) {
        const node = nodes.find((n) => n.id === spot.id);
        if (node) copyField(node, node.detail);
        return true;
      }
    }
    return false;
  }

  function handleCanvasClick(e: MouseEvent) {
    if (pointer.moved) return;
    const p = localPointer(e);
    if (copyFromHotspot(p.x, p.y)) return;
    const hit = nodeAt(p.x, p.y);
    if (hit) {
      selectedId = hit.id;
      inspectorOpen = true;
    }
  }

  function sendAdvice() {
    const label = selectedNode?.label ?? t("gr_all");
    appState.consoleDraft = `${t("gr_advice_draft_a")}「${label}」${t("gr_advice_draft_b")}`;
    appState.consoleDraftSeq++;
    appState.consoleOpen = true;
    appState.consoleTab = "cmd";
    inspectorOpen = false;
    showToast(t("gr_adv_sent"));
  }

  // ---- 冲突源直达 ----
  function isConflictNode(node: GraphNode): boolean {
    return node.risk === "conflict" || node.detail.includes("冲突") || /conflict/i.test(node.detail);
  }

  /** 从选中节点的连线中定位冲突源（无源节点则提示）。 */
  function focusConflictSource() {
    const node = selectedNode;
    if (!node) return;
    const conflictEdge =
      selectedEdges.find((e) => e.kind === "conflict") ??
      selectedEdges.find((e) => e.kind !== "ok") ??
      null;
    const peerId = conflictEdge
      ? (conflictEdge.source === node.id ? conflictEdge.target : conflictEdge.source)
      : null;
    const peer = peerId ? nodes.find((n) => n.id === peerId) ?? null : null;
    if (!peer) {
      showToast(appState.lang === "zh" ? "该冲突节点暂无可聚焦的源节点" : "No focusable source node");
      return;
    }
    selectedId = peer.id;
    inspectorOpen = true;
    centerOnNode(peer);
  }

  function onCanvasKey(e: KeyboardEvent) {
    if (e.key === "+" || e.key === "=") { zoomBy(1.2); e.preventDefault(); }
    else if (e.key === "-") { zoomBy(1 / 1.2); e.preventDefault(); }
    else if (e.key === "f" || e.key === "F") { fitView(); e.preventDefault(); }
    else if (e.key === " ") { paused = !paused; e.preventDefault(); }
    else if (e.key === "Escape") { inspectorOpen = false; selectedId = null; clearPendingRebind(); }
  }

  // ---- 生命周期 ----
  let unregisterEsc: (() => void) | null = null;
  onMount(() => {
    readPalette();
    // 统一 Esc 栈：Inspector 打开时优先关闭并清空选中
    unregisterEsc = registerEscHandler("graph_inspector", () => {
      if (inspectorOpen) {
        inspectorOpen = false;
        selectedId = null;
        clearPendingRebind();
        return true;
      }
      return false;
    });
    void loadProjection().finally(() => {
      computeAccelerations();
      hitIndex.rebuild(nodes);
      focusFromHandoff();
    });
    requestAnimationFrame(() => { fitView(false); lastFrame = 0; rafId = requestAnimationFrame(loop); });

    resizeObserver = new ResizeObserver(() => {
      if (wrapEl) { viewW = wrapEl.clientWidth; viewH = wrapEl.clientHeight; }
    });
    if (wrapEl) resizeObserver.observe(wrapEl);

    if (canvasEl) canvasEl.addEventListener("wheel", onWheel, { passive: false });

    themeObserver = new MutationObserver(() => { readPalette(); });
    themeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });

    return () => {
      if (rafId !== null) cancelAnimationFrame(rafId);
      if (resizeObserver) resizeObserver.disconnect();
      if (themeObserver) themeObserver.disconnect();
      if (canvasEl) canvasEl.removeEventListener("wheel", onWheel);
    };
  });

  onDestroy(() => {
    if (unregisterEsc) {
      unregisterEsc();
      unregisterEsc = null;
    }
    if (rafId !== null) cancelAnimationFrame(rafId);
  });
</script>

<!-- 次级工具栏 40px -->
<div class="sub-bar">
  <div class="g-bar-left">
    <div class="seg" role="tablist" aria-label={t("gr_filter_label")}>
      {#each ([
        ["all", t("gr_all")],
        ["taint", t("gr_taint")],
        ["shadow", t("gr_shadow")],
        ["conflict", t("gr_conf")],
      ] as Array<[GraphFilter, string]>) as [k, label] (k)}
        <button class="seg-b" class:on={filter === k}
          role="tab" aria-selected={filter === k}
          onclick={() => { filter = k; }}>
          {label}
          <span class="seg-count f-mono">{filterCount[k]}</span>
        </button>
      {/each}
    </div>

    <div class="seg" role="tablist" aria-label={t("gr_layout_label")}>
      {#each ([
        ["force", t("gr_force")],
        ["layered", t("gr_layer")],
        ["wells", t("gr_wells")],
      ] as Array<[LayoutMode, string]>) as [k, label] (k)}
        <button class="seg-b" class:on={layout === k}
          role="tab" aria-selected={layout === k}
          onclick={() => { if (layout !== k) applyLayout(k); }}>
          {label}
        </button>
      {/each}
    </div>
  </div>

  <button class="cp" onclick={() => { void loadProjection(); }}>
    {appState.lang === "zh" ? "刷新" : "Refresh"}
  </button>
  {#if graphEmpty}
    <span class="f-mono" style="font-size:12px;color:var(--t-4);">{appState.lang === "zh" ? "暂无图谱数据" : "No graph data"}</span>
  {/if}
  {#if graphError}
    <span class="f-mono" style="font-size:12px;color:var(--err);">{graphError}</span>
  {/if}
  <button class="cp gold" onclick={sendAdvice}>
    {t("gr_adv")}
  </button>
</div>

<!-- 图谱主体 -->
<div class="g-body">
  <div class="canvas-wrap" bind:this={wrapEl} aria-label={t("gr_canvas_label")}>
    <canvas
      bind:this={canvasEl}
      tabindex="0"
      aria-label={t("gr_canvas_label")}
      onpointerdown={onPointerDown}
      onpointermove={onPointerMove}
      onpointerup={onPointerUp}
      onpointercancel={onPointerUp}
      ondblclick={onDoubleClick}
      onclick={handleCanvasClick}
      onkeydown={onCanvasKey}
    ></canvas>

    <!-- 当前透视说明 -->
    <div class="g-filter-note" aria-live="polite">
      <strong>{t(`gr_${filter}_title`)}</strong>
      <span>{t(`gr_${filter}_desc`)}</span>
    </div>

    <!-- 右上工具 -->
    <div class="g-tools" aria-label={t("gr_view_tools")}>
      <button class="g-tool" onclick={() => zoomBy(1.2)} title={t("gr_zoom_in")} aria-label={t("gr_zoom_in")}>+</button>
      <button class="g-tool" onclick={() => zoomBy(1 / 1.2)} title={t("gr_zoom_out")} aria-label={t("gr_zoom_out")}>-</button>
      <button class="g-tool" onclick={() => fitView()} title={t("gr_fit")} aria-label={t("gr_fit")}>
        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" aria-hidden="true">
          <path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5" stroke="currentColor" stroke-width="1.5"/>
        </svg>
      </button>
      <button class="g-tool" class:on={paused} onclick={() => { paused = !paused; }} title={paused ? t("gr_resume") : t("gr_pause")} aria-label={paused ? t("gr_resume") : t("gr_pause")}>
        {#if paused}
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M8 5l11 7-11 7V5Z" stroke="currentColor" stroke-width="1.5"/></svg>
        {:else}
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M8 5v14M16 5v14" stroke="currentColor" stroke-width="1.6"/></svg>
        {/if}
      </button>
    </div>

    <!-- 图例 -->
    <div class="g-legend" aria-label={t("gr_legend")}>
      <div class="lg-title f-mono">{t("gr_legend")}</div>
      <div class="lg-row"><span class="lg-shape ok"></span>{t("gr_status_ok")}</div>
      <div class="lg-row"><span class="lg-shape taint"></span>{t("gr_status_taint")}</div>
      <div class="lg-row"><span class="lg-shape shadow"></span>{t("gr_status_shadow")}</div>
      <div class="lg-row"><span class="lg-shape conflict"></span>{t("gr_status_conflict")}</div>
    </div>

    <!-- 遥测 -->
    <div class="g-telemetry f-mono" aria-label="graph telemetry">
      <span>{t("gr_nodes")} <b>{activeSet.nodes.size}</b>/{nodes.length}</span>
      <span>{t("gr_edges")} <b>{activeSet.edges.size}</b>/{edges.length}</span>
      <span>{t("gr_scale")} <b>{zoomPct}%</b></span>
      <span class:live={!paused}>{paused ? t("gr_physics_paused") : t("gr_physics_live")}</span>
    </div>

    <!-- 操作提示 -->
    <div class="g-hint f-mono">{t("gr_hint")}</div>

    <!-- 悬停卡 -->
    {#if hoverNode}
      <div class="g-tooltip" style={`left:${hoverScreen.x + 14}px;top:${hoverScreen.y + 14}px;`}>
        <div class="tt-name">{maskLabel(hoverNode)}</div>
        <div class="tt-meta f-mono">
          {kindLabel(hoverNode.kind)} · {riskLabel(hoverNode.risk)} · {hoverNode.group}
        </div>
        <div class="tt-detail">{hoverNode.detail}</div>
      </div>
    {/if}
  </div>

  <!-- InspectorDrawer -->
  <aside class="inspector" class:open={inspectorOpen} aria-label={t("gr_inspector")}>
    {#if selectedNode}
      <div class="insp-head">
        <div class="insp-title-wrap">
          <span class="insp-title">{maskLabel(selectedNode)}</span>
          <span class="insp-sub f-mono">{kindLabel(selectedNode.kind)} · {selectedNode.group}</span>
        </div>
        <button class="lnk btn-xs" onclick={() => { inspectorOpen = false; selectedId = null; }} aria-label={t("collapse")}>
          {t("collapse")}
        </button>
      </div>

      <div class="insp-body">
        {#if riskInfo}
          <div class="f-mono insp-risk-note">{riskInfo}</div>
        {/if}
        <div class="insp-risk" class:bad={selectedNode.risk !== "ok"}>
          <span class={`lg-shape ${selectedNode.risk}`}></span>
          <strong>{riskLabel(selectedNode.risk)}</strong>
          <span class="f-mono insp-risk-note">{selectedNode.detail}</span>
        </div>

        <div class="insp-grid">
          <div class="ig-cell"><span>{t("gr_group")}</span><b>{selectedNode.group}</b></div>
          <div class="ig-cell"><span>{t("gr_layer")}</span><b>0{selectedNode.layer + 1} · {t(`gr_layer_${selectedNode.layer}`)}</b></div>
          <div class="ig-cell"><span>{t("gr_degree")}</span><b class="f-mono">{degree.get(selectedNode.id) ?? 0}</b></div>
          <div class="ig-cell"><span>{t("gr_risk")}</span><b>{riskLabel(selectedNode.risk)}</b></div>
        </div>

        <div class="insp-actions">
          <button class="btn btn-xs" onclick={() => copyField(selectedNode, selectedNode.detail)}>{t("gr_copy_field")}</button>
          {#if selectedNode.vaultId}
            <button class="btn btn-xs" onclick={() => openTarget({ view: "vault", entityId: selectedNode.vaultId ?? selectedNode.id })}>{t("gr_open_asset")}</button>
          {/if}
        </div>

        {#if isConflictNode(selectedNode)}
          <div class="insp-conflict">
            <button class="btn btn-xs" onclick={() => openTarget({ view: "vault", entityId: selectedNode.vaultId ?? selectedNode.id })}>
              {appState.lang === "zh" ? "在资产库打开" : "Open in Vault"}
            </button>
            <button class="btn btn-xs btn-gold" onclick={focusConflictSource}>
              {appState.lang === "zh" ? "聚焦源节点" : "Focus source"}
            </button>
          </div>
        {/if}

        <div class="insp-section f-mono">{t("gr_linked_edges")} · {selectedEdges.length}</div>
        {#each selectedEdges as e (e.id + ":" + e.relation)}
          {@const peerId = e.source === selectedNode.id ? e.target : e.source}
          {@const peer = nodes.find((n) => n.id === peerId)}
          {@const pendingFrom = pendingRebindEdgeId === e.id && pendingRebindEnd === "from"}
          {@const pendingTo = pendingRebindEdgeId === e.id && pendingRebindEnd === "to"}
          <div class="insp-row" class:pending={pendingFrom || pendingTo}>
            <button class="ir-pick" onclick={() => { if (peer) { selectedId = peer.id; inspectorOpen = true; } }}>
              <span class={`lg-shape ${e.kind === "ok" ? "ok" : e.kind}`}></span>
              <span class="ir-name">{peer ? maskLabel(peer) : peerId}</span>
              <span class="ir-rel f-mono">{e.relation}</span>
            </button>
            <div class="ir-rebind">
              <button
                class="ir-btn"
                class:on={pendingFrom}
                aria-pressed={pendingFrom}
                onclick={() => setPendingRebind(e.id, "from")}
              >{appState.lang === "zh" ? "改绑起点" : "Rebind source"}</button>
              <button
                class="ir-btn"
                class:on={pendingTo}
                aria-pressed={pendingTo}
                onclick={() => setPendingRebind(e.id, "to")}
              >{appState.lang === "zh" ? "改绑终点" : "Rebind target"}</button>
            </div>
          </div>
        {/each}
        {#if pendingRebindEdge}
          <div class="insp-rebind-hint">
            <span class="irh-main f-mono">
              {appState.lang === "zh"
                ? `待改绑 · ${pendingRebindEnd === "from" ? "起点" : "终点"} · ${pendingRebindEdge.relation}`
                : `Pending rebind · ${pendingRebindEnd === "from" ? "source" : "target"} · ${pendingRebindEdge.relation}`}
            </span>
            <span class="irh-sub">
              {appState.lang === "zh"
                ? `Shift+从「${pendingRebindEndNodeLabel}」拖到新节点完成改绑`
                : `Shift+drag from "${pendingRebindEndNodeLabel}" onto the new endpoint to rebind`}
            </span>
            <button class="ir-btn" onclick={clearPendingRebind}>{appState.lang === "zh" ? "取消" : "Cancel"}</button>
          </div>
        {/if}

        <div class="insp-advice">
          <div class="ia-title">{t("gr_advice_title")}</div>
          <p>{t("gr_advice_desc")}</p>
          <button class="btn btn-xs btn-gold" onclick={sendAdvice}>{t("gr_adv")}</button>
        </div>
      </div>
    {/if}
  </aside>
</div>

<!-- 屏幕阅读器：Canvas 的文本等价物 -->
<ul class="sr-only" aria-label={t("gr_canvas_label")}>
  {#each nodes as n (n.id)}
    <li>{maskLabel(n)} · {kindLabel(n.kind)} · {riskLabel(n.risk)} · {n.group}</li>
  {/each}
</ul>

<style>
  .g-bar-left { display: flex; align-items: center; gap: 8px; flex-wrap: nowrap; min-width: 0; overflow: hidden; }
  .g-bar-left .seg { flex-shrink: 0; }

  /* 次级栏 40px 定高内零溢出零换行：1280×800 与 1600×1000 均单行收纳 */
  .sub-bar { overflow: hidden; gap: 8px; padding: 0 12px; }
  .sub-bar .cp { flex-shrink: 0; white-space: nowrap; }
  .sub-bar .f-mono { flex-shrink: 0; }

  .seg-count {
    font-size: 12px; line-height: 1.45; color: var(--t-4);
    padding-left: 4px; margin-left: 2px; border-left: 1px solid var(--l-1);
    font-variant-numeric: tabular-nums;
  }
  .seg-b.on .seg-count { color: var(--gold); border-left-color: var(--l-g); }

  .g-body {
    flex: 1; min-height: 0; display: flex; overflow: hidden; position: relative;
  }
  .canvas-wrap {
    flex: 1; position: relative; overflow: hidden;
    background: var(--bg-0); cursor: grab;
  }
  .canvas-wrap:active { cursor: grabbing; }
  canvas { display: block; width: 100%; height: 100%; outline: none; }
  canvas:focus-visible { outline: 1px solid var(--gold); outline-offset: -1px; }

  /* ---- 滤镜说明 ---- */
  .g-filter-note {
    position: absolute; left: 16px; top: 12px;
    display: flex; flex-direction: column; gap: 2px;
    pointer-events: none; max-width: 360px;
    padding: 6px 9px; background: var(--bg-0);
    border: 1px solid var(--l-1); border-left: 2px solid var(--gold);
    opacity: 0.94;
  }
  .g-filter-note strong { font-size: 12px; font-weight: 600; color: var(--t-1); letter-spacing: 0.03em; }
  .g-filter-note span { font-size: 12px; color: var(--t-4); line-height: 1.45; }

  /* ---- 右上工具 ---- */
  .g-tools {
    position: absolute; right: 14px; top: 12px;
    display: flex; flex-direction: column; gap: 4px;
  }
  .g-tool {
    width: 26px; height: 26px; display: inline-flex; align-items: center; justify-content: center;
    background: var(--bg-1); border: 1px solid var(--l-1); border-radius: 2px;
    color: var(--t-3); cursor: pointer; font-family: var(--font-mono); font-size: 14px;
    transition: color 0.13s, border-color 0.13s, background 0.13s;
  }
  .g-tool:hover { color: var(--gold); border-color: var(--l-g); background: var(--act); }
  .g-tool.on { color: var(--gold); border-color: var(--l-g); }

  /* ---- 图例 ---- */
  .g-legend {
    position: absolute; left: 16px; bottom: 14px;
    padding: 8px 10px; background: var(--bg-1); border: 1px solid var(--l-1); border-radius: 2px;
    display: flex; flex-direction: column; gap: 4px; pointer-events: none;
  }
  .lg-title { font-size: 12px; line-height: 1.45; letter-spacing: 0.16em; color: var(--t-4); margin-bottom: 2px; }
  .lg-row { display: flex; align-items: center; gap: 6px; font-size: 12px; color: var(--t-3); }

  .lg-shape { width: 8px; height: 8px; display: inline-block; flex-shrink: 0; border: 1px solid var(--ok); }
  .lg-shape.ok { border-radius: 50%; transform: none; }
  .lg-shape.taint { border-color: var(--err); background: var(--err); clip-path: polygon(50% 0, 100% 100%, 0 100%); border: none; }
  .lg-shape.shadow { border-color: var(--warn); transform: rotate(45deg); }
  .lg-shape.conflict { border-color: var(--err); background: var(--err); clip-path: polygon(50% 0, 100% 100%, 0 100%); border: none; }
  .lg-shape { border-radius: 1px; }

  /* ---- 遥测 ---- */
  .g-telemetry {
    position: absolute; right: 14px; bottom: 14px;
    display: flex; align-items: center; gap: 12px;
    padding: 5px 9px; background: var(--bg-1); border: 1px solid var(--l-1);
    font-size: 12px; line-height: 1.45; font-variant-numeric: tabular-nums; color: var(--t-4); pointer-events: none;
  }
  .g-telemetry b { color: var(--t-2); font-weight: 400; }
  .g-telemetry .live::before {
    content: ""; display: inline-block; width: 5px; height: 5px; border-radius: 50%;
    background: var(--ok); margin-right: 4px; vertical-align: 1px;
  }

  .g-hint {
    position: absolute; left: 50%; bottom: 16px; transform: translateX(-50%);
    font-size: 12px; line-height: 1.45; color: var(--t-4); pointer-events: none; white-space: nowrap;
  }

  /* ---- 悬停卡 ---- */
  .g-tooltip {
    position: absolute; z-index: 6; pointer-events: none;
    max-width: 270px; padding: 7px 9px;
    background: var(--bg-2); border: 1px solid var(--l-g); border-left: 2px solid var(--gold);
    box-shadow: 0 10px 30px rgba(0,0,0,0.35);
    animation: tt-in 0.2s ease both;
  }
  @keyframes tt-in { from { opacity: 0; transform: translateY(3px); } to { opacity: 1; transform: none; } }
  .tt-name { font-size: 12px; font-weight: 600; color: var(--t-1); }
  .tt-meta { font-size: 12px; line-height: 1.45; color: var(--gold); margin-top: 2px; letter-spacing: 0.03em; }
  .tt-detail { font-size: 12px; color: var(--t-3); margin-top: 3px; line-height: 1.4; }

  /* ---- Inspector ---- */
  .inspector {
    width: 0; overflow: hidden; flex-shrink: 0;
    background: var(--bg-1); border-left: 0 solid var(--l-1);
    transition: width 0.18s ease;
    display: flex; flex-direction: column;
  }
  .inspector.open { width: 318px; border-left-width: 1px; }
  .insp-head {
    height: var(--h-subbar); flex-shrink: 0;
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    padding: 0 12px;
    border-bottom: 1px solid var(--l-1);
    background: var(--bg-0);
  }
  .insp-title-wrap { min-width: 0; display: flex; flex-direction: column; }
  .insp-title { font-size: 12px; font-weight: 600; color: var(--t-1); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .insp-sub { font-size: 12px; line-height: 1.45; color: var(--t-4); letter-spacing: 0.04em; }

  .insp-body { flex: 1; overflow-y: auto; padding: 10px 14px 16px; }

  .insp-risk {
    display: flex; align-items: center; gap: 7px;
    padding: 7px 8px; border: 1px solid var(--l-1); background: var(--bg-0);
    font-size: 12px; color: var(--t-2);
  }
  .insp-risk.bad { border-left: 2px solid var(--err); }
  .insp-risk strong { font-size: 12px; }
  .insp-risk-note { margin-left: auto; font-size: 12px; line-height: 1.45; color: var(--t-4); max-width: 150px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

  .insp-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 1px; background: var(--l-1); margin-top: 10px; }
  .ig-cell { background: var(--bg-1); padding: 7px 8px; display: flex; flex-direction: column; gap: 2px; }
  .ig-cell span { font-size: 12px; line-height: 1.45; color: var(--t-4); }
  .ig-cell b { font-size: 12px; font-weight: 500; color: var(--t-2); }

  .insp-actions { display: flex; gap: 6px; margin-top: 10px; flex-wrap: wrap; }
  .insp-conflict { display: flex; gap: 6px; margin-top: 6px; flex-wrap: wrap; }

  .insp-section {
    margin-top: 13px; padding-bottom: 4px;
    font-size: 12px; line-height: 1.45; letter-spacing: 0.13em; color: var(--gold);
    border-bottom: 1px solid var(--l-1);
  }

  .insp-row {
    width: 100%; display: flex; align-items: center; gap: 6px;
    padding: 4px 0; border-bottom: 1px solid var(--l-1);
    background: transparent;
  }
  .insp-row:hover { background: var(--hov); }
  .insp-row.pending { box-shadow: inset 2px 0 0 var(--gold); }
  .ir-pick {
    flex: 1 1 auto; min-width: 0; display: flex; align-items: center; gap: 7px;
    padding: 2px 0; border: none; background: transparent; color: inherit;
    cursor: pointer; text-align: left; font: inherit;
  }
  .ir-name { font-size: 12px; color: var(--t-2); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .ir-rel { margin-left: auto; font-size: 12px; line-height: 1.45; color: var(--t-4); white-space: nowrap; }
  .ir-rebind { flex: 0 0 auto; display: flex; gap: 4px; }
  .ir-btn {
    padding: 1px 6px; font-size: 12px; line-height: 1.45; white-space: nowrap;
    border: 1px solid var(--l-1); background: transparent; color: var(--t-4);
    cursor: pointer; font-variant-numeric: tabular-nums;
  }
  .ir-btn:hover { color: var(--t-1); border-color: var(--gold); }
  .ir-btn.on { color: var(--gold); border-color: var(--gold); background: var(--hov); }

  .insp-rebind-hint {
    margin-top: 8px; padding: 6px 8px; border-left: 2px solid var(--gold);
    background: var(--bg-0); display: flex; flex-direction: column; gap: 3px;
  }
  .irh-main { font-size: 12px; color: var(--gold); letter-spacing: 0.04em; }
  .irh-sub { font-size: 12px; color: var(--t-3); line-height: 1.45; }
  .insp-rebind-hint .ir-btn { align-self: flex-start; margin-top: 2px; }

  .insp-advice { margin-top: 14px; padding: 9px; border: 1px solid var(--l-1); background: var(--bg-0); }
  .ia-title { font-size: 12px; font-weight: 600; color: var(--t-1); }
  .insp-advice p { font-size: 12px; line-height: 1.5; font-variant-numeric: tabular-nums; color: var(--t-3); margin: 4px 0 7px; }

  .sr-only {
    position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
    overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0;
  }
</style>
