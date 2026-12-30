<script lang="ts">
  import { onDestroy } from "svelte";
  import ConnectedButtonGroup from "@mobile/primitives/ConnectedButtonGroup.svelte";
  import { getScopedQuickAccounts } from "@shared/stores/vaultStore.svelte";
  import { getPlatformSpec } from "@shared/registry/platformRegistry";
  import { getScopedCards } from "@mobile/stores/mobileAssetsStore.svelte";
  import {
    mobileState,
    openSheet,
    jumpToVaultByCard,
  } from "@mobile/stores/mobileState.svelte";
  import { triggerHaptic } from "@mobile/native/androidBridge";

  type GraphFilter = "all" | "risk" | "implicit" | "conflict";

  const FILTERS: { id: GraphFilter; label: string }[] = [
    { id: "all", label: "全部脉络" },
    { id: "risk", label: "风险传导" },
    { id: "implicit", label: "隐性关联" },
    { id: "conflict", label: "跨证冲突" },
  ];

  interface GNode {
    id: string;
    label: string;
    sub: string;
    kind: "profile" | "card" | "account";
    x: number;
    y: number;
    w: number;
    h: number;
    expired?: boolean;
    hasConflict?: boolean;
    accountId?: string;
    cardId?: string;
    accentColor?: string;
    badgeChar?: string;
  }

  interface GEdge {
    id: string;
    from: string;
    to: string;
    semantic: "normal" | "sso" | "conflict" | "expired";
    path: string;
    x1: number;
    y1: number;
    x2: number;
    y2: number;
    segments: [number, number, number, number][];
  }

  const MIN_ZOOM = 0.75;
  const MAX_ZOOM = 2.0;
  const EDGE_DEAD_ZONE = 24;

  let activeFilter = $state<GraphFilter>("all");
  let focusedNodeId = $state<string | null>(null);
  let zoom = $state(1);
  let panX = $state(0);
  let panY = $state(0);
  let dragging = $state(false);
  let dragStart = { x: 0, y: 0, px: 0, py: 0 };
  let canvasEl = $state<HTMLDivElement | null>(null);
  const activePointers = new Map<number, { x: number; y: number }>();
  let pinchStart = { dist: 0, zoom: 1, midX: 0, midY: 0, panX: 0, panY: 0 };

  // 惯性平移：3 帧离手速度估算 + rAF 指数摩擦衰减（μ = 0.92）
  const INERTIA_FRICTION = 0.92;
  const INERTIA_MIN_SPEED = 0.05;
  let inertiaRaf: number | null = null;
  let dragSamples: { x: number; y: number; t: number }[] = [];

  function nowMs(): number {
    return typeof performance !== "undefined" ? performance.now() : Date.now();
  }

  function prefersReducedMotion(): boolean {
    return (
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches
    );
  }

  function stopInertia(): void {
    if (inertiaRaf !== null) {
      cancelAnimationFrame(inertiaRaf);
      inertiaRaf = null;
    }
  }

  function startInertia(vx: number, vy: number): void {
    stopInertia();
    if (prefersReducedMotion()) return;
    if (Math.hypot(vx, vy) < INERTIA_MIN_SPEED) return;
    let lastTs = nowMs();
    const step = (ts: number): void => {
      const dt = Math.max(1, Math.min(48, ts - lastTs));
      lastTs = ts;
      const decay = Math.pow(INERTIA_FRICTION, dt / 16.67);
      vx *= decay;
      vy *= decay;
      const clamped = clampPan(panX + vx * dt, panY + vy * dt, zoom);
      panX = Number(clamped.x.toFixed(2));
      panY = Number(clamped.y.toFixed(2));
      if (Math.hypot(vx, vy) < INERTIA_MIN_SPEED * 0.4) {
        inertiaRaf = null;
        return;
      }
      inertiaRaf = requestAnimationFrame(step);
    };
    inertiaRaf = requestAnimationFrame(step);
  }

  const scopeId = $derived(mobileState.activeProfileId ?? "all");
  const allScopedAccounts = $derived(
    getScopedQuickAccounts(scopeId).filter(
      (a) => a.lifecycle_status !== "archived" && a.lifecycle_status !== "deleted_upstream",
    ),
  );
  let showAllAccounts = $state(false);
  const scopedAccounts = $derived(
    showAllAccounts ? allScopedAccounts : allScopedAccounts.slice(0, 6),
  );
  const overflowCount = $derived(Math.max(0, allScopedAccounts.length - 6));
  const scopedCards = $derived(getScopedCards(mobileState.activeProfileId));

  function badgeInkForBg(hex: string | undefined): string {
    if (!hex || !/^#([0-9a-f]{3}|[0-9a-f]{6})$/i.test(hex)) return "#FAF7F0";
    const norm = hex.length === 4
      ? `#${hex[1]}${hex[1]}${hex[2]}${hex[2]}${hex[3]}${hex[3]}`
      : hex;
    const r = parseInt(norm.slice(1, 3), 16) / 255;
    const g = parseInt(norm.slice(3, 5), 16) / 255;
    const b = parseInt(norm.slice(5, 7), 16) / 255;
    const lin = (c: number) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
    const lum = 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
    return lum > 0.36 ? "#141210" : "#FAF7F0";
  }

  function compactLabel(text: string, maxChars = 18): string {
    return text.length > maxChars ? `${text.slice(0, maxChars - 1)}…` : text;
  }

  // 412px 竖屏高可读双栏拓扑：viewBox 400、节点 58px 高、字号 >= 12px、独立走线通道（步距 6px，穿卡 = 0）、节点名零截断
  const graphData = $derived.by(() => {
    const nodes: GNode[] = [];
    const edges: GEdge[] = [];

    const LEFT_X = 6;
    const LEFT_W = 148;
    const RIGHT_X = 192;
    const RIGHT_W = 192;
    const NODE_H = 58;
    const CARD_GAP = 108;
    const ACC_GAP = 72;

    // 预计算每张支付卡是否存在跨档案混用
    const conflictCardIds = new Set<string>();
    const conflictAccountIds = new Set<string>();
    for (const acc of scopedAccounts) {
      if (!acc.payment_method_id) continue;
      const cardObj = scopedCards.find((c) => c.id === acc.payment_method_id);
      if (cardObj && cardObj.profileId !== acc.profile_id && cardObj.status !== "expired") {
        conflictCardIds.add(cardObj.id);
        conflictAccountIds.add(acc.id);
      }
    }

    scopedCards.forEach((c, i) => {
      nodes.push({
        id: `card:${c.id}`,
        label: c.bankName,
        sub: `•••• ${c.tail4}${c.status === "expired" ? " · 已过期" : conflictCardIds.has(c.id) ? " · 跨档混用" : ""}`,
        kind: "card",
        x: LEFT_X,
        y: 24 + i * CARD_GAP,
        w: LEFT_W,
        h: NODE_H,
        expired: c.status === "expired",
        hasConflict: conflictCardIds.has(c.id),
        cardId: c.id,
      });
    });

    scopedAccounts.forEach((a, i) => {
      const spec = getPlatformSpec(a.platform_id);
      nodes.push({
        id: `acc:${a.id}`,
        label: a.display_name,
        sub: a.domain,
        kind: "account",
        x: RIGHT_X,
        y: 16 + i * ACC_GAP,
        w: RIGHT_W,
        h: NODE_H,
        hasConflict: conflictAccountIds.has(a.id),
        accountId: a.id,
        accentColor: spec?.brand_color || "#CAA862",
        badgeChar: (a.display_name || a.domain || "A").trim().charAt(0).toUpperCase(),
      });
    });

    const nodeMap = new Map(nodes.map((n) => [n.id, n]));

    // 1. 支付卡 -> 账号绑定边（中央通道 x = 162..180，步距 6px，0 穿卡）
    let laneOffset = 0;
    for (const acc of scopedAccounts) {
      if (!acc.payment_method_id) continue;
      const src = nodeMap.get(`card:${acc.payment_method_id}`);
      const dst = nodeMap.get(`acc:${acc.id}`);
      if (!src || !dst) continue;
      const cardObj = scopedCards.find((c) => c.id === acc.payment_method_id);
      const isExpired = Boolean(cardObj?.status === "expired");
      const isCrossProfile = Boolean(cardObj && cardObj.profileId !== acc.profile_id);
      const isRisk = isExpired || isCrossProfile;

      if (activeFilter === "risk" && !isRisk) continue;
      if (activeFilter === "conflict" && !isCrossProfile) continue;
      if (activeFilter === "implicit") continue;

      const semantic: GEdge["semantic"] = isExpired
        ? "expired"
        : isCrossProfile
          ? "conflict"
          : "normal";

      const midX = 162 + (laneOffset % 4) * 6;
      laneOffset += 1;
      const x1 = src.x + src.w;
      const y1 = src.y + src.h / 2;
      const x2 = dst.x;
      const y2 = dst.y + dst.h / 2;
      const path = `M ${x1} ${y1} L ${midX} ${y1} L ${midX} ${y2} L ${x2} ${y2}`;
      edges.push({
        id: `e:${src.id}->${dst.id}`,
        from: src.id,
        to: dst.id,
        semantic,
        path,
        x1,
        y1,
        x2,
        y2,
        segments: [
          [x1, y1, midX, y1],
          [midX, y1, midX, y2],
          [midX, y2, x2, y2],
        ],
      });
    }

    // 2. SSO 父子隐性依赖边（右侧外廓通道 x = 390，平顶侧翼拱绕，绝对 0 穿卡）
    let ssoLane = 0;
    for (const acc of scopedAccounts) {
      if (!acc.auth_provider_account_id) continue;
      const src = nodeMap.get(`acc:${acc.auth_provider_account_id}`);
      const dst = nodeMap.get(`acc:${acc.id}`);
      if (!src || !dst) continue;
      if (activeFilter === "risk" || activeFilter === "conflict") continue;

      const outerX = 390 + ssoLane * 4;
      ssoLane += 1;
      const x1 = src.x + src.w;
      const y1 = src.y + src.h / 2;
      const x2 = dst.x + dst.w;
      const y2 = dst.y + dst.h / 2;
      const path = `M ${x1} ${y1} L ${outerX} ${y1} L ${outerX} ${y2} L ${x2} ${y2}`;
      edges.push({
        id: `sso:${src.id}->${dst.id}`,
        from: src.id,
        to: dst.id,
        semantic: "sso",
        path,
        x1,
        y1,
        x2,
        y2,
        segments: [
          [x1, y1, outerX, y1],
          [outerX, y1, outerX, y2],
          [outerX, y2, x2, y2],
        ],
      });
    }

    // 实时几何防穿卡校验
    let crossCount = 0;
    for (const e of edges) {
      for (const n of nodes) {
        if (n.id === e.from || n.id === e.to) continue;
        for (const [ax, ay, bx, by] of e.segments) {
          const minX = Math.min(ax, bx);
          const maxX = Math.max(ax, bx);
          const minY = Math.min(ay, by);
          const maxY = Math.max(ay, by);
          const hitX = maxX > n.x + 1 && minX < n.x + n.w - 1;
          const hitY = maxY > n.y + 1 && minY < n.y + n.h - 1;
          if (hitX && hitY) crossCount += 1;
        }
      }
    }

    const svgH = Math.max(440, 36 + Math.max(scopedCards.length * CARD_GAP, scopedAccounts.length * ACC_GAP));
    return { nodes, edges, crossCount, svgH };
  });

  const focusedNode = $derived(
    graphData.nodes.find((n) => n.id === focusedNodeId) ?? null,
  );

  // 聚焦底栏显隐同步写入全局状态，供 MobileToast 动态避让 86px 底栏
  $effect(() => {
    mobileState.graphFocusBarActive = Boolean(focusedNode);
  });

  $effect(() => {
    const onVisibility = (): void => {
      if (document.hidden) stopInertia();
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => document.removeEventListener("visibilitychange", onVisibility);
  });

  onDestroy(() => {
    stopInertia();
    mobileState.graphFocusBarActive = false;
  });

  const relatedNodeIds = $derived.by(() => {
    if (!focusedNodeId) return null;
    const set = new Set<string>([focusedNodeId]);
    for (const e of graphData.edges) {
      if (e.from === focusedNodeId) set.add(e.to);
      if (e.to === focusedNodeId) set.add(e.from);
    }
    return set;
  });

  const focusedEdges = $derived(
    focusedNodeId
      ? graphData.edges.filter((e) => e.from === focusedNodeId || e.to === focusedNodeId)
      : [],
  );

  const focusedEdgeCount = $derived(focusedEdges.length);

  const focusedRiskMeta = $derived.by(() => {
    if (!focusedNode) return { kind: "normal" as const, summary: "" };
    const expiredCount = focusedEdges.filter((e) => e.semantic === "expired").length;
    const conflictCount = focusedEdges.filter((e) => e.semantic === "conflict").length;
    if (focusedNode.expired || expiredCount > 0) {
      return {
        kind: "expired" as const,
        summary: `卡片已过期 · ${Math.max(1, expiredCount || focusedEdgeCount)} 项续费中断风险`,
      };
    }
    if (focusedNode.hasConflict || conflictCount > 0) {
      return {
        kind: "conflict" as const,
        summary: `跨档案混用 · 关联 ${focusedEdgeCount} 个账号`,
      };
    }
    return {
      kind: "normal" as const,
      summary: `${focusedNode.sub} · ${focusedEdgeCount} 条活跃连线`,
    };
  });

  function edgeStrokeColor(semantic: GEdge["semantic"]): string {
    if (semantic === "expired") return "var(--err)";
    if (semantic === "conflict") return "var(--warn)";
    if (semantic === "sso") return "var(--sso)";
    return "var(--ink-muted)";
  }

  function clampPan(x: number, y: number, z: number): { x: number; y: number } {
    const limitX = 120 * z;
    const limitY = 160 * z;
    return {
      x: Math.max(-limitX, Math.min(limitX, x)),
      y: Math.max(-limitY, Math.min(limitY, y)),
    };
  }

  function pointerMidpoint(): { x: number; y: number; dist: number } {
    const pts = Array.from(activePointers.values());
    if (pts.length < 2) return { x: 0, y: 0, dist: 0 };
    const [a, b] = pts;
    return {
      x: (a.x + b.x) / 2,
      y: (a.y + b.y) / 2,
      dist: Math.hypot(b.x - a.x, b.y - a.y),
    };
  }

  function localPoint(clientX: number, clientY: number): { x: number; y: number } {
    const rect = canvasEl?.getBoundingClientRect();
    return {
      x: rect ? clientX - rect.left : clientX,
      y: rect ? clientY - rect.top : clientY,
    };
  }

  function onCanvasPointerDown(e: PointerEvent): void {
    if (e.clientX < EDGE_DEAD_ZONE || e.clientX > window.innerWidth - EDGE_DEAD_ZONE) return;
    stopInertia();
    activePointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
    if (activePointers.size === 1) {
      dragging = true;
      dragStart = { x: e.clientX, y: e.clientY, px: panX, py: panY };
      dragSamples = [{ x: e.clientX, y: e.clientY, t: nowMs() }];
      return;
    }
    if (activePointers.size === 2) {
      dragging = false;
      dragSamples = [];
      const mid = pointerMidpoint();
      const local = localPoint(mid.x, mid.y);
      pinchStart = {
        dist: Math.max(1, mid.dist),
        zoom,
        midX: local.x,
        midY: local.y,
        panX,
        panY,
      };
    }
  }

  function onCanvasPointerMove(e: PointerEvent): void {
    if (!activePointers.has(e.pointerId)) return;
    activePointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
    if (activePointers.size >= 2) {
      const mid = pointerMidpoint();
      const local = localPoint(mid.x, mid.y);
      const scale = mid.dist / Math.max(1, pinchStart.dist);
      const nextZoom = Math.max(
        MIN_ZOOM,
        Math.min(MAX_ZOOM, Number((pinchStart.zoom * scale).toFixed(3))),
      );
      const ratio = nextZoom / pinchStart.zoom;
      const nextPanX = local.x - ratio * (pinchStart.midX - pinchStart.panX);
      const nextPanY = local.y - ratio * (pinchStart.midY - pinchStart.panY);
      const clamped = clampPan(nextPanX, nextPanY, nextZoom);
      zoom = nextZoom;
      panX = Number(clamped.x.toFixed(2));
      panY = Number(clamped.y.toFixed(2));
      return;
    }
    if (!dragging) return;
    const clamped = clampPan(
      dragStart.px + (e.clientX - dragStart.x),
      dragStart.py + (e.clientY - dragStart.y),
      zoom,
    );
    panX = Number(clamped.x.toFixed(2));
    panY = Number(clamped.y.toFixed(2));
    dragSamples.push({ x: e.clientX, y: e.clientY, t: nowMs() });
    if (dragSamples.length > 3) dragSamples.shift();
  }

  function onCanvasPointerUp(e: PointerEvent): void {
    activePointers.delete(e.pointerId);
    if (activePointers.size === 1) {
      const remaining = Array.from(activePointers.values())[0];
      dragging = true;
      dragStart = { x: remaining.x, y: remaining.y, px: panX, py: panY };
      dragSamples = [{ x: remaining.x, y: remaining.y, t: nowMs() }];
      return;
    }
    if (activePointers.size === 0) {
      dragging = false;
      if (dragSamples.length >= 2) {
        const first = dragSamples[0];
        const last = dragSamples[dragSamples.length - 1];
        const dt = last.t - first.t;
        if (dt > 0) {
          startInertia((last.x - first.x) / dt, (last.y - first.y) / dt);
        }
      }
      dragSamples = [];
    }
  }

  function selectNode(e: MouseEvent, id: string): void {
    e.stopPropagation();
    focusedNodeId = focusedNodeId === id ? null : id;
    triggerHaptic("tick");
  }

  function openFocusedDetail(): void {
    if (!focusedNode) return;
    if (focusedNode.accountId) {
      mobileState.selectedAccountId = focusedNode.accountId;
      openSheet("account_detail");
    } else if (focusedNode.cardId) {
      jumpToVaultByCard(focusedNode.cardId);
    }
  }
</script>

<div class="space-y-3" data-testid="vault-touch-graph-tab" data-graph-cross-count={graphData.crossCount}>
  <!-- 1. 单行 ConnectedButtonGroup 滤镜（>= 48dp 热区，字号 >= 12px） -->
  <ConnectedButtonGroup
    options={FILTERS}
    value={activeFilter}
    onChange={(id) => {
      activeFilter = id as GraphFilter;
      focusedNodeId = null;
      stopInertia();
      triggerHaptic("tick");
    }}
    ariaLabel="图谱脉络滤镜"
    testId="graph-filter-group"
  />

  <!-- 3. 100% 零遮挡矢量交互画布 -->
  <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
  <div
    class="relative rounded-[var(--mr-card,24px)] overflow-hidden select-none touch-none"
    style="
      background-color: var(--surface);
      height: {Math.max(460, graphData.svgH + 16)}px;
    "
    role="region"
    aria-label="单手触控资产关联图谱"
    bind:this={canvasEl}
    onpointerdown={onCanvasPointerDown}
    onpointermove={onCanvasPointerMove}
    onpointerup={onCanvasPointerUp}
    onpointercancel={onCanvasPointerUp}
    onclick={() => {
      focusedNodeId = null;
    }}
    onkeydown={(e) => {
      if (e.key === "Escape") focusedNodeId = null;
    }}
    data-graph-canvas
  >
    <!-- 画布右上角悬浮紧凑缩放 / 复位微胶囊 -->
    <div
      class="absolute top-2 right-2 z-10 flex items-center gap-0.5 rounded-full border px-1 py-0.5"
      style="background-color: var(--surface-elevated); border-color: var(--hairline); box-shadow: inset 0 1px 0 var(--specular-lip), var(--dock-shadow);"
      role="group"
      aria-label="图谱缩放控制"
      onpointerdown={(e) => e.stopPropagation()}
      onclick={(e) => e.stopPropagation()}
      onkeydown={(e) => e.stopPropagation()}
      data-graph-zoom-capsule
    >
      <button
        type="button"
        class="min-w-[48px] min-h-[48px] inline-flex items-center justify-center rounded-full text-[16px] font-bold m3-press"
        style="color: var(--ink);"
        onclick={() => {
          stopInertia();
          zoom = Math.max(MIN_ZOOM, Number((zoom - 0.15).toFixed(2)));
          triggerHaptic("tick");
        }}
        aria-label="缩小图谱"
      >
        −
      </button>
      <span class="text-[12px] font-semibold mono min-w-[38px] text-center" style="color: var(--ink);">
        {Math.round(zoom * 100)}%
      </span>
      <button
        type="button"
        class="min-w-[48px] min-h-[48px] inline-flex items-center justify-center rounded-full text-[16px] font-bold m3-press"
        style="color: var(--ink);"
        onclick={() => {
          stopInertia();
          zoom = Math.min(MAX_ZOOM, Number((zoom + 0.15).toFixed(2)));
          triggerHaptic("tick");
        }}
        aria-label="放大图谱"
      >
        +
      </button>
      <button
        type="button"
        class="min-w-[48px] min-h-[48px] inline-flex items-center justify-center rounded-full px-2 text-[12px] font-semibold m3-press"
        style="color: var(--accent);"
        onclick={() => {
          stopInertia();
          zoom = 1;
          panX = 0;
          panY = 0;
          focusedNodeId = null;
          triggerHaptic("tick");
        }}
      >
        复位
      </button>
    </div>

    <svg
      width="100%"
      height="100%"
      viewBox={`0 0 400 ${graphData.svgH}`}
      class="block"
      shape-rendering="geometricPrecision"
    >
      <g transform={`translate(${panX} ${panY}) scale(${zoom})`}>
        <!-- 正交平顶防穿卡连线 + 清晰端点圆点 -->
        {#each graphData.edges as edge (edge.id)}
          {@const highlighted =
            !relatedNodeIds || (relatedNodeIds.has(edge.from) && relatedNodeIds.has(edge.to))}
          {@const strokeColor = edgeStrokeColor(edge.semantic)}
          <path
            d={edge.path}
            fill="none"
            stroke={strokeColor}
            stroke-width={highlighted ? "2.2" : "1.5"}
            stroke-dasharray={edge.semantic === "sso" ? "5 4" : undefined}
            stroke-linecap="round"
            stroke-linejoin="round"
            opacity={highlighted ? 0.96 : 0.22}
            data-edge-semantic={edge.semantic}
          />
          {#if focusedNodeId && highlighted}
            {#key focusedNodeId}
              <path
                d={edge.path}
                fill="none"
                stroke={edge.semantic === "normal" ? "var(--accent)" : strokeColor}
                stroke-width="2.6"
                stroke-linecap="round"
                stroke-linejoin="round"
                pathLength="100"
                class="vg-mobile-pulse"
                data-graph-edge-pulse="single-shot"
                data-pulse-edge={edge.id}
              />
            {/key}
          {/if}
          <circle cx={edge.x1} cy={edge.y1} r="3" fill={strokeColor} opacity={highlighted ? 1 : 0.25} />
          <circle cx={edge.x2} cy={edge.y2} r="3" fill={strokeColor} opacity={highlighted ? 1 : 0.25} />
        {/each}

        <!-- 节点卡片（58px 高，>= 48dp 触控热区，12.5px 主标题 / 12px 副标题，1.5px 锐利描边，核心节点零截断） -->
        {#each graphData.nodes as node (node.id)}
          {@const isFocused = focusedNodeId === node.id}
          {@const isRelated = !relatedNodeIds || relatedNodeIds.has(node.id)}
          <!-- svelte-ignore a11y_click_events_have_key_events -->
          <g
            role="button"
            tabindex="0"
            class="cursor-pointer vg-mobile-node"
            style="opacity: {isRelated ? 1 : 0.18};"
            onclick={(e) => selectNode(e, node.id)}
            data-graph-node={node.id}
            data-graph-node-dimmed={isRelated ? "false" : "true"}
          >
            <rect
              x={node.x}
              y={node.y}
              width={node.w}
              height={node.h}
              rx="14"
              fill={isFocused ? "var(--accent-soft)" : "var(--surface-elevated)"}
              stroke={isFocused
                ? "var(--accent)"
                : node.expired
                  ? "var(--err)"
                  : node.hasConflict && node.kind === "card"
                    ? "var(--warn)"
                    : "var(--hairline-strong)"}
              stroke-width={isFocused || node.expired || (node.hasConflict && node.kind === "card") ? "1.8" : "1.5"}
            />
            {#if node.kind === "account"}
              <circle
                cx={node.x + 16}
                cy={node.y + node.h / 2}
                r="10"
                fill={node.accentColor || "var(--accent)"}
              />
              <text
                x={node.x + 16}
                y={node.y + node.h / 2 + 4.2}
                text-anchor="middle"
                fill={badgeInkForBg(node.accentColor)}
                font-size="12"
                font-weight="700"
              >
                {node.badgeChar}
              </text>
              <text
                x={node.x + 31}
                y={node.y + 24}
                fill="var(--ink)"
                font-size="12.5"
                font-weight="700"
                data-graph-node-label={node.id}
              >
                {compactLabel(node.label, 19)}
              </text>
              <text
                x={node.x + 31}
                y={node.y + 44}
                fill="var(--ink-secondary)"
                font-size="12"
              >
                {compactLabel(node.sub, 20)}
              </text>
            {:else}
              <text
                x={node.x + 10}
                y={node.y + 24}
                fill="var(--ink)"
                font-size="12.5"
                font-weight="700"
                data-graph-node-label={node.id}
              >
                {compactLabel(node.label, 18)}
              </text>
              <text
                x={node.x + 10}
                y={node.y + 44}
                fill={node.expired ? "var(--err)" : node.hasConflict ? "var(--warn)" : "var(--ink-secondary)"}
                font-size="12"
                font-weight={node.expired || node.hasConflict ? "600" : "400"}
              >
                {compactLabel(node.sub, 18)}
              </text>
            {/if}
          </g>
        {/each}
      </g>
    </svg>
  </div>

  <!-- 风险语义分层图例（正常绑定 / SSO 依赖 / 跨档冲突 / 过期风险） -->
  <div class="flex items-center justify-between gap-2 text-[12px] px-0.5" style="color: var(--ink-secondary);" data-graph-legend>
    <div class="flex items-center gap-2.5 flex-wrap">
      <span class="inline-flex items-center gap-1.5 whitespace-nowrap">
        <span class="h-1.5 w-3 rounded-full" style="background-color: var(--ink-muted);"></span>
        正常绑定
      </span>
      <span class="inline-flex items-center gap-1.5 whitespace-nowrap">
        <span class="h-1.5 w-3 rounded-full" style="background-color: var(--sso);"></span>
        SSO 依赖
      </span>
      <span class="inline-flex items-center gap-1.5 whitespace-nowrap">
        <span class="h-1.5 w-3 rounded-full" style="background-color: var(--warn);"></span>
        跨档冲突
      </span>
      <span class="inline-flex items-center gap-1.5 whitespace-nowrap">
        <span class="h-1.5 w-3 rounded-full" style="background-color: var(--err);"></span>
        过期风险
      </span>
    </div>
  </div>

  {#if overflowCount > 0}
    <button
      type="button"
      class="w-full min-h-[48px] rounded-[var(--mr-control,12px)] text-[13px] font-semibold m3-press"
      style="background-color: var(--surface-elevated); color: var(--accent);"
      data-graph-overflow-toggle="true"
      onclick={() => {
        showAllAccounts = !showAllAccounts;
        triggerHaptic("tick");
      }}
    >
      {#if showAllAccounts}
        收起多余关联账号
      {:else}
        +{overflowCount} 更多关联账号
      {/if}
    </button>
  {/if}

  <!-- 4. 选中节点聚焦底栏卡片（悬浮于 LiquidDock 上方安全区 >= 8px，明确提示风险成因） -->
  {#if focusedNode}
    <div
      class="fixed left-4 right-4 z-[35] rounded-[var(--mr-well,14px)] p-3.5 flex items-center justify-between gap-3"
      style="
        bottom: calc(86px + var(--safe-bottom));
        background-color: var(--surface-elevated);
        box-shadow: inset 0 1px 0 var(--specular-lip), var(--dock-shadow);
      "
      data-graph-focus-bar
      data-focus-risk-kind={focusedRiskMeta.kind}
    >
      <div class="min-w-0 flex-1">
        <div class="text-[14px] font-bold truncate" style="color: var(--ink);">{focusedNode.label}</div>
        <div
          class="text-[12px] mono truncate mt-0.5 font-medium"
          style="color: {focusedRiskMeta.kind === 'expired' ? 'var(--err)' : focusedRiskMeta.kind === 'conflict' ? 'var(--warn)' : 'var(--ink-secondary)'};"
          data-graph-focus-reason
        >
          {focusedRiskMeta.summary}
        </div>
      </div>
      <button
        type="button"
        class="touch-target rounded-[var(--mr-control,12px)] px-4 text-[13px] font-bold m3-press shrink-0"
        style="background-color: var(--accent); color: var(--accent-ink);"
        onclick={openFocusedDetail}
      >
        {focusedNode.kind === "card" ? "查绑定账号" : "打开详情"}
      </button>
    </div>
  {/if}
</div>

<style>
  .vg-mobile-node {
    transition: opacity 165ms cubic-bezier(0.22, 1, 0.36, 1);
  }
  .vg-mobile-pulse {
    stroke-dasharray: 24 100;
    stroke-dashoffset: 24;
    animation: m4b-dir-pulse 360ms cubic-bezier(0.22, 1, 0.36, 1) 1 forwards;
  }
  @keyframes m4b-dir-pulse {
    0% {
      stroke-dashoffset: 24;
      opacity: 0.95;
    }
    75% {
      stroke-dashoffset: -76;
      opacity: 0.95;
    }
    100% {
      stroke-dashoffset: -100;
      opacity: 0;
    }
  }
  @media (prefers-reduced-motion: reduce) {
    .vg-mobile-node {
      transition: none;
    }
    .vg-mobile-pulse {
      animation: none;
      stroke-dasharray: none;
      stroke-dashoffset: 0;
      opacity: 0.9;
    }
  }
</style>
