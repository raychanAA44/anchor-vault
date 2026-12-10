<!-- Anchor Vault v0.8 · R6.3b 资产「关联」视角（ViewGraph · 流动焦点拓扑）
     - 支持鼠标拖拽平移画布、滚轮/紧凑控制钮缩放与一键复位
     - 点击任意节点进入平滑焦点聚光态（一跳/二跳关联保持 100%，无关节点退隐至 opacity 0.18）
     - 防穿卡曲线路由 + 冷静边线语义色：正常扣款/归属=低饱和暖灰古铜；SSO 父子=冷钢蓝有向虚线；仅风险/冲突=朱砂红
-->
<script lang="ts">
  import { appState } from "../stores/appState.svelte";
  import {
    vaultStore,
    getScopedLedgerReport,
  } from "../stores/vaultStore.svelte";
  import { formatMinorCurrency } from "../vault/billingLedger";
  import BrandLogo from "./shared/BrandLogo.svelte";
  import VaultIcon from "./VaultIcon.svelte";
  import VernierTabs from "./shared/VernierTabs.svelte";
  import type { QuickAddAccountRecord } from "../types";

  let {
    embedded = true,
    onJumpAccount,
  }: {
    embedded?: boolean;
    onJumpAccount?: (accountId: string) => void;
  } = $props();

  const zh = $derived(appState.lang === "zh");
  type FilterMode = "all" | "risk" | "implicit" | "conflict";
  let filterMode = $state<FilterMode>("all");
  let searchQuery = $state("");
  let focusedNodeId = $state<string | null>(null);

  // 平移与缩放状态
  let panX = $state(0);
  let panY = $state(0);
  let zoom = $state(1);
  let draggingCanvas = $state(false);
  let dragOrigin = $state({ x: 0, y: 0, startPanX: 0, startPanY: 0 });

  const filterItems = $derived([
    { key: "all", label: zh ? "全部脉络" : "All Links" },
    { key: "risk", label: zh ? "风险传导" : "Risk Chain" },
    { key: "implicit", label: zh ? "隐性关联" : "Implicit" },
    { key: "conflict", label: zh ? "跨组冲突" : "Conflicts" },
  ]);

  interface TopoNode {
    id: string;
    kind: "profile" | "card" | "account";
    label: string;
    sub: string;
    x: number;
    y: number;
    platformId?: string;
    domain?: string;
    profileId: string;
    risk?: boolean;
    badge?: string;
    account?: QuickAddAccountRecord;
  }

  interface TopoEdge {
    id: string;
    source: string;
    target: string;
    kind: "sso_parent" | "billing_card" | "profile_bind" | "implicit_pwd" | "conflict_cross";
    label: string;
    riskEdge?: boolean;
  }

  const CARD_META: Array<{ id: string; profileId: string; label: string; expired?: boolean }> = [
    { id: "card_1", profileId: "prof_main", label: "Mercury •••• 4821" },
    { id: "card_2", profileId: "prof_main", label: "Brex MC •••• 9104", expired: true },
    { id: "card_3", profileId: "prof_biz", label: "Wise Biz •••• 3309" },
  ];

  const ledger = $derived(getScopedLedgerReport(appState.activeProfileId, "CNY"));

  const cardMonthlyMap = $derived.by(() => {
    const m = new Map<string, { monthly: number; count: number }>();
    for (const load of ledger.card_loads) {
      m.set(load.payment_method_id, { monthly: load.monthly_minor, count: load.subscription_count });
    }
    return m;
  });

  const topology = $derived.by(() => {
    const scope = appState.activeProfileId;
    const profiles = vaultStore.profiles.filter((p) => scope === "all" || p.id === scope);
    const accounts = vaultStore.quickAccounts.filter(
      (a) =>
        a.lifecycle_status !== "archived" &&
        a.lifecycle_status !== "deleted_upstream" &&
        (scope === "all" || a.profile_id === scope),
    );
    const cards = CARD_META.filter((c) => scope === "all" || c.profileId === scope);

    const nodes: TopoNode[] = [];
    const edges: TopoEdge[] = [];

    // Col 0: Profiles (x=105)
    profiles.forEach((p, i) => {
      const y = profiles.length === 1 ? 260 : 155 + i * 210;
      nodes.push({
        id: p.id,
        kind: "profile",
        label: p.name,
        sub: p.default_currency,
        x: 105,
        y,
        profileId: p.id,
      });
    });

    // Col 1: Payment Cards (x=345)
    cards.forEach((c, i) => {
      const y = cards.length === 1 ? 260 : 105 + i * 155;
      const load = cardMonthlyMap.get(c.id);
      const badge =
        load && load.monthly > 0
          ? `${formatMinorCurrency(load.monthly, "CNY")}/${zh ? "月" : "mo"}`
          : undefined;
      nodes.push({
        id: c.id,
        kind: "card",
        label: c.label,
        sub: c.expired ? (zh ? "已过期" : "Expired") : (zh ? "支付卡" : "Card"),
        x: 345,
        y,
        profileId: c.profileId,
        risk: Boolean(c.expired),
        badge,
      });
      if (profiles.some((p) => p.id === c.profileId)) {
        edges.push({
          id: `e_pc_${c.id}`,
          source: c.profileId,
          target: c.id,
          kind: "profile_bind",
          label: zh ? "档案支付卡" : "Profile Card",
        });
      }
    });

    // Password reuse detection
    const hmacBuckets = new Map<string, string[]>();
    for (const a of accounts) {
      if (a.password_hmac) {
        const arr = hmacBuckets.get(a.password_hmac) ?? [];
        arr.push(a.id);
        hmacBuckets.set(a.password_hmac, arr);
      }
    }
    const reusedIds = new Set<string>();
    for (const ids of hmacBuckets.values()) {
      if (ids.length > 1) {
        for (const id of ids) reusedIds.add(id);
        for (let i = 0; i < ids.length - 1; i++) {
          edges.push({
            id: `e_imp_${ids[i]}_${ids[i + 1]}`,
            source: ids[i],
            target: ids[i + 1],
            kind: "implicit_pwd",
            label: zh ? "密码复用隐联" : "Reused Password",
            riskEdge: true,
          });
        }
      }
    }

    // Col 2 (x=630) & Col 3 (x=910): Accounts separated cleanly to avoid card crossing
    const parentIds = new Set(accounts.map((a) => a.auth_provider_account_id).filter(Boolean));
    const col1: QuickAddAccountRecord[] = [];
    const col2: QuickAddAccountRecord[] = [];
    for (const a of accounts) {
      if (parentIds.has(a.id)) {
        col1.unshift(a);
      } else if (a.auth_provider_account_id) {
        col2.unshift(a);
      } else if (col1.length <= col2.length) {
        col1.push(a);
      } else {
        col2.push(a);
      }
    }

    const placeCol = (list: QuickAddAccountRecord[], x: number) => {
      const gap = Math.min(76, Math.max(64, 370 / Math.max(1, list.length)));
      const startY = Math.max(92, 280 - ((list.length - 1) * gap) / 2);
      list.forEach((a, i) => {
        const isRisk =
          reusedIds.has(a.id) ||
          a.lifecycle_status === "appealing" ||
          a.payment_method_id === "card_2" ||
          (a.auth_provider_account_id ? reusedIds.has(a.auth_provider_account_id) : false);
        nodes.push({
          id: a.id,
          kind: "account",
          label: a.display_name,
          sub: a.auth_method === "sso" ? "SSO" : a.domain,
          x,
          y: startY + i * gap,
          platformId: a.platform_id,
          domain: a.domain,
          profileId: a.profile_id,
          risk: isRisk,
          account: a,
        });
      });
    };
    placeCol(col1, 630);
    placeCol(col2, 910);

    const nodeIdSet = new Set(nodes.map((n) => n.id));
    for (const a of accounts) {
      if (a.auth_provider_account_id && nodeIdSet.has(a.auth_provider_account_id)) {
        edges.push({
          id: `e_sso_${a.auth_provider_account_id}_${a.id}`,
          source: a.auth_provider_account_id,
          target: a.id,
          kind: "sso_parent",
          label: zh ? "SSO 父子依赖" : "SSO Dependency",
        });
      }
      if (a.payment_method_id && nodeIdSet.has(a.payment_method_id)) {
        const cardMeta = cards.find((c) => c.id === a.payment_method_id);
        const crossProfile = cardMeta && cardMeta.profileId !== a.profile_id;
        const isExpiredCard = Boolean(cardMeta?.expired);
        edges.push({
          id: `e_bill_${a.payment_method_id}_${a.id}`,
          source: a.payment_method_id,
          target: a.id,
          kind: crossProfile ? "conflict_cross" : "billing_card",
          label: crossProfile
            ? (zh ? "跨档案扣款冲突" : "Cross-Profile Billing")
            : (zh ? "扣款卡绑定" : "Billing Card"),
          riskEdge: Boolean(crossProfile || isExpiredCard),
        });
      }
    }

    return { nodes, edges };
  });

  const nodeMap = $derived(new Map(topology.nodes.map((n) => [n.id, n])));

  // 1-hop & 2-hop neighborhood for focused node
  const focusNeighbors = $derived.by(() => {
    if (!focusedNodeId) return null;
    const hop1 = new Set<string>([focusedNodeId]);
    const hop2 = new Set<string>([focusedNodeId]);
    for (const e of topology.edges) {
      if (e.source === focusedNodeId) hop1.add(e.target);
      if (e.target === focusedNodeId) hop1.add(e.source);
    }
    for (const e of topology.edges) {
      if (hop1.has(e.source)) hop2.add(e.target);
      if (hop1.has(e.target)) hop2.add(e.source);
    }
    return { hop1, hop2 };
  });

  const focusedNode = $derived(focusedNodeId ? nodeMap.get(focusedNodeId) ?? null : null);

  const focusedStats = $derived.by(() => {
    if (!focusedNode) return null;
    const directEdges = topology.edges.filter(
      (e) => e.source === focusedNode.id || e.target === focusedNode.id,
    );
    const ssoChildren = topology.edges.filter(
      (e) => e.kind === "sso_parent" && e.source === focusedNode.id,
    ).length;
    return {
      linkCount: directEdges.length,
      ssoChildren,
    };
  });

  function isEdgeVisible(e: TopoEdge): boolean {
    if (filterMode === "all") return true;
    if (filterMode === "risk") return Boolean(e.riskEdge) || e.kind === "sso_parent";
    if (filterMode === "implicit") return e.kind === "implicit_pwd" || e.kind === "sso_parent";
    if (filterMode === "conflict") return e.kind === "conflict_cross";
    return true;
  }

  function isNodeDimmed(n: TopoNode): boolean {
    const q = searchQuery.trim().toLowerCase();
    if (q) {
      const hit =
        n.label.toLowerCase().includes(q) ||
        n.sub.toLowerCase().includes(q) ||
        (n.domain ?? "").toLowerCase().includes(q);
      if (!hit) return true;
    }
    if (focusNeighbors) {
      return !focusNeighbors.hop2.has(n.id);
    }
    if (filterMode === "risk") return !n.risk;
    if (filterMode === "conflict") {
      return !topology.edges.some(
        (e) => e.kind === "conflict_cross" && (e.source === n.id || e.target === n.id),
      );
    }
    return false;
  }

  function isEdgeDimmed(e: TopoEdge): boolean {
    if (!isEdgeVisible(e)) return true;
    if (focusNeighbors) {
      return !(focusNeighbors.hop2.has(e.source) && focusNeighbors.hop2.has(e.target));
    }
    return false;
  }

  // 防穿卡平顶拱绕路由（Flat-Crown Smart Arch Routing）：
  // 1) 同向标准化左右端点，避免反向边穿卡；
  // 2) 跨列长边在左右列间走廊内完成升降，跨越中列全宽时保持水平平顶于外廓包络之外，数学保证 0 穿卡碰撞。
  function buildCurvePath(e: TopoEdge): string {
    const s = nodeMap.get(e.source);
    const t = nodeMap.get(e.target);
    if (!s || !t) return "";

    // 同列节点（如密码复用隐联）：沿右侧安全通道微拱连接
    if (Math.abs(s.x - t.x) < 20) {
      const rx = s.x + 102;
      const bowX = rx + 26;
      return `M ${rx} ${s.y} C ${bowX} ${s.y}, ${bowX} ${t.y}, ${rx} ${t.y}`;
    }

    const [left, right] = s.x < t.x ? [s, t] : [t, s];
    const sx = left.x + 102;
    const sy = left.y;
    const tx = right.x - 102;
    const ty = right.y;
    const dx = tx - sx;

    const minX = left.x + 120;
    const maxX = right.x - 120;
    const middleNodes = topology.nodes.filter(
      (n) => n.id !== e.source && n.id !== e.target && n.x > minX && n.x < maxX,
    );

    if (middleNodes.length > 0) {
      const topMost = Math.min(...middleNodes.map((n) => n.y - 34));
      const botMost = Math.max(...middleNodes.map((n) => n.y + 34));
      const colLeft = Math.min(...middleNodes.map((n) => n.x)) - 114;
      const colRight = Math.max(...middleNodes.map((n) => n.x)) + 114;
      const avgY = (sy + ty) / 2;
      const midCenter = (topMost + botMost) / 2;
      const edgeIdx = topology.edges.indexOf(e);
      const laneOffset = (edgeIdx % 3) * 7;
      const safeY =
        avgY <= midCenter
          ? Math.max(10, topMost - 18 - laneOffset)
          : Math.min(550, botMost + 18 + laneOffset);
      const enterX = Math.max(sx + 18, colLeft);
      const exitX = Math.min(tx - 18, colRight);
      return `M ${sx} ${sy} C ${sx + 24} ${sy}, ${enterX - 18} ${safeY}, ${enterX} ${safeY} L ${exitX} ${safeY} C ${exitX + 18} ${safeY}, ${tx - 24} ${ty}, ${tx} ${ty}`;
    }

    const c1x = sx + dx * 0.45;
    const c2x = tx - dx * 0.45;
    return `M ${sx} ${sy} C ${c1x} ${sy}, ${c2x} ${ty}, ${tx} ${ty}`;
  }

  function handleCanvasPointerDown(ev: PointerEvent) {
    const target = ev.target as HTMLElement;
    if (target.closest(".vg-node") || target.closest(".vg-controls") || target.closest(".vg-focus-bar")) return;
    draggingCanvas = true;
    dragOrigin = { x: ev.clientX, y: ev.clientY, startPanX: panX, startPanY: panY };
  }

  function handleCanvasPointerMove(ev: PointerEvent) {
    if (!draggingCanvas) return;
    panX = dragOrigin.startPanX + (ev.clientX - dragOrigin.x);
    panY = dragOrigin.startPanY + (ev.clientY - dragOrigin.y);
  }

  function handleCanvasPointerUp(ev: PointerEvent) {
    if (draggingCanvas) {
      const moved = Math.hypot(ev.clientX - dragOrigin.x, ev.clientY - dragOrigin.y);
      draggingCanvas = false;
      if (moved < 4) {
        focusedNodeId = null;
      }
    }
  }

  function handleWheel(ev: WheelEvent) {
    ev.preventDefault();
    const delta = ev.deltaY > 0 ? -0.08 : 0.08;
    zoom = Math.min(1.45, Math.max(0.68, Number((zoom + delta).toFixed(2))));
  }

  function resetView() {
    panX = 0;
    panY = 0;
    zoom = 1;
    focusedNodeId = null;
  }
</script>

<section class="vg-root" class:embedded data-view-graph="true">
  <header class="vg-toolbar">
    <VernierTabs
      items={filterItems}
      activeKey={filterMode}
      onSelect={(id: string) => { filterMode = id as FilterMode; }}
    />

    <div class="vg-legend" aria-label={zh ? "边线语义图例" : "Edge legend"}>
      <span class="vg-leg-item"><i class="vg-leg-line sso"></i>{zh ? "SSO 父子依赖" : "SSO Dependency"}</span>
      <span class="vg-leg-item"><i class="vg-leg-line bind"></i>{zh ? "正常归属 / 扣款" : "Normal Binding"}</span>
      <span class="vg-leg-item"><i class="vg-leg-line risk"></i>{zh ? "风险 / 冲突传导" : "Risk / Conflict"}</span>
    </div>

    <div class="vg-search">
      <VaultIcon name="search" size={12} />
      <input
        type="text"
        bind:value={searchQuery}
        placeholder={zh ? "聚光灯定位节点..." : "Spotlight node..."}
        aria-label={zh ? "定位节点" : "Spotlight node"}
      />
    </div>
  </header>

  <!-- 可平移缩放拓扑画布 -->
  <div
    class="vg-stage"
    class:grabbing={draggingCanvas}
    role="application"
    aria-label={zh ? "资产关联拓扑画布" : "Asset relationship canvas"}
    onpointerdown={handleCanvasPointerDown}
    onpointermove={handleCanvasPointerMove}
    onpointerup={handleCanvasPointerUp}
    onpointerleave={() => { draggingCanvas = false; }}
    onwheel={handleWheel}
  >
    <div
      class="vg-world"
      style:transform={`translate(${panX}px, ${panY}px) scale(${zoom})`}
    >
      <svg class="vg-edges-svg" viewBox="0 0 1120 560" width="1120" height="560" aria-hidden="true">
        <defs>
          <marker id="vg-arrow-sso" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 1 1 L 9 5 L 1 9 z" fill="#60A5FA" />
          </marker>
        </defs>

        {#each topology.edges as e (e.id)}
          {@const dimmed = isEdgeDimmed(e)}
          {@const isFocusedEdge = Boolean(focusNeighbors && !dimmed)}
          <path
            d={buildCurvePath(e)}
            class="vg-edge"
            class:sso={e.kind === "sso_parent"}
            class:normal={!e.riskEdge && e.kind !== "sso_parent"}
            class:risk={Boolean(e.riskEdge)}
            class:focused={isFocusedEdge}
            class:dimmed={dimmed}
            data-edge-kind={e.kind}
            data-edge-risk={e.riskEdge ? "true" : "false"}
            marker-end={e.kind === "sso_parent" ? "url(#vg-arrow-sso)" : undefined}
          />
        {/each}
      </svg>

      {#each topology.nodes as n (n.id)}
        {@const dimmed = isNodeDimmed(n)}
        {@const isFocus = focusedNodeId === n.id}
        <button
          type="button"
          class="vg-node"
          class:is-profile={n.kind === "profile"}
          class:is-card={n.kind === "card"}
          class:is-account={n.kind === "account"}
          class:is-risk={Boolean(n.risk)}
          class:is-focus={isFocus}
          class:dimmed={dimmed}
          data-node-id={n.id}
          data-node-kind={n.kind}
          data-node-dimmed={dimmed ? "true" : "false"}
          style:left={`${n.x}px`}
          style:top={`${n.y}px`}
          onclick={() => { focusedNodeId = focusedNodeId === n.id ? null : n.id; }}
        >
          {#if n.badge}
            <span class="vg-card-badge f-mono" data-card-spend={n.id}>{n.badge}</span>
          {/if}

          <div class="vg-node-ic">
            {#if n.kind === "account"}
              <BrandLogo platformId={n.platformId} domain={n.domain} name={n.label} size="sm" />
            {:else if n.kind === "card"}
              <VaultIcon name="card" size={14} />
            {:else}
              <VaultIcon name="identity" size={14} />
            {/if}
          </div>

          <div class="vg-node-txt">
            <span class="vg-node-title">{n.label}</span>
            <span class="vg-node-sub f-mono">{n.sub}</span>
          </div>
        </button>
      {/each}
    </div>

    <!-- 焦点摘要胶囊 -->
    {#if focusedNode && focusedStats}
      <div class="vg-focus-bar" data-graph-focus-bar="true">
        <span class="vg-fb-name">{focusedNode.label}</span>
        <span class="vg-fb-sep">·</span>
        <span class="vg-fb-meta f-mono">
          {zh ? `${focusedStats.linkCount} 条直连` : `${focusedStats.linkCount} links`}
        </span>
        {#if focusedNode.badge}
          <span class="vg-fb-sep">·</span>
          <span class="vg-fb-gold f-mono">{focusedNode.badge}</span>
        {/if}
        {#if focusedStats.ssoChildren > 0}
          <span class="vg-fb-sep">·</span>
          <span class="vg-fb-sso f-mono">
            {zh ? `影响 ${focusedStats.ssoChildren} 个 SSO 子账号` : `${focusedStats.ssoChildren} SSO child`}
          </span>
        {/if}
        {#if focusedNode.kind === "account" && onJumpAccount}
          <button type="button" class="vg-fb-btn" onclick={() => onJumpAccount?.(focusedNode.id)}>
            {zh ? "查看详情" : "Inspect"}
          </button>
        {/if}
        <button type="button" class="vg-fb-close" onclick={() => { focusedNodeId = null; }}>
          {zh ? "复原" : "Reset"}
        </button>
      </div>
    {/if}

    <!-- 紧凑缩放复位控制条 -->
    <div class="vg-controls" aria-label={zh ? "画布缩放控制" : "Zoom controls"}>
      <button type="button" onclick={() => { zoom = Math.min(1.45, Number((zoom + 0.12).toFixed(2))); }} aria-label="Zoom in">+</button>
      <span class="f-mono">{Math.round(zoom * 100)}%</span>
      <button type="button" onclick={() => { zoom = Math.max(0.68, Number((zoom - 0.12).toFixed(2))); }} aria-label="Zoom out">−</button>
      <button type="button" class="vg-reset" onclick={resetView}>{zh ? "复位" : "Fit"}</button>
    </div>
  </div>
</section>

<style>
  .vg-root {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 540px;
    background: var(--bg);
  }

  .vg-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 8px 18px;
    border-bottom: 1px solid rgba(255, 255, 255, 0.06);
  }
  :global([data-theme="light"]) .vg-toolbar {
    border-bottom-color: rgba(26, 25, 23, 0.09);
  }

  .vg-legend {
    display: flex;
    align-items: center;
    gap: 14px;
    font-size: 11px;
    color: var(--muted);
  }
  .vg-leg-item {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .vg-leg-line {
    width: 18px;
    height: 0;
    display: inline-block;
  }
  .vg-leg-line.sso { border-top: 2px dashed #60A5FA; }
  .vg-leg-line.bind { border-top: 1.5px solid #9A9080; }
  .vg-leg-line.risk { border-top: 2px solid #E05252; }

  .vg-search {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border-radius: 7px;
    border: 1px solid var(--border);
    background: var(--surface);
    color: var(--muted);
  }
  .vg-search input {
    border: none;
    background: transparent;
    color: var(--ink);
    font-size: 11.5px;
    width: 148px;
    outline: none;
  }

  .vg-stage {
    position: relative;
    flex: 1;
    overflow: hidden;
    cursor: grab;
    user-select: none;
    background:
      radial-gradient(circle at 50% 45%, rgba(201, 162, 75, 0.03) 0%, transparent 65%),
      var(--bg);
  }
  .vg-stage.grabbing { cursor: grabbing; }

  .vg-world {
    position: relative;
    width: 1120px;
    height: 560px;
    margin: 12px auto 0;
    transform-origin: center center;
    transition: transform 90ms ease-out;
  }
  .vg-stage.grabbing .vg-world { transition: none; }

  .vg-edges-svg {
    position: absolute;
    inset: 0;
    pointer-events: none;
  }

  .vg-edge {
    fill: none;
    stroke-width: 1.4;
    transition: opacity 220ms ease, stroke 180ms ease, stroke-width 180ms ease;
  }
  /* 冷静暖灰/古铜正常归属与扣款边 */
  .vg-edge.normal {
    stroke: #7F776A;
    opacity: 0.48;
  }
  :global([data-theme="light"]) .vg-edge.normal {
    stroke: #8A8070;
    opacity: 0.55;
  }
  .vg-edge.normal.focused {
    stroke: #C9A24B;
    stroke-width: 2;
    opacity: 0.92;
  }

  /* 冷钢蓝 SSO 父子依赖虚线 */
  .vg-edge.sso {
    stroke: #60A5FA;
    stroke-width: 1.9;
    stroke-dasharray: 6 4;
    opacity: 0.92;
  }
  :global([data-theme="light"]) .vg-edge.sso {
    stroke: #2563EB;
  }

  /* 仅风险/跨档案冲突独占朱砂红 */
  .vg-edge.risk {
    stroke: #E05252;
    stroke-width: 1.85;
    opacity: 0.88;
  }
  .vg-edge.dimmed {
    opacity: 0.14;
  }

  .vg-node {
    position: absolute;
    transform: translate(-50%, -50%);
    width: 196px;
    padding: 9px 11px;
    border-radius: 10px;
    border: 1px solid rgba(255, 255, 255, 0.1);
    background: var(--surface);
    color: var(--ink);
    display: flex;
    align-items: center;
    gap: 9px;
    text-align: left;
    cursor: pointer;
    transition: transform 220ms cubic-bezier(0.22, 1, 0.36, 1), opacity 220ms ease, border-color 180ms ease;
  }
  :global([data-theme="light"]) .vg-node {
    background: #FBF8F1;
    border-color: rgba(26, 25, 23, 0.14);
    box-shadow: 0 2px 8px rgba(26, 25, 23, 0.05);
  }
  .vg-node:hover {
    border-color: var(--gold);
    transform: translate(-50%, -50%) scale(1.03);
    z-index: 4;
  }
  .vg-node.is-risk {
    border-color: rgba(224, 82, 82, 0.52);
  }
  .vg-node.is-focus {
    border-color: var(--gold);
    box-shadow: 0 0 0 2px rgba(201, 162, 75, 0.3);
    transform: translate(-50%, -50%) scale(1.06);
    z-index: 6;
  }
  .vg-node.dimmed {
    opacity: 0.18;
  }

  .vg-card-badge {
    position: absolute;
    top: -10px;
    right: 8px;
    padding: 2px 7px;
    border-radius: 5px;
    background: var(--gold);
    color: #161410;
    font-size: 10px;
    font-weight: 700;
    line-height: 1.25;
  }

  .vg-node-ic {
    width: 28px;
    height: 28px;
    border-radius: 7px;
    background: rgba(255, 255, 255, 0.04);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    color: var(--gold);
  }
  .vg-node-txt {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
  }
  .vg-node-title {
    font-size: 12px;
    font-weight: 600;
    color: var(--ink);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .vg-node-sub {
    font-size: 10px;
    color: var(--muted);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .vg-focus-bar {
    position: absolute;
    left: 18px;
    bottom: 16px;
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 7px 12px;
    border-radius: 999px;
    background: var(--surface-2);
    border: 1px solid rgba(201, 162, 75, 0.35);
    box-shadow: 0 4px 16px rgba(0, 0, 0, 0.25);
    font-size: 11.5px;
    z-index: 10;
  }
  :global([data-theme="light"]) .vg-focus-bar {
    background: #FBF8F1;
    box-shadow: 0 4px 14px rgba(26, 25, 23, 0.12);
  }
  .vg-fb-name { font-weight: 600; color: var(--ink); }
  .vg-fb-sep { color: var(--muted); opacity: 0.5; }
  .vg-fb-meta { color: var(--ink-2); }
  .vg-fb-gold { color: var(--gold); font-weight: 600; }
  .vg-fb-sso { color: #60A5FA; }
  .vg-fb-btn, .vg-fb-close {
    padding: 3px 9px;
    border-radius: 999px;
    border: 1px solid var(--border);
    background: transparent;
    color: var(--ink);
    font-size: 11px;
    cursor: pointer;
  }
  .vg-fb-btn {
    border-color: rgba(201, 162, 75, 0.4);
    color: var(--gold);
  }

  .vg-controls {
    position: absolute;
    right: 18px;
    bottom: 16px;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 4px 6px;
    border-radius: 8px;
    background: var(--surface-2);
    border: 1px solid var(--border);
    font-size: 11px;
    color: var(--ink-2);
    z-index: 10;
  }
  .vg-controls button {
    min-width: 24px;
    height: 24px;
    padding: 0 6px;
    border-radius: 5px;
    border: none;
    background: transparent;
    color: var(--ink);
    cursor: pointer;
  }
  .vg-controls button:hover {
    background: rgba(255, 255, 255, 0.08);
    color: var(--gold);
  }
  .vg-controls .vg-reset {
    font-size: 11px;
    color: var(--gold);
  }
</style>
