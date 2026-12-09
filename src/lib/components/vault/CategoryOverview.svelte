<!-- Anchor Vault v0.7 · Phase 1 · 资产库分类矢量统计总览
     当左侧未选中具体资产时在右侧呈现，杜绝大面积空洞留白。
-->
<script lang="ts">
  import { appState } from "../../stores/appState.svelte";
  import { entityTypeLabel, normalizeEntityType, type VaultCategory } from "../../i18n";
  import VaultIcon from "../VaultIcon.svelte";
  import type { Entity, EntityType } from "../../types";

  let {
    category,
    inRecycle = false,
    items = [],
    onCreate,
    onSelectRegion,
  }: {
    category: VaultCategory;
    inRecycle?: boolean;
    items: Entity[];
    onCreate?: (preset?: EntityType) => void;
    onSelectRegion?: (region: string) => void;
  } = $props();

  const zh = $derived(appState.lang === "zh");

  const catTitle = $derived.by(() => {
    if (inRecycle) return zh ? "回收站总览" : "Trash Overview";
    if (category === "account") return zh ? "平台与云账号总览" : "Accounts Overview";
    if (category === "core") return zh ? "核心身份与金融底座总览" : "Core Assets Overview";
    if (category === "network") return zh ? "网络与密钥设施总览" : "Network & Keys Overview";
    return zh ? "全库资产总览" : "Vault Overview";
  });

  const defaultCreateType = $derived<EntityType>(
    category === "core" ? "card" : category === "network" ? "proxy_node" : "platform_account",
  );

  // 按资产类型聚合，绘制 SVG 环形结构图
  const typeStats = $derived.by(() => {
    const map = new Map<string, number>();
    for (const e of items) {
      const k = normalizeEntityType(e.entity_type);
      map.set(k, (map.get(k) ?? 0) + 1);
    }
    const palette = ["var(--gold)", "var(--ok)", "var(--t-2)", "var(--warn)", "var(--t-3)", "var(--err)"];
    const entries = [...map.entries()].sort((a, b) => b[1] - a[1]);
    const total = items.length || 1;
    let acc = 0;
    return entries.map(([type, count], i) => {
      const pct = count / total;
      const start = acc;
      acc += pct;
      return {
        type,
        label: entityTypeLabel(type),
        count,
        pct,
        start,
        color: palette[i % palette.length],
      };
    });
  });

  // 按地区聚合 Top 5
  const regionStats = $derived.by(() => {
    const map = new Map<string, number>();
    for (const e of items) {
      const rg = (e.region_code ?? "").trim().toUpperCase() || (zh ? "未标地区" : "Unset");
      map.set(rg, (map.get(rg) ?? 0) + 1);
    }
    const sorted = [...map.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
    const max = sorted[0]?.[1] ?? 1;
    return sorted.map(([region, count]) => ({ region, count, ratio: Math.max(8, Math.round((count / max) * 100)) }));
  });

  // 健康度与待补全计数
  const health = $derived.by(() => {
    let ok = 0;
    let warn = 0;
    let err = 0;
    let noRegion = 0;
    let noGroup = 0;
    for (const e of items) {
      if (e.status === "banned") err++;
      else if (e.status === "expiring" || e.status === "appealing") warn++;
      else ok++;
      if (!e.region_code) noRegion++;
      if (!e.group_ids || e.group_ids.length === 0) noGroup++;
    }
    return { ok, warn, err, noRegion, noGroup };
  });

  const R = 44;
  const C = 2 * Math.PI * R;
</script>

<div class="ov-wrap">
  <header class="ov-head">
    <div>
      <h2 class="f-serif">{catTitle}</h2>
      <p class="ov-sub">
        {zh ? "选择左侧任意档案查看完整凭据，或从下方快速录入新资产。" : "Select any record on the left to inspect, or create a new asset below."}
      </p>
    </div>
    {#if !inRecycle && onCreate}
      <button class="btn btn-gold" onclick={() => onCreate?.(defaultCreateType)}>
        <VaultIcon name="plus" size={13} />
        <span>{zh ? "新建资产" : "New Asset"}</span>
      </button>
    {/if}
  </header>

  <!-- 顶行：核心指标卡（3 格发丝线矩阵） -->
  <div class="kpi-strip">
    <div class="kpi-cell">
      <span class="kpi-k">{zh ? "当前总数" : "Total"}</span>
      <strong class="kpi-v f-mono">{items.length}</strong>
    </div>
    <div class="kpi-cell">
      <span class="kpi-k"><span class="dot-ok"></span> {zh ? "正常状态" : "Healthy"}</span>
      <strong class="kpi-v f-mono">{health.ok}</strong>
    </div>
    <div class="kpi-cell">
      <span class="kpi-k"><span class={health.err > 0 ? "dot-err" : "dot-warn"}></span> {zh ? "关注 / 风险" : "Watch / Risk"}</span>
      <strong class="kpi-v f-mono" class:err={health.err > 0}>{health.warn + health.err}</strong>
    </div>
  </div>

  <!-- 中段：双列矢量可视化（结构环 + 地区分布） -->
  <div class="viz-grid">
    <section class="viz-card">
      <div class="viz-title">{zh ? "分类结构分布" : "Type Breakdown"}</div>
      {#if items.length === 0}
        <div class="viz-empty">{zh ? "该分类暂无记录" : "No records in this category"}</div>
      {:else}
        <div class="donut-row">
          <svg class="donut" width="112" height="112" viewBox="0 0 112 112" aria-hidden="true">
            <circle cx="56" cy="56" r={R} fill="none" stroke="var(--l-1)" stroke-width="10" />
            {#each typeStats as seg (seg.type)}
              <circle
                cx="56"
                cy="56"
                r={R}
                fill="none"
                stroke={seg.color}
                stroke-width="10"
                stroke-dasharray={`${(seg.pct * C).toFixed(2)} ${C.toFixed(2)}`}
                stroke-dashoffset={(-seg.start * C).toFixed(2)}
                transform="rotate(-90 56 56)"
              />
            {/each}
            <text x="56" y="54" text-anchor="middle" fill="var(--t-1)" font-size="16" font-weight="600" font-family="var(--font-mono)">{items.length}</text>
            <text x="56" y="69" text-anchor="middle" fill="var(--t-4)" font-size="10" font-family="var(--font-sans)">{zh ? "项" : "items"}</text>
          </svg>
          <div class="legend">
            {#each typeStats.slice(0, 6) as seg (seg.type)}
              <div class="leg-row">
                <span class="leg-dot" style={`background:${seg.color}`}></span>
                <span class="leg-name">{seg.label}</span>
                <span class="leg-cnt f-mono">{seg.count}</span>
              </div>
            {/each}
          </div>
        </div>
      {/if}
    </section>

    <section class="viz-card">
      <div class="viz-title">{zh ? "地区分布 Top 5" : "Top Regions"}</div>
      {#if items.length === 0}
        <div class="viz-empty">{zh ? "暂无地区统计" : "No region data"}</div>
      {:else}
        <div class="bars">
          {#each regionStats as rg (rg.region)}
            <button
              type="button"
              class="bar-row"
              onclick={() => { if (rg.region !== "未标地区" && rg.region !== "Unset") onSelectRegion?.(rg.region); }}
            >
              <span class="bar-label f-mono">{rg.region}</span>
              <span class="bar-track">
                <span class="bar-fill" style={`width:${rg.ratio}%`}></span>
              </span>
              <span class="bar-val f-mono">{rg.count}</span>
            </button>
          {/each}
        </div>
      {/if}
    </section>
  </div>

  <!-- 底段：待补全提醒 + 快捷录入入口 -->
  <section class="viz-card">
    <div class="viz-title">{zh ? "档案完整度与快捷录入" : "Completeness & Quick Entry"}</div>
    <div class="hints-row">
      <span class="hint-chip">
        <VaultIcon name="globe" size={12} />
        <span>{zh ? `未标地区 ${health.noRegion} 项` : `${health.noRegion} without region`}</span>
      </span>
      <span class="hint-chip">
        <VaultIcon name="folder" size={12} />
        <span>{zh ? `未归分组 ${health.noGroup} 项` : `${health.noGroup} ungrouped`}</span>
      </span>
    </div>
    {#if !inRecycle && onCreate}
      <div class="quick-grid">
        <button class="q-btn" onclick={() => onCreate?.("platform_account")}>
          <VaultIcon name="platform_account" size={14} /><span>{zh ? "平台账号" : "Account"}</span>
        </button>
        <button class="q-btn" onclick={() => onCreate?.("card")}>
          <VaultIcon name="card" size={14} /><span>{zh ? "支付银行卡" : "Bank Card"}</span>
        </button>
        <button class="q-btn" onclick={() => onCreate?.("email")}>
          <VaultIcon name="email" size={14} /><span>{zh ? "电子邮箱" : "Email"}</span>
        </button>
        <button class="q-btn" onclick={() => onCreate?.("identity")}>
          <VaultIcon name="identity" size={14} /><span>{zh ? "主体身份" : "Identity"}</span>
        </button>
        <button class="q-btn" onclick={() => onCreate?.("proxy_node")}>
          <VaultIcon name="proxy_node" size={14} /><span>{zh ? "代理节点" : "Proxy"}</span>
        </button>
      </div>
    {/if}
  </section>
</div>

<style>
  .ov-wrap {
    padding: 20px 24px;
    display: flex; flex-direction: column; gap: 16px;
    max-width: 820px;
  }
  .ov-head {
    display: flex; align-items: flex-start; justify-content: space-between; gap: 16px;
    padding-bottom: 14px; border-bottom: 1px solid var(--l-1);
  }
  .ov-head h2 { font-size: 1.25rem; font-weight: 600; color: var(--t-1); letter-spacing: 0.03em; }
  .ov-sub { font-size: 0.88rem; color: var(--t-3); margin-top: 4px; }

  .kpi-strip {
    display: grid; grid-template-columns: repeat(3, 1fr);
    border: 1px solid var(--l-1); border-radius: var(--radius-layer);
    background: var(--bg-1);
  }
  .kpi-cell {
    padding: 12px 16px; display: flex; flex-direction: column; gap: 4px;
    border-right: 1px solid var(--l-1);
  }
  .kpi-cell:last-child { border-right: none; }
  .kpi-k { display: inline-flex; align-items: center; gap: 6px; font-size: 0.82rem; color: var(--t-3); }
  .kpi-v { font-size: 1.45rem; font-weight: 600; color: var(--t-1); }
  .kpi-v.err { color: var(--err); }

  .viz-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
  .viz-card {
    border: 1px solid var(--l-1); border-radius: var(--radius-layer);
    background: var(--bg-1); padding: 14px 16px;
    display: flex; flex-direction: column; gap: 12px;
  }
  .viz-title { font-size: 0.88rem; font-weight: 600; color: var(--t-2); letter-spacing: 0.02em; }
  .viz-empty { font-size: 0.85rem; color: var(--t-4); padding: 20px 0; text-align: center; }

  .donut-row { display: flex; align-items: center; gap: 16px; }
  .donut { flex-shrink: 0; }
  .legend { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 6px; }
  .leg-row { display: flex; align-items: center; gap: 8px; font-size: 0.84rem; }
  .leg-dot { width: 7px; height: 7px; border-radius: 50%; flex-shrink: 0; }
  .leg-name { flex: 1; min-width: 0; color: var(--t-2); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .leg-cnt { color: var(--t-3); font-size: 0.82rem; }

  .bars { display: flex; flex-direction: column; gap: 8px; }
  .bar-row {
    display: grid; grid-template-columns: 64px 1fr 30px; align-items: center; gap: 10px;
    border: none; background: transparent; padding: 2px 0; cursor: pointer; text-align: left;
  }
  .bar-row:hover .bar-label { color: var(--gold); }
  .bar-label { font-size: 0.82rem; color: var(--t-2); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .bar-track { height: 6px; background: var(--bg-in); border: 1px solid var(--l-1); border-radius: 2px; overflow: hidden; }
  .bar-fill  { display: block; height: 100%; background: var(--gold); }
  .bar-val   { font-size: 0.82rem; color: var(--t-3); text-align: right; }

  .hints-row { display: flex; flex-wrap: wrap; gap: 8px; }
  .hint-chip {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 3px 9px; border: 1px solid var(--l-1); border-radius: 2px;
    background: var(--bg-2); color: var(--t-3); font-size: 0.82rem;
  }

  .quick-grid { display: flex; flex-wrap: wrap; gap: 8px; }
  .q-btn {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 5px 11px; border: 1px solid var(--l-2); border-radius: 2px;
    background: var(--bg-2); color: var(--t-2);
    font-family: var(--font-sans); font-size: 0.85rem; cursor: pointer;
    transition: border-color 0.13s, color 0.13s, background-color 0.13s;
  }
  .q-btn:hover { border-color: var(--l-g); color: var(--gold); background: var(--act); }

  @media (max-width: 960px) {
    .viz-grid { grid-template-columns: 1fr; }
  }
</style>
