<!-- Anchor Vault v0.8 · R6.3 资产 L3 账本可视化视角
     全量由 billingLedger.ts 真实本地数据驱动：
     - 顶部 3 指标总览 + 5 币种一键折算（响应 setCustomExchangeRates）
     - 6 大一级域纯本地 SVG 支出环图 + 点击扇区/图例下钻二级子类与 BrandLogo 列表
     - 未来 30 天续费时间轴（<= 7D 警告语义色）
     - 单卡月度扣款负荷条（支持点击穿透筛选）
-->
<script lang="ts">
  import { appState } from "../../stores/appState.svelte";
  import { isImeComposing } from "../../attachments/uxGuards";
  import { formatDisambiguatedCurrency } from "../../vault/currencyDisplay";
  import {
    createPreviewCardOptions, getScopedLedgerReport, hasTauriRuntime, vaultStore } from "../../stores/vaultStore.svelte";
  import {
    getExchangeRates,
  } from "../../vault/billingLedger";
  import type { CurrencyCode, ServiceDomain } from "../../types";
  import BrandLogo from "../shared/BrandLogo.svelte";
  import VaultIcon from "../VaultIcon.svelte";
  import LedgerSpendGuardCard from "./LedgerSpendGuardCard.svelte";
  import SpendReconciliationPanel from "./SpendReconciliationPanel.svelte";
  import { OdometerNumber, StaticNumericTransition } from "../../shared-ux/shared-ui";

  let {
    onFilterByCard,
  }: {
    onFilterByCard?: (cardId: string) => void;
  } = $props();

  const zh = $derived(appState.lang === "zh");
  let targetCurrency = $state<CurrencyCode>("CNY");
  let selectedDomain = $state<ServiceDomain | null>(null);
  let billRefreshToken = $state(0);

  const CURRENCIES: CurrencyCode[] = ["CNY", "USD", "JPY", "EUR", "HKD"];

  const DOMAIN_COLORS: Record<ServiceDomain, string> = {
    workspace: "#C9A24B",
    infrastructure: "#4F8AC9",
    finance: "#4F9A6A",
    media: "#C45D78",
    commerce: "#D4844A",
    social: "#6E79C4",
  };

  const cardNameMap = $derived.by(() => {
    const map: Record<string, string> = {};
    if (hasTauriRuntime()) {
      for (const c of vaultStore.hydratedCards) {
        map[c.id] = `${c.bank_name} •••• ${c.last4}`;
      }
    } else {
      for (const c of createPreviewCardOptions()) {
        map[c.id] = c.label;
      }
    }
    return map;
  });

  const ledger = $derived(getScopedLedgerReport(appState.activeProfileId, targetCurrency));
  const rates = $derived(getExchangeRates());

  const activeDomains = $derived(ledger.domains.filter((d) => d.monthly_minor > 0));

  // 纯本地 SVG 环图几何（半径 66，周长 2*PI*66 = 414.69，viewBox 220x220 留足安全边距）
  const RADIUS = 66;
  const CIRCUMFERENCE = 2 * Math.PI * RADIUS;

  const donutSegments = $derived.by(() => {
    let offset = 0;
    return activeDomains.map((d) => {
      const len = Math.max(2, d.share_ratio * CIRCUMFERENCE);
      const seg = {
        domain: d.domain,
        label: zh ? d.label_zh : d.label_en,
        color: DOMAIN_COLORS[d.domain] ?? "#C9A24B",
        monthly_minor: d.monthly_minor,
        share_ratio: d.share_ratio,
        count: d.subscription_count,
        dasharray: `${len.toFixed(2)} ${(CIRCUMFERENCE - len).toFixed(2)}`,
        dashoffset: (-offset).toFixed(2),
      };
      offset += d.share_ratio * CIRCUMFERENCE;
      return seg;
    });
  });

  const drilledDomain = $derived(
    selectedDomain ? ledger.domains.find((d) => d.domain === selectedDomain) ?? null : null,
  );

  const activePaidAccountIds = $derived(
    new Set(
      vaultStore.subscriptions
        .filter((sub) => sub.status === "active" || sub.status === "trial")
        .map((sub) => sub.account_id),
    ),
  );

  const subCycleById = $derived.by(() => {
    const m = new Map<string, string>();
    for (const sub of vaultStore.subscriptions) {
      if (sub.status === "active" || sub.status === "trial") {
        m.set(sub.id, sub.cycle);
        m.set(sub.account_id, sub.cycle);
      }
    }
    return m;
  });

  function formatCycleSuffix(cycle?: string): string {
    if (cycle === "yearly") return zh ? "年" : "yr";
    if (cycle === "quarterly") return zh ? "季" : "qtr";
    if (cycle === "one_time") return zh ? "买断" : "once";
    return zh ? "月" : "mo";
  }

  const drilledAccounts = $derived.by(() => {
    if (!selectedDomain) return [];
    return vaultStore.quickAccounts.filter(
      (a) =>
        a.service_domain === selectedDomain &&
        activePaidAccountIds.has(a.id) &&
        (appState.activeProfileId === "all" || a.profile_id === appState.activeProfileId),
    );
  });

  const accountDomainById = $derived.by(() => {
    const m = new Map<string, ServiceDomain>();
    for (const acc of vaultStore.quickAccounts) {
      m.set(acc.id, acc.service_domain);
    }
    return m;
  });

  // WO-UX-D2-01 · Wave 3 跨列悬停/焦点联动：左列扇区/图例/单卡负荷行 ↔ 右列 30 天续费项双向高亮
  let domainView = $state<"donut" | "stack">("donut");
  let hoverDomain = $state<ServiceDomain | null>(null);
  let hoverCardId = $state<string | null>(null);
  let hoverRenewalId = $state<string | null>(null);

  const renewalHoverItem = $derived(
    hoverRenewalId !== null
      ? ledger.upcoming_30d.find((i) => i.subscription_id === hoverRenewalId) ?? null
      : null,
  );

  const renewalHoverDomain = $derived<ServiceDomain | null>(
    renewalHoverItem !== null
      ? accountDomainById.get(renewalHoverItem.account_id) ?? renewalHoverItem.domain
      : null,
  );

  const linkDomain = $derived<ServiceDomain | null>(hoverDomain ?? renewalHoverDomain);
  const linkCard = $derived<string | null>(
    hoverCardId ?? renewalHoverItem?.payment_method_id ?? null,
  );
  const effectiveDomain = $derived<ServiceDomain | null>(selectedDomain ?? linkDomain);

  const stackDomains = $derived(
    [...donutSegments].sort((a, b) => b.monthly_minor - a.monthly_minor).slice(0, 4),
  );

  const linkAnnounce = $derived.by(() => {
    if (hoverRenewalId !== null)
      return zh ? "已高亮该续费项关联的服务域与扣款卡" : "Highlighted the domain and card linked to this renewal";
    if (hoverDomain !== null)
      return zh ? "已高亮该服务域在未来 30 天的续费项" : "Highlighted 30-day renewals for this domain";
    if (hoverCardId !== null)
      return zh ? "已高亮该扣款卡在未来 30 天的续费项" : "Highlighted 30-day renewals for this card";
    return "";
  });

  const maxCardMonthly = $derived(
    Math.max(1, ...ledger.card_loads.map((c) => c.monthly_minor)),
  );

  function toggleDomain(dom: ServiceDomain) {
    selectedDomain = selectedDomain === dom ? null : dom;
  }

  function cardDisplayName(id: string): string {
    const real = vaultStore.hydratedCards.find((c) => c.id === id);
    if (real) return `${real.bank_name} •••• ${real.last4}`;
    if (hasTauriRuntime()) {
      const ent = vaultStore.entities.find((e) => e.id === id);
      return ent ? ent.display_name : id;
    }
    return cardNameMap[id] ?? id;
  }
</script>

<div class="vl-wrap">
  <!-- 顶部 3 指标总览 + 币种一键折算 -->
  <section class="vl-kpi-bar" aria-label={zh ? "订阅总览指标" : "Ledger summary"}>
    <div class="vl-kpis">
      <div class="vl-kpi">
        <span class="vl-kpi-k">{zh ? "折算月度总支出" : "Monthly Total"}</span>
        <strong class="vl-kpi-v f-mono"><OdometerNumber value={formatDisambiguatedCurrency(ledger.monthly_total_minor, targetCurrency)} /></strong>
      </div>
      <div class="vl-kpi">
        <span class="vl-kpi-k">{zh ? "折算年度总支出" : "Yearly Total"}</span>
        <strong class="vl-kpi-v f-mono"><OdometerNumber value={formatDisambiguatedCurrency(ledger.yearly_total_minor, targetCurrency)} /></strong>
      </div>
      <div class="vl-kpi">
        <span class="vl-kpi-k">{zh ? "活跃订阅数" : "Active Subscriptions"}</span>
        <strong class="vl-kpi-v f-mono"><StaticNumericTransition value={ledger.active_count} /></strong>
      </div>
    </div>

    <div class="vl-curr-box">
      <div class="vl-curr-pills" role="group" aria-label={zh ? "折算币种" : "Display currency"}>
        {#each CURRENCIES as c (c)}
          <button
            type="button"
            class="vl-curr-btn f-mono"
            class:active={targetCurrency === c}
            onclick={() => { targetCurrency = c; }}
          >{c}</button>
        {/each}
      </div>
      <span class="vl-rate-note f-mono">
        {zh ? `本地基准汇率 · 1 USD = ¥${rates.USD.toFixed(2)}` : `Local base FX · 1 USD = ¥${rates.USD.toFixed(2)}`}
      </span>
    </div>
  </section>

  <!-- 主体双列：左（6 大域环图 + 单卡月度扣款负荷）| 右（未来 30 天续费时间轴） -->
  <div class="vl-grid">
    <!-- 左栏：6 大域 SVG 环图 & 二级子类下钻 + 单卡月度扣款负荷 -->
    <div class="vl-left-col" data-ledger-left="true">
    <section class="vl-card" aria-label={zh ? "6 大服务域支出占比" : "Spend by service domain"}>
      <header class="vl-card-head">
        <h3>{zh ? "6 大服务域支出占比" : "Spend by Service Domain"}</h3>
        <div class="vl-head-right">
          <div class="vl-view-toggle" role="group" aria-label={zh ? "占比视图切换" : "Spend view"}>
            <button
              type="button"
              class="vl-view-btn"
              class:active={domainView === "donut"}
              aria-pressed={domainView === "donut"}
              onclick={() => { domainView = "donut"; }}
            >{zh ? "环图" : "Donut"}</button>
            <button
              type="button"
              class="vl-view-btn"
              class:active={domainView === "stack"}
              aria-pressed={domainView === "stack"}
              onclick={() => { domainView = "stack"; }}
            >{zh ? "叠卡" : "Stack"}</button>
          </div>
          {#if drilledDomain}
            <button type="button" class="vl-back-btn" onclick={() => { selectedDomain = null; }}>
              <VaultIcon name="close" size={11} />
              <span>{zh ? "返回 6 域总览" : "Back to all"}</span>
            </button>
          {:else}
            <span class="vl-head-hint">{zh ? "点击扇区或图例下钻子类" : "Click slice to drill down"}</span>
          {/if}
        </div>
      </header>

      <div class="vl-donut-row">
        {#if domainView === "stack"}
          <div class="vl-stack-box" role="group" aria-label={zh ? "服务域支出叠卡" : "Domain spend stack"}>
            {#if stackDomains.length === 0}
              <div class="vl-empty">{zh ? "暂无支出占比" : "No spend yet"}</div>
            {:else}
              {#each stackDomains as seg, i (seg.domain)}
                <button
                  type="button"
                  class="vl-stack-card"
                  class:active={selectedDomain === seg.domain}
                  class:link-active={linkDomain === seg.domain}
                  style={`left:${i * 44}px; z-index:${stackDomains.length - i};`}
                  aria-label={`${seg.label} ${formatDisambiguatedCurrency(seg.monthly_minor, targetCurrency)} ${Math.round(seg.share_ratio * 100)}%`}
                  onclick={() => toggleDomain(seg.domain)}
                  onmouseenter={() => { hoverDomain = seg.domain; }}
                  onmouseleave={() => { hoverDomain = null; }}
                  onfocus={() => { hoverDomain = seg.domain; }}
                  onblur={() => { hoverDomain = null; }}
                >
                  <span class="vl-stack-strip" style={`background:${seg.color}`}></span>
                  <span class="vl-stack-body">
                    <span class="vl-stack-name">{seg.label}</span>
                    <span class="vl-stack-amt f-mono">{formatDisambiguatedCurrency(seg.monthly_minor, targetCurrency)} / {zh ? "月" : "mo"}</span>
                    <span class="vl-stack-pct f-mono">{Math.round(seg.share_ratio * 100)}% · {seg.count} {zh ? "项" : "items"}</span>
                  </span>
                </button>
              {/each}
            {/if}
          </div>
        {:else}
        <div class="vl-svg-box">
          <svg viewBox="0 0 220 220" width="188" height="188" role="img" aria-label={zh ? "服务域支出环图" : "Domain spend donut"}>
            <circle cx="110" cy="110" r={RADIUS} fill="none" stroke="var(--l-1)" stroke-width="24" />
            {#each donutSegments as seg (seg.domain)}
              <circle
                cx="110"
                cy="110"
                r={RADIUS}
                fill="none"
                stroke={seg.color}
                stroke-width={selectedDomain === seg.domain ? "28" : "24"}
                stroke-dasharray={seg.dasharray}
                stroke-dashoffset={seg.dashoffset}
                transform="rotate(-90 110 110)"
                opacity={effectiveDomain && effectiveDomain !== seg.domain ? 0.35 : 1}
                class="vl-arc"
                role="button"
                tabindex="0"
                aria-label={`${seg.label} ${formatDisambiguatedCurrency(seg.monthly_minor, targetCurrency)}`}
                onclick={() => toggleDomain(seg.domain)}
                onmouseenter={() => { hoverDomain = seg.domain; }}
                onmouseleave={() => { hoverDomain = null; }}
                onfocus={() => { hoverDomain = seg.domain; }}
                onblur={() => { hoverDomain = null; }}
                onkeydown={(e) => { if (!isImeComposing(e) && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); toggleDomain(seg.domain); } }}
              />
            {/each}
            <text x="110" y="103" text-anchor="middle" class="vl-center-k">{zh ? "月均总计" : "Monthly"}</text>
            <text x="110" y="123" text-anchor="middle" class="vl-center-v f-mono">
              {formatDisambiguatedCurrency(ledger.monthly_total_minor, targetCurrency)}
            </text>
          </svg>
        </div>
        {/if}

        <div class="vl-legend">
          {#each donutSegments as seg (seg.domain)}
            <button
              type="button"
              class="vl-leg-row"
              class:active={selectedDomain === seg.domain}
              class:link-active={linkDomain === seg.domain}
              class:link-dim={linkDomain !== null && linkDomain !== seg.domain}
              data-ledger-domain={seg.domain}
              onclick={() => toggleDomain(seg.domain)}
              onmouseenter={() => { hoverDomain = seg.domain; }}
              onmouseleave={() => { hoverDomain = null; }}
              onfocus={() => { hoverDomain = seg.domain; }}
              onblur={() => { hoverDomain = null; }}
            >
              <span class="vl-leg-dot" style={`background:${seg.color}`}></span>
              <span class="vl-leg-name">{seg.label}</span>
              <span class="vl-leg-pct f-mono">{Math.round(seg.share_ratio * 100)}%</span>
              <span class="vl-leg-amt f-mono">{formatDisambiguatedCurrency(seg.monthly_minor, targetCurrency)}</span>
            </button>
          {/each}
        </div>
      </div>

      {#if drilledDomain}
        <div class="vl-drill" data-drill-domain={drilledDomain.domain}>
          <div class="vl-drill-hd">
            <strong>{zh ? `${drilledDomain.label_zh} · 二级子类明细` : `${drilledDomain.label_en} · Subcategories`}</strong>
            <span class="f-mono">{formatDisambiguatedCurrency(drilledDomain.monthly_minor, targetCurrency)} / {zh ? "月" : "mo"}</span>
          </div>
          <div class="vl-sub-list">
            {#each drilledDomain.subcategories as sub (sub.subcategory)}
              <div class="vl-sub-row">
                <span class="vl-sub-name">{zh ? sub.label_zh : sub.label_en}</span>
                <span class="vl-sub-cnt f-mono">{sub.subscription_count} {zh ? "项" : "items"}</span>
                <span class="vl-sub-amt f-mono">{formatDisambiguatedCurrency(sub.monthly_minor, targetCurrency)}</span>
              </div>
            {/each}
          </div>
          {#if drilledAccounts.length > 0}
            <div class="vl-drill-chips">
              {#each drilledAccounts as acc (acc.id)}
                <span class="vl-acc-chip" data-drill-chip="true">
                  <BrandLogo platformId={acc.platform_id} domain={acc.domain} name={acc.display_name} size="sm" />
                  <span>{acc.display_name}</span>
                </span>
              {/each}
            </div>
          {/if}
        </div>
      {/if}
    </section>

      <section class="vl-card" aria-label={zh ? "单卡月度扣款负荷" : "Monthly load per card"} data-ledger-card-load="true">
        <header class="vl-card-head">
          <h3>{zh ? "单卡月度扣款负荷" : "Per-Card Monthly Load"}</h3>
          <span class="vl-head-hint">{zh ? "点击穿透筛选该卡账号" : "Click to filter"}</span>
        </header>

        <div class="vl-card-loads">
          {#each ledger.card_loads as load (load.payment_method_id)}
            {@const pct = Math.max(8, Math.round((load.monthly_minor / maxCardMonthly) * 100))}
            <button
              type="button"
              class="vl-load-row"
              class:link-active={linkCard === load.payment_method_id}
              class:link-dim={linkCard !== null && linkCard !== load.payment_method_id}
              data-load-card={load.payment_method_id}
              onclick={() => onFilterByCard?.(load.payment_method_id)}
              onmouseenter={() => { hoverCardId = load.payment_method_id; }}
              onmouseleave={() => { hoverCardId = null; }}
              onfocus={() => { hoverCardId = load.payment_method_id; }}
              onblur={() => { hoverCardId = null; }}
            >
              <div class="vl-load-top">
                <span class="vl-load-name">{cardDisplayName(load.payment_method_id)}</span>
                <span class="vl-load-meta f-mono">
                  {load.subscription_count} {zh ? "项" : "subs"} · <strong><OdometerNumber value={formatDisambiguatedCurrency(load.monthly_minor, targetCurrency)} /></strong> / {zh ? "月" : "mo"}
                </span>
              </div>
              <div class="vl-load-track">
                <div class="vl-load-fill" style={`width:${pct}%`}></div>
              </div>
            </button>
          {/each}
        </div>
      </section>
    </div>

    <!-- 右栏：未来 30 天续费时间轴 -->
    <div class="vl-right-col" data-ledger-right="true">
      <section class="vl-card" aria-label={zh ? "未来 30 天续费时间轴" : "Upcoming 30-day renewals"}>
        <header class="vl-card-head">
          <h3>{zh ? "未来 30 天续费时间轴" : "Upcoming 30-Day Renewals"}</h3>
          <span class="vl-head-hint f-mono">{ledger.upcoming_30d.length} {zh ? "笔" : "due"}</span>
        </header>

        <div class="vl-renewal-list">
          {#if ledger.upcoming_30d.length === 0}
            <div class="vl-empty">{zh ? "未来 30 天暂无待扣款订阅" : "No renewals due in 30 days"}</div>
          {:else}
            {#each ledger.upcoming_30d as item (item.subscription_id)}
              {@const itemDomain = accountDomainById.get(item.account_id) ?? item.domain}
              {@const isDomainMatch = selectedDomain !== null && itemDomain === selectedDomain}
              {@const isDomainDim = selectedDomain !== null && itemDomain !== selectedDomain}
              {@const isLinkMatch =
                hoverRenewalId === item.subscription_id ||
                (linkDomain !== null && itemDomain === linkDomain) ||
                (linkCard !== null && item.payment_method_id === linkCard)}
              {@const isLinkDim = !isLinkMatch && (linkDomain !== null || linkCard !== null)}
              <div
                class="vl-ren-row"
                class:urgent={item.days_until <= 7}
                class:domain-match={isDomainMatch}
                class:domain-dim={isDomainDim}
                class:link-match={isLinkMatch}
                class:link-dim={isLinkDim}
                role="option"
                aria-selected={isLinkMatch}
                tabindex="0"
                data-renewal-domain={itemDomain ?? ""}
                data-renewal-card={item.payment_method_id ?? ""}
                data-renewal-match={selectedDomain === null ? "none" : isDomainMatch ? "true" : "false"}
                data-link-match={isLinkMatch ? "true" : "false"}
                onmouseenter={() => { hoverRenewalId = item.subscription_id; }}
                onmouseleave={() => { hoverRenewalId = null; }}
                onfocus={() => { hoverRenewalId = item.subscription_id; }}
                onblur={() => { hoverRenewalId = null; }}
              >
                <BrandLogo platformId={item.platform_id} name={item.label} size="sm" />
                <div class="vl-ren-meta">
                  <div class="vl-ren-name">{item.label}</div>
                  <div class="vl-ren-sub f-mono">
                    {item.next_renewal_at.slice(0, 10)} · {item.payment_method_id ? cardDisplayName(item.payment_method_id) : "—"}
                  </div>
                </div>
                <span class="vl-ren-days f-mono" class:urgent={item.days_until <= 7}>
                  {item.days_until}D
                </span>
                <span class="vl-ren-amt f-mono">
                  {formatDisambiguatedCurrency(item.original_amount_minor, item.original_currency)} / {formatCycleSuffix(subCycleById.get(item.subscription_id) ?? subCycleById.get(item.account_id))}
                </span>
              </div>
            {/each}
          {/if}
        </div>
      </section>
    </div>
  </div>

  <!-- WO-UX-D2-01 · Spend Guard 情境归位：账本底沿通栏紧凑条（默认折叠，不打破双列齐平） -->
  <LedgerSpendGuardCard onBillCreated={() => { billRefreshToken += 1; }} />
  <SpendReconciliationPanel refreshToken={billRefreshToken} />

  <span class="vl-sr-only" aria-live="polite">{linkAnnounce}</span>
</div>

<style>
  .vl-wrap {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 16px 24px 20px;
    display: flex;
    flex-direction: column;
    gap: 16px;
  }

  /* 顶部 KPI 摘要：无外框直立主画布，底部极淡发丝基准线 */
  .vl-kpi-bar {
    display: flex;
    align-items: flex-end;
    justify-content: space-between;
    gap: 16px;
    padding: 4px 2px 16px;
    border: none;
    border-bottom: 1px solid var(--l-1);
    border-radius: 0;
    background: transparent;
    box-shadow: none;
    flex-wrap: wrap;
  }
  .vl-kpis {
    display: flex;
    align-items: baseline;
    gap: 36px;
  }
  .vl-kpi {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .vl-kpi-k {
    font-size: 11.5px;
    color: var(--t-3);
    letter-spacing: 0.01em;
  }
  .vl-kpi-v {
    font-size: 26px;
    font-weight: 600;
    line-height: 1.15;
    color: var(--t-1);
    font-variant-numeric: tabular-nums;
  }

  /* 右侧连续柔和凹槽币种分段滑槽 (Segmented Track) */
  .vl-curr-box {
    display: flex;
    flex-direction: column;
    align-items: flex-end;
    gap: 6px;
  }
  .vl-curr-pills {
    display: inline-flex;
    align-items: center;
    gap: 2px;
    padding: 3px;
    border-radius: 9px;
    background: var(--bg-in);
    border: none;
  }
  :global([data-theme="light"]) .vl-curr-pills {
    background: #E5DFD2;
  }
  .vl-curr-btn {
    height: 25px;
    padding: 0 10px;
    border: none;
    border-radius: 6px;
    background: transparent;
    color: var(--t-2);
    font-size: 11px;
    font-weight: 600;
    cursor: pointer;
    transition: background-color 140ms ease, color 140ms ease;
  }
  .vl-curr-btn:hover:not(.active) {
    color: var(--t-1);
    background: var(--hov);
  }
  .vl-curr-btn.active {
    background: var(--gold);
    color: var(--gold-ink);
  }
  .vl-rate-note {
    font-size: 11px;
    color: var(--t-3);
  }

  .vl-grid {
    display: grid;
    grid-template-columns: minmax(0, 1.06fr) minmax(0, 1fr);
    gap: 16px;
    align-items: stretch;
  }
  .vl-left-col,
  .vl-right-col {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }
  .vl-right-col > .vl-card {
    flex: 1;
  }

  /* L1 无重框柔和面块（与 W1 首页主面板同源） */
  .vl-card {
    border: 1px solid var(--l-1);
    border-radius: var(--r-hero, 14px);
    background: var(--bg-1);
    box-shadow: var(--dark-ridge);
    padding: 16px 18px;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }
  :global([data-theme="light"]) .vl-card {
    background: #F6F2EA;
    border: 1px solid rgba(26, 25, 23, 0.08);
    box-shadow: 0 2px 10px rgba(26, 25, 23, 0.035);
  }
  .vl-card-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .vl-card-head h3 {
    margin: 0;
    font-size: 13.5px;
    font-weight: 600;
    color: var(--t-1);
  }
  .vl-head-hint {
    font-size: 11px;
    color: var(--t-3);
  }
  .vl-back-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 24px;
    padding: 0 9px;
    border: none;
    border-radius: var(--r-control, 7px);
    background: var(--act);
    color: var(--gold);
    font-size: 11px;
    cursor: pointer;
  }
  .vl-head-right {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }
  .vl-view-toggle {
    display: inline-flex;
    align-items: center;
    gap: 2px;
    padding: 3px;
    border-radius: 9px;
    background: var(--bg-in);
    border: none;
  }
  :global([data-theme="light"]) .vl-view-toggle {
    background: #E5DFD2;
  }
  .vl-view-btn {
    height: 24px;
    padding: 0 10px;
    border: none;
    border-radius: 6px;
    background: transparent;
    color: var(--t-2);
    font-size: 11px;
    font-weight: 600;
    cursor: pointer;
    transition:
      background-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
  }
  .vl-view-btn:hover:not(.active) {
    color: var(--t-1);
    background: var(--hov);
  }
  .vl-view-btn.active {
    background: var(--gold);
    color: var(--gold-ink);
  }

  /* WO-UX-D2-01 · 叠卡视图：最多 4 张微缩服务域卡，横向叠放每卡露头 44px，纯 transform 微抬 */
  .vl-stack-box {
    flex: 0 0 282px;
    max-width: 100%;
    height: 188px;
    position: relative;
    min-width: 0;
  }
  .vl-stack-card {
    position: absolute;
    top: 10px;
    width: 150px;
    height: 168px;
    padding: 0;
    border: 1px solid var(--l-1);
    border-radius: 12px;
    background: var(--bg-1);
    color: var(--t-1);
    box-shadow: var(--dark-ridge);
    overflow: hidden;
    text-align: left;
    cursor: pointer;
    display: flex;
    flex-direction: column;
    transition:
      transform var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      border-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      opacity var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
  }
  :global([data-theme="light"]) .vl-stack-card {
    background: #F6F2EA;
    border: 1px solid rgba(26, 25, 23, 0.08);
    box-shadow: 0 2px 10px rgba(26, 25, 23, 0.05);
  }
  .vl-stack-card:hover,
  .vl-stack-card:focus-visible {
    transform: translateY(-6px);
  }
  .vl-stack-card.active {
    border-color: var(--gold);
    box-shadow: inset 0 0 0 1px var(--gold), var(--dark-ridge);
  }
  .vl-stack-card.link-active {
    border-color: var(--gold);
  }
  .vl-stack-strip {
    display: block;
    height: 8px;
    flex-shrink: 0;
  }
  .vl-stack-body {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 12px 14px;
    min-width: 0;
  }
  .vl-stack-name {
    font-size: 13px;
    font-weight: 600;
    color: var(--t-1);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .vl-stack-amt {
    font-size: 13px;
    font-weight: 600;
    color: var(--gold);
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }
  .vl-stack-pct {
    font-size: 11px;
    color: var(--t-3);
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }

  .vl-donut-row {
    display: flex;
    align-items: center;
    gap: 20px;
  }
  .vl-svg-box {
    flex-shrink: 0;
    display: flex;
    align-items: center;
    justify-content: center;
  }
  .vl-arc {
    cursor: pointer;
    transition: opacity var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
  }
  .vl-center-k {
    font-size: 11px;
    fill: var(--t-3);
  }
  .vl-center-v {
    font-size: 15px;
    font-weight: 600;
    fill: var(--t-1);
    font-variant-numeric: tabular-nums;
  }

  /* 支出占比右侧图例：彻底脱框，开放排印 + 极淡发丝分隔 */
  .vl-legend {
    flex: 1;
    display: flex;
    flex-direction: column;
    gap: 0;
    min-width: 0;
  }
  .vl-leg-row {
    display: grid;
    grid-template-columns: 10px minmax(0, 1fr) auto auto;
    align-items: center;
    gap: 10px;
    padding: 9px 10px;
    border: none;
    border-bottom: 1px solid var(--l-1);
    border-radius: 0;
    background: transparent;
    color: var(--t-1);
    font-size: 12.5px;
    text-align: left;
    cursor: pointer;
    transition:
      background-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      opacity var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      border-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
  }
  .vl-leg-row.link-active {
    background: var(--act);
    border-radius: var(--r-control, 7px);
    box-shadow: inset 2px 0 0 var(--gold);
  }
  .vl-leg-row.link-dim {
    opacity: 0.42;
  }
  .vl-leg-row:last-child {
    border-bottom: none;
  }
  .vl-leg-row:hover {
    background: var(--hov);
    border-radius: var(--r-control, 7px);
  }
  .vl-leg-row.active {
    background: var(--act);
    border-radius: var(--r-control, 7px);
  }
  .vl-leg-dot {
    width: 8px;
    height: 8px;
    border-radius: 99px;
  }
  .vl-leg-name {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-weight: 500;
  }
  .vl-leg-pct {
    font-size: 11.5px;
    color: var(--t-3);
    font-variant-numeric: tabular-nums;
  }
  .vl-leg-amt {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--t-1);
    font-variant-numeric: tabular-nums;
    min-width: 68px;
    text-align: right;
  }

  .vl-drill {
    border-top: 1px solid var(--l-1);
    padding-top: 12px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .vl-drill-hd {
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 12px;
    color: var(--t-1);
  }
  .vl-sub-list {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .vl-sub-row {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto auto;
    gap: 10px;
    padding: 6px 8px;
    border-radius: var(--r-micro, 5px);
    background: transparent;
    font-size: 11.5px;
  }
  .vl-sub-name { color: var(--t-1); font-weight: 500; }
  .vl-sub-cnt { color: var(--t-3); }
  .vl-sub-amt { color: var(--gold); font-weight: 600; font-variant-numeric: tabular-nums; }
  .vl-drill-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
  .vl-acc-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 3px 8px;
    border: none;
    border-radius: var(--r-micro, 5px);
    background: var(--bg-2);
    font-size: 11.5px;
    color: var(--t-1);
  }
  :global([data-theme="light"]) .vl-acc-chip {
    background: rgba(26, 25, 23, 0.05);
  }

  /* 未来 30 天续费时间轴：无框列表行 + 极淡水平发丝分隔 */
  .vl-renewal-list {
    display: flex;
    flex-direction: column;
    gap: 0;
  }
  .vl-ren-row {
    display: grid;
    grid-template-columns: auto minmax(0, 1fr) auto auto;
    align-items: center;
    gap: 12px;
    padding: 11px 10px;
    margin: 0 -10px;
    border: none;
    border-bottom: 1px solid var(--l-1);
    border-radius: 0;
    background: transparent;
    transition:
      opacity var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      background-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      border-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
  }
  .vl-ren-row:last-child {
    border-bottom: none;
  }
  .vl-ren-row:hover {
    background: var(--hov);
    border-radius: 8px;
  }
  .vl-ren-row.domain-match {
    border-radius: 8px;
    box-shadow: inset 2px 0 0 var(--gold);
    background: var(--act);
  }
  .vl-ren-row.domain-dim {
    opacity: 0.34;
  }
  .vl-ren-row.link-match {
    border-radius: 8px;
    box-shadow: inset 2px 0 0 var(--gold);
    background: var(--act);
    opacity: 1;
  }
  .vl-ren-row.link-dim {
    opacity: 0.42;
  }
  .vl-ren-row:focus-visible {
    outline: 1px solid var(--gold);
    outline-offset: -1px;
  }
  .vl-ren-meta {
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .vl-ren-name {
    font-size: 13px;
    font-weight: 600;
    color: var(--t-1);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .vl-ren-sub {
    font-size: 11px;
    color: var(--t-3);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  /* 倒计时天数脱框：常规项纯等宽排印；仅 <= 7D 临期保留无重框朱砂微芯片 */
  .vl-ren-days {
    font-size: 11.5px;
    min-width: 38px;
    text-align: center;
    padding: 2px 6px;
    border: none;
    border-radius: 0;
    background: transparent;
    color: var(--t-3);
    font-variant-numeric: tabular-nums;
  }
  .vl-ren-days.urgent {
    border: none;
    border-radius: var(--r-micro, 5px);
    background: rgba(212, 91, 91, 0.16);
    color: #F08080;
    font-weight: 600;
  }
  :global([data-theme="light"]) .vl-ren-days.urgent {
    background: rgba(185, 28, 28, 0.10);
    color: #A62626;
  }
  .vl-ren-amt {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--t-1);
    white-space: nowrap;
    min-width: 116px;
    text-align: right;
    font-variant-numeric: tabular-nums;
  }

  /* 单卡月度扣款负荷：撤除封闭内框，开放排印 + 4-5px 精致圆角轨道 */
  .vl-card-loads {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .vl-load-row {
    width: calc(100% + 16px);
    margin: 0 -8px;
    padding: 10px 8px;
    border: none;
    border-radius: var(--r-surface, 10px);
    background: transparent;
    text-align: left;
    cursor: pointer;
    display: flex;
    flex-direction: column;
    gap: 8px;
    transition:
      background-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      opacity var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      border-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
  }
  .vl-load-row:hover {
    background: var(--hov);
  }
  .vl-load-row.link-active {
    background: var(--act);
    box-shadow: inset 2px 0 0 var(--gold);
  }
  .vl-load-row.link-dim {
    opacity: 0.42;
  }
  .vl-load-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    font-size: 12.5px;
    color: var(--t-1);
  }
  .vl-load-name { font-weight: 600; }
  .vl-load-meta { font-size: 11.5px; color: var(--t-3); font-variant-numeric: tabular-nums; }
  .vl-load-meta strong { color: var(--t-1); }
  .vl-load-track {
    height: 5px;
    border-radius: 99px;
    background: var(--bg-in, var(--l-1));
    overflow: hidden;
  }
  :global([data-theme="light"]) .vl-load-track {
    background: rgba(26, 25, 23, 0.09);
  }
  .vl-load-fill {
    height: 100%;
    background: var(--gold);
    border-radius: 99px;
  }
  .vl-empty {
    padding: 18px;
    text-align: center;
    color: var(--t-3);
    font-size: 12px;
  }
  .vl-sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip: rect(0 0 0 0);
    white-space: nowrap;
  }
  @media (prefers-reduced-motion: reduce) {
    .vl-arc,
    .vl-leg-row,
    .vl-ren-row,
    .vl-load-row,
    .vl-view-btn,
    .vl-stack-card {
      transition: none;
    }
    .vl-stack-card:hover,
    .vl-stack-card:focus-visible {
      transform: none;
    }
  }
</style>
