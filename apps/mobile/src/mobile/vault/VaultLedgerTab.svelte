<script lang="ts">
  import { OdometerNumber, StaticNumericTransition } from "@anchor/shared-ui";
  import MobileBrandBadge from "@mobile/primitives/MobileBrandBadge.svelte";
  import ConnectedButtonGroup from "@mobile/primitives/ConnectedButtonGroup.svelte";
  import SwipeActionRow from "@mobile/primitives/SwipeActionRow.svelte";
  import { getServiceDomainLabel } from "@shared/registry/categoryTaxonomy";
  import {
    vaultStore,
    getScopedLedgerReport,
  } from "@shared/stores/vaultStore.svelte";
  import {
    convertMinorAmount,
    SUPPORTED_CURRENCIES,
    toMonthlyMinor,
  } from "@shared/vault/billingLedger";
  import type { BillingCycle, CurrencyCode, ServiceDomain } from "@shared/types";
  import {
    getScopedCards,
  } from "@mobile/stores/mobileAssetsStore.svelte";
  import {
    mobileState,
    jumpToVaultByCard,
    openSheet,
  } from "@mobile/stores/mobileState.svelte";
  import { triggerHaptic } from "@mobile/native/androidBridge";
  import { formatDisambiguatedCurrency } from "@shared/vault/currencyDisplay";

  const DOMAIN_COLORS: Record<ServiceDomain, string> = {
    workspace: "#CAA862",
    infrastructure: "#72AEE0",
    media: "#C97A63",
    commerce: "#5DB882",
    finance: "#DDA346",
    social: "#9A84D6",
  };

  const currency = $derived<CurrencyCode>(mobileState.ledgerCurrency);
  let selectedDomain = $state<ServiceDomain | null>(null);
  let ledgerView = $state<"donut" | "stack">("donut");
  let selectedCardId = $state<string | null>(null);

  const scopeId = $derived(mobileState.activeProfileId ?? "all");
  const report = $derived(getScopedLedgerReport(scopeId, currency));
  const cards = $derived(getScopedCards(mobileState.activeProfileId));

  const nonZeroDomains = $derived(
    report.domains.filter((d) => d.monthly_minor > 0 && d.subscription_count > 0),
  );

  // SVG 环图分段（半径 54，周长 339.29）
  const CIRC = 2 * Math.PI * 54;
  const donutSegments = $derived.by(() => {
    const total = Math.max(1, report.monthly_total_minor);
    let offset = 0;
    return nonZeroDomains.map((d) => {
      const frac = d.monthly_minor / total;
      const len = Math.max(4, frac * CIRC - 3);
      const seg = {
        domain: d.domain,
        label: getServiceDomainLabel(d.domain, "zh"),
        count: d.subscription_count,
        monthlyMinor: d.monthly_minor,
        color: DOMAIN_COLORS[d.domain] || "#CAA862",
        length: len,
        dashArray: `${len} ${CIRC}`,
        dashOffset: -offset,
      };
      offset += frac * CIRC;
      return seg;
    });
  });

  // 选中服务域后，严格筛选该域下的活跃付费订阅（1-to-1 等于 subscription_count，绝不混入免费账号）
  const drilledPaidSubs = $derived.by(() => {
    if (!selectedDomain) return [];
    const scopedAccountIds = new Set(
      vaultStore.quickAccounts
        .filter((a) => scopeId === "all" || a.profile_id === scopeId)
        .map((a) => a.id),
    );
    return vaultStore.subscriptions
      .filter((s) => s.status === "active" || s.status === "trial")
      .filter((s) => scopeId === "all" || scopedAccountIds.has(s.account_id))
      .filter((s) => {
        const acc = vaultStore.quickAccounts.find((a) => a.id === s.account_id);
        const dom = s.service_domain ?? acc?.service_domain;
        return dom === selectedDomain;
      })
      .map((s) => {
        const acc = vaultStore.quickAccounts.find((a) => a.id === s.account_id);
        const converted = convertMinorAmount(s.amount_minor, s.currency, currency);
        return {
          ...s,
          accountName: acc?.display_name || s.label,
          platformId: s.platform_id || acc?.platform_id || "custom",
          monthlyMinor: toMonthlyMinor(converted, s.cycle),
        };
      });
  });

  const maxCardMonthly = $derived(
    Math.max(
      1,
      ...cards.map(
        (c) => report.card_loads.find((bc) => bc.payment_method_id === c.id)?.monthly_minor ?? 0,
      ),
    ),
  );

  function cycleText(cycle: BillingCycle): string {
    return cycle === "yearly" ? "/年" : cycle === "quarterly" ? "/季" : cycle === "one_time" ? "一次性" : "/月";
  }

  function toggleDomainDrill(dom: ServiceDomain): void {
    selectedDomain = selectedDomain === dom ? null : dom;
    triggerHaptic("tick");
  }

  // 叠卡视图：按月支出降序严格封顶 4 张（对齐桌面 FocusCardDeckMaxVisible 口径）
  const stackDomains = $derived(
    [...nonZeroDomains].sort((a, b) => b.monthly_minor - a.monthly_minor).slice(0, 4),
  );

  const selectedCard = $derived(cards.find((c) => c.id === selectedCardId) ?? null);
  const linkedUpcomingCount = $derived(
    selectedCardId
      ? report.upcoming_30d.filter((u) => u.payment_method_id === selectedCardId).length
      : 0,
  );
  const ledgerLiveText = $derived.by(() => {
    if (selectedCard) {
      return `已轻触尾号 ${selectedCard.tail4} 的卡，未来 30 天续费中 ${linkedUpcomingCount} 项归属此卡并已高亮`;
    }
    if (selectedDomain) {
      return `已选中${getServiceDomainLabel(selectedDomain, "zh")}，显示 ${drilledPaidSubs.length} 项精确付费明细`;
    }
    return "";
  });

  function toggleLedgerView(view: "donut" | "stack"): void {
    ledgerView = view;
  }

  function toggleCardLink(cardId: string): void {
    selectedCardId = selectedCardId === cardId ? null : cardId;
    triggerHaptic("tick");
  }
</script>

<div class="space-y-4" data-testid="vault-ledger-tab" data-ledger-currency={currency}>
  <!-- 1. 多币种 KPI 主卡 -->
  <section
    class="rounded-[var(--mr-card,24px)] p-4 space-y-3.5 specular-card"
    style="background-color: var(--surface);"
    data-ledger-kpi
  >
    <div class="flex items-center justify-between gap-2">
      <span class="text-[12px] font-semibold tracking-wider" style="color: var(--ink-muted);">
        月均经常性支出
      </span>
      <span class="text-[12px] font-semibold mono" style="color: var(--accent);">
        {report.active_count} 项活跃订阅
      </span>
    </div>

    <div>
      <div class="text-[30px] font-semibold mono tracking-tight leading-none flex items-baseline" style="color: var(--ink);" data-ledger-monthly-total>
        <OdometerNumber value={formatDisambiguatedCurrency(report.monthly_total_minor, currency)} />
        <span class="text-[13px] font-medium ml-1" style="color: var(--ink-muted);">/月</span>
      </div>
      <div class="text-[12px] mono mt-1.5" style="color: var(--ink-secondary);">
        折合年支出 <StaticNumericTransition value={`${formatDisambiguatedCurrency(report.yearly_total_minor, currency)}/年`} /> · 本地静态基准汇率
      </div>
    </div>

    <!-- 12 币种双行紧凑选币网格（每键 >= 48px 触控热区） -->
    <div
      class="grid grid-cols-4 sm:grid-cols-6 gap-[2px] p-[2px] rounded-[18px] border w-full"
      style="background-color: var(--surface-well); border-color: var(--hairline);"
      role="group"
      aria-label="账本币种切换"
      data-testid="ledger-currency-group"
      data-ledger-currency-track
    >
      {#each SUPPORTED_CURRENCIES as cur (cur)}
        {@const selected = currency === cur}
        <button
          type="button"
          class="min-h-[48px] min-w-0 rounded-full flex items-center justify-center text-[12px] font-semibold mono"
          style="
            background-color: {selected ? 'var(--accent)' : 'transparent'};
            color: {selected ? 'var(--accent-ink)' : 'var(--ink-secondary)'};
            transition:
              background-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
              color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
          "
          aria-pressed={selected}
          onclick={() => {
            triggerHaptic("tick");
            mobileState.ledgerCurrency = cur;
          }}
          data-connected-option={cur}
        >{cur}</button>
      {/each}
    </div>
  </section>

  <!-- 2. 6 大服务域支出环图 + 精确付费下钻 -->
  <section
    class="rounded-[var(--mr-card,24px)] p-4 space-y-3.5 specular-card"
    style="background-color: var(--surface);"
    data-ledger-donut-card
  >
    <div class="flex items-center justify-between gap-2">
      <span class="text-[13px] font-semibold">服务域支出分布（点击下钻）</span>
      <div class="flex items-center gap-1.5 shrink-0">
        <div class="w-[128px]" data-ledger-view-switch>
          <ConnectedButtonGroup
            options={[
              { id: "donut", label: "环图" },
              { id: "stack", label: "叠卡" },
            ]}
            value={ledgerView}
            onChange={(id) => toggleLedgerView(id as "donut" | "stack")}
            ariaLabel="账本视图切换"
            testId="ledger-view-group"
          />
        </div>
        {#if selectedDomain}
          <button
            type="button"
            class="touch-target min-h-[48px] px-3 rounded-[var(--mr-control,12px)] text-[12px] font-semibold m3-press"
            style="color: var(--accent);"
            onclick={() => (selectedDomain = null)}
          >
            清除选中
          </button>
        {/if}
      </div>
    </div>

    {#if ledgerView === "donut"}
    <div class="flex items-center gap-4" data-ledger-donut>
      <svg width="140" height="140" viewBox="0 0 132 132" class="shrink-0" shape-rendering="geometricPrecision">
        <circle cx="66" cy="66" r="54" fill="none" stroke="var(--hairline)" stroke-width="14" />
        <g transform="rotate(-90 66 66)">
          {#each donutSegments as seg (seg.domain)}
            <circle
              class="ledger-donut-seg"
              cx="66"
              cy="66"
              r="54"
              fill="none"
              stroke={seg.color}
              stroke-width={selectedDomain === seg.domain ? "16" : "13"}
              stroke-dasharray={seg.dashArray}
              stroke-dashoffset={seg.dashOffset}
              stroke-linecap="round"
              style="
                opacity: {selectedDomain && selectedDomain !== seg.domain ? 0.3 : 1};
                cursor: pointer;
                --seg-from: {seg.dashOffset + seg.length};
                --seg-to: {seg.dashOffset};
              "
              role="button"
              tabindex="0"
              aria-label={`查看 ${seg.label} 付费明细`}
              onclick={() => toggleDomainDrill(seg.domain)}
              onkeydown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  toggleDomainDrill(seg.domain);
                }
              }}
            />
          {/each}
        </g>
        <text x="66" y="63" text-anchor="middle" fill="var(--ink)" font-size="13" font-weight="700">
          {nonZeroDomains.length} 域
        </text>
        <text x="66" y="80" text-anchor="middle" fill="var(--ink-muted)" font-size="12">
          付费占比
        </text>
      </svg>

      <div class="flex-1 min-w-0 divide-y" style="--tw-divide-opacity: 1;">
        {#each donutSegments as seg (seg.domain)}
          <button
            type="button"
            class="w-full min-h-[48px] px-2 py-2 flex items-center justify-between gap-2 text-left border-b last:border-b-0 m3-press rounded-[8px]"
            style="
              background-color: {selectedDomain === seg.domain ? 'var(--accent-soft)' : 'transparent'};
              border-color: var(--hairline);
            "
            onclick={() => toggleDomainDrill(seg.domain)}
            data-ledger-domain-btn={seg.domain}
            data-domain-sub-count={seg.count}
          >
            <div class="flex items-center gap-2 min-w-0">
              <span class="h-2.5 w-2.5 rounded-full shrink-0" style="background-color: {seg.color};"></span>
              <span class="text-[12px] font-semibold truncate">{seg.label}</span>
              <span class="text-[12px] mono" style="color: var(--ink-muted);">{seg.count} 项</span>
            </div>
            <span class="text-[12px] mono font-semibold whitespace-nowrap">
              {formatDisambiguatedCurrency(seg.monthlyMinor, currency)}
            </span>
          </button>
        {/each}
      </div>
    </div>

    {:else}
      <!-- 叠卡视图：封顶 4 张，每级露头 48px（64px 卡高 - 16px 叠压，>=40px 且触控达标），轻触走既有域下钻 -->
      <div
        class="relative"
        style="height: {stackDomains.length > 0 ? 64 + (stackDomains.length - 1) * 48 : 0}px;"
        data-ledger-stack
      >
        {#if stackDomains.length === 0}
          <div class="text-[12.5px] py-2" style="color: var(--ink-muted);">暂无付费订阅支出</div>
        {:else}
          {#each stackDomains as seg, idx (seg.domain)}
            <button
              type="button"
              class="ledger-stack-card absolute inset-x-0 top-0 w-full h-[64px] px-3.5 flex items-center justify-between gap-2 text-left rounded-[var(--mr-control,12px)] border m3-press"
              style="
                z-index: {10 - idx};
                transform: translate3d(0, {idx * 48}px, 0);
                background-color: {selectedDomain === seg.domain ? 'var(--accent-soft)' : 'var(--surface-elevated)'};
                border-color: {selectedDomain === seg.domain ? 'var(--accent)' : 'var(--hairline)'};
              "
              aria-pressed={selectedDomain === seg.domain}
              onclick={() => toggleDomainDrill(seg.domain)}
              data-ledger-stack-card={seg.domain}
              data-stack-peek="48"
              data-domain-sub-count={seg.subscription_count}
            >
              <span class="flex items-center gap-2 min-w-0">
                <span class="h-2.5 w-2.5 rounded-full shrink-0" style="background-color: {DOMAIN_COLORS[seg.domain] || '#CAA862'};"></span>
                <span class="text-[12.5px] font-semibold truncate">{getServiceDomainLabel(seg.domain, "zh")}</span>
                <span class="text-[12px] mono" style="color: var(--ink-muted);">{seg.subscription_count} 项</span>
              </span>
              <span class="text-[12.5px] mono font-semibold whitespace-nowrap">
                {formatDisambiguatedCurrency(seg.monthly_minor, currency)}
              </span>
            </button>
          {/each}
        {/if}
      </div>
    {/if}

    <!-- 精确付费下钻芯片（严格等于 subscription_count） -->
    {#if selectedDomain}
      <div class="pt-2.5 border-t space-y-2" style="border-color: var(--hairline);" data-ledger-drill-list={selectedDomain}>
        <div class="text-[12px] font-semibold" style="color: var(--accent);">
          {getServiceDomainLabel(selectedDomain, "zh")} · 精确付费明细（{drilledPaidSubs.length} 项）
        </div>
        <div class="flex flex-wrap gap-1.5">
          {#each drilledPaidSubs as item (item.id)}
            <button
              type="button"
              class="min-h-[48px] rounded-[var(--mr-control,12px)] px-3 py-1.5 flex items-center gap-2 text-left m3-press"
              style="background-color: var(--surface-elevated);"
              onclick={() => {
                mobileState.selectedAccountId = item.account_id;
                openSheet("account_detail");
              }}
              data-drill-sub-chip={item.id}
            >
              <MobileBrandBadge platformId={item.platformId} size="sm" />
              <span class="text-[12px] font-semibold">{item.accountName}</span>
              <span class="text-[12px] mono font-semibold whitespace-nowrap" style="color: var(--accent);">
                {formatDisambiguatedCurrency(item.amount_minor, item.currency)}{cycleText(item.cycle)}
              </span>
            </button>
          {/each}
        </div>
      </div>
    {/if}
  </section>

  <!-- 3. 单卡月度扣款负荷（与 mobileAssetsStore 严格同源） -->
  <section
    class="rounded-[var(--mr-card,24px)] p-4 space-y-2.5 specular-card"
    style="background-color: var(--surface);"
    data-ledger-card-loads
  >
    <div class="text-[13px] font-semibold">单卡月度扣款负荷（轻触联动下方续费 · 目录按钮穿透）</div>
    {#if selectedCard}
      <div class="text-[12px]" style="color: var(--accent);" data-ledger-selected-card-hint>
        已联动尾号 {selectedCard.tail4} 的卡，下方续费已同步高亮，再次轻触取消
      </div>
    {/if}
    <div class="divide-y" style="border-color: var(--hairline);">
      {#each cards as card (card.id)}
        {@const load = report.card_loads.find((b) => b.payment_method_id === card.id)}
        {@const mMinor = load?.monthly_minor ?? 0}
        {@const pct = Math.min(100, Math.round((mMinor / maxCardMonthly) * 100))}
        {@const isLinkedCard = selectedCardId === card.id}
        <div class="border-b last:border-b-0" style="border-color: var(--hairline);">
          <SwipeActionRow
            bleed={16}
            ariaLabel={`${card.bankName} 尾号 ${card.tail4} 快捷操作`}
            testId={`ledger-card-swipe-${card.id}`}
          >
          <button
            type="button"
            class="ledger-linkable w-full min-w-0 min-h-[52px] py-3 px-2 text-left space-y-2 rounded-[var(--mr-control,12px)] border m3-press"
            style="
              background-color: {isLinkedCard ? 'var(--accent-soft)' : 'transparent'};
              border-color: {isLinkedCard ? 'var(--accent)' : 'transparent'};
            "
            aria-pressed={isLinkedCard}
            onclick={() => toggleCardLink(card.id)}
            data-ledger-card-row={card.id}
            data-card-linked={isLinkedCard ? "true" : "false"}
          >
            <div class="flex items-center justify-between gap-2">
              <div class="flex items-center gap-1.5 min-w-0">
                <span class="text-[13px] font-semibold truncate">{card.bankName}</span>
                <span class="text-[12px] mono font-semibold shrink-0 whitespace-nowrap" style="color: var(--ink-secondary);" data-card-tail4={card.tail4}>•••• {card.tail4}</span>
              </div>
              <span class="text-[12.5px] mono font-semibold shrink-0 whitespace-nowrap">
                {formatDisambiguatedCurrency(mMinor, currency)}/月
              </span>
            </div>
            <div class="h-[5px] w-full rounded-full overflow-hidden" style="background-color: var(--surface-well);">
              <div
                class="h-full rounded-full"
                style="
                  width: {pct}%;
                  background-color: {card.status === 'expired' ? 'var(--err)' : 'var(--accent)'};
                "
              ></div>
            </div>
            {#if card.status === "expired"}
              <div class="flex items-center text-[12px]" style="color: var(--err);">
                <span class="rounded px-1.5 py-0.5 text-[12px] font-semibold" style="background-color: var(--err-soft); color: var(--err);">已过期 · 建议尽快换绑</span>
              </div>
            {/if}
          </button>
            {#snippet actions()}
              <button
                type="button"
                class="touch-target min-h-[48px] min-w-[48px] shrink-0 self-center px-2 rounded-[var(--mr-control,12px)] text-[12px] font-semibold m3-press"
                style="background-color: var(--surface-elevated); color: var(--accent); border: 1px solid var(--hairline);"
                aria-label={`穿透到 ${card.bankName} 目录`}
                onclick={() => jumpToVaultByCard(card.id)}
                data-ledger-card-jump={card.id}
              >
                目录 ›
              </button>
            {/snippet}
          </SwipeActionRow>
        </div>
      {/each}
    </div>
  </section>

  <!-- 4. 未来 30 天续费时间轴 -->
  <section
    class="rounded-[var(--mr-card,24px)] p-4 space-y-2.5 specular-card"
    style="background-color: var(--surface);"
    data-ledger-upcoming
  >
    <div class="text-[13px] font-semibold">未来 30 天续费时间轴（{report.upcoming_30d.length}）</div>
    {#if report.upcoming_30d.length === 0}
      <div class="text-[12.5px] py-2" style="color: var(--ink-muted);">未来 30 天暂无待扣款订阅</div>
    {:else}
      <div class="divide-y" style="border-color: var(--hairline);">
        {#each report.upcoming_30d as up (up.subscription_id)}
          {@const urgent = up.days_until <= 7}
          {@const card = cards.find((c) => c.id === up.payment_method_id)}
          {@const rawSub = vaultStore.subscriptions.find((s) => s.id === up.subscription_id)}
          {@const linkedToSelectedCard = Boolean(selectedCardId) && up.payment_method_id === selectedCardId}
          {@const dimmedBySelectedCard = Boolean(selectedCardId) && !linkedToSelectedCard}
          <button
            type="button"
            class="ledger-linkable min-h-[56px] w-full py-2.5 px-2 flex items-center justify-between gap-2 text-left border-b last:border-b-0 m3-press"
            style="
              background-color: {linkedToSelectedCard ? 'var(--accent-soft)' : 'transparent'};
              border-color: {linkedToSelectedCard ? 'var(--accent)' : 'var(--hairline)'};
              opacity: {dimmedBySelectedCard ? 0.42 : 1};
            "
            onclick={() => {
              mobileState.selectedAccountId = up.account_id;
              openSheet("account_detail");
            }}
            data-upcoming-item={up.subscription_id}
            data-upcoming-linked={linkedToSelectedCard ? "true" : "false"}
            data-upcoming-dimmed={dimmedBySelectedCard ? "true" : "false"}
          >
            <div class="flex items-center gap-2.5 min-w-0">
              <MobileBrandBadge platformId={up.platform_id || "custom"} size="sm" />
              <div class="min-w-0">
                <div class="text-[13px] font-semibold truncate">{up.label}</div>
                <div class="text-[12px] mono truncate" style="color: var(--ink-muted);">
                  {up.next_renewal_at.slice(0, 10)}{card ? ` · 尾号 ${card.tail4}` : ""}
                </div>
              </div>
            </div>
            <div class="text-right shrink-0 space-y-0.5">
              <div class="text-[12.5px] mono font-semibold whitespace-nowrap" data-upcoming-amount>
                {formatDisambiguatedCurrency(up.original_amount_minor, up.original_currency)}{cycleText(rawSub?.cycle ?? 'monthly')}
              </div>
              <span
                class="inline-block rounded-[var(--mr-micro,6px)] {urgent ? 'px-2 py-0.5' : ''} text-[12px] font-semibold mono"
                style="
                  background-color: {urgent ? 'var(--err-soft)' : 'transparent'};
                  color: {urgent ? 'var(--err)' : 'var(--ink-secondary)'};
                "
              >
                {up.days_until}D
              </span>
            </div>
          </button>
        {/each}
      </div>
    {/if}
  </section>

  <div class="ledger-sr-only" aria-live="polite" data-ledger-live>{ledgerLiveText}</div>
</div>

<style>
  .ledger-linkable {
    transition:
      opacity var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      border-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      transform var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
  }
  .ledger-stack-card {
    transition:
      opacity var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      border-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      transform var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
  }
  .ledger-donut-seg {
    animation: ledgerDonutDraw var(--av-t4, 360ms) var(--av-ease-sweep, cubic-bezier(0.25, 0.1, 0.25, 1)) both;
  }
  @keyframes ledgerDonutDraw {
    from {
      stroke-dashoffset: var(--seg-from);
    }
    to {
      stroke-dashoffset: var(--seg-to);
    }
  }
  .ledger-sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    margin: -1px;
    padding: 0;
    overflow: hidden;
    clip: rect(0, 0, 0, 0);
    white-space: nowrap;
    border: 0;
  }
  @media (prefers-reduced-motion: reduce) {
    .ledger-linkable,
    .ledger-stack-card {
      transition: none;
    }
    .ledger-donut-seg {
      animation: none !important;
    }
  }
</style>
