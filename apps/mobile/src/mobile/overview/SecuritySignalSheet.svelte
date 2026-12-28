<script lang="ts">
  import { untrack } from "svelte";
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import MobileSecurityRadar, {
    type MobileRadarAxisMetric,
  } from "@mobile/overview/MobileSecurityRadar.svelte";
  import {
    EquilibriumSweep,
    StaticNumericTransition,
    beginGestureBudget,
    dispatchBehavior,
  } from "@anchor/shared-ui";
  import { computeVaultSecurityAudit } from "@shared/stores/vaultStore.svelte";
  import {
    applyMobileAuditDisposition,
    clearMobileAuditDisposition,
    getMobileAuditNowMs,
    mobileAuditDispositionState,
    resolveMobileFindingDisposition,
    summarizeMobileVaultDispositions,
  } from "@mobile/stores/mobileAuditDispositionStore.svelte";
  import {
    mobileState,
    closeTopSheet,
    showMobileToast,
  } from "@mobile/stores/mobileState.svelte";
  import {
    syncPhysicsAuditTelemetry,
    triggerHaptic,
  } from "@mobile/native/androidBridge";

  const RADAR_RULE_DEFS = [
    { rule: "weak-password", label: "密码强度" },
    { rule: "reused-password", label: "跨站复用" },
    { rule: "card-expiry", label: "支付卡效期" },
    { rule: "cross-profile-conflict", label: "档案隔离" },
    { rule: "recovery-backup", label: "找回备援" },
    { rule: "mfa-posture", label: "多因护盾" },
  ] as const;

  const isOpen = $derived(mobileState.sheetStack.at(-1) === "security_signal");
  const audit = $derived(
    computeVaultSecurityAudit(mobileState.activeProfileId ?? "all", "zh"),
  );

  // Track clockOffsetMs & dispositions reactively
  const effectiveNowMs = $derived.by(() => {
    void mobileAuditDispositionState.clockOffsetMs;
    return getMobileAuditNowMs();
  });

  const resolvedRows = $derived.by(() => {
    void mobileAuditDispositionState.dispositions;
    return audit.items.map((item) => {
      const eff = resolveMobileFindingDisposition(item, effectiveNowMs);
      return { item, eff };
    });
  });

  const summary = $derived.by(() => {
    void mobileAuditDispositionState.dispositions;
    return summarizeMobileVaultDispositions(audit.items, effectiveNowMs);
  });

  const needsActionCount = $derived(summary.needsActionCount);
  const isEquilibrium = $derived(needsActionCount === 0);

  const radarAxes = $derived.by<MobileRadarAxisMetric[]>(() => {
    return RADAR_RULE_DEFS.map((def) => {
      const matched = resolvedRows.filter(
        (r) =>
          r.item.rule_id === def.rule && r.eff.state === "needs_action",
      );
      const hasHigh = matched.some((r) => r.item.severity === "high");
      const penalty = matched.reduce(
        (acc, r) => acc + (r.item.severity === "high" ? 0.42 : 0.24),
        0,
      );
      return {
        rule: def.rule,
        label: def.label,
        integrity: Math.max(0.26, 1 - penalty),
        activeCount: matched.length,
        hasHigh,
      };
    });
  });

  const orderScore = $derived.by(() => {
    if (isEquilibrium) return 100;
    const avg =
      radarAxes.reduce((acc, a) => acc + a.integrity, 0) /
      Math.max(1, radarAxes.length);
    return Math.max(12, Math.min(99, Math.round(avg * 100)));
  });

  let prevNeedsAction = $state<number | null>(null);
  let sweepActive = $state(false);
  let sweepSeq = $state(0);

  $effect(() => {
    const cur = needsActionCount;
    const openNow = isOpen;
    untrack(() => {
      if (!openNow) {
        prevNeedsAction = cur;
        return;
      }
      if (prevNeedsAction !== null && prevNeedsAction > 0 && cur === 0) {
        sweepSeq += 1;
        sweepActive = true;
        const gid = beginGestureBudget(`mobile:audit:equilibrium:${sweepSeq}`);
        dispatchBehavior("resolve", {
          gestureId: gid,
          target: "mobile-security-radar",
        });
        syncPhysicsAuditTelemetry();
      } else if (cur > 0) {
        sweepActive = false;
      }
      prevNeedsAction = cur;
    });
  });

  function badgeMeta(eff: (typeof resolvedRows)[number]["eff"]): {
    text: string;
    bg: string;
    color: string;
  } {
    if (eff.resurfaced) {
      return {
        text: eff.resurfaceReason === "hash_changed" ? "指纹变动重浮" : "延期到期重浮",
        bg: "var(--err-soft)",
        color: "var(--err)",
      };
    }
    if (eff.state === "accepted") {
      return { text: "已接受风险", bg: "var(--surface)", color: "var(--ink-secondary)" };
    }
    if (eff.state === "deferred") {
      return { text: "已延期 30 天", bg: "var(--surface)", color: "var(--ink-secondary)" };
    }
    return { text: "待处理", bg: "var(--warn-soft)", color: "var(--warn)" };
  }

  function handleAccept(item: (typeof audit.items)[number]): void {
    applyMobileAuditDisposition(item, "accepted");
    triggerHaptic("click");
    showMobileToast(`已接受风险：${item.title}`, "default", 2200);
  }

  function handleDefer(item: (typeof audit.items)[number]): void {
    applyMobileAuditDisposition(item, "deferred", { deferDays: 30 });
    triggerHaptic("click");
    showMobileToast(`已延期 30 天复查：${item.title}`, "default", 2200);
  }

  function handleRestore(item: (typeof audit.items)[number]): void {
    clearMobileAuditDisposition(item.id);
    triggerHaptic("tick");
    showMobileToast(`已恢复待处理：${item.title}`, "default", 2000);
  }
</script>

<DetentSheet
  open={isOpen}
  title="本地安全体检报告"
  subtitle={`秩序评分 ${orderScore} · 6 维本地规则实时核验`}
  initialDetent={92}
  onClose={() => closeTopSheet()}
  testId="security-signal-sheet"
>
  <div
    class="space-y-3 pb-6"
    data-mobile-audit-sheet="true"
    data-audit-needs-action={String(needsActionCount)}
    data-audit-equilibrium={isEquilibrium ? "true" : "false"}
  >
    <!-- 1. 六轴精密时计雷达 -->
    <MobileSecurityRadar
      axes={radarAxes}
      score={orderScore}
      equilibrium={isEquilibrium}
      statusLabel={summary.statusLabelZh}
      theme={mobileState.theme}
    />

    <!-- 2. 归零均衡态单次 EquilibriumSweep -->
    {#if isEquilibrium}
      <div
        class="relative overflow-hidden rounded-[16px] px-3.5 py-2.5 flex items-center gap-2 text-[13px] font-semibold"
        style="background-color: var(--ok-soft); color: var(--ok);"
        data-mobile-audit-sweep
      >
        <EquilibriumSweep
          active={sweepActive || isEquilibrium}
          triggerKey={sweepSeq}
          theme={mobileState.theme}
        />
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true">
          <path d="M20 6 9 17l-5-5" />
        </svg>
        <span>{summary.statusLabelZh}</span>
      </div>
    {/if}

    <!-- 3. 五态处置计数汇总条（StaticNumericTransition 零抖动） -->
    <div
      class="grid grid-cols-4 gap-1.5 px-1 py-2 text-center border-b"
      style="border-color: var(--hairline);"
    >
      <div>
        <div class="text-[12px]" style="color: var(--ink-muted);">待处理</div>
        <div
          class="text-[14px] font-bold mono"
          style="color: {needsActionCount > 0 ? 'var(--err)' : 'var(--ok)'};"
        >
          <StaticNumericTransition value={needsActionCount} />
        </div>
      </div>
      <div>
        <div class="text-[12px]" style="color: var(--ink-muted);">已接受</div>
        <div class="text-[14px] font-bold mono" style="color: var(--ink);">
          <StaticNumericTransition value={summary.acceptedCount} />
        </div>
      </div>
      <div>
        <div class="text-[12px]" style="color: var(--ink-muted);">已延期</div>
        <div class="text-[14px] font-bold mono" style="color: var(--ink);">
          <StaticNumericTransition value={summary.deferredCount} />
        </div>
      </div>
      <div>
        <div class="text-[12px]" style="color: var(--ink-muted);">本地规则</div>
        <div class="text-[14px] font-bold mono" style="color: var(--ink);">6</div>
      </div>
    </div>

    <!-- 4. 检出项列表（严禁提供假「已解决」按钮） -->
    {#if resolvedRows.length === 0}
      <div
        class="rounded-[16px] p-4 text-center text-[13px]"
        style="background-color: var(--ok-soft); color: var(--ok);"
      >
        {summary.statusLabelZh}
      </div>
    {:else}
      {#each resolvedRows as { item, eff } (item.id)}
        {@const badge = badgeMeta(eff)}
        {@const isActive = eff.state === "needs_action"}
        <article
          class="rounded-[16px] p-3.5 space-y-2.5"
          style="
            background-color: var(--surface-elevated);
            box-shadow: inset 3px 0 0 {isActive && item.severity === 'high' ? 'var(--err)' : isActive ? 'var(--warn)' : 'var(--hairline-strong)'};
            opacity: {isActive ? 1 : 0.78};
          "
          data-audit-item-id={item.id}
          data-audit-effective-state={eff.state}
          data-audit-resurfaced={eff.resurfaced ? "true" : "false"}
        >
          <div class="flex items-start justify-between gap-2">
            <div class="min-w-0 flex-1 space-y-1">
              <div class="flex items-center gap-1.5 flex-wrap">
                <span
                  class="rounded-[6px] px-2 py-0.5 text-[12px] font-semibold shrink-0"
                  style="
                    background-color: {item.severity === 'high' ? 'var(--err-soft)' : 'var(--warn-soft)'};
                    color: {item.severity === 'high' ? 'var(--err)' : 'var(--warn)'};
                  "
                >
                  {item.severity === "high" ? "高危" : "中危"}
                </span>
                <span class="text-[13.5px] font-semibold">{item.title}</span>
              </div>
              <p class="text-[12px] leading-relaxed" style="color: var(--ink-secondary);">
                {item.detail}
              </p>
            </div>
            <span
              class="rounded-[6px] px-2.5 py-0.5 text-[12px] font-semibold shrink-0 whitespace-nowrap"
              style="background-color: {badge.bg}; color: {badge.color};"
            >
              {badge.text}
            </span>
          </div>

          <div class="flex items-center gap-2 pt-0.5">
            {#if isActive}
              <button
                type="button"
                class="touch-target flex-1 rounded-[var(--mr-control,12px)] px-3 text-[12.5px] font-semibold m3-press"
                style="background-color: var(--surface-pill); color: var(--ink);"
                onclick={() => handleAccept(item)}
                data-audit-accept={item.id}
              >
                接受风险
              </button>
              <button
                type="button"
                class="touch-target flex-1 rounded-[var(--mr-control,12px)] px-3 text-[12.5px] font-semibold m3-press"
                style="background-color: var(--surface-pill); color: var(--accent);"
                onclick={() => handleDefer(item)}
                data-audit-defer={item.id}
              >
                延期 30 天
              </button>
            {:else}
              <button
                type="button"
                class="touch-target w-full rounded-[var(--mr-control,12px)] px-3 text-[12.5px] font-semibold m3-press"
                style="background-color: var(--surface-pill); color: var(--ink-secondary);"
                onclick={() => handleRestore(item)}
                data-audit-restore={item.id}
              >
                恢复待处理
              </button>
            {/if}
          </div>
        </article>
      {/each}
    {/if}
  </div>
</DetentSheet>
