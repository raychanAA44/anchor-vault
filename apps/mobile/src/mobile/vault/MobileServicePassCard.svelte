<script lang="ts">
  import { onDestroy } from "svelte";
  import MobileBrandBadge from "@mobile/primitives/MobileBrandBadge.svelte";
  import { getPlatformSpec } from "@shared/registry/platformRegistry";
  import { getAccountSubscription } from "@shared/stores/vaultStore.svelte";
  import { formatDisambiguatedCurrency } from "@shared/vault/currencyDisplay";
  import type { BillingCycle, QuickAddAccountRecord } from "@shared/types";
  import { maskLoginIdentifier } from "@mobile/stores/mobileAssetsStore.svelte";
  import {
    mobileState,
    openSheet,
    openRebindSheet,
  } from "@mobile/stores/mobileState.svelte";
  import { triggerHaptic } from "@mobile/native/androidBridge";

  let {
    account,
    compact = false,
  }: {
    account: QuickAddAccountRecord;
    compact?: boolean;
  } = $props();

  const spec = $derived(getPlatformSpec(account.platform_id));
  const brandHex = $derived(spec?.brand_color || "#CAA862");
  const sub = $derived(getAccountSubscription(account.id));

  // 多态视觉气质分流：engineering / pass / identity
  const cardVariant = $derived<"engineering" | "pass" | "identity">(
    account.service_domain === "infrastructure"
      ? "engineering"
      : account.service_domain === "finance" || account.service_domain === "social"
        ? "identity"
        : "pass",
  );

  function cycleSuffix(cycle: BillingCycle): string {
    return cycle === "yearly" ? "/年" : cycle === "quarterly" ? "/季" : cycle === "one_time" ? "一次性" : "/月";
  }

  function authLabel(m: string): string {
    if (m === "passkey") return "Passkey";
    if (m === "sso") return "SSO";
    if (m === "email_otp") return "邮箱免密";
    if (m === "phone_otp") return "短信免密";
    return "口令";
  }

  const LONG_PRESS_SLOP_PX = 8;
  let pressTimer: ReturnType<typeof setTimeout> | null = null;
  let longPressed = false;
  let startX = 0;
  let startY = 0;

  function onPointerDown(e: PointerEvent): void {
    longPressed = false;
    startX = e.clientX;
    startY = e.clientY;
    if (pressTimer) clearTimeout(pressTimer);
    pressTimer = setTimeout(() => {
      pressTimer = null;
      if (mobileState.locked || mobileState.maskMode === "full") return;
      longPressed = true;
      triggerHaptic("click");
      openRebindSheet(account.id);
    }, 380);
  }

  function onPointerMove(e: PointerEvent): void {
    if (!pressTimer) return;
    if (Math.hypot(e.clientX - startX, e.clientY - startY) > LONG_PRESS_SLOP_PX) {
      cancelPress();
    }
  }

  function cancelPress(): void {
    if (pressTimer) {
      clearTimeout(pressTimer);
      pressTimer = null;
    }
    longPressed = false;
  }

  $effect(() => {
    if (mobileState.locked || mobileState.maskMode === "full") cancelPress();
  });

  $effect(() => {
    const onBlur = () => cancelPress();
    const onVis = () => { if (document.hidden) cancelPress(); };
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") cancelPress(); };
    window.addEventListener("blur", onBlur);
    document.addEventListener("visibilitychange", onVis);
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("blur", onBlur);
      document.removeEventListener("visibilitychange", onVis);
      window.removeEventListener("keydown", onKey);
    };
  });

  onDestroy(() => cancelPress());

  function onCardClick(): void {
    if (longPressed) {
      longPressed = false;
      return;
    }
    mobileState.selectedAccountId = account.id;
    openSheet("account_detail");
  }
</script>

<div
  role="button"
  tabindex="0"
  class="rounded-[var(--mr-card,24px)] {compact ? 'px-3.5 py-2.5' : 'p-3.5'} flex items-center justify-between gap-2.5 text-left specular-card relative overflow-hidden m3-press cursor-pointer"
  style="
    background-color: var(--surface);
    box-shadow: {cardVariant === 'engineering' ? `inset 3px 0 0 ${brandHex}, inset 0 1px 0 var(--specular-lip), var(--card-shadow)` : 'inset 0 1px 0 var(--specular-lip), var(--card-shadow)'};
  "
  onpointerdown={onPointerDown}
  onpointermove={onPointerMove}
  onpointerup={cancelPress}
  onpointercancel={cancelPress}
  onpointerleave={cancelPress}
  onclick={onCardClick}
  onkeydown={(e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      onCardClick();
    }
  }}
  data-pass-card={account.id}
  data-pass-variant={cardVariant}
>
  <!-- 8%-14% 品牌漫反射微光 -->
  <div
    class="pointer-events-none absolute -top-5 -left-5 h-20 w-20 rounded-full"
    style="background: radial-gradient(circle, {brandHex}{mobileState.theme === 'light' ? '0a' : '12'} 0%, transparent 72%);"
  ></div>

  <div class="relative z-10 flex items-center gap-3 min-w-0 flex-1">
    <MobileBrandBadge platformId={account.platform_id} size="md" />

    <div class="min-w-0 flex-1">
      <div class="flex items-center gap-1.5 min-w-0">
        <span class="text-[14px] font-semibold truncate">{account.display_name}</span>
        {#if account.lifecycle_status === "appealing"}
          <span class="rounded px-1.5 py-0.5 text-[12px] font-semibold shrink-0" style="background-color: var(--warn-soft); color: var(--warn);">申诉中</span>
        {/if}
      </div>
      <div class="flex items-center gap-2 mt-0.5 text-[12px] min-w-0">
        <span class="mono truncate" style="color: var(--ink-muted);">
          {maskLoginIdentifier(account.login_identifier || account.domain, mobileState.maskMode)}
        </span>
        <span
          class="rounded-[var(--mr-micro,6px)] px-1.5 py-0.5 text-[12px] font-semibold shrink-0"
          style="
            background-color: {account.auth_method === 'sso' ? 'var(--sso-soft)' : account.auth_method === 'passkey' ? 'var(--accent-soft)' : 'transparent'};
            color: {account.auth_method === 'sso' ? 'var(--sso)' : account.auth_method === 'passkey' ? 'var(--accent)' : 'var(--ink-secondary)'};
          "
        >
          {authLabel(account.auth_method)}
        </span>
      </div>
    </div>
  </div>

  <div class="relative z-10 flex items-center gap-1 shrink-0">
    {#if sub && (sub.status === "active" || sub.status === "trial")}
      <span
        class="text-[12.5px] font-semibold mono whitespace-nowrap"
        style="color: var(--accent);"
        data-pass-sub-pill
      >
        {formatDisambiguatedCurrency(sub.amount_minor, sub.currency)}{cycleSuffix(sub.cycle)}
      </span>
    {/if}

    <button
      type="button"
      class="touch-target w-12 h-12 rounded-full m3-press"
      style="color: var(--ink-muted);"
      aria-label={`改绑 ${account.display_name}`}
      onclick={(e) => {
        e.stopPropagation();
        openRebindSheet(account.id);
      }}
      data-pass-rebind-btn={account.id}
    >
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" shape-rendering="geometricPrecision">
        <circle cx="12" cy="6" r="1.4" fill="currentColor" />
        <circle cx="12" cy="12" r="1.4" fill="currentColor" />
        <circle cx="12" cy="18" r="1.4" fill="currentColor" />
      </svg>
    </button>
  </div>
</div>
