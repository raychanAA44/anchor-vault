<script lang="ts">
  import MobileServicePassCard from "@mobile/vault/MobileServicePassCard.svelte";
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import { PHYSICS_STAGE } from "@anchor/shared-tokens";
  import { getPlatformSpec } from "@shared/registry/platformRegistry";
  import type { QuickAddAccountRecord } from "@shared/types";
  import { maskLoginIdentifier } from "@mobile/stores/mobileAssetsStore.svelte";
  import { mobileState } from "@mobile/stores/mobileState.svelte";
  import { triggerHaptic } from "@mobile/native/androidBridge";

  let {
    platformId,
    accounts,
  }: {
    platformId: string;
    accounts: QuickAddAccountRecord[];
  } = $props();

  const PEEK_PX = 44;

  let focusedId = $state("");
  let overflowOpen = $state(false);

  $effect(() => {
    if (!accounts.some((a) => a.id === focusedId) && accounts[0]) {
      focusedId = accounts[0].id;
    }
  });

  const spec = $derived(getPlatformSpec(platformId));
  const brandHex = $derived(spec?.brand_color || "#CAA862");
  const focusedAccount = $derived(accounts.find((a) => a.id === focusedId) ?? accounts[0]);
  const stackedSiblings = $derived(accounts.filter((a) => a.id !== focusedAccount?.id));
  const maxVisibleSiblings = Math.max(1, PHYSICS_STAGE.focusCardDeckMaxVisible - 1);
  const visibleSiblings = $derived(stackedSiblings.slice(0, maxVisibleSiblings));
  const overflowSiblings = $derived(stackedSiblings.slice(maxVisibleSiblings));
  const overflowCount = $derived(overflowSiblings.length);
  const behindCount = $derived(visibleSiblings.length);

  function focusSibling(id: string): void {
    focusedId = id;
    triggerHaptic("tick");
  }

  function openOverflowPicker(): void {
    overflowOpen = true;
    triggerHaptic("tick");
  }

  function selectOverflowSibling(id: string): void {
    focusSibling(id);
    overflowOpen = false;
  }

  $effect(() => {
    const onVisibilityChange = (): void => {
      if (document.hidden) overflowOpen = false;
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => document.removeEventListener("visibilitychange", onVisibilityChange);
  });

  $effect(() => {
    if (overflowCount === 0 || mobileState.privacyCurtainActive || mobileState.locked) {
      overflowOpen = false;
    }
  });
</script>

{#if focusedAccount}
  <div class="space-y-2" data-focus-deck={platformId} data-deck-focused={focusedAccount.id}>
    <!-- 真实顶部露头叠卡：最多 4 卡封顶，露头 44px，纯 GPU translate3d + scale(0.96/0.92) -->
    <div class="relative" style="padding-top: {behindCount * PEEK_PX}px;">
      {#each visibleSiblings as sib, idx (sib.id)}
        {@const scale = idx === 0 && behindCount > 1 ? 0.92 : 0.96}
        <div
          class="absolute inset-x-0 top-0 m3-spatial"
          style="
            transform: translate3d(0, {idx * PEEK_PX}px, 0) scale({scale});
            transform-origin: top center;
            z-index: {10 + idx};
          "
        >
          <button
            type="button"
            class="w-full min-h-[48px] h-[56px] rounded-t-[var(--mr-card,20px)] rounded-b-[var(--mr-well,14px)] px-3.5 pt-2 flex items-start justify-between gap-2 text-left specular-card m3-press"
            style="
              background-color: var(--surface-elevated);
              box-shadow: inset 3px 0 0 {brandHex};
            "
            onclick={() => focusSibling(sib.id)}
            data-deck-sibling={sib.id}
            aria-label={`切换聚焦 ${sib.display_name}`}
          >
            <div class="min-w-0">
              <div class="text-[12.5px] font-semibold truncate">{sib.display_name}</div>
              <div class="text-[12px] mono truncate" style="color: var(--ink-muted);">
                {maskLoginIdentifier(sib.login_identifier || sib.domain, mobileState.maskMode)}
              </div>
            </div>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" class="shrink-0" style="color: var(--ink-muted);" shape-rendering="geometricPrecision">
              <path d="m9 18 6-6-6-6" />
            </svg>
          </button>
        </div>
      {/each}

      <div class="relative" style="z-index: 50;">
        <MobileServicePassCard account={focusedAccount} />
      </div>
    </div>

    {#if overflowCount > 0}
      <button
        type="button"
        class="w-full min-h-[48px] rounded-[var(--mr-well,14px)] px-3.5 py-2 flex items-center justify-between text-[12px] font-semibold mono m3-spatial m3-press"
        style="background-color: var(--surface-well); color: var(--ink-secondary);"
        onclick={openOverflowPicker}
        aria-label={`展开其余 ${overflowCount} 个同平台小号`}
        aria-expanded={overflowOpen}
        data-deck-overflow="true"
      >
        <span>其余 +{overflowCount}</span>
        <span style="color: var(--accent);">同平台共 {accounts.length} 号</span>
      </button>
    {/if}
  </div>

  <DetentSheet
    open={overflowOpen}
    title={`其余 ${overflowCount} 个同平台小号`}
    subtitle={`${spec?.display_name ?? platformId} · 同平台共 ${accounts.length} 号`}
    initialDetent={65}
    onClose={() => { overflowOpen = false; }}
    testId={`deck-overflow-${platformId}`}
  >
    <div class="space-y-1.5" data-deck-overflow-list={platformId}>
      {#each overflowSiblings as sib (sib.id)}
        <button
          type="button"
          class="w-full min-h-[48px] rounded-[var(--mr-well,14px)] px-3.5 py-2 flex items-center justify-between gap-2 text-left m3-spatial m3-press"
          style="
            background-color: var(--surface-elevated);
            box-shadow: inset 3px 0 0 {brandHex};
          "
          onclick={() => selectOverflowSibling(sib.id)}
          data-deck-overflow-sibling={sib.id}
          aria-label={`切换聚焦 ${sib.display_name}`}
        >
          <div class="min-w-0">
            <div class="text-[12.5px] font-semibold truncate">{sib.display_name}</div>
            <div class="text-[12px] mono truncate" style="color: var(--ink-muted);">
              {maskLoginIdentifier(sib.login_identifier || sib.domain, mobileState.maskMode)}
            </div>
          </div>
          <svg class="shrink-0 pointer-events-none" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" style="color: var(--ink-muted);" shape-rendering="geometricPrecision">
            <path d="m9 18 6-6-6-6" />
          </svg>
        </button>
      {/each}
    </div>
  </DetentSheet>
{/if}
