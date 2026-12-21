<script lang="ts">
  import MobileServicePassCard from "@mobile/vault/MobileServicePassCard.svelte";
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

  let focusedId = $state("");

  $effect(() => {
    if (!accounts.some((a) => a.id === focusedId) && accounts[0]) {
      focusedId = accounts[0].id;
    }
  });

  const spec = $derived(getPlatformSpec(platformId));
  const brandHex = $derived(spec?.brand_color || "#CAA862");
  const focusedAccount = $derived(accounts.find((a) => a.id === focusedId) ?? accounts[0]);
  const stackedSiblings = $derived(accounts.filter((a) => a.id !== focusedAccount?.id));
  const visibleSiblings = $derived(stackedSiblings.slice(0, 3));
  const overflowCount = $derived(Math.max(0, stackedSiblings.length - 3));

  function focusSibling(id: string): void {
    focusedId = id;
    triggerHaptic("tick");
  }
</script>

{#if focusedAccount}
  <div class="space-y-1.5" data-focus-deck={platformId} data-deck-focused={focusedAccount.id}>
    <!-- 主焦位完整多态通行卡 -->
    <MobileServicePassCard account={focusedAccount} />

    <!-- 同平台其余小号具象微缩叠卡 -->
    {#if stackedSiblings.length > 0}
      <div class="pl-3 space-y-1">
        {#each visibleSiblings as sib (sib.id)}
          <button
            type="button"
            class="w-full min-h-[48px] rounded-[var(--mr-well,14px)] px-3.5 py-2 flex items-center justify-between gap-2 text-left m3-spatial m3-press"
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
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="shrink-0" style="color: var(--ink-muted);" shape-rendering="geometricPrecision">
              <path d="m9 18 6-6-6-6" />
            </svg>
          </button>
        {/each}
        {#if overflowCount > 0}
          <div
            class="min-h-[48px] rounded-[var(--mr-well,14px)] px-3.5 py-2 flex items-center justify-between text-[12px] font-semibold mono"
            style="background-color: var(--surface-well); color: var(--ink-secondary);"
            data-deck-overflow="true"
          >
            <span>其余 +{overflowCount}</span>
            <span style="color: var(--accent);">同平台共 {accounts.length} 号</span>
          </div>
        {/if}
      </div>
    {/if}
  </div>
{/if}
