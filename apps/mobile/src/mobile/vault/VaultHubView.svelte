<script lang="ts">
  import { getScopedLedgerReport } from "@shared/stores/vaultStore.svelte";
  import { formatDisambiguatedCurrency } from "@mobile/utils/currencyDisplay";
  import {
    mobileState,
    setVaultSubTab,
    type VaultSubTab,
  } from "@mobile/stores/mobileState.svelte";
  import VaultDirectoryTab from "@mobile/vault/VaultDirectoryTab.svelte";
  import VaultLedgerTab from "@mobile/vault/VaultLedgerTab.svelte";
  import VaultTouchGraphTab from "@mobile/vault/VaultTouchGraphTab.svelte";

  const SUB_TABS: { id: VaultSubTab; label: string }[] = [
    { id: "directory", label: "目录" },
    { id: "ledger", label: "账本" },
    { id: "graph", label: "关联" },
  ];

  const activeIdx = $derived(
    Math.max(0, SUB_TABS.findIndex((t) => t.id === mobileState.vaultSubTab)),
  );
  const scopeId = $derived(mobileState.activeProfileId ?? "all");
  const ledgerSummary = $derived(getScopedLedgerReport(scopeId, mobileState.ledgerCurrency));
</script>

<div class="px-4 pt-1 pb-[114px] space-y-4" data-testid="vault-hub-view">
  <!-- 顶部流体磁吸三态切条 + 实时月支出胶囊（账本态隐藏防同屏重复） -->
  <div class="flex items-center gap-2">
    <div
      class="flex-1 min-h-[58px] rounded-full p-1 relative grid grid-cols-3 items-center"
      style="background-color: var(--surface-well);"
      role="tablist"
      aria-label="卡包三态切换"
      data-vault-subtabs
    >
      <div
        class="absolute top-1 bottom-1 left-1 rounded-full m3-spatial pointer-events-none"
        style="
          width: calc((100% - 8px) / 3);
          background-color: var(--surface-elevated);
          box-shadow: inset 0 1px 0 var(--specular-lip);
          transform: translateX({activeIdx * 100}%);
        "
      ></div>

      {#each SUB_TABS as tab (tab.id)}
        {@const active = mobileState.vaultSubTab === tab.id}
        <button
          type="button"
          role="tab"
          aria-selected={active}
          class="relative z-10 min-h-[48px] h-full rounded-full text-[13px] font-semibold m3-effects"
          style="color: {active ? 'var(--accent)' : 'var(--ink-secondary)'};"
          onclick={() => setVaultSubTab(tab.id)}
          data-vault-subtab={tab.id}
        >
          {tab.label}
        </button>
      {/each}
    </div>

    {#if mobileState.vaultSubTab !== "ledger"}
      <button
        type="button"
        class="touch-target px-3 rounded-full text-[12px] font-semibold mono whitespace-nowrap shrink-0 m3-press"
        style="
          background-color: var(--surface);
          color: var(--accent);
        "
        onclick={() => setVaultSubTab("ledger")}
        data-vault-spend-pill
      >
        {formatDisambiguatedCurrency(ledgerSummary.monthly_total_minor, mobileState.ledgerCurrency)}/月
      </button>
    {/if}
  </div>

  <!-- 三态正文：轻量 T2 纯 opacity/translateX 单向微过渡（严禁引入横滑翻页器） -->
  {#key mobileState.vaultSubTab}
    <div class="vault-subview" data-vault-subview={mobileState.vaultSubTab}>
      {#if mobileState.vaultSubTab === "directory"}
        <VaultDirectoryTab />
      {:else if mobileState.vaultSubTab === "ledger"}
        <VaultLedgerTab />
      {:else}
        <VaultTouchGraphTab />
      {/if}
    </div>
  {/key}
</div>

<style>
  .vault-subview {
    animation: vaultSubviewEnter var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)) both;
  }

  @keyframes vaultSubviewEnter {
    from {
      opacity: 0;
      transform: translateX(8px);
    }
    to {
      opacity: 1;
      transform: translateX(0);
    }
  }

  @media (prefers-reduced-motion: reduce) {
    .vault-subview {
      animation: none !important;
    }
  }
</style>
