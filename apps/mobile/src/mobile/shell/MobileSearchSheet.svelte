<script lang="ts">
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import MobileBrandBadge from "@mobile/primitives/MobileBrandBadge.svelte";
  import { vaultStore } from "@shared/stores/vaultStore.svelte";
  import { formatMaskedValue } from "@shared/vault/masking";
  import {
    mobileState,
    closeTopSheet,
    openSheet,
  } from "@mobile/stores/mobileState.svelte";

  let searchQuery = $state("");

  const topSheet = $derived(mobileState.sheetStack.at(-1) ?? null);

  const searchHits = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return vaultStore.quickAccounts.slice(0, 6);
    return vaultStore.quickAccounts
      .filter(
        (a) =>
          a.display_name.toLowerCase().includes(q) ||
          a.domain.toLowerCase().includes(q) ||
          (a.login_identifier || "").toLowerCase().includes(q),
      )
      .slice(0, 10);
  });
</script>

<!-- 2. 秒搜 Sheet -->
<DetentSheet
  open={topSheet === "search"}
  title="全库秒搜"
  subtitle="支持平台名、域名与脱敏账号检索"
  initialDetent={65}
  onClose={() => closeTopSheet()}
  testId="search-sheet"
>
  <div class="space-y-3 pb-4">
    <div class="flex items-center gap-2">
      <input
        type="search"
        bind:value={searchQuery}
        placeholder="输入平台名或域名"
        class="flex-1 min-w-0 h-12 rounded-2xl border px-4 text-[14px]"
        style="background-color: var(--surface-elevated); border-color: var(--hairline-strong); color: var(--ink);"
        data-search-input
      />
      {#if searchQuery.trim()}
        <button
          type="button"
          class="touch-target px-3 rounded-2xl border text-[12.5px] font-semibold m3-press shrink-0"
          style="background-color: var(--surface-elevated); border-color: var(--hairline); color: var(--ink-secondary);"
          onclick={() => {
            searchQuery = "";
          }}
          data-search-clear
        >
          清空
        </button>
      {/if}
    </div>
    <div class="space-y-2">
      {#if searchHits.length === 0}
        <div
          class="rounded-2xl border p-5 text-center space-y-3"
          style="background-color: var(--surface-elevated); border-color: var(--hairline);"
          data-search-empty-state
        >
          <div class="text-[13.5px] font-semibold">未找到匹配「{searchQuery}」的账号</div>
          <p class="text-[12px]" style="color: var(--ink-muted);">可尝试更换平台名/域名，或直接 3 步速录新账号。</p>
          <button
            type="button"
            class="touch-target px-5 rounded-2xl text-[13px] font-semibold m3-press"
            style="background-color: var(--accent); color: var(--accent-ink);"
            onclick={() => {
              closeTopSheet();
              openSheet("quick_add");
            }}
            data-search-empty-quickadd
          >
            去 3 步速录新建
          </button>
        </div>
      {/if}
      {#each searchHits as acc (acc.id)}
        <button
          type="button"
          class="w-full rounded-2xl border px-3 py-2 min-h-[52px] flex items-center gap-3 text-left m3-press"
          style="background-color: var(--surface-elevated); border-color: var(--hairline);"
          onclick={() => {
            mobileState.selectedAccountId = acc.id;
            openSheet("account_detail");
          }}
        >
          <MobileBrandBadge platformId={acc.platform_id} size="sm" />
          <div class="min-w-0 flex-1">
            <div class="text-[13.5px] font-semibold truncate">{acc.display_name}</div>
            <div class="text-[12px] mono truncate" style="color: var(--ink-muted);">
              {formatMaskedValue(acc.login_identifier || acc.domain, "email", mobileState.maskMode)}
            </div>
          </div>
        </button>
      {/each}
    </div>
  </div>
</DetentSheet>
