<script lang="ts">
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import MobileR6CapabilitiesSheet from "@mobile/overview/MobileR6CapabilitiesSheet.svelte";
  import MobileSearchSheet from "@mobile/shell/MobileSearchSheet.svelte";
  import MobileSettingsSheet from "@mobile/shell/MobileSettingsSheet.svelte";
  import MobileQrSheet from "@mobile/shell/MobileQrSheet.svelte";
  import { vaultStore, getScopedQuickAccounts } from "@shared/stores/vaultStore.svelte";
  import { mobileAssetsStore } from "@mobile/stores/mobileAssetsStore.svelte";
  import {
    mobileState,
    closeTopSheet,
    setActiveProfile,
    openSheet,
  } from "@mobile/stores/mobileState.svelte";

  const topSheet = $derived(mobileState.sheetStack.at(-1) ?? null);
  const stagingCount = $derived(mobileAssetsStore.stagingItems.length);
</script>

<!-- 1. 档案作用域切换 + 快捷入口 Sheet -->
<DetentSheet
  open={topSheet === "profile_selector"}
  title="档案作用域与金库控制"
  subtitle="顶部唯一档案开关，切换后全站数据即时收窄"
  initialDetent={65}
  onClose={() => closeTopSheet()}
  testId="profile-selector-sheet"
>
  <div class="space-y-3 pb-4">
    <div class="space-y-2">
      <button
        type="button"
        class="w-full touch-target justify-between px-4 rounded-2xl border text-[14px] font-semibold m3-press"
        style="
          background-color: {!mobileState.activeProfileId ? 'var(--accent-soft)' : 'var(--surface-elevated)'};
          border-color: {!mobileState.activeProfileId ? 'var(--accent)' : 'var(--hairline)'};
          color: {!mobileState.activeProfileId ? 'var(--accent)' : 'var(--ink)'};
        "
        onclick={() => {
          setActiveProfile(null);
          closeTopSheet();
        }}
        data-select-profile="all"
      >
        <span>全部档案</span>
        <span class="text-[12px] mono">{getScopedQuickAccounts("all").length} 账号</span>
      </button>

      {#each vaultStore.profiles as prof (prof.id)}
        {@const count = getScopedQuickAccounts(prof.id).length}
        <button
          type="button"
          class="w-full touch-target justify-between px-4 rounded-2xl border text-[14px] font-semibold m3-press"
          style="
            background-color: {mobileState.activeProfileId === prof.id ? 'var(--accent-soft)' : 'var(--surface-elevated)'};
            border-color: {mobileState.activeProfileId === prof.id ? 'var(--accent)' : 'var(--hairline)'};
            color: {mobileState.activeProfileId === prof.id ? 'var(--accent)' : 'var(--ink)'};
          "
          onclick={() => {
            setActiveProfile(prof.id);
            closeTopSheet();
          }}
          data-select-profile={prof.id}
        >
          <span>{prof.name}</span>
          <span class="text-[12px] mono">{count} 账号</span>
        </button>
      {/each}
    </div>

    {#if stagingCount > 0}
      <button
        type="button"
        class="w-full touch-target justify-between px-4 rounded-2xl border text-[13.5px] font-semibold m3-press"
        style="background-color: var(--accent-soft); border-color: var(--accent); color: var(--accent);"
        onclick={() => {
          closeTopSheet();
          openSheet("staging_diff");
        }}
        data-profile-open-staging
      >
        <span>待审变更 ({stagingCount})</span>
        <span class="text-[12px]">单列核准 ›</span>
      </button>
    {/if}

    <div class="grid grid-cols-2 gap-2 pt-2 border-t" style="border-color: var(--hairline);">
      <button
        type="button"
        class="touch-target rounded-2xl border text-[13px] font-semibold m3-press"
        style="background-color: var(--surface-elevated); border-color: var(--hairline); color: var(--ink);"
        onclick={() => {
          closeTopSheet();
          openSheet("search");
        }}
        data-profile-open-search
      >
        全库秒搜
      </button>
      <button
        type="button"
        class="touch-target rounded-2xl border text-[13px] font-semibold m3-press"
        style="background-color: var(--surface-elevated); border-color: var(--hairline-strong); color: var(--accent);"
        onclick={() => {
          closeTopSheet();
          openSheet("settings");
        }}
        data-profile-open-settings
      >
        安全与外观设置
      </button>
    </div>
  </div>
</DetentSheet>

<!-- 子壳挂接：搜索 / 设置 / 扫码 / R6 安全工具 -->
<MobileSearchSheet />
<MobileSettingsSheet />
<MobileQrSheet />
<MobileR6CapabilitiesSheet />
