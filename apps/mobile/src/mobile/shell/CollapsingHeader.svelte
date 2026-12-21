<script lang="ts">
  import { vaultStore } from "@shared/stores/vaultStore.svelte";
  import {
    mobileState,
    openSheet,
    toggleMobileMaskMode,
  } from "@mobile/stores/mobileState.svelte";

  let { scrollY = 0 }: { scrollY?: number } = $props();

  const collapseRatio = $derived(Math.max(0, Math.min(1, scrollY / 56)));

  const pageTitle = $derived(
    mobileState.activeTab === "now"
      ? "此刻"
      : mobileState.activeTab === "vault"
        ? "卡包"
        : "收件",
  );

  const activeProfileLabel = $derived.by(() => {
    if (!mobileState.activeProfileId) return "全部档案";
    const found = vaultStore.profiles.find((p) => p.id === mobileState.activeProfileId);
    return found ? found.name : "全部档案";
  });

  const avatarMonogram = $derived(activeProfileLabel.slice(0, 1));
</script>

<header
  class="sticky top-0 z-30 w-full px-4 flex items-center justify-between gap-2 m3-effects"
  style="
    background-color: {collapseRatio > 0.25 ? 'var(--bg)' : 'transparent'};
    border-bottom: 1px solid {collapseRatio > 0.25 ? 'var(--hairline)' : 'transparent'};
    padding-top: calc(10px + var(--safe-top));
    padding-bottom: {10 - collapseRatio * 3}px;
  "
  data-testid="collapsing-header"
>
  <!-- 左侧：随滚动平滑收小的大字号主标题 -->
  <div
    class="min-w-0 flex-1 origin-left m3-effects"
    style="transform: scale({1 - collapseRatio * 0.16});"
  >
    <h1 class="text-[26px] font-bold tracking-tight leading-none" style="color: var(--ink);">
      {pageTitle}
    </h1>
    <div
      class="text-[12px] mt-1 tracking-wide truncate m3-effects"
      style="color: var(--ink-muted); opacity: {1 - collapseRatio * 0.65};"
    >
      运行离线 · 业务在线
    </div>
  </div>

  <!-- 右侧：严格仅保留 1 枚档案头像切换胶囊 + 1 枚防窥盾牌钮（均 >= 48×48px） -->
  <div class="flex items-center gap-2 shrink-0">
    <button
      type="button"
      class="touch-target rounded-full pl-1.5 pr-3.5 gap-2 border m3-press max-w-[144px]"
      style="
        background-color: var(--surface);
        border-color: var(--hairline);
        box-shadow: inset 0 1px 0 var(--specular-lip);
      "
      onclick={() => openSheet("profile_selector")}
      data-topbar-profile-pill
      aria-label="切换档案与设置"
    >
      <span
        class="h-8 w-8 rounded-full flex items-center justify-center text-[12px] font-bold shrink-0"
        style="background-color: var(--accent-soft); color: var(--accent);"
      >
        {avatarMonogram}
      </span>
      <span class="text-[12.5px] font-semibold truncate">{activeProfileLabel}</span>
    </button>

    <button
      type="button"
      class="touch-target w-12 h-12 rounded-full border m3-press"
      style="
        background-color: {mobileState.maskMode === 'full' ? 'var(--accent)' : 'var(--surface)'};
        border-color: {mobileState.maskMode === 'full' ? 'var(--accent)' : 'var(--hairline)'};
        color: {mobileState.maskMode === 'full' ? 'var(--accent-ink)' : 'var(--ink-secondary)'};
        box-shadow: inset 0 1px 0 var(--specular-lip);
      "
      onclick={toggleMobileMaskMode}
      data-privacy-shield-btn
      data-mask-mode={mobileState.maskMode}
      aria-label={mobileState.maskMode === "full" ? "关闭全防窥盾牌" : "开启一键防窥盾牌"}
    >
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision">
        <path d="M12 2 4 5v6c0 5.5 3.4 9.7 8 11 4.6-1.3 8-5.5 8-11V5l-8-3Z" />
        {#if mobileState.maskMode === "full"}
          <path d="m9 12 2 2 4-4" />
        {:else}
          <circle cx="12" cy="11.5" r="2.2" />
        {/if}
      </svg>
    </button>
  </div>
</header>
