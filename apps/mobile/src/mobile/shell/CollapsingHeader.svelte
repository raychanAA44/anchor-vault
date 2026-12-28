<script lang="ts">
  import { vaultStore } from "@shared/stores/vaultStore.svelte";
  import {
    mobileState,
    openSheet,
    toggleMobileMaskMode,
  } from "@mobile/stores/mobileState.svelte";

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
  class="ch-header sticky top-0 z-30 w-full flex items-center justify-between gap-2 m3-effects"
  data-testid="collapsing-header"
>
  <!-- 左侧：随滚动平滑收小的大字号主标题（零 JS scroll 监听，CSS scroll() 时间线驱动） -->
  <div class="ch-title-block min-w-0 flex-1 origin-left m3-effects">
    <h1 class="ch-title text-[26px] font-bold tracking-tight leading-none" style="color: var(--ink);">
      {pageTitle}
    </h1>
    <div
      class="ch-subtitle text-[12px] mt-1 tracking-wide truncate m3-effects"
      style="color: var(--ink-muted);"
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
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision">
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

<style>
  .ch-header {
    background-color: var(--bg);
    border-bottom: 1px solid transparent;
    padding-top: calc(10px + var(--safe-top));
    padding-bottom: 10px;
    padding-left: calc(16px + var(--safe-left));
    padding-right: calc(16px + var(--safe-right));
  }

  .ch-header::after {
    content: "";
    position: absolute;
    left: 0;
    right: 0;
    bottom: -1px;
    height: 1px;
    background-color: var(--hairline);
    opacity: 1;
    pointer-events: none;
  }

  .ch-title-block {
    transform: scale(1);
    transform-origin: left center;
  }

  .ch-subtitle {
    opacity: 1;
  }

  /* 零 JS 滚动折叠：不支持 scroll() 时间线的引擎保持静态稳态顶栏 */
  @supports (animation-timeline: scroll()) {
    @media (prefers-reduced-motion: no-preference) {
      .ch-header {
        animation: chHeaderSurface linear both;
        animation-timeline: scroll(root block);
        animation-range: 0px 56px;
      }

      .ch-title-block {
        animation: chTitleCollapse linear both;
        animation-timeline: scroll(root block);
        animation-range: 0px 56px;
      }

      .ch-subtitle {
        animation: chSubtitleFade linear both;
        animation-timeline: scroll(root block);
        animation-range: 0px 56px;
      }

      .ch-header::after {
        animation: chBottomLine linear both;
        animation-timeline: scroll(root block);
        animation-range: 0px 56px;
      }
    }
  }

  @keyframes chHeaderSurface {
    from {
      background-color: transparent;
    }
    to {
      background-color: var(--bg);
    }
  }

  @keyframes chTitleCollapse {
    from {
      transform: scale(1);
    }
    to {
      transform: scale(0.84);
    }
  }

  @keyframes chSubtitleFade {
    from {
      opacity: 1;
    }
    to {
      opacity: 0.35;
    }
  }

  @keyframes chBottomLine {
    from {
      opacity: 0;
    }
    to {
      opacity: 1;
    }
  }

  @media (prefers-reduced-motion: reduce) {
    .ch-header,
    .ch-title-block,
    .ch-subtitle,
    .ch-header::after {
      animation: none !important;
    }
  }
</style>
