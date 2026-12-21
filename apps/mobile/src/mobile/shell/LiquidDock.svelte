<script lang="ts">
  import {
    mobileState,
    setActiveTab,
    openSheet,
    requestMobileLock,
    type MobileTab,
  } from "@mobile/stores/mobileState.svelte";
  import { triggerHaptic } from "@mobile/native/androidBridge";

  const tabs: { id: MobileTab; label: string }[] = [
    { id: "now", label: "此刻" },
    { id: "vault", label: "卡包" },
    { id: "mail", label: "收件" },
  ];

  const activeIdx = $derived(Math.max(0, tabs.findIndex((t) => t.id === mobileState.activeTab)));

  let holdTimer: ReturnType<typeof setTimeout> | null = null;
  let pointerStartY = 0;
  let longPressOrSwipeFired = false;

  function onPlusPointerDown(e: PointerEvent): void {
    longPressOrSwipeFired = false;
    pointerStartY = e.clientY;
    if (holdTimer) clearTimeout(holdTimer);
    holdTimer = setTimeout(() => {
      longPressOrSwipeFired = true;
      mobileState.actionFanOpen = true;
      triggerHaptic("heavy");
    }, 360);
  }

  function onPlusPointerMove(e: PointerEvent): void {
    if (!longPressOrSwipeFired && pointerStartY - e.clientY >= 24) {
      if (holdTimer) clearTimeout(holdTimer);
      holdTimer = null;
      longPressOrSwipeFired = true;
      mobileState.actionFanOpen = true;
      triggerHaptic("heavy");
    }
  }

  function onPlusPointerUp(): void {
    if (holdTimer) {
      clearTimeout(holdTimer);
      holdTimer = null;
    }
  }

  function onPlusClick(): void {
    if (longPressOrSwipeFired) {
      longPressOrSwipeFired = false;
      return;
    }
    if (mobileState.actionFanOpen) {
      mobileState.actionFanOpen = false;
      return;
    }
    mobileState.quickAddPresetPlatform = null;
    openSheet("quick_add");
  }

  function onPlusContextMenu(e: MouseEvent): void {
    e.preventDefault();
    mobileState.actionFanOpen = !mobileState.actionFanOpen;
    triggerHaptic("heavy");
  }
</script>

<!-- 扇形菜单遮罩与 4 项快捷直达 -->
{#if mobileState.actionFanOpen}
  <div
    class="fixed inset-0 z-30"
    style="background-color: var(--scrim);"
    role="presentation"
    onclick={() => (mobileState.actionFanOpen = false)}
  ></div>

  <div
    class="fixed right-4 z-40 flex flex-col items-end gap-2.5"
    style="bottom: calc(86px + var(--safe-bottom));"
    data-action-fan
    role="menu"
    aria-label="快捷行动菜单"
  >
    <button
      type="button"
      role="menuitem"
      class="fan-item touch-target px-4 rounded-[var(--mr-well,14px)] text-[13px] font-semibold gap-2.5 m3-press"
      style="background-color: var(--surface-elevated); color: var(--ink); box-shadow: inset 0 1px 0 var(--specular-lip), var(--dock-shadow);"
      onclick={() => openSheet("qr_scanner")}
      data-fan-action="scan-qr"
    >
      <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" shape-rendering="geometricPrecision">
        <path d="M3 7V5a2 2 0 0 1 2-2h2M17 3h2a2 2 0 0 1 2 2v2M21 17v2a2 2 0 0 1-2 2h-2M7 21H5a2 2 0 0 1-2-2v-2" />
        <rect x="7" y="7" width="4" height="4" />
        <rect x="13" y="13" width="4" height="4" />
      </svg>
      <span>扫 2FA / Wi-Fi 码</span>
    </button>

    <button
      type="button"
      role="menuitem"
      class="fan-item touch-target px-4 rounded-[var(--mr-well,14px)] text-[13px] font-semibold gap-2.5 m3-press"
      style="background-color: var(--surface-elevated); color: var(--ink); box-shadow: inset 0 1px 0 var(--specular-lip), var(--dock-shadow);"
      onclick={() => openSheet("register_sheet")}
      data-fan-action="register"
    >
      <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" shape-rendering="geometricPrecision">
        <path d="M12 20h9" />
        <path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4 12.5-12.5Z" />
      </svg>
      <span>辅助开新号</span>
    </button>

    <button
      type="button"
      role="menuitem"
      class="fan-item touch-target px-4 rounded-[var(--mr-well,14px)] text-[13px] font-semibold gap-2.5 m3-press"
      style="background-color: var(--surface-elevated); color: var(--ink); box-shadow: inset 0 1px 0 var(--specular-lip), var(--dock-shadow);"
      onclick={() => openSheet("search")}
      data-fan-action="search"
    >
      <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" shape-rendering="geometricPrecision">
        <circle cx="11" cy="11" r="7" />
        <path d="m20 20-3.5-3.5" />
      </svg>
      <span>全库秒搜</span>
    </button>

    <button
      type="button"
      role="menuitem"
      class="fan-item touch-target px-4 rounded-[var(--mr-well,14px)] text-[13px] font-semibold gap-2.5 m3-press"
      style="background-color: var(--surface-elevated); color: var(--accent); box-shadow: inset 0 1px 0 var(--specular-lip), var(--dock-shadow);"
      onclick={() => requestMobileLock()}
      data-fan-action="lock"
    >
      <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" shape-rendering="geometricPrecision">
        <rect x="4" y="11" width="16" height="10" rx="2.5" />
        <path d="M8 11V7a4 4 0 0 1 8 0v4" />
      </svg>
      <span>一键锁屏</span>
    </button>
  </div>
{/if}

<!-- 悬浮 3+1 液态磨砂底坞（规范唯一允许的第一处精准磨砂位） -->
<div
  class="fixed left-4 right-4 z-40 flex items-center justify-between gap-3 pointer-events-none"
  style="bottom: calc(14px + var(--safe-bottom));"
  data-testid="liquid-dock"
>
  <!-- 左侧：3 个高频主核液态磨砂药丸（此刻 | 卡包 | 收件） -->
  <nav
    class="liquid-glass pointer-events-auto flex-1 h-[60px] rounded-full border p-1.5 relative grid grid-cols-3 items-center"
    aria-label="主导航底坞"
    data-dock-glass-pill
  >
    <!-- 流体磁吸选中滑块 -->
    <div
      class="absolute top-1.5 bottom-1.5 left-1.5 rounded-full m3-spatial pointer-events-none"
      style="
        width: calc((100% - 12px) / 3);
        background-color: var(--accent-soft);
        border: 1px solid var(--hairline-strong);
        transform: translateX({activeIdx * 100}%);
      "
    ></div>

    {#each tabs as tab (tab.id)}
      {@const active = mobileState.activeTab === tab.id}
      <button
        type="button"
        class="relative z-10 touch-target h-12 rounded-full gap-1.5 text-[12.5px] font-semibold m3-effects"
        style="color: {active ? 'var(--accent)' : 'var(--ink-secondary)'};"
        onclick={() => setActiveTab(tab.id)}
        aria-current={active ? "page" : undefined}
        data-nav-tab={tab.id}
      >
        {#if tab.id === "now"}
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width={active ? "2.1" : "1.75"} stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision">
            <circle cx="12" cy="12" r="9" />
            <path d="M12 7v5l3 2" />
          </svg>
        {:else if tab.id === "vault"}
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width={active ? "2.1" : "1.75"} stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision">
            <rect x="3" y="5" width="18" height="14" rx="3" />
            <path d="M3 10h18" />
          </svg>
        {:else}
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width={active ? "2.1" : "1.75"} stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision">
            <rect x="3" y="5" width="18" height="14" rx="2.5" />
            <path d="m4 7 8 6 8-6" />
          </svg>
        {/if}
        <span>{tab.label}</span>
      </button>
    {/each}
  </nav>

  <!-- 右侧：独立分离动态 + 行动圆钮（轻点速录 / 长按或上滑展开扇形菜单） -->
  <button
    type="button"
    class="pointer-events-auto h-[60px] w-[60px] rounded-full flex items-center justify-center shrink-0 m3-spatial m3-press"
    style="
      background-color: var(--accent);
      color: var(--accent-ink);
      box-shadow: inset 0 1px 0 {mobileState.theme === 'light' ? 'rgba(255, 255, 255, 0.18)' : 'rgba(255, 255, 255, 0.14)'}, var(--dock-shadow);
      transform: rotate({mobileState.actionFanOpen ? 45 : 0}deg);
    "
    onpointerdown={onPlusPointerDown}
    onpointermove={onPlusPointerMove}
    onpointerup={onPlusPointerUp}
    onpointercancel={onPlusPointerUp}
    onclick={onPlusClick}
    oncontextmenu={onPlusContextMenu}
    data-dock-plus-btn
    aria-label="3步无键盘速录（长按或上滑展开快捷菜单）"
    aria-expanded={mobileState.actionFanOpen}
  >
    <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" shape-rendering="geometricPrecision">
      <path d="M12 5v14M5 12h14" />
    </svg>
  </button>
</div>
