<!-- Anchor Vault v0.8 · R6.2 顶栏 44px 三段式布局
     左翼：品牌徽标 + 全局档案作用域下拉胶囊（全部档案 / 主档案 / 独立业务档案）
     中翼：VernierTabs 4 主视图游标滑轨（首页 / 资产 / 注册 / 邮箱）
     右翼：⌘K 检索 / + 速录主按钮 / 1.5px 拓扑微入口 / 分级掩码切换（露头尾 ↔ 全防窥 ⌘.）/ 主题 / 语言
-->
<script lang="ts">
  import {
    appState,
    openQuickAdd,
    requestVaultLock,
    setActiveProfileScope,
    setTheme,
    togglePrivacyMask,
  } from "../stores/appState.svelte";
  import { hasTauriRuntime, vaultStore } from "../stores/vaultStore.svelte";
  import { isMac, modCombo } from "../platform";
  import VaultIcon from "./VaultIcon.svelte";
  import VernierTabs from "./shared/VernierTabs.svelte";
  import TravelShieldPopover from "./topbar/TravelShieldPopover.svelte";
  import type { Page } from "../stores/appState.svelte";

  const zh = $derived(appState.lang === "zh");
  const isPreviewRuntime = $derived(!hasTauriRuntime());
  let scopeOpen = $state(false);

  const navItems = $derived([
    { key: "overview", label: zh ? "首页" : "Home" },
    { key: "vault",    label: zh ? "资产" : "Vault" },
    { key: "register", label: zh ? "注册" : "Register" },
    { key: "mail",     label: zh ? "邮箱" : "Mail" },
  ]);

  const activeProfileObj = $derived(
    appState.activeProfileId === "all"
      ? null
      : vaultStore.profiles.find((p) => p.id === appState.activeProfileId) ?? null,
  );

  const scopeLabel = $derived(
    activeProfileObj
      ? activeProfileObj.name
      : zh ? "全部档案" : "All Profiles",
  );

  const scopeAccent = $derived(activeProfileObj?.accent_color ?? "var(--gold)");

  function switchPage(p: string) {
    appState.page = p as Page;
  }

  function selectScope(id: "all" | string) {
    setActiveProfileScope(id);
    scopeOpen = false;
  }

  function toggleTheme() {
    setTheme(appState.theme === "dark" ? "light" : "dark");
  }

  function toggleLang() {
    appState.lang = appState.lang === "zh" ? "en" : "zh";
  }

  function handleWindowClick(e: MouseEvent) {
    if (!scopeOpen) return;
    const target = e.target as Element | null;
    if (target && target.closest(".scope-wrap")) return;
    scopeOpen = false;
  }

  function handleWindowKeydown(e: KeyboardEvent) {
    if (scopeOpen && e.key === "Escape") {
      scopeOpen = false;
    }
  }
</script>

<svelte:window onclick={handleWindowClick} onkeydown={handleWindowKeydown} />

<header id="top">
  <!-- 左翼：品牌徽标 + 档案作用域切换 -->
  <div class="left">
    <div class="brand">
      <span class="brand-ico" aria-hidden="true"><VaultIcon name="vault" size={16} /></span>
      <span>Anchor Vault</span>
    </div>

    {#if isPreviewRuntime}
      <span class="top-preview-badge f-mono" data-preview-banner="true" role="status">
        {zh ? "预览 · LOCAL ONLY · 演示数据" : "Preview · LOCAL ONLY · Demo"}
      </span>
    {/if}

    {#if vaultStore.profiles.length > 1}
      <div class="scope-wrap">
        <button
          type="button"
          class="scope-pill"
          class:open={scopeOpen}
          aria-haspopup="listbox"
          aria-expanded={scopeOpen}
          aria-label={zh ? "切换档案作用域" : "Switch profile scope"}
          onclick={() => { scopeOpen = !scopeOpen; }}
        >
          <span class="scope-dot" style={`background:${scopeAccent}`}></span>
          <span class="scope-name">{scopeLabel}</span>
          <VaultIcon name="chevron_down" size={12} />
        </button>

        {#if scopeOpen}
          <div class="scope-menu" role="listbox" aria-label={zh ? "档案列表" : "Profiles"}>
            <button
              type="button"
              role="option"
              aria-selected={appState.activeProfileId === "all"}
              class="scope-opt"
              class:active={appState.activeProfileId === "all"}
              onclick={() => selectScope("all")}
            >
              <span class="scope-dot" style="background:var(--gold)"></span>
              <span class="scope-opt-name">{zh ? "全部档案" : "All Profiles"}</span>
              {#if appState.activeProfileId === "all"}
                <VaultIcon name="check" size={12} />
              {/if}
            </button>
            {#each vaultStore.profiles as prof (prof.id)}
              <button
                type="button"
                role="option"
                aria-selected={appState.activeProfileId === prof.id}
                class="scope-opt"
                class:active={appState.activeProfileId === prof.id}
                onclick={() => selectScope(prof.id)}
              >
                <span class="scope-dot" style={`background:${prof.accent_color || "var(--gold)"}`}></span>
                <span class="scope-opt-name">{prof.name}</span>
                {#if prof.is_default}
                  <span class="scope-tag">{zh ? "默认" : "Default"}</span>
                {/if}
                {#if appState.activeProfileId === prof.id}
                  <VaultIcon name="check" size={12} />
                {/if}
              </button>
            {/each}
          </div>
        {/if}
      </div>
    {/if}
  </div>

  <!-- 中翼：四主视图游标卡尺导航 -->
  <div class="nav">
    <VernierTabs
      items={navItems}
      activeKey={appState.page}
      onSelect={switchPage}
      ariaLabel={zh ? "主视图导航" : "Primary views"}
      size="nav"
    />
  </div>

  <!-- 右翼：⌘K / + 速录 / 拓扑微图标 / 分级掩码 / 主题 / 语言 -->
  <div class="right">
    <button
      type="button"
      class="top-ctrl mono"
      title={zh ? `全局检索 ${modCombo("K")}` : `Global search ${modCombo("K")}`}
      aria-label={zh ? `全局检索 ${modCombo("K")}` : `Global search ${modCombo("K")}`}
      onclick={() => { appState.paletteOpen = true; }}
    >
      <VaultIcon name="search" size={13} />
      <span>{isMac ? "⌘K" : "Ctrl K"}</span>
    </button>

    <button
      type="button"
      class="top-ctrl quick-add-btn"
      title={zh ? "3 步无键盘极速录入账号" : "3-step quick add account"}
      aria-label={zh ? "极速录入" : "Quick add"}
      onclick={() => openQuickAdd({
        prefillProfileId: appState.activeProfileId === "all" ? undefined : appState.activeProfileId,
      })}
    >
      <VaultIcon name="plus" size={13} />
      <span>{zh ? "速录" : "Add"}</span>
    </button>

    <button
      type="button"
      class="top-ctrl icon-only"
      class:mask-on={appState.maskingMode === "full"}
      onclick={togglePrivacyMask}
      title={appState.maskingMode === "full"
        ? (zh ? `全防窥已开启（点击切回露头尾 · ${isMac ? "⌘." : "Ctrl+Alt+L"}）` : `Full mask active (switch to head-tail · ${isMac ? "⌘." : "Ctrl+Alt+L"})`)
        : (zh ? `当前露头尾记忆态（点击切全防窥 · ${isMac ? "⌘." : "Ctrl+Alt+L"}）` : `Head-tail preview active (switch to full mask · ${isMac ? "⌘." : "Ctrl+Alt+L"})`)}
      aria-label={zh ? "切换分级掩码" : "Toggle privacy masking"}
      aria-pressed={appState.maskingMode === "full"}
    >
      <VaultIcon name={appState.maskingMode === "full" ? "eye_off" : "eye"} size={14} />
    </button>

    <TravelShieldPopover />

    <button
      type="button"
      class="top-ctrl icon-only"
      onclick={() => void requestVaultLock()}
      title={zh ? `立即锁定 (${modCombo("L")})` : `Lock Vault (${modCombo("L")})`}
      aria-label={zh ? `立即锁定 (${modCombo("L")})` : `Lock Vault (${modCombo("L")})`}
      data-topbar-lock-btn="true"
    >
      <VaultIcon name="lock" size={14} />
    </button>

    <button
      type="button"
      class="top-ctrl icon-only"
      onclick={toggleTheme}
      title={appState.theme === "dark" ? (zh ? "切换日间版" : "Switch to light theme") : (zh ? "切换暗色版" : "Switch to dark theme")}
      aria-label={appState.theme === "dark" ? (zh ? "切换日间版" : "Switch to light theme") : (zh ? "切换暗色版" : "Switch to dark theme")}
    >
      <VaultIcon name={appState.theme === "dark" ? "sun" : "moon"} size={14} />
    </button>

    <button
      type="button"
      class="top-ctrl mono"
      onclick={toggleLang}
      title={zh ? "切换中/英文" : "Switch language"}
      aria-label={zh ? "切换中/英文" : "Switch language"}
    >
      <span>{zh ? "EN" : "中"}</span>
    </button>
  </div>
</header>

<style>
  .left  { justify-self: start; display: flex; align-items: center; gap: 10px; min-width: 0; padding-left: 4px; }
  .nav   { justify-self: center; display: flex; align-items: center; flex-shrink: 0; }
  .right { justify-self: end; display: flex; align-items: center; gap: 6px; padding-right: 4px; flex-shrink: 0; }

  .brand {
    display: flex; align-items: center; gap: 7px;
    font-family: var(--font-serif);
    font-size: 1rem; font-weight: 600; color: var(--t-1);
    letter-spacing: 0.04em; white-space: nowrap;
  }
  .top-preview-badge {
    display: inline-flex; align-items: center;
    height: 22px; padding: 0 8px;
    border: 1px solid var(--warn); border-radius: 5px;
    background: var(--warn); color: var(--gold-ink);
    font-size: 11px; font-weight: 600; letter-spacing: 0.02em;
    white-space: nowrap; flex-shrink: 0;
  }
  .brand-ico {
    display: inline-flex; align-items: center; color: var(--gold); flex-shrink: 0;
  }

  .scope-wrap {
    position: relative;
    display: inline-flex;
    align-items: center;
  }
  .scope-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 28px;
    padding: 0 9px;
    border: 1px solid transparent;
    border-radius: var(--r-control, 7px);
    background: transparent;
    color: var(--t-1);
    font-size: 12px;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    transition: border-color 0.13s, background-color 0.13s, color 0.13s;
  }
  .scope-pill:hover,
  .scope-pill.open {
    border-color: transparent;
    background: var(--hov);
  }
  .scope-dot {
    width: 7px;
    height: 7px;
    border-radius: 99px;
    flex-shrink: 0;
  }
  .scope-name {
    max-width: 112px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .scope-menu {
    position: absolute;
    top: calc(100% + 5px);
    left: 0;
    min-width: 184px;
    padding: 4px;
    background: var(--bg-1);
    border: 1px solid var(--l-2);
    border-radius: var(--r-surface, 10px);
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.28);
    z-index: 90;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  :global([data-theme="light"]) .scope-menu {
    background: var(--bg-3);
    box-shadow: 0 8px 24px rgba(26, 25, 23, 0.08);
  }
  .scope-opt {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 100%;
    padding: 6px 8px;
    border: 1px solid transparent;
    border-radius: 7px;
    background: transparent;
    color: var(--t-1);
    font-size: 12px;
    text-align: left;
    cursor: pointer;
    transition: background-color 0.12s, border-color 0.12s;
  }
  .scope-opt:hover {
    background: var(--hov);
  }
  .scope-opt.active {
    background: var(--act);
    border-color: var(--l-g);
    color: var(--gold);
  }
  .scope-opt-name {
    flex: 1;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .scope-tag {
    font-size: 11px;
    padding: 1px 5px;
    border-radius: 5px;
    border: 1px solid var(--l-1);
    color: var(--t-3);
  }

  .top-ctrl {
    display: inline-flex; align-items: center; justify-content: center; gap: 5px;
    height: 28px; padding: 0 9px;
    border: 1px solid transparent; border-radius: var(--r-control, 7px);
    background: transparent; color: var(--t-1);
    font-family: var(--font-sans); font-size: 12px;
    cursor: pointer; white-space: nowrap; flex-shrink: 0;
    transition: color 0.13s, background-color 0.13s, border-color 0.13s;
  }
  .top-ctrl.icon-only {
    width: 28px; padding: 0;
  }
  .top-ctrl :global(svg) {
    color: currentColor; stroke: currentColor; flex-shrink: 0;
  }
  .top-ctrl:hover {
    color: var(--gold); background: var(--hov); border-color: transparent;
  }
  .top-ctrl.quick-add-btn {
    background: var(--gold);
    color: var(--gold-ink);
    border-color: transparent;
    font-weight: 600;
    padding: 0 12px;
    border-radius: var(--r-control, 7px);
  }
  .top-ctrl.quick-add-btn:hover {
    background: var(--gold-2, var(--gold));
    color: var(--gold-ink);
    border-color: var(--gold);
    opacity: 0.92;
  }
  .top-ctrl.mask-on {
    color: var(--gold); background: var(--act); border-color: var(--gold);
  }

  .mono { font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
</style>
