<!-- Anchor Vault v0.7 · R5.2b 顶栏 44px 三段式零阅读负担布局
     左翼：品牌徽标 | 中翼：VernierTabs 游标卡尺滑轨五主导航 | 右翼：⌘K / EN·中 / 纯图标主题 / 纯图标遮蔽
-->
<script lang="ts">
  import { appState, setTheme } from "../stores/appState.svelte";
  import { t } from "../i18n";
  import { isMac, modCombo } from "../platform";
  import VaultIcon from "./VaultIcon.svelte";
  import VernierTabs from "./shared/VernierTabs.svelte";
  import type { Page } from "../stores/appState.svelte";

  const zh = $derived(appState.lang === "zh");

  const navItems = $derived([
    { key: "overview", label: t("nav_ov") },
    { key: "vault",    label: t("nav_va") },
    { key: "register", label: t("nav_re") },
    { key: "mail",     label: t("nav_ma") },
    { key: "graph",    label: t("nav_gr") },
  ]);

  function switchPage(p: string) {
    appState.page = p as Page;
  }
  function toggleTheme() {
    setTheme(appState.theme === "dark" ? "light" : "dark");
  }
  function toggleMask() {
    appState.mask = !appState.mask;
    document.body.classList.toggle("masked", appState.mask);
  }
  function toggleLang() {
    appState.lang = appState.lang === "zh" ? "en" : "zh";
  }
</script>

<header id="top">
  <!-- 左翼：品牌徽标（保留安全左距，防 1280px 贴边） -->
  <div class="left">
    <div class="brand">
      <span class="brand-ico" aria-hidden="true"><VaultIcon name="vault" size={16} /></span>
      <span>Anchor Vault</span>
    </div>
  </div>

  <!-- 中翼：五主视图游标卡尺导航 -->
  <div class="nav">
    <VernierTabs
      items={navItems}
      activeKey={appState.page}
      onSelect={switchPage}
      ariaLabel={zh ? "主视图导航" : "Primary views"}
      size="nav"
    />
  </div>

  <!-- 右翼：⌘K / EN·中 / 纯图标主题切换 / 纯图标隐私遮蔽 -->
  <div class="right">
    <button
      class="top-ctrl mono"
      title={zh ? `全局检索 ${modCombo("K")}` : `Global search ${modCombo("K")}`}
      aria-label={zh ? `全局检索 ${modCombo("K")}` : `Global search ${modCombo("K")}`}
      onclick={() => { appState.paletteOpen = true; }}
    >
      <VaultIcon name="search" size={13} />
      <span>{isMac ? "⌘K" : "Ctrl K"}</span>
    </button>

    <button
      class="top-ctrl mono"
      onclick={toggleLang}
      title={zh ? "切换中/英文" : "Switch language"}
      aria-label={zh ? "切换中/英文" : "Switch language"}
    >
      <span>{zh ? "EN" : "中"}</span>
    </button>

    <button
      class="top-ctrl icon-only"
      onclick={toggleTheme}
      title={appState.theme === "dark" ? (zh ? "切换日间版" : "Switch to light theme") : (zh ? "切换暗色版" : "Switch to dark theme")}
      aria-label={appState.theme === "dark" ? (zh ? "切换日间版" : "Switch to light theme") : (zh ? "切换暗色版" : "Switch to dark theme")}
    >
      <VaultIcon name={appState.theme === "dark" ? "sun" : "moon"} size={14} />
    </button>

    <button
      class="top-ctrl icon-only"
      class:mask-on={appState.mask}
      onclick={toggleMask}
      title={zh ? (isMac ? "隐私遮蔽 ⌘." : "隐私遮蔽 Ctrl+Alt+L") : (isMac ? "Privacy Mask ⌘." : "Privacy Mask Ctrl+Alt+L")}
      aria-label={zh ? "隐私遮蔽" : "Privacy Mask"}
      aria-pressed={appState.mask}
    >
      <VaultIcon name={appState.mask ? "eye_off" : "eye"} size={14} />
    </button>
  </div>
</header>

<style>
  .left  { justify-self: start; display: flex; align-items: center; min-width: 0; padding-left: 4px; }
  .nav   { justify-self: center; display: flex; align-items: center; flex-shrink: 0; }
  .right { justify-self: end; display: flex; align-items: center; gap: 6px; padding-right: 4px; flex-shrink: 0; }

  .brand {
    display: flex; align-items: center; gap: 8px;
    font-family: var(--font-serif);
    font-size: 1.05rem; font-weight: 600; color: var(--t-1);
    letter-spacing: 0.05em; white-space: nowrap;
  }
  .brand-ico {
    display: inline-flex; align-items: center; color: var(--gold); flex-shrink: 0;
  }

  .top-ctrl {
    display: inline-flex; align-items: center; justify-content: center; gap: 5px;
    height: 26px; padding: 0 8px;
    border: 1px solid transparent; border-radius: 2px;
    background: transparent; color: var(--t-1);
    font-family: var(--font-sans); font-size: 0.85rem;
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
    color: var(--gold); background: var(--hov); border-color: var(--l-1);
  }
  .top-ctrl.mask-on {
    color: var(--gold); background: var(--act); border-color: var(--gold);
  }

  .mono { font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
</style>
