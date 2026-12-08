<!-- Anchor Vault v4.4 · 顶栏 44px（S0）
     规格书 CH-01 § 1.2 & 1.3：
     - 顶栏锁死 44px，常驻控件 ≤ 5
     - 左侧：品牌标志 + 五主视图导航
     - 右侧：⌘K 检索（占位）/ 中英切换 / 主题切换 / ⌘. 隐私遮蔽
     - 激活态用 box-shadow: inset，严禁动态改 padding / border-width
-->
<script lang="ts">
  import { appState, setTheme } from "../stores/appState.svelte";
  import { t } from "../i18n";
  import { isMac, modCombo } from "../platform";
  import VaultIcon from "./VaultIcon.svelte";
  import type { Page } from "../stores/appState.svelte";

  const zh = $derived(appState.lang === "zh");

  const pages: { key: Page; label: () => string }[] = [
    { key: "overview", label: () => t("nav_ov") },
    { key: "vault",    label: () => t("nav_va") },
    { key: "register", label: () => t("nav_re") },
    { key: "mail",     label: () => t("nav_ma") },
    { key: "graph",    label: () => t("nav_gr") },
  ];

  function switchPage(p: Page) {
    appState.page = p;
  }
  function toggleTheme() {
    setTheme(appState.theme === "dark" ? "light" : "dark");
  }
  function toggleMask() {
    appState.mask = !appState.mask;
    // 同步 body.masked（隐私遮蔽）
    document.body.classList.toggle("masked", appState.mask);
  }
  function toggleLang() {
    appState.lang = appState.lang === "zh" ? "en" : "zh";
  }
</script>

<header id="top">
  <!-- 左翼：品牌徽标 -->
  <div class="left">
    <div class="brand">
      <VaultIcon name="vault" size={16} />
      <span>Anchor Vault</span>
    </div>
  </div>

  <!-- 中翼：五主视图导航（grid 居中列，数学水平居中） -->
  <nav class="nav" aria-label={zh ? "主视图导航" : "Primary views"}>
    {#each pages as p}
      <button
        class="nav-b"
        class:on={appState.page === p.key}
        onclick={() => switchPage(p.key)}
        aria-current={appState.page === p.key ? "page" : undefined}
      >
        {p.label()}
      </button>
    {/each}
  </nav>

  <!-- 右翼：检索 / 语言 / 主题 / 隐私遮蔽（4 控件） -->
  <div class="right">
    <!-- ① ⌘K 万能检索（S6 本地秒搜） -->
    <button
      class="lnk mono"
      title={zh ? `全局检索 ${modCombo("K")}` : `Global search ${modCombo("K")}`}
      aria-label={zh ? `全局检索 ${modCombo("K")}` : `Global search ${modCombo("K")}`}
      onclick={() => { appState.paletteOpen = true; }}
    ><VaultIcon name="search" size={13} />{isMac ? "⌘K" : "Ctrl K"}</button>

    <!-- ② 中/EN 双语切换 -->
    <button
      class="lnk"
      onclick={toggleLang}
      title={zh ? "切换语言" : "Switch language"}
      aria-label={zh ? "切换语言" : "Switch language"}
    ><VaultIcon name="globe" size={13} />{t("lang_btn")}</button>

    <!-- ③ 主题切换 -->
    <button
      class="lnk"
      onclick={toggleTheme}
      title={zh ? "切换主题" : "Switch theme"}
      aria-label={zh ? "切换主题" : "Switch theme"}
    ><VaultIcon name={appState.theme === "dark" ? "sun" : "moon"} size={13} />{appState.theme === "dark" ? t("theme_light") : t("theme_dark")}</button>

    <!-- ④ ⌘. 隐私遮蔽 -->
    <button
      class="lnk"
      class:mask-on={appState.mask}
      onclick={toggleMask}
      title={zh ? (isMac ? "隐私遮蔽 ⌘." : "隐私遮蔽 Ctrl+Alt+L") : (isMac ? "Privacy Mask ⌘." : "Privacy Mask Ctrl+Alt+L")}
      aria-label={zh ? "隐私遮蔽" : "Privacy Mask"}
      aria-pressed={appState.mask}
    >
      <VaultIcon name={appState.mask ? "eye_off" : "eye"} size={13} />{appState.mask ? t("mask_on") : t("mask_off")}
    </button>
  </div>
</header>

<style>
  /* 顶栏自身样式（继承 app.css #top 三段网格，此处仅补充内部布局） */
  .left  { justify-self: start; display: flex; align-items: center; min-width: 0; }
  .nav   { justify-self: center; display: flex; align-items: center; gap: 4px; }
  .right { justify-self: end; display: flex; align-items: center; gap: 6px; }
  .right .lnk { display: inline-flex; align-items: center; gap: 5px; }

  .brand {
    display: flex; align-items: center; gap: 8px;
    font-family: var(--font-serif);
    font-size: 14px; font-weight: 600; color: var(--t-1);
    letter-spacing: 0.08em; white-space: nowrap;
  }

  .nav-b {
    position: relative; border: none; background: transparent;
    color: var(--t-3); font-family: var(--font-serif);
    font-size: 13px; padding: 6px 12px; cursor: pointer;
    letter-spacing: 0.06em; transition: color 0.13s;
  }
  .nav-b:hover { color: var(--t-1); }
  .nav-b.on {
    color: var(--gold); font-weight: 600;
    /* 激活下划线：bottom 相对顶栏底边 8px */
  }
  .nav-b.on::after {
    content: ""; position: absolute;
    left: 14px; right: 14px; bottom: -8px;
    height: 1.5px; background: var(--gold);
  }

  .mask-on { color: var(--gold); }

  .mono { font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
</style>
