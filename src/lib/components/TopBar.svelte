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
  import type { Page } from "../stores/appState.svelte";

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
  <!-- 左：品牌 + 导航 -->
  <div class="left">
    <!-- 品牌 SVG（1.25px 描边线性，严禁 Emoji） -->
    <div class="brand">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" aria-hidden="true">
        <path d="M4 3H17L20 6V21H4V3Z" stroke="var(--gold)" stroke-width="1.5"/>
        <circle cx="12" cy="12" r="2.6" stroke="var(--t-1)" stroke-width="1.3"/>
      </svg>
      <span>Anchor Vault</span>
    </div>

    <!-- 五主视图导航（⌘K 位置占位写在右侧） -->
    <nav class="nav" aria-label="主视图导航">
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
  </div>

  <!-- 右：⌘K 检索（占位）/ 切换区（≤ 5 个控件总预算） -->
  <div class="right">
    <!-- ① ⌘K 万能检索（S6 本地秒搜） -->
    <button class="lnk mono" title={`全局检索 ${modCombo("K")}`} aria-label="全局检索" onclick={() => { appState.paletteOpen = true; }}>{isMac ? "⌘K" : "Ctrl K"}</button>

    <!-- ② 中/EN 双语切换 -->
    <button class="lnk" onclick={toggleLang} title="切换语言">
      {t("lang_btn")}
    </button>

    <!-- ③ 主题切换 -->
    <button class="lnk" onclick={toggleTheme} title="切换主题">
      {appState.theme === "dark" ? t("theme_light") : t("theme_dark")}
    </button>

    <!-- ④ ⌘. 隐私遮蔽 -->
    <button
      class="lnk"
      class:mask-on={appState.mask}
      onclick={toggleMask}
      title={isMac ? "隐私遮蔽 ⌘." : "隐私遮蔽 Ctrl+Alt+L"}
      aria-pressed={appState.mask}
    >
      {appState.mask ? t("mask_on") : t("mask_off")}
    </button>
  </div>
</header>

<style>
  /* 顶栏自身样式（继承 app.css #top 骨架，此处仅补充内部布局） */
  .left  { display: flex; align-items: center; gap: 0; }
  .right { display: flex; align-items: center; gap: 6px; }

  .brand {
    display: flex; align-items: center; gap: 8px;
    font-size: 14px; font-weight: 600; color: var(--t-1);
    letter-spacing: 0.08em; margin-right: 24px; white-space: nowrap;
  }

  .nav   { display: flex; gap: 4px; }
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
