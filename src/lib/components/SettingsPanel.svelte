<!-- Anchor Vault v4.4 · 设置抽屉（S6）
     P1A-FE-WIRE：02 安全状态接真实 vaultStore.securityStatus，预览态显式 warn，桌面态如实渲染。
-->
<script lang="ts">
  import { appState, setTheme, showToast, showNotice } from "../stores/appState.svelte";
  import { hasTauriRuntime, refreshSecurityStatus, vaultStore } from "../stores/vaultStore.svelte";
  import { t } from "../i18n";

  function close() {
    appState.settingsOpen = false;
  }

  function toggleMask() {
    appState.mask = !appState.mask;
    document.body.classList.toggle("masked", appState.mask);
  }

  function replayBoot() {
    appState.settingsOpen = false;
    appState.coldStartOpen = true;
  }

  function demoEmpty() {
    appState.demoEmpty = !appState.demoEmpty;
    appState.settingsOpen = false;
    showToast(appState.demoEmpty ? t("settings_empty_toggle") : t("nav_ov"));
  }

  function demoError() {
    appState.settingsOpen = false;
    showNotice({
      tone: "error",
      title: t("err_channel_title"),
      message: t("err_channel_msg"),
      retry: true,
      switchProxy: true,
    });
  }

  function demoFieldError() {
    appState.demoFieldError = true;
    appState.settingsOpen = false;
    showToast(t("err_field_demo"));
  }

  function openKeymap() {
    appState.settingsOpen = false;
    appState.keymapOpen = true;
  }

  function lockVault() {
    appState.locked = true;
    appState.settingsOpen = false;
    showToast(t("lock_locked_toast"));
  }

  // 抽屉打开即刷新真实安全状态；预览态由 store 短路为空并标记 preview。
  $effect(() => {
    if (appState.settingsOpen && hasTauriRuntime()) {
      void refreshSecurityStatus().catch(() => {});
    }
  });

  const isPreview = $derived(appState.isPreviewMode || !hasTauriRuntime());
  const sec = $derived(vaultStore.securityStatus);

  const cipherDot = $derived.by(() => {
    if (isPreview) return "dot-warn";
    if (!sec) return "dot-warn";
    if (sec.cipher_integrity === true) return "dot-ok";
    if (sec.cipher_integrity === false) return "dot-err";
    return "dot-warn";
  });
  const cipherLabel = $derived.by(() => {
    if (isPreview) return appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent";
    if (!sec) return appState.lang === "zh" ? "未检查" : "Unchecked";
    if (sec.cipher_integrity === true) return `SQLCipher · WAL${sec.sqlcipher_version ? ` · ${sec.sqlcipher_version}` : ""}`;
    if (sec.cipher_integrity === false) return appState.lang === "zh" ? "完整性异常" : "Integrity error";
    return appState.lang === "zh" ? "未检查" : "Unchecked";
  });
  const netDot = $derived.by(() => {
    if (isPreview) return "dot-warn";
    if (!sec) return "dot-warn";
    return sec.outbound_connections === 0 ? "dot-ok" : "dot-err";
  });
  const netLabel = $derived.by(() => {
    if (isPreview) return appState.lang === "zh" ? "预览模式·不出网" : "Preview · offline";
    if (!sec) return appState.lang === "zh" ? "未检查" : "Unchecked";
    return `${sec.outbound_connections} outgoing · ${sec.csp_connect_src || "connect-src 'none'"}`;
  });
  const envLabel = $derived.by(() => {
    if (isPreview) return appState.lang === "zh" ? "预览模式" : "Preview";
    if (!sec) return appState.lang === "zh" ? "未检查" : "Unchecked";
    const parts: string[] = [sec.envelope_status];
    if (sec.dev_mode) parts.push("dev");
    parts.push(sec.locked
      ? (appState.lang === "zh" ? "已锁定" : "locked")
      : (appState.lang === "zh" ? "已解锁" : "unlocked"));
    return parts.join(" · ");
  });
</script>

{#if appState.settingsOpen}
  <div class="settings-drawer" role="dialog" aria-modal="false" aria-label={t("settings_title")}>
    <header class="st-head">
      <div>
        <strong>{t("settings_title")}</strong>
        <span class="f-mono st-sub">{t("settings_sub")}</span>
      </div>
      <button class="lnk btn-xs" onclick={close} aria-label={t("settings_close")}>{t("collapse")}</button>
    </header>

    <div class="st-body">
      <section class="st-section">
        <div class="st-sec-title f-mono">01 · {t("settings_appearance")}</div>
        <div class="st-row">
          <span class="st-label">{t("settings_theme")}</span>
          <div class="seg">
            <button class="seg-b" class:on={appState.theme === "dark"} onclick={() => setTheme("dark")}>{t("theme_dark")}</button>
            <button class="seg-b" class:on={appState.theme === "light"} onclick={() => setTheme("light")}>{t("theme_light")}</button>
          </div>
        </div>
        <div class="st-row">
          <span class="st-label">{t("settings_lang")}</span>
          <div class="seg">
            <button class="seg-b" class:on={appState.lang === "zh"} onclick={() => { appState.lang = "zh"; }}>中文</button>
            <button class="seg-b" class:on={appState.lang === "en"} onclick={() => { appState.lang = "en"; }}>EN</button>
          </div>
        </div>
        <div class="st-row">
          <span class="st-label">{t("k_mask")}</span>
          <button class="st-toggle" class:on={appState.mask} onclick={toggleMask} aria-pressed={appState.mask}>
            {appState.mask ? t("mask_on") : t("mask_off")}
          </button>
        </div>
      </section>

      <section class="st-section">
        <div class="st-sec-title f-mono">02 · {t("settings_security")}</div>
        <div class="st-status-row">
          <span class={cipherDot}></span>
          <span>{t("settings_db")}</span>
          <b class="f-mono">{cipherLabel}</b>
        </div>
        <div class="st-status-row">
          <span class={netDot}></span>
          <span>{t("settings_airgap")}</span>
          <b class="f-mono">{netLabel}</b>
        </div>
        <div class="st-status-row">
          <span class={isPreview || !sec || sec.locked || sec.dev_mode ? "dot-warn" : "dot-ok"}></span>
          <span>{t("settings_backup")}</span>
          <b class="f-mono">{envLabel}</b>
        </div>
        <div class="st-actions">
          <button class="btn btn-xs" onclick={replayBoot}>{t("settings_replay_boot")}</button>
          <button class="btn btn-xs" onclick={lockVault}>{t("settings_lock")}</button>
        </div>
      </section>

      <section class="st-section">
        <div class="st-sec-title f-mono">03 · {t("settings_state_lab")}</div>
        <button class="st-lab-row" onclick={demoEmpty}>
          <span>{t("settings_empty_toggle")}</span>
          <span class="lab-switch" class:on={appState.demoEmpty}>{appState.demoEmpty ? "ON" : "OFF"}</span>
        </button>
        <button class="st-lab-row" onclick={demoError}>
          <span>{t("settings_error_demo")}</span>
          <span class="lab-go f-mono">ERR</span>
        </button>
        <button class="st-lab-row" onclick={demoFieldError}>
          <span>{t("settings_field_error_demo")}</span>
          <span class="lab-go f-mono">FIELD</span>
        </button>
        <button class="st-lab-row" onclick={openKeymap}>
          <span>{t("settings_keymap")}</span>
          <span class="lab-go f-mono">⌘/</span>
        </button>
      </section>

      <section class="st-section st-about">
        <div class="st-sec-title f-mono">04 · {t("settings_about")}</div>
        <div class="about-brand">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true">
            <path d="M4 3H17L20 6V21H4V3Z" stroke="var(--gold)" stroke-width="1.5"/>
            <circle cx="12" cy="12" r="2.6" stroke="var(--t-1)" stroke-width="1.3"/>
          </svg>
          <span>Anchor Vault · v4.4</span>
        </div>
        <p>{t("settings_about_body")}</p>
      </section>
    </div>
  </div>
{/if}

<style>
  .settings-drawer {
    position: fixed; top: 44px; right: 0; bottom: 28px; width: 300px;
    background: var(--bg-1); border-left: 1px solid var(--l-1);
    display: flex; flex-direction: column; z-index: 60;
  }
  .st-head {
    height: 40px; display: flex; align-items: center; justify-content: space-between;
    padding: 0 12px; border-bottom: 1px solid var(--l-1); flex: none;
  }
  .st-head strong { font-size: 13px; color: var(--t-1); }
  .st-sub { font-size: 10.5px; color: var(--t-4); margin-left: 6px; }
  .st-body { overflow-y: auto; padding: 10px 12px 16px; display: flex; flex-direction: column; gap: 14px; }
  .st-section { display: flex; flex-direction: column; gap: 6px; }
  .st-sec-title { font-size: 11px; color: var(--t-4); letter-spacing: 0.04em; }
  .st-row { display: flex; align-items: center; justify-content: space-between; min-height: 32px; }
  .st-label { font-size: 12.5px; color: var(--t-2); }
  .seg { display: flex; border: 1px solid var(--l-1); border-radius: 3px; overflow: hidden; }
  .seg-b {
    border: none; background: transparent; color: var(--t-3);
    font-size: 11.5px; padding: 4px 10px; cursor: pointer; min-height: 24px;
  }
  .seg-b.on, .seg-b.class\:on, .seg-b[class~="on"] { background: var(--act); color: var(--gold); }
  .seg-b.on { background: var(--act); color: var(--gold); }
  .st-toggle {
    border: 1px solid var(--l-1); background: transparent; color: var(--t-3);
    font-size: 11.5px; padding: 3px 10px; border-radius: 3px; cursor: pointer; min-height: 24px;
  }
  .st-toggle.on { border-color: var(--l-g); color: var(--gold); background: var(--act); }
  .st-status-row { display: flex; align-items: center; gap: 8px; min-height: 32px; font-size: 12.5px; color: var(--t-2); }
  .st-status-row b { margin-left: auto; font-size: 9px; font-weight: 400; color: var(--t-4); }
  .st-actions { display: flex; gap: 6px; margin-top: 9px; flex-wrap: wrap; }

  .st-lab-row {
    width: 100%; display: flex; align-items: center; justify-content: space-between;
    border: none; border-left: 1px solid transparent; background: transparent;
    padding: 6px 4px; cursor: pointer; text-align: left;
    font-size: 11.5px; color: var(--t-2);
  }
  .st-lab-row:hover { background: var(--hov); border-left-color: var(--gold); }
  .lab-switch {
    font-family: var(--font-mono); font-size: 8.5px; color: var(--t-4);
    border: 1px solid var(--l-1); padding: 1px 5px; border-radius: 2px;
  }
  .lab-switch.on { color: var(--gold); border-color: var(--l-g); background: var(--act); }
  .lab-go { font-size: 8.5px; color: var(--t-4); }

  .about-brand { display: flex; align-items: center; gap: 7px; font-size: 13px; font-weight: 600; color: var(--t-1); }
  .st-about p { font-size: 9.5px; color: var(--t-4); margin-top: 4px; line-height: 1.5; }
</style>
