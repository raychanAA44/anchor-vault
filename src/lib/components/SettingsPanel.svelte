<!-- Anchor Vault v4.4 · 设置抽屉（S6）
     规格书 CH-01 §1.2：设置是 T4 低频独立后台，日常零打扰；这里提供外观、
     安全、界面状态预览与关于四段。不接后端加密逻辑。
-->
<script lang="ts">
  import { appState, setTheme, showToast, showNotice } from "../stores/appState.svelte";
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
    appState.demoEmpty = false;
    appState.page = "register";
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
          <span class="dot-ok"></span>
          <span>{t("settings_db")}</span>
          <b class="f-mono">SQLCipher · WAL</b>
        </div>
        <div class="st-status-row">
          <span class="dot-ok"></span>
          <span>{t("settings_airgap")}</span>
          <b class="f-mono">0 outgoing</b>
        </div>
        <div class="st-status-row">
          <span class="dot-ok"></span>
          <span>{t("settings_backup")}</span>
          <b class="f-mono">{t("settings_backup_ok")}</b>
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
          <span>Anchor Vault</span>
        </div>
        <p class="f-mono">{t("settings_version")}</p>
      </section>
    </div>
  </div>
{/if}

<style>
  .settings-drawer {
    position: fixed; z-index: 100; right: 0; top: var(--h-topbar); bottom: var(--h-bottombar);
    width: 378px; display: flex; flex-direction: column;
    background: var(--bg-1); border-left: 1px solid var(--l-g);
    box-shadow: -18px 0 48px rgba(0,0,0,0.35);
    animation: st-in 0.18s ease both;
  }
  @keyframes st-in { from { transform: translateX(14px); opacity: 0; } to { transform: none; opacity: 1; } }

  .st-head {
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
    padding: 10px 14px; border-bottom: 1px solid var(--l-1); background: var(--bg-0);
  }
  .st-head strong { display: block; font-size: 14px; font-weight: 600; color: var(--t-1); letter-spacing: 0.05em; }
  .st-sub { display: block; font-size: 9px; color: var(--t-4); margin-top: 2px; }

  .st-body { flex: 1; overflow-y: auto; padding: 4px 14px 18px; }
  .st-section { padding: 12px 0; border-bottom: 1px solid var(--l-1); }
  .st-section:last-child { border-bottom: none; }
  .st-sec-title { font-size: 8.5px; letter-spacing: 0.14em; color: var(--gold); margin-bottom: 7px; }

  .st-row { display: flex; align-items: center; justify-content: space-between; gap: 10px; min-height: 30px; }
  .st-label { font-size: 11.5px; color: var(--t-2); }

  .st-toggle {
    border: 1px solid var(--l-2); background: transparent; color: var(--t-3);
    font-family: var(--font-serif); font-size: 11px; padding: 2px 8px;
    border-radius: 2px; cursor: pointer;
  }
  .st-toggle.on { border-color: var(--l-g); color: var(--gold); background: var(--act); }

  .st-status-row {
    display: flex; align-items: center; gap: 7px;
    min-height: 24px; border-bottom: 1px solid var(--l-1);
    font-size: 10.5px; color: var(--t-3);
  }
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
