<!-- Anchor Vault v4.4 · 设置抽屉（S6）
     P1A-FE-WIRE：02 安全状态接真实 vaultStore.securityStatus，预览态显式 warn，桌面态如实渲染。
-->
<script lang="ts">
  import { onMount, tick, untrack } from "svelte";
  import { sharedOverlayCoordinator } from "../shared-ux/shared-ui";
  import SettingsSecurityTab from "./settings/SettingsSecurityTab.svelte";
  import SettingsNetworkTab from "./settings/SettingsNetworkTab.svelte";
  import SettingsAuditEmergencySection from "./settings/SettingsAuditEmergencySection.svelte";
  import SettingsBackupTab from "./settings/SettingsBackupTab.svelte";
  import SettingsSyncSection from "./settings/SettingsSyncSection.svelte";
  import BrowserBridgeCard from "./settings/BrowserBridgeCard.svelte";
  import { appState, requestVaultLock } from "../stores/appState.svelte";
  import { navigationStore, closeDrawer, registerEscHandler, returnToOrigin } from "../stores/navigationStore.svelte";
  import { t } from "../i18n";
  import type { AuditIntegrityAlertDto, EmergencyKitPaperSize, ExportEmergencyKitPdfResponse } from "../ipc/r5TrustBridge";
  import type { BiometricStatusDto } from "../ipc/v6Bridge";
  import type { ExportPortableArchiveResponse, PortableArchiveFormat, SyncDeltaExportResponse, SyncScanApplyResponse } from "../types";
  let settingsDrawerEl = $state<HTMLElement | null>(null);
  $effect(() => {
    if (appState.settingsOpen) {
      const tok = sharedOverlayCoordinator.pushOverlay({
        id: "settings-drawer",
        containerEl: settingsDrawerEl,
        triggersStageRetreat: true,
        onRequestClose: () => { appState.settingsOpen = false; },
      });
      return () => {
        sharedOverlayCoordinator.popOverlay("settings-drawer", tok);
      };
    }
  });
  function close() {
    clearReprintSecrets();
    closeDrawer(true);
  }
  // 统一 Esc 栈 + 捕获阶段兜底：设置抽屉打开时优先清理敏感输入并关闭。
  onMount(() => {
    const unregister = registerEscHandler("settings-drawer", () => {
      if (navigationStore.activeDrawer !== "settings") return false;
      close();
      return true;
    });
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key !== "Escape" || appState.locked || ev.defaultPrevented) return;
      const snap = sharedOverlayCoordinator.getSnapshot(); if (snap.depth > 0 && snap.topId !== "settings-drawer") return;
      if (navigationStore.activeDrawer !== "settings") return;
      close();
    };
    window.addEventListener("keydown", onKey, true);
    return () => {
      unregister();
      window.removeEventListener("keydown", onKey, true);
    };
  });
  function toggleMask() {
    appState.mask = !appState.mask;
    document.body.classList.toggle("masked", appState.mask);
  }
  function lockVault() {
    clearReprintSecrets();
    closeDrawer(false);
    void requestVaultLock();
  }
  // ── 3B-FE-UX-ROUTE-A · 顶部 4 等高分段 Tab（0px 抖动 / 1px 发丝线） ──
  type SettingsTab = "general" | "security" | "backup" | "network";
  let activeTab = $state<SettingsTab>("general");

  function tabForSection(sec: string | null | undefined): SettingsTab | null {
    if (!sec) return null;
    if (sec === "05" || sec === "06" || sec === "07") return "network";
    if (sec === "00" || sec === "08" || sec === "09" || sec === "10" || sec === "sync" || sec === "r6-passkey-cxf") return "backup";
    if (sec === "02" || sec === "security" || sec === "r6-spend-privacy") return "security";
    if (sec === "01" || sec === "04" || sec === "general") return "general";
    return null;
  }
  // ── 跨页签协同句柄：安全/急救共享状态 + 备份/同步共享路径 ──
  let biometricStatus = $state<BiometricStatusDto | null>(null);
  let auditStatus = $state<AuditIntegrityAlertDto | null>(null);
  let kitPaperSize = $state<EmergencyKitPaperSize>("a4");
  let reprintOpen = $state(false);
  let reprintWordsInput = $state("");
  let reprintPassphrase = $state("");
  let reprintBusy = $state(false);
  let reprintError = $state<string | null>(null);
  let reprintReceipt = $state<ExportEmergencyKitPdfResponse | null>(null);
  function clearReprintSecrets(): void {
    reprintWordsInput = "";
    reprintPassphrase = "";
    reprintError = null;
    reprintOpen = false;
  }
  let avExpPath = $state("");
  let avResPath = $state("");
  let capPath = $state("");
  let paPath = $state("");
  // 同步与高级导出区段（非白名单子组件）所需状态：单状态包随抽屉卸载/锁屏清零
  let syncUi = $state({
    syncLoading: false,
    syncError: null as string | null,
    syncDeviceName: "",
    syncSaving: false,
    syncExportBusy: false,
    syncScanBusy: false,
    syncExportResult: null as SyncDeltaExportResponse | null,
    syncScanResult: null as SyncScanApplyResponse | null,
    gcBusy: false,
    gcError: null as string | null,
    paFormat: "json_bundle" as PortableArchiveFormat,
    paPass: "",
    paIncludeSecrets: false,
    paIncludeArchived: false,
    paBusy: false,
    paError: null as string | null,
    paResult: null as ExportPortableArchiveResponse | null,
  });
  // 锁屏或关闭抽屉时清理父壳持有的敏感输入与共享状态（子 Tab 各自清理本地敏感输入）。
  $effect(() => {
    if (appState.locked || navigationStore.activeDrawer !== "settings") {
      syncUi.paPass = "";
      if (appState.locked) {
        clearReprintSecrets();
        biometricStatus = null;
        auditStatus = null;
      }
    }
  });
  // 外部跳转精确直达：先切 Tab 再 scroll，确保目标 DOM 已挂载。
  let pulseProxyId = $state<string | null>(null);
  let pulseSection = $state<string | null>(null);
  $effect(() => {
    const open = navigationStore.activeDrawer === "settings";
    const pid = navigationStore.settingsFocusProxyId;
    const secFocus = navigationStore.settingsFocusSection;
    if (!open) {
      pulseProxyId = null;
      pulseSection = null;
      return;
    }
    pulseProxyId = pid;
    pulseSection = secFocus;
    const want = pid ? "network" as SettingsTab : tabForSection(secFocus);
    untrack(() => {
      if (want && want !== activeTab) activeTab = want;
    });
    if (!pid && !secFocus) return;
    const sel = pid ? '[data-proxy-id="' + pid + '"]' : '[data-section="' + (secFocus ?? "") + '"]';
    void tick().then(() => tick()).then(() => {
      const el = document.querySelector(sel);
      if (el instanceof HTMLElement) el.scrollIntoView({ block: "nearest" });
    });
  });
</script>

{#if navigationStore.activeDrawer === "settings"}
  <div class="drawer-scrim" onclick={() => close()} aria-hidden="true"></div>
  <div bind:this={settingsDrawerEl} class="settings-drawer" role="dialog" aria-modal="true" aria-label={t("settings_title")}>
    <header class="st-head">
      <div>
        <strong>{t("settings_title")}</strong>
        <span class="f-mono st-sub">{t("settings_sub")}</span>
      </div>
      <span class="st-head-actions">
        {#if navigationStore.returnStack.length > 0}
          <button class="btn btn-xs" onclick={() => { returnToOrigin(); }}>{appState.lang === "zh" ? "返回邮件重试" : "Back to mail retry"}</button>
        {/if}
        <button class="lnk btn-xs" onclick={close} aria-label={t("settings_close")}>{t("collapse")}</button>
      </span>
    </header>

    <div class="st-tabs" role="tablist" aria-label={t("settings_title")}>
      <button type="button" role="tab" aria-selected={activeTab === "general"} class="st-tab" class:on={activeTab === "general"} onclick={() => { activeTab = "general"; }}>{t("settings_tab_general")}</button>
      <button type="button" role="tab" aria-selected={activeTab === "security"} class="st-tab" class:on={activeTab === "security"} onclick={() => { activeTab = "security"; }}>{t("settings_tab_security")}</button>
      <button type="button" role="tab" aria-selected={activeTab === "backup"} class="st-tab" class:on={activeTab === "backup"} onclick={() => { activeTab = "backup"; }}>{t("settings_tab_backup")}</button>
      <button type="button" role="tab" aria-selected={activeTab === "network"} class="st-tab" class:on={activeTab === "network"} onclick={() => { activeTab = "network"; }}>{t("settings_tab_network")}</button>
    </div>

    <div class="st-body">
      {#if activeTab === "general"}
      <section class="st-section" data-section="01">
        <div class="st-sec-title">{appState.lang === "zh" ? "工作区与启动" : "Workspace & Startup"}</div>
        <div class="st-row">
          <span class="st-label">{appState.lang === "zh" ? "默认启动视图" : "Default Landing View"}</span>
          <div class="seg">
            <button class="seg-b" class:on={appState.page === "overview"} onclick={() => { appState.page = "overview"; }}>{t("nav_ov")}</button>
            <button class="seg-b" class:on={appState.page === "vault"} onclick={() => { appState.page = "vault"; }}>{t("nav_va")}</button>
            <button class="seg-b" class:on={appState.page === "register"} onclick={() => { appState.page = "register"; }}>{t("nav_re")}</button>
          </div>
        </div>
        <div class="st-row">
          <span class="st-label">{t("settings_lock")}</span>
          <button class="btn btn-xs btn-gold" onclick={lockVault} data-settings-lock-btn="true">{appState.lang === "zh" ? "立即锁定金库" : "Lock Vault Now"}</button>
        </div>
        <div class="st-row">
          <span class="st-label">{t("settings_replay_boot")}</span>
          <button class="btn btn-xs" onclick={() => { close(); appState.coldStartOpen = true; }}>{appState.lang === "zh" ? "打开引导" : "Open Guide"}</button>
        </div>
        <div class="st-hint">{appState.lang === "zh" ? "主题、语言与隐私遮蔽可在顶栏随时一键切换；快捷键可从底栏打开。" : "Theme, language, and privacy mask are in the top bar; shortcuts are in the bottom bar."}</div>
      </section>
      {/if}
      {#if activeTab === "security"}
      <SettingsSecurityTab bind:biometricStatus bind:auditStatus bind:activeTab lockVault={lockVault} />
      <BrowserBridgeCard />
      {/if}
      {#if activeTab === "general"}
      <section class="st-section st-about" data-section="04">
        <div class="st-sec-title">{t("settings_about")}</div>
        <div class="about-brand">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true">
            <path d="M4 3H17L20 6V21H4V3Z" stroke="var(--gold)" stroke-width="1.5"/>
            <circle cx="12" cy="12" r="2.6" stroke="var(--t-1)" stroke-width="1.3"/>
          </svg>
          <span>{t("settings_version")}</span>
        </div>
        <p>{t("settings_about_body")}</p>
      </section>
      {/if}
      {#if activeTab === "network"}
      <SettingsNetworkTab pulseSection={pulseSection} pulseProxyId={pulseProxyId} />
      {/if}
      {#if activeTab === "backup"}
      <SettingsAuditEmergencySection bind:biometricStatus bind:auditStatus bind:kitPaperSize bind:reprintOpen bind:reprintWordsInput bind:reprintPassphrase bind:reprintBusy bind:reprintError bind:reprintReceipt />
      <SettingsBackupTab bind:avExpPath bind:avResPath bind:capPath bind:paPath pulseSection={pulseSection} />
      <SettingsSyncSection bind:syncLoading={syncUi.syncLoading} bind:syncError={syncUi.syncError} bind:syncDeviceName={syncUi.syncDeviceName} bind:syncSaving={syncUi.syncSaving} bind:syncExportBusy={syncUi.syncExportBusy} bind:syncScanBusy={syncUi.syncScanBusy} bind:syncExportResult={syncUi.syncExportResult} bind:syncScanResult={syncUi.syncScanResult} bind:gcBusy={syncUi.gcBusy} bind:gcError={syncUi.gcError} bind:paPath bind:paFormat={syncUi.paFormat} bind:paPass={syncUi.paPass} bind:paIncludeSecrets={syncUi.paIncludeSecrets} bind:paIncludeArchived={syncUi.paIncludeArchived} bind:paBusy={syncUi.paBusy} bind:paError={syncUi.paError} bind:paResult={syncUi.paResult} bind:avExpPath bind:avResPath bind:capPath />
      {/if}
    </div>
  </div>
{/if}

<style>
  .drawer-scrim {
    position: fixed;
    top: 44px;
    left: 0;
    right: 0;
    bottom: 28px;
    background: rgba(10, 9, 8, 0.52);
    z-index: 160;
  }
  :global([data-theme="light"]) .drawer-scrim {
    background: rgba(26, 25, 23, 0.28);
  }
  .settings-drawer {
    position: fixed;
    top: 44px;
    right: 0;
    bottom: 28px;
    width: 448px;
    max-width: 92vw;
    background: #1B1814;
    border-left: 1px solid var(--l-1);
    box-shadow: -12px 0 32px rgba(0, 0, 0, 0.42);
    display: flex;
    flex-direction: column;
    z-index: 161;
    overflow-x: hidden;
  }
  :global([data-theme="light"]) .settings-drawer {
    background: #FAF7F0;
    border-left: 1px solid rgba(26, 25, 23, 0.10);
    box-shadow: -8px 0 24px rgba(26, 25, 23, 0.06);
  }
  .st-head {
    height: 44px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 18px;
    border-bottom: 1px solid var(--l-1);
    flex: none;
  }
  .st-head strong { font-size: 13.5px; color: var(--t-1); }
  .st-head-actions { display: flex; align-items: center; gap: 6px; }
  .st-sub { font-size: 11px; color: var(--t-4); margin-left: 6px; line-height: 1.45; }
  .st-tabs {
    display: flex;
    gap: 4px;
    padding: 8px 16px;
    border-bottom: 1px solid var(--l-1);
    flex: none;
    background: transparent;
  }
  .st-tab {
    flex: 1;
    border: none;
    border-radius: 7px;
    background: transparent;
    color: var(--t-3);
    font-size: 11.5px;
    line-height: 1.45;
    padding: 5px 6px;
    cursor: pointer;
    min-height: 28px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    transition: background-color 140ms ease, color 140ms ease;
  }
  .st-tab:hover { color: var(--t-1); background: var(--hov); }
  .st-tab.on { color: var(--gold); background: var(--act); font-weight: 600; }
  .st-body { overflow-y: auto; padding: 14px 18px 22px; display: flex; flex-direction: column; gap: 18px; }
  .st-section { display: flex; flex-direction: column; gap: 8px; padding-bottom: 14px; border-bottom: 1px solid var(--l-1); }
  .st-section:last-child { border-bottom: none; padding-bottom: 0; }
  .st-sec-title { font-size: 13.5px; font-weight: 600; font-family: var(--font-serif); color: var(--t-1); letter-spacing: 0.01em; margin-bottom: 2px; }
  .st-row { display: flex; align-items: center; justify-content: space-between; min-height: 32px; gap: 8px; }
  .st-label { font-size: 12.5px; color: var(--t-2); line-height: 1.45; }
  /* 2026 Segmented Track */
  .seg {
    display: inline-flex;
    gap: 2px;
    padding: 2px;
    border: none;
    border-radius: 8px;
    background: var(--bg-in);
    overflow: hidden;
  }
  .seg-b {
    border: none;
    border-radius: 6px;
    background: transparent;
    color: var(--t-3);
    font-size: 11.5px;
    padding: 4px 10px;
    cursor: pointer;
    min-height: 24px;
    line-height: 1.4;
    transition: background-color 140ms ease, color 140ms ease;
  }
  .seg-b:hover { color: var(--t-1); }
  .seg-b.on {
    background: var(--bg-3);
    color: var(--t-1);
    font-weight: 600;
    box-shadow: var(--dark-ridge), 0 1px 2px rgba(0, 0, 0, 0.18);
  }
  :global([data-theme="light"]) .seg-b.on {
    background: #FAF7F0;
    color: var(--gold);
    box-shadow: 0 1px 2px rgba(26, 25, 23, 0.08);
  }
  .st-hint { font-size: 11.5px; color: var(--t-4); line-height: 1.45; overflow-wrap: anywhere; }
  .btn:disabled { background: var(--bg-in); color: var(--t-4); border-color: transparent; cursor: default; }

  .about-brand { display: flex; align-items: center; gap: 7px; font-size: 13px; font-weight: 600; color: var(--t-1); }
  .st-about p { font-size: 11.5px; color: var(--t-4); margin-top: 4px; line-height: 1.45; }</style>
