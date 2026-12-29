<!-- Anchor Vault v0.8 · R5.2b 底栏 28px 极简读数化
     左：数字助手 ⌘J / 纯图标设置 / 纯图标快捷键
     右：待审 N / 绿点 ● 离线（零废话旁白）
-->
<script lang="ts">
  import { appState } from "../stores/appState.svelte";
  import { vaultStore } from "../stores/vaultStore.svelte";
  import { openTarget } from "../stores/navigationStore.svelte";
  import { t } from "../i18n";
  import { isMac } from "../platform";
  import VaultIcon from "./VaultIcon.svelte";

  const zh = $derived(appState.lang === "zh");
  const secStatus = $derived(vaultStore.securityStatus);

  const isAlert = $derived.by(() => {
    const s = secStatus;
    if (appState.isPreviewMode || !s || s.locked) return false;
    return s.cipher_integrity === false || (!s.locked && !s.sqlcipher_wal);
  });

  const statusText = $derived.by(() => {
    if (appState.isPreviewMode) return zh ? "预览 · LOCAL ONLY" : "Preview · LOCAL ONLY";
    const s = secStatus;
    if (!s) return zh ? "待检" : "Pending";
    if (s.locked) return zh ? "已锁" : "Locked";
    if (s.cipher_integrity === false || !s.sqlcipher_wal) return zh ? "异常" : "Alert";
    return zh ? "离线" : "Offline";
  });

  const statusTitle = $derived.by(() => {
    if (appState.isPreviewMode) return zh ? "预览模式 · LOCAL ONLY · 非持久化" : "Preview mode · LOCAL ONLY · non-persistent";
    const s = secStatus;
    if (!s) return zh ? "本地加密待检" : "Local encryption pending";
    if (s.locked) return zh ? "金库已锁定" : "Vault locked";
    if (s.cipher_integrity === false || !s.sqlcipher_wal) {
      return zh ? "本地库完整性异常，点击直达修复" : "Integrity alert, click to repair";
    }
    return zh ? "纯离线本地加密运行中" : "Offline local encrypted vault healthy";
  });

  const statusDot = $derived.by(() => {
    if (appState.isPreviewMode) return "dot-warn";
    const s = secStatus;
    if (!s) return "dot-warn";
    if (s.cipher_integrity === false) return "dot-err";
    if (s.locked || !s.sqlcipher_wal) return "dot-warn";
    return "dot-ok";
  });

  const pendingTotal = $derived(
    vaultStore.stagingTotal > 0 ? vaultStore.stagingTotal : appState.pendingCount,
  );
</script>

<footer id="foot">
  <div class="f-left">
    <button
      class="f-btn"
      class:on={appState.consoleOpen}
      onclick={() => { appState.consoleOpen = !appState.consoleOpen; }}
      title={isMac ? `${t("console_btn")} ⌘J` : `${t("console_btn")} Ctrl+J`}
      aria-label={isMac ? `${t("console_btn")} ⌘J` : `${t("console_btn")} Ctrl+J`}
    >
      <VaultIcon name="terminal" size={12} />
      <span>{t("console_btn")}</span>
      <span class="f-kbd f-mono">{isMac ? "⌘J" : "Ctrl+J"}</span>
    </button>

    <span class="sep" aria-hidden="true">·</span>

    <button
      class="f-btn icon-only"
      class:on={appState.settingsOpen}
      title={t("settings")}
      aria-label={t("settings")}
      onclick={() => { appState.settingsOpen = true; }}
    >
      <VaultIcon name="sliders" size={13} />
    </button>

    <button
      class="f-btn icon-only"
      class:on={appState.keymapOpen}
      title={zh ? (isMac ? "快捷键 ⌘/" : "快捷键 Ctrl+/") : (isMac ? "Shortcuts ⌘/" : "Shortcuts Ctrl+/")}
      aria-label={zh ? "快捷键" : "Shortcuts"}
      onclick={() => { appState.keymapOpen = true; }}
    >
      <VaultIcon name="keyboard" size={13} />
    </button>
  </div>

  <div class="f-right">
    {#if pendingTotal > 0}
      <button
        class="f-btn pending-btn"
        onclick={() => { appState.consoleTab = "mcp"; appState.consoleOpen = true; }}
        title={t("pending")}
        aria-label={`${zh ? "待审" : "Pending"} ${pendingTotal}`}
      >
        <span>{zh ? "待审" : "Pending"}</span>
        <span class="f-mono">{pendingTotal}</span>
      </button>
    {/if}

    <span class="status-chip" title={statusTitle}>
      <span class={statusDot}></span>
      <span>{statusText}</span>
    </span>

    {#if isAlert}
      <button
        class="f-btn repair-btn"
        onclick={() => { openTarget({ drawer: "settings", settingsFocusSection: "08" }); }}
        title={statusTitle}
      >
        {zh ? "修复" : "Repair"}
      </button>
    {/if}
  </div>
</footer>

<style>
  .f-left  { display: flex; align-items: center; gap: 4px; white-space: nowrap; flex-shrink: 0; }
  .f-right { display: flex; align-items: center; gap: 10px; white-space: nowrap; flex-shrink: 0; }

  .sep { color: var(--t-4); font-size: 0.85rem; padding: 0 2px; }
  .f-kbd { font-size: 11px; color: var(--t-3); }
  .f-btn.on .f-kbd { color: var(--gold); }
  .f-btn.icon-only { width: 24px; padding: 0; justify-content: center; }

  .pending-btn { color: var(--gold); font-weight: 600; gap: 4px; }
  .repair-btn  { color: var(--err); border: 1px solid var(--err); border-radius: 5px; padding: 1px 7px; }

  .status-chip {
    display: inline-flex; align-items: center; gap: 5px;
    font-size: 0.85rem; color: var(--t-2); white-space: nowrap; flex-shrink: 0;
  }
</style>
