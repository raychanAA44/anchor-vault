<!-- Anchor Vault R5-2 · 全局悬浮快取热键 + 浏览器伴生扩展一键配置 -->
<script lang="ts">
  import { onMount } from "svelte";
  import { registerDirtyGuard } from "../../lifecycle/lifecycleGuard";
  import {
    appState,
    setMaskingMode,
    showPrivacyMaskBlockedToast,
    showToast,
  } from "../../stores/appState.svelte";
  import {
    extractR5QuickErrorMessage,
    getBrowserBridgeStatus,
    getQuickAccessState,
    openBrowserExtensionDir,
    registerBrowserBridge,
    setQuickAccessHotkey,
    showQuickAccess,
    type BrowserBridgeStatusDto,
    type QuickAccessStateDto,
  } from "../../ipc/r5QuickBridge";

  const HOTKEY_PRESETS = [
    "Ctrl+Shift+Space",
    "Alt+Shift+Space",
    "Ctrl+Alt+Space",
  ] as const;

  let qaState = $state<QuickAccessStateDto | null>(null);
  let hotkeyInput = $state("Ctrl+Shift+Space");
  let hotkeyBusy = $state(false);

  let bridgeStatus = $state<BrowserBridgeStatusDto | null>(null);
  let extensionIdsInput = $state("");
  let savedExtensionIdsInput = $state("");
  let bridgeBusy = $state(false);
  let statusError = $state("");

  $effect(() => {
    if (appState.locked) {
      extensionIdsInput = "";
      savedExtensionIdsInput = "";
      statusError = "";
    }
  });

  const zh = $derived(appState.lang === "zh");
  const fullMaskBlocked = $derived(
    appState.mask ||
      appState.maskingMode === "full" ||
      bridgeStatus?.health_state === "privacy_mask_full",
  );

  const healthLabel = $derived.by(() => {
    const hs = bridgeStatus?.health_state ?? "unregistered";
    if (hs === "ready") {
      return zh ? "浏览器扩展通道已就绪" : "Browser bridge is ready";
    }
    if (hs === "vault_locked") {
      return zh
        ? "金库已锁定，解锁后扩展自动恢复"
        : "Vault locked; extension resumes after unlock";
    }
    if (hs === "privacy_mask_full") {
      return zh
        ? "公共防窥保护中，已暂停浏览器填充"
        : "Privacy mask active; browser autofill paused";
    }
    return zh
      ? "尚未注册本机桥接，请按下方两步完成配置"
      : "Not registered yet; follow the two steps below";
  });

  const lastHandshakeLabel = $derived.by(() => {
    const ts = bridgeStatus?.last_handshake_at_ms;
    if (!ts || !Number.isFinite(ts)) return "";
    try {
      return new Date(ts).toLocaleTimeString(zh ? "zh-CN" : "en-US", {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: false,
      });
    } catch {
      return "";
    }
  });

  function parseExtensionIds(raw: string): string[] | null {
    const items = raw
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    return items.length > 0 ? items : null;
  }

  async function refreshAll(): Promise<void> {
    statusError = "";
    try {
      const [qa, br] = await Promise.all([
        getQuickAccessState(),
        getBrowserBridgeStatus(),
      ]);
      qaState = qa;
      if (qa.hotkey) hotkeyInput = qa.hotkey;
      bridgeStatus = br;
    } catch (err) {
      statusError = extractR5QuickErrorMessage(
        err,
        zh ? "读取快取与扩展状态失败" : "Failed to load bridge status",
      );
    }
  }

  async function handleSaveHotkey(): Promise<void> {
    const next = hotkeyInput.trim();
    if (!next || hotkeyBusy) return;
    hotkeyBusy = true;
    statusError = "";
    try {
      const st = await setQuickAccessHotkey(next);
      qaState = st;
      hotkeyInput = st.hotkey;
      showToast(
        st.hotkey_conflict
          ? (zh ? "热键已保存，但检测到系统冲突" : "Saved with hotkey conflict")
          : (zh ? `全局快取热键已更新为 ${st.hotkey}` : `Hotkey updated: ${st.hotkey}`),
      );
    } catch (err) {
      statusError = extractR5QuickErrorMessage(
        err,
        zh ? "保存热键失败" : "Failed to save hotkey",
      );
    } finally {
      hotkeyBusy = false;
    }
  }

  async function handleTestQuickAccess(): Promise<void> {
    if (hotkeyBusy) return;
    hotkeyBusy = true;
    try {
      await showQuickAccess();
    } catch (err) {
      showToast(
        extractR5QuickErrorMessage(
          err,
          zh ? "呼出悬浮快取失败" : "Failed to show Quick Access",
        ),
      );
    } finally {
      hotkeyBusy = false;
    }
  }

  async function handleOpenExtensionDir(): Promise<void> {
    if (bridgeBusy) return;
    bridgeBusy = true;
    statusError = "";
    try {
      await openBrowserExtensionDir();
      showToast(zh ? "已打开扩展目录" : "Opened extension directory");
    } catch (err) {
      statusError = extractR5QuickErrorMessage(
        err,
        zh ? "打开扩展目录失败" : "Failed to open extension directory",
      );
    } finally {
      bridgeBusy = false;
    }
  }

  async function handleRegisterBridge(): Promise<void> {
    if (bridgeBusy) return;
    if (fullMaskBlocked) {
      showPrivacyMaskBlockedToast("注册浏览器桥接", "Register browser bridge");
      return;
    }
    bridgeBusy = true;
    statusError = "";
    try {
      const ids = parseExtensionIds(extensionIdsInput);
      const next = await registerBrowserBridge(ids);
      bridgeStatus = next;
      savedExtensionIdsInput = extensionIdsInput.trim();
      showToast(
        zh
          ? "已完成 Chrome / Edge 本机桥接配置"
          : "Registered Chrome / Edge native bridge",
      );
    } catch (err) {
      statusError = extractR5QuickErrorMessage(
        err,
        zh ? "一键配置失败" : "Registration failed",
      );
    } finally {
      bridgeBusy = false;
    }
  }

  async function handleUnmask(): Promise<void> {
    setMaskingMode("head_tail");
    await refreshAll();
  }

  const hasUnsavedBridgeDraft = $derived(
    !appState.locked &&
      (Boolean(qaState && hotkeyInput.trim() && hotkeyInput.trim() !== qaState.hotkey) ||
        extensionIdsInput.trim() !== savedExtensionIdsInput),
  );

  onMount(() => {
    void refreshAll();
    return registerDirtyGuard(
      "browser-bridge-card",
      zh ? "悬浮快取与扩展配置" : "Quick Access & Bridge",
      () => hasUnsavedBridgeDraft,
    );
  });
</script>

<section class="st-section" data-quick-access-settings="true">
  <div class="st-sec-title">
    {zh ? "02 · 全局悬浮快取条（Quick Access）" : "02 · Global Quick Access"}
  </div>

  <div class="bbc-row">
    <input
      type="text"
      class="bbc-input f-mono"
      value={hotkeyInput}
      oninput={(e) => {
        hotkeyInput = (e.currentTarget as HTMLInputElement).value;
      }}
      placeholder="Ctrl+Shift+Space"
      aria-label={zh ? "全局悬浮快取热键" : "Quick Access hotkey"}
    />
    <button
      type="button"
      class="btn btn-xs btn-gold"
      disabled={hotkeyBusy || !hotkeyInput.trim()}
      onclick={() => void handleSaveHotkey()}
    >
      {zh ? "保存热键" : "Save"}
    </button>
    <button
      type="button"
      class="btn btn-xs"
      disabled={hotkeyBusy}
      onclick={() => void handleTestQuickAccess()}
    >
      {zh ? "立即呼出" : "Test"}
    </button>
  </div>

  <div class="bbc-presets">
    {#each HOTKEY_PRESETS as preset (preset)}
      <button
        type="button"
        class="bbc-chip f-mono"
        class:active={hotkeyInput === preset}
        onclick={() => {
          hotkeyInput = preset;
        }}
      >
        {preset}
      </button>
    {/each}
  </div>

  {#if qaState?.hotkey_conflict}
    <div class="bbc-warn" role="status">
      {qaState.hotkey_conflict}
    </div>
  {/if}
</section>

<section class="st-section" data-browser-bridge-card="true">
  <div class="bbc-head">
    <div class="st-sec-title">
      {zh ? "03 · 浏览器伴生扩展（两步配对）" : "03 · Browser Companion Extension"}
    </div>
    <button
      type="button"
      class="btn btn-xs"
      disabled={bridgeBusy}
      onclick={() => void refreshAll()}
    >
      {zh ? "检测状态" : "Refresh"}
    </button>
  </div>

  <div
    class="bbc-status"
    class:ready={bridgeStatus?.health_state === "ready"}
    class:warn={bridgeStatus?.health_state === "unregistered" || bridgeStatus?.health_state === "privacy_mask_full"}
    role="status"
  >
    <span class="bbc-dot" aria-hidden="true"></span>
    <span class="bbc-status-text">{healthLabel}</span>
    {#if fullMaskBlocked}
      <button
        type="button"
        class="btn btn-xs btn-gold"
        onclick={() => void handleUnmask()}
      >
        {zh ? "解除防窥" : "Unmask"}
      </button>
    {/if}
  </div>

  {#if bridgeStatus}
    <div class="bbc-meta f-mono">
      <span>Chrome: {bridgeStatus.chrome_registered ? (zh ? "已注册" : "Registered") : (zh ? "未注册" : "No")}</span>
      <span>Edge: {bridgeStatus.edge_registered ? (zh ? "已注册" : "Registered") : (zh ? "未注册" : "No")}</span>
      {#if lastHandshakeLabel}
        <span>{zh ? `最近握手 ${lastHandshakeLabel}` : `Last ${lastHandshakeLabel}`}</span>
      {/if}
    </div>
  {/if}

  <div class="bbc-steps">
    <div class="bbc-step-actions">
      <button
        type="button"
        class="btn btn-xs"
        disabled={bridgeBusy}
        onclick={() => void handleOpenExtensionDir()}
      >
        {zh ? "打开目录" : "Open Dir"}
      </button>
      <button
        type="button"
        class="btn btn-xs btn-gold"
        disabled={bridgeBusy}
        onclick={() => void handleRegisterBridge()}
      >
        {zh ? "一键配置" : "Register"}
      </button>
    </div>
    <p class="bbc-guide">
      {zh
        ? "在 Chrome / Edge 扩展管理开启开发者模式，点击「加载已解压的扩展程序」选择此目录"
        : "Enable Developer Mode in Chrome / Edge Extensions and load the unpacked folder."}
    </p>
  </div>

  <details class="bbc-details">
    <summary>{zh ? "高级选项（自定义扩展 ID 与目录路径）" : "Advanced (Extension IDs & Path)"}</summary>
    <div class="bbc-details-body">
      <label class="bbc-label">
        <span>{zh ? "指定扩展 ID（多行或逗号分隔，留空使用默认）" : "Allowed Extension IDs (optional)"}</span>
        <textarea
          class="bbc-textarea f-mono"
          rows="2"
          bind:value={extensionIdsInput}
          placeholder={zh ? "留空将沿用内置默认扩展 ID" : "Leave blank for default IDs"}
        ></textarea>
      </label>
      {#if bridgeStatus?.extension_dir}
        <div class="bbc-path f-mono">
          <span>{zh ? "扩展目录：" : "Extension dir: "}</span>
          <code>{bridgeStatus.extension_dir}</code>
        </div>
      {/if}
    </div>
  </details>

  {#if statusError}
    <div class="bbc-err" role="alert">{statusError}</div>
  {/if}
</section>

<style>
  .bbc-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .bbc-row {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-top: 6px;
  }

  .bbc-input {
    flex: 1;
    min-width: 0;
    height: 30px;
    padding: 0 9px;
    border-radius: 6px;
    border: 1px solid var(--l-2);
    background: var(--bg-2);
    color: var(--t-1);
    font-size: 12px;
    outline: none;
  }
  .bbc-input:focus { border-color: var(--l-g); }

  .bbc-presets {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-top: 8px;
  }

  .bbc-chip {
    border: 1px solid var(--l-2);
    background: transparent;
    color: var(--t-3);
    font-size: 11px;
    padding: 2px 8px;
    border-radius: 5px;
    cursor: pointer;
  }
  .bbc-chip.active,
  .bbc-chip:hover {
    border-color: var(--l-g);
    color: var(--gold);
    background: var(--act);
  }

  .bbc-warn {
    margin-top: 8px;
    padding: 7px 10px;
    border-radius: 6px;
    border: 1px solid var(--warn);
    background: var(--bg-2);
    color: var(--warn);
    font-size: 11.5px;
  }

  .bbc-status {
    margin-top: 6px;
    padding: 8px 10px;
    border-radius: 7px;
    border: 1px solid var(--l-2);
    background: var(--bg-2);
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 12px;
    color: var(--t-2);
  }
  .bbc-status.ready { border-color: var(--ok); }
  .bbc-status.warn { border-color: var(--warn); }

  .bbc-dot {
    width: 8px;
    height: 8px;
    border-radius: 999px;
    background: var(--t-4);
    flex-shrink: 0;
  }
  .bbc-status.ready .bbc-dot { background: var(--ok); }
  .bbc-status.warn .bbc-dot { background: var(--warn); }

  .bbc-status-text {
    flex: 1;
    min-width: 0;
  }

  .bbc-meta {
    margin-top: 6px;
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    font-size: 11px;
    color: var(--t-3);
    font-variant-numeric: tabular-nums;
  }

  .bbc-steps {
    margin-top: 10px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .bbc-step-actions {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .bbc-guide {
    margin: 0;
    font-size: 11.5px;
    line-height: 1.5;
    color: var(--t-3);
  }

  .bbc-details {
    margin-top: 10px;
    font-size: 11.5px;
    color: var(--t-3);
  }
  .bbc-details summary {
    cursor: pointer;
    user-select: none;
    color: var(--t-2);
  }
  .bbc-details-body {
    margin-top: 8px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .bbc-label {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .bbc-textarea {
    width: 100%;
    box-sizing: border-box;
    padding: 6px 8px;
    border-radius: 6px;
    border: 1px solid var(--l-2);
    background: var(--bg-2);
    color: var(--t-1);
    font-size: 11px;
    resize: vertical;
  }

  .bbc-path {
    font-size: 11px;
    color: var(--t-3);
    word-break: break-all;
  }

  .bbc-err {
    margin-top: 8px;
    font-size: 11.5px;
    color: var(--err);
  }

  :global([data-theme="light"]) .bbc-input,
  :global([data-theme="light"]) .bbc-status,
  :global([data-theme="light"]) .bbc-textarea,
  :global([data-theme="light"]) .bbc-warn {
    background: var(--bg-2);
    color: var(--t-1);
  }
</style>
