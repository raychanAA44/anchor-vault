<!-- Anchor Vault v4.4 · 底栏 28px（S0）
     规格书 CH-01 § 1.2 & 1.3.5：
     - 左：设置 / 按键图谱
     - 右：待审变更·N / 本地加密状态 / 版本号
     P1A-FE-WIRE：待审计数绑定真实 staging；状态芯片区分预览/桌面真实 securityStatus。
-->
<script lang="ts">
  import { appState } from "../stores/appState.svelte";
  import { vaultStore } from "../stores/vaultStore.svelte";
  import { t } from "../i18n";
  import { isMac } from "../platform";

  const statusText = $derived.by(() => {
    if (appState.isPreviewMode) {
      return appState.lang === "zh" ? "预览模式" : "Preview";
    }
    const s = vaultStore.securityStatus;
    if (!s) return appState.lang === "zh" ? "本地加密待检" : "Local vault";
    if (s.locked) return appState.lang === "zh" ? "已锁定" : "Locked";
    if (s.cipher_integrity === false) return appState.lang === "zh" ? "完整性异常" : "Integrity alert";
    return appState.lang === "zh" ? "本地加密已就绪" : "Local encryption ready";
  });

  const statusDot = $derived.by(() => {
    if (appState.isPreviewMode) return "dot-warn";
    const s = vaultStore.securityStatus;
    if (!s) return "dot-warn";
    if (s.cipher_integrity === false) return "dot-err";
    if (s.locked) return "dot-warn";
    return "dot-ok";
  });

  /** 真实待审总数：优先后端分页 total，避免分页裁剪后计数偏小。 */
  const pendingTotal = $derived(
    vaultStore.stagingTotal > 0 ? vaultStore.stagingTotal : appState.pendingCount,
  );
</script>

<footer id="foot">
  <!-- 左侧 -->
  <div class="f-left">
    <!-- 指令台 ⌘J 快捷入口（同时是控制台开关指示） -->
    <button
      class="f-btn"
      class:on={appState.consoleOpen}
      onclick={() => { appState.consoleOpen = !appState.consoleOpen; }}
      title={isMac ? "指令台 ⌘J" : "指令台 Ctrl+J"}
    >
      {t("console_btn")} {isMac ? "⌘J" : "Ctrl+J"}
    </button>

    <span class="sep">·</span>

    <!-- 设置（T4 低频，S6 设置抽屉） -->
    <button class="f-btn" title={t("settings")} onclick={() => { appState.settingsOpen = true; }}>{t("settings")}</button>

    <span class="sep">·</span>

    <!-- 快捷键（S6） -->
    <button class="f-btn" title={isMac ? "快捷键 ⌘/" : "快捷键 Ctrl+/"} onclick={() => { appState.keymapOpen = true; }}>{appState.lang === "zh" ? "快捷键" : "Shortcuts"}</button>
  </div>

  <!-- 右侧 -->
  <div class="f-right">
    <!-- 待审变更气泡：真实待审计数，点击切到 IdeConsole mcp 协议审批 tab -->
    {#if pendingTotal > 0}
      <button
        class="f-btn pending-btn"
        onclick={() => { appState.consoleTab = "mcp"; appState.consoleOpen = true; }}
        title={t("pending")}
      >
        {t("pending")} · {pendingTotal}
      </button>
    {/if}

    <!-- 状态指示芯片：去后端术语，仅呈现清晰加密状态 -->
    <span class="status-chip">
      <span class={statusDot}></span>
      <span>{statusText}</span>
    </span>
  </div>
</footer>

<style>
  .f-left  { display: flex; align-items: center; gap: 2px; }
  .f-right { display: flex; align-items: center; gap: 10px; }

  .sep { color: var(--t-4); font-size: 11.5px; padding: 0 2px; }

  .pending-btn { color: var(--gold); }

  .status-chip {
    display: inline-flex; align-items: center; gap: 5px;
    font-size: 11.5px; color: var(--t-3);
  }
</style>
