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
      return appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent";
    }
    const s = vaultStore.securityStatus;
    if (!s) return appState.lang === "zh" ? "未检查" : "Unchecked";
    if (s.locked) return appState.lang === "zh" ? "已锁定" : "Locked";
    if (s.cipher_integrity === false) return appState.lang === "zh" ? "完整性异常" : "Integrity error";
    if (s.sqlcipher_wal) return "SQLCipher · WAL";
    return appState.lang === "zh" ? "已解锁" : "Unlocked";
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

    <!-- 按键图谱（S6） -->
    <button class="f-btn" title={t("keymap")} onclick={() => { appState.keymapOpen = true; }}>{t("keymap")}</button>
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

    <!-- 状态指示芯片：预览显式 warn；桌面绑定真实 securityStatus -->
    <span class="status-chip">
      <span class={statusDot}></span>
      <span>{statusText}</span>
    </span>

    <!-- 版本号 -->
    <span class="f-mono ver">v4.4</span>
  </div>
</footer>

<style>
  .f-left  { display: flex; align-items: center; gap: 2px; }
  .f-right { display: flex; align-items: center; gap: 10px; }

  .sep { color: var(--t-4); font-size: 10px; padding: 0 2px; }

  .pending-btn { color: var(--gold); }

  .status-chip {
    display: inline-flex; align-items: center; gap: 5px;
    font-size: 11px; color: var(--t-4);
  }

  .f-mono { font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
  .ver    { font-size: 10.5px; color: var(--t-4); }
</style>
