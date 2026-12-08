<!-- Anchor Vault v4.4 · 底栏 28px（S0）
     规格书 CH-01 § 1.2 & 1.3.5：
     - 左：设置 / 按键图谱
     - 右：待审变更·N / 本地加密状态 / 版本号
     P1A-FE-WIRE：待审计数绑定真实 staging；状态芯片区分预览/桌面真实 securityStatus。
-->
<script lang="ts">
  import { appState } from "../stores/appState.svelte";
  import { vaultStore } from "../stores/vaultStore.svelte";
  import { openTarget } from "../stores/navigationStore.svelte";
  import { t } from "../i18n";
  import { isMac } from "../platform";

  const zh = $derived(appState.lang === "zh");

  /** 非侵入式自检：本地库完整性 + 加密引擎状态（Phase 0 视觉地基） */
  const secStatus = $derived(vaultStore.securityStatus);

  const isAlert = $derived.by(() => {
    const s = secStatus;
    if (appState.isPreviewMode || !s || s.locked) return false;
    return s.cipher_integrity === false || (!s.locked && !s.sqlcipher_wal);
  });

  const statusText = $derived.by(() => {
    if (appState.isPreviewMode) return zh ? "预览模式" : "Preview";
    const s = secStatus;
    if (!s) return zh ? "本地加密待检" : "Check pending";
    if (s.locked) return zh ? "已锁定" : "Locked";
    if (s.cipher_integrity === false) return zh ? "完整性异常" : "Integrity Alert";
    if (!s.sqlcipher_wal) return zh ? "完整性异常" : "Integrity Alert";
    return zh ? "本地金库正常" : "Vault Healthy";
  });

  const statusTitle = $derived.by(() => {
    if (appState.isPreviewMode) return zh ? "预览模式 · 非持久化" : "Preview mode · non-persistent";
    const s = secStatus;
    if (!s) return zh ? "尚未取得本地加密状态" : "Local encryption status pending";
    if (s.locked) return zh ? "金库已锁定" : "Vault locked";
    if (s.cipher_integrity === false || !s.sqlcipher_wal) {
      return zh
        ? "检测到完整性或加密引擎异常 · 建议立即修复或快照回滚"
        : "Integrity or encryption engine issue detected · repair or rollback recommended";
    }
    return zh ? "本地库完整性校验通过 · 加密引擎运行正常" : "Local database integrity verified · Encryption engine healthy";
  });

  const statusDot = $derived.by(() => {
    if (appState.isPreviewMode) return "dot-warn";
    const s = secStatus;
    if (!s) return "dot-warn";
    if (s.cipher_integrity === false) return "dot-err";
    if (s.locked) return "dot-warn";
    if (!s.sqlcipher_wal) return "dot-warn";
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
    <!-- 数字助手 ⌘J 快捷入口（同时是控制台开关指示） -->
    <button
      class="f-btn"
      class:on={appState.consoleOpen}
      onclick={() => { appState.consoleOpen = !appState.consoleOpen; }}
      title={isMac ? `${t("console_btn")} ⌘J` : `${t("console_btn")} Ctrl+J`}
    >
      {t("console_btn")} {isMac ? "⌘J" : "Ctrl+J"}
    </button>

    <span class="sep">·</span>

    <!-- 设置（T4 低频，S6 设置抽屉） -->
    <button class="f-btn" title={t("settings")} onclick={() => { appState.settingsOpen = true; }}>{t("settings")}</button>

    <span class="sep">·</span>

    <!-- 快捷键（S6） -->
    <button class="f-btn" title={zh ? (isMac ? "快捷键 ⌘/" : "快捷键 Ctrl+/") : (isMac ? "Shortcuts ⌘/" : "Shortcuts Ctrl+/")} onclick={() => { appState.keymapOpen = true; }}>{zh ? "快捷键" : "Shortcuts"}</button>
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

    <!-- 状态指示芯片：本地库完整性 + 加密引擎自检，异常时一键直达备份回滚 -->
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
        {zh ? "修复 / 快照回滚" : "Repair / Rollback"}
      </button>
    {/if}
  </div>
</footer>

<style>
  .f-left  { display: flex; align-items: center; gap: 2px; }
  .f-right { display: flex; align-items: center; gap: 10px; }

  .sep { color: var(--t-4); font-size: 11.5px; padding: 0 2px; }

  .pending-btn { color: var(--gold); }

  .repair-btn { color: var(--gold); border: 1px solid var(--l-g); border-radius: 2px; }

  .status-chip {
    display: inline-flex; align-items: center; gap: 5px;
    font-size: 11.5px; color: var(--t-3);
  }
</style>
