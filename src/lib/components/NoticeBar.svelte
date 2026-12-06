<!-- Anchor Vault v4.4 · 顶沿 38px 通知条（S6）
     规格书 CH-12 §12.1：本地生成/通道异常使用与外部 MCP 授权条同构的顶沿通知条。
-->
<script lang="ts">
  import { appState, clearNotice, showToast } from "../stores/appState.svelte";
  import { openTarget } from "../stores/navigationStore.svelte";
  import { t } from "../i18n";

  function retry() {
    clearNotice();
    showToast(t("err_retried"));
  }
  function switchProxy() {
    clearNotice();
    openTarget({ drawer: "settings", settingsFocusSection: "05" });
    showToast(t("err_switched"));
  }
</script>

{#if appState.notice}
  <div
    class="notice-bar"
    class:warn={appState.notice.tone === "warn"}
    role="status"
    aria-live="assertive"
  >
    <span class="nb-icon" aria-hidden="true">
      <svg width="13" height="13" viewBox="0 0 24 24" fill="none">
        <path d="M12 3 2.5 20h19L12 3Z" stroke="currentColor" stroke-width="1.5"/>
        <path d="M12 9v5" stroke="currentColor" stroke-width="1.5"/>
        <circle cx="12" cy="17.2" r="0.9" fill="currentColor"/>
      </svg>
    </span>
    <div class="nb-copy">
      <strong>{appState.notice.title}</strong>
      <span>{appState.notice.message}</span>
    </div>
    <div class="nb-actions">
      {#if appState.notice.retry}
        <button class="nb-btn" onclick={retry}>{t("err_retry")}</button>
      {/if}
      {#if appState.notice.switchProxy}
        <button class="nb-btn" onclick={switchProxy}>{t("err_switch_proxy")}</button>
      {/if}
      <button class="nb-close" onclick={clearNotice} aria-label={t("err_dismiss")}>
        <svg width="11" height="11" viewBox="0 0 24 24" fill="none" aria-hidden="true">
          <path d="M5 5l14 14M19 5L5 19" stroke="currentColor" stroke-width="1.6"/>
        </svg>
      </button>
    </div>
  </div>
{/if}

<style>
  .notice-bar {
    position: fixed; top: var(--h-topbar); left: 0; right: 0; z-index: var(--z-notice);
    height: 38px; display: flex; align-items: center; gap: 10px;
    padding: 0 18px;
    background: var(--bg-1); border-bottom: 1px solid var(--err);
    box-shadow: inset 0 -1px 0 rgba(212, 91, 91, 0.22);
    animation: nb-in 0.18s ease both;
  }
  .notice-bar.warn { border-bottom-color: var(--warn); box-shadow: inset 0 -1px 0 rgba(221,160,59,0.2); }
  @keyframes nb-in { from { transform: translateY(-100%); } to { transform: none; } }

  .nb-icon { color: var(--err); display: inline-flex; flex-shrink: 0; }
  .notice-bar.warn .nb-icon { color: var(--warn); }

  .nb-copy { display: flex; align-items: baseline; gap: 8px; min-width: 0; }
  .nb-copy strong { font-size: 11.5px; font-weight: 600; color: var(--t-1); flex-shrink: 0; }
  .nb-copy span { font-size: 11.5px; line-height: 1.45; color: var(--t-3); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

  .nb-actions { margin-left: auto; display: flex; align-items: center; gap: 6px; flex-shrink: 0; }
  .nb-btn {
    border: 1px solid var(--l-2); background: transparent; color: var(--t-2);
    font-family: var(--font-serif); font-size: 11.5px; line-height: 1.45; padding: 2px 8px;
    border-radius: 2px; cursor: pointer;
  }
  .nb-btn:hover { border-color: var(--l-g); color: var(--gold); background: var(--act); }
  .nb-close {
    border: none; background: transparent; color: var(--t-4); display: inline-flex;
    align-items: center; justify-content: center; width: 18px; height: 18px;
    cursor: pointer; padding: 0;
  }
  .nb-close:hover { color: var(--t-1); }
</style>
