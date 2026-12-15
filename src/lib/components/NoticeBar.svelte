<!-- Anchor Vault v4.4 · 顶沿 38px 通知条（S6）
     规格书 CH-12 §12.1：本地生成/通道异常使用与外部 MCP 授权条同构的顶沿通知条。
-->
<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import { appState, clearNotice, showToast } from "../stores/appState.svelte";
  import { openTarget } from "../stores/navigationStore.svelte";
  import { t } from "../i18n";
  import {
    extractMcpErrorMessage,
    isPrivacyMaskBlockedError,
    removeMcpAuthRequest,
    resolveMcpAuth,
    subscribeMcpEvents,
    type McpAuthRequestedEvent,
  } from "../ipc/mcpBridge";

  let mcpRequests = $state<McpAuthRequestedEvent[]>([]);
  let nowMs = $state(Date.now());
  let busyRequestId = $state<string | null>(null);
  let unsubMcp: (() => void) | null = null;
  let tickTimer: ReturnType<typeof setInterval> | null = null;

  const zh = $derived(appState.lang === "zh");
  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");
  const activeMcpAuth = $derived.by(() => {
    if (appState.locked) return null;
    for (const item of mcpRequests) {
      if (item.expires_at_ms > nowMs) return item;
    }
    return null;
  });
  const activeMcpSecs = $derived(
    activeMcpAuth ? Math.max(0, Math.ceil((activeMcpAuth.expires_at_ms - nowMs) / 1000)) : 0,
  );

  $effect(() => {
    if (appState.locked) {
      mcpRequests = [];
      busyRequestId = null;
    }
  });

  onMount(() => {
    unsubMcp = subscribeMcpEvents((snap) => {
      mcpRequests = appState.locked ? [] : snap.authRequests;
      nowMs = Date.now();
    });
    tickTimer = setInterval(() => {
      nowMs = Date.now();
      if (mcpRequests.some((r) => r.expires_at_ms <= nowMs)) {
        mcpRequests = mcpRequests.filter((r) => r.expires_at_ms > nowMs);
      }
    }, 1000);
  });

  onDestroy(() => {
    unsubMcp?.();
    unsubMcp = null;
    if (tickTimer) {
      clearInterval(tickTimer);
      tickTimer = null;
    }
    mcpRequests = [];
  });

  function retry() {
    clearNotice();
    showToast(zh ? "已清除异常通知" : "Notice cleared");
  }
  function switchProxy() {
    clearNotice();
    openTarget({ drawer: "settings", settingsFocusSection: "05" });
    showToast(t("err_switched"));
  }

  async function resolveAuth(
    req: McpAuthRequestedEvent,
    approve: boolean,
    grantLeaseMinutes?: number,
  ): Promise<void> {
    if (busyRequestId || appState.locked) return;
    if (approve && fullMaskBlocked) {
      showToast(
        zh
          ? "全防窥遮蔽态已阻断批准"
          : "Approval blocked in full privacy mask",
      );
      return;
    }
    busyRequestId = req.request_id;
    try {
      await resolveMcpAuth({
        request_id: req.request_id,
        approve,
        ttl_secs: approve ? 60 : undefined,
        grant_lease_minutes: approve ? grantLeaseMinutes : undefined,
      });
      showToast(
        approve
          ? grantLeaseMinutes
            ? (zh
                ? `已批准 60s 一次性盲句柄并授予 ${grantLeaseMinutes}m 租约`
                : `Approved 60s blind handle + ${grantLeaseMinutes}m lease`)
            : (zh ? "已批准本次 60s 一次性盲句柄" : "Approved 60s single-use blind handle")
          : (zh ? "已拒绝 MCP 授权请求" : "Rejected MCP authorization request"),
      );
    } catch (err) {
      showToast(
        isPrivacyMaskBlockedError(err)
          ? (zh ? "全防窥遮蔽态已阻断此操作" : "Blocked in full privacy mask")
          : extractMcpErrorMessage(err, zh ? "处理 MCP 授权失败" : "Failed to resolve MCP auth"),
      );
    } finally {
      busyRequestId = null;
    }
  }

  function dismissAuth(requestId: string): void {
    removeMcpAuthRequest(requestId);
    showToast(
      zh
        ? "已暂时收起，该请求仍在控制台「外部协议」待审队列中"
        : "Dismissed from banner; request remains pending in Console > MCP",
    );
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

{#if activeMcpAuth && activeMcpSecs > 0}
  <div
    class="notice-bar mcp-auth-bar"
    class:stacked={Boolean(appState.notice)}
    role="alert"
    aria-live="assertive"
  >
    <span class="nb-icon mcp" aria-hidden="true">
      <svg width="13" height="13" viewBox="0 0 24 24" fill="none">
        <path d="M12 3l8 4v5c0 4.8-3.4 8.2-8 9-4.6-.8-8-4.2-8-9V7l8-4Z" stroke="currentColor" stroke-width="1.5"/>
        <path d="M12 8.5v4.5M12 16h.01" stroke="currentColor" stroke-width="1.5"/>
      </svg>
    </span>
    <div class="nb-copy">
      <strong>{activeMcpAuth.client_name}</strong>
      <span>
        {#if fullMaskBlocked}
          •••••• · ••••••
        {:else}
          {activeMcpAuth.action_summary} · {activeMcpAuth.target_entity_label}
        {/if}
      </span>
      <span class="nb-ttl f-mono">{activeMcpSecs}s</span>
      {#if fullMaskBlocked}
        <span class="nb-mask f-mono" data-error-code="PRIVACY_MASK_BLOCKED">
          {zh ? "防窥已阻断" : "Blocked by mask"}
        </span>
      {/if}
    </div>
    <div class="nb-actions">
      <button
        type="button"
        class="nb-btn nb-btn-gold"
        disabled={busyRequestId === activeMcpAuth.request_id || fullMaskBlocked}
        onclick={() => { void resolveAuth(activeMcpAuth, true); }}
      >
        {zh ? "批准本次" : "Approve Once"}
      </button>
      <button
        type="button"
        class="nb-btn nb-btn-gold"
        disabled={busyRequestId === activeMcpAuth.request_id || fullMaskBlocked}
        title={zh ? "批准本次并授予 15 分钟同范围租约" : "Approve and grant 15-minute scoped lease"}
        aria-label={zh ? "批准本次并授予 15 分钟同范围租约" : "Approve and grant 15-minute scoped lease"}
        onclick={() => { void resolveAuth(activeMcpAuth, true, 15); }}
      >
        {zh ? "批准 15m" : "Approve 15m"}
      </button>
      <button
        type="button"
        class="nb-btn"
        disabled={busyRequestId === activeMcpAuth.request_id}
        onclick={() => { void resolveAuth(activeMcpAuth, false); }}
      >
        {zh ? "拒绝" : "Reject"}
      </button>
      <button
        type="button"
        class="nb-close"
        onclick={() => dismissAuth(activeMcpAuth.request_id)}
        title={zh ? "暂时收起（不拒绝请求）" : "Dismiss banner (keeps pending)"}
        aria-label={zh ? "暂时收起（不拒绝请求）" : "Dismiss banner (keeps pending)"}
      >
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
    font-family: var(--font-sans); font-size: 0.85rem; line-height: 1.45; padding: 2px 8px;
    border-radius: 5px; cursor: pointer;
  }
  .nb-btn:hover { border-color: var(--l-g); color: var(--gold); background: var(--act); }
  .nb-btn:disabled { opacity: 0.45; cursor: not-allowed; }
  .nb-btn-gold { border-color: var(--l-g); color: var(--gold); }
  .mcp-auth-bar { border-bottom-color: var(--gold); box-shadow: inset 0 -1px 0 rgba(216, 166, 72, 0.22); }
  .mcp-auth-bar.stacked { top: calc(var(--h-topbar) + 38px); }
  .nb-icon.mcp { color: var(--gold); }
  .nb-ttl { color: var(--gold); font-size: 11px; flex-shrink: 0; font-variant-numeric: tabular-nums; }
  .nb-mask { color: var(--warn); font-size: 10.5px; flex-shrink: 0; }
  .nb-close {
    border: none; background: transparent; color: var(--t-4); display: inline-flex;
    align-items: center; justify-content: center; width: 18px; height: 18px;
    cursor: pointer; padding: 0;
  }
  .nb-close:hover { color: var(--t-1); }
</style>
