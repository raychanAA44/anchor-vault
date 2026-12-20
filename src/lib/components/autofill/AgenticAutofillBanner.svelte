<!-- Anchor Vault R5-2 · AI 零暴露浏览器代登防钓鱼审批条 -->
<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import { listen, type UnlistenFn } from "@tauri-apps/api/event";
  import {
    appState,
    setMaskingMode,
    showPrivacyMaskBlockedToast,
    showToast,
  } from "../../stores/appState.svelte";
  import {
    getBiometricStatusV6,
    type BiometricStatusDto,
    type VerifyReauthRequest,
  } from "../../ipc/v6Bridge";
  import {
    extractR5QuickErrorMessage,
    listAgenticAutofillRequests,
    resolveAgenticAutofill,
    type AgenticAutofillApprovalDto,
  } from "../../ipc/r5QuickBridge";

  let { stacked = false }: { stacked?: boolean } = $props();

  let requests = $state<AgenticAutofillApprovalDto[]>([]);
  let busyId = $state<string | null>(null);
  let showRaw = $state(false);
  let lastRiskAutoReqId = $state<string | null>(null);

  let reauthOpen = $state(false);
  let reauthPassphrase = $state("");
  let reauthError = $state("");
  let biometricStatus = $state<BiometricStatusDto | null>(null);

  let unlistenRequested: UnlistenFn | null = null;

  const zh = $derived(appState.lang === "zh");
  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");
  const activeReq = $derived(appState.locked ? null : (requests[0] ?? null));
  const isHighRisk = $derived(
    Boolean(
      activeReq &&
        (activeReq.real_domain.is_punycode ||
          activeReq.real_domain.warning_label ||
          activeReq.requires_reauth),
    ),
  );
  const biometricEnrolled = $derived(
    biometricStatus?.status === "available_enrolled",
  );

  function resetTransientState(): void {
    busyId = null;
    reauthOpen = false;
    reauthPassphrase = "";
    reauthError = "";
    showRaw = false;
    lastRiskAutoReqId = null;
  }

  $effect(() => {
    if (appState.locked) {
      requests = [];
      resetTransientState();
    }
  });

  $effect(() => {
    const req = activeReq;
    if (!req) {
      resetTransientState();
      return;
    }
    if (req.request_id !== lastRiskAutoReqId) {
      lastRiskAutoReqId = req.request_id;
      reauthOpen = false;
      reauthPassphrase = "";
      reauthError = "";
      showRaw =
        !fullMaskBlocked &&
        Boolean(req.real_domain.is_punycode || req.real_domain.warning_label || req.requires_reauth);
    }
    if (fullMaskBlocked && showRaw) {
      showRaw = false;
    }
  });

  function formatFillField(field: string): string {
    const f = field.trim().toLowerCase();
    if (f === "username" || f === "account" || f === "email") {
      return zh ? "账号" : "Account";
    }
    if (f === "password") {
      return zh ? "密码" : "Password";
    }
    if (f === "totp" || f === "otp" || f === "2fa") {
      return zh ? "动态验证码" : "2FA";
    }
    return field;
  }

  function formatRequestedTime(ms: number): string {
    if (!Number.isFinite(ms) || ms <= 0) return "";
    try {
      return new Date(ms).toLocaleTimeString(zh ? "zh-CN" : "en-US", {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: false,
      });
    } catch {
      return "";
    }
  }

  function removeRequest(requestId: string): void {
    requests = requests.filter((r) => r.request_id !== requestId);
    reauthOpen = false;
    reauthPassphrase = "";
    reauthError = "";
    showRaw = false;
  }

  async function submitDecision(
    req: AgenticAutofillApprovalDto,
    approved: boolean,
    reauth?: VerifyReauthRequest | null,
  ): Promise<void> {
    if (busyId || appState.locked) return;
    if (approved && fullMaskBlocked) {
      showPrivacyMaskBlockedToast("批准代填", "Approve autofill");
      return;
    }
    busyId = req.request_id;
    reauthError = "";
    try {
      const res = await resolveAgenticAutofill({
        request_id: req.request_id,
        approved,
        reason: approved ? "user_approved_banner" : "user_rejected_banner",
        reauth: reauth ?? null,
      });
      reauthPassphrase = "";
      removeRequest(req.request_id);
      if (approved) {
        if (res?.filled) {
          showToast(
            zh
              ? "已完成零暴露代填（密料未进入 AI 上下文）"
              : "Zero-exposure autofill completed (no secret shared with AI)",
          );
        } else {
          showToast(res?.message || (zh ? "已批准代填请求" : "Autofill approved"));
        }
      } else {
        showToast(zh ? "已拒绝本次 AI 代登请求" : "Rejected AI autofill request");
      }
    } catch (err) {
      reauthPassphrase = "";
      const msg = extractR5QuickErrorMessage(
        err,
        zh ? "处理代登审批失败" : "Failed to resolve autofill request",
      );
      if (reauthOpen) {
        reauthError = msg;
      } else {
        showToast(msg);
      }
    } finally {
      busyId = null;
    }
  }

  function handlePrimaryApprove(req: AgenticAutofillApprovalDto): void {
    if (fullMaskBlocked) {
      showPrivacyMaskBlockedToast("批准代填", "Approve autofill");
      return;
    }
    if (req.requires_reauth) {
      reauthOpen = !reauthOpen;
      reauthError = "";
      return;
    }
    void submitDecision(req, true, null);
  }

  onMount(() => {
    const hasTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
    if (!hasTauri) return;

    if (!appState.locked) {
      void listAgenticAutofillRequests()
        .then((items) => {
          if (!appState.locked && Array.isArray(items)) {
            requests = items;
          }
        })
        .catch(() => {});
    }

    void getBiometricStatusV6()
      .then((st) => {
        biometricStatus = st;
      })
      .catch(() => {});

    void listen<AgenticAutofillApprovalDto>(
      "vault://agentic-autofill-requested",
      (ev) => {
        if (appState.locked || !ev.payload?.request_id) return;
        const incoming = ev.payload;
        requests = [
          incoming,
          ...requests.filter((r) => r.request_id !== incoming.request_id),
        ];
      },
    )
      .then((fn) => {
        unlistenRequested = fn;
      })
      .catch(() => {});
  });

  onDestroy(() => {
    unlistenRequested?.();
    unlistenRequested = null;
    resetTransientState();
  });
</script>

{#if activeReq}
  <div
    class="aa-banner"
    class:stacked
    class:risk={isHighRisk}
    data-agentic-autofill-banner="true"
    data-request-id={activeReq.request_id}
    role="alert"
    aria-live="assertive"
  >
    <div class="aa-main-row">
      <div class="aa-domain-box" title={activeReq.real_domain.full_host}>
        <span class="aa-badge" class:risk={isHighRisk}>
          {zh ? "AI 代登" : "AI Autofill"}
        </span>
        <span class="aa-domain f-mono">
          {#if activeReq.real_domain.subdomain_prefix}
            <span class="aa-sub">{activeReq.real_domain.subdomain_prefix}</span>
          {/if}
          <strong class="aa-etld">{activeReq.real_domain.etld1 || activeReq.real_domain.full_host}</strong>
        </span>
      </div>

      <div class="aa-meta">
        <span class="aa-client">{activeReq.client_name}</span>
        <span class="aa-sep">·</span>
        <span class="aa-account f-mono">
          {fullMaskBlocked ? "••••••" : activeReq.matched_account_label}
        </span>
        <span class="aa-sep">·</span>
        <span class="aa-fields">
          {activeReq.fill_fields.map(formatFillField).join(" + ")}
        </span>
      </div>

      <div class="aa-actions">
        <button
          type="button"
          class="aa-btn"
          aria-expanded={showRaw}
          disabled={fullMaskBlocked}
          onclick={() => {
            showRaw = !showRaw;
          }}
        >
          {showRaw ? (zh ? "收起载荷" : "Hide") : (zh ? "原始载荷" : "Payload")}
        </button>

        {#if fullMaskBlocked}
          <button
            type="button"
            class="aa-btn aa-btn-gold"
            onclick={() => setMaskingMode("head_tail")}
          >
            {zh ? "解除防窥" : "Unmask"}
          </button>
        {/if}

        <button
          type="button"
          class="aa-btn aa-btn-gold"
          disabled={busyId === activeReq.request_id || fullMaskBlocked}
          onclick={() => handlePrimaryApprove(activeReq)}
        >
          {#if activeReq.requires_reauth}
            {zh ? "核验代填" : "Verify"}
          {:else}
            {zh ? "批准代填" : "Approve"}
          {/if}
        </button>

        <button
          type="button"
          class="aa-btn"
          disabled={busyId === activeReq.request_id}
          onclick={() => void submitDecision(activeReq, false, null)}
        >
          {zh ? "拒绝" : "Reject"}
        </button>
      </div>
    </div>

    {#if isHighRisk}
      <div class="aa-risk-bar">
        <span>
          {activeReq.real_domain.warning_label ||
            (zh
              ? "高危或国际化域名，需完成身份核验后才可放行"
              : "High-risk or Punycode domain; verification required")}
        </span>
      </div>
    {/if}

    {#if reauthOpen && activeReq.requires_reauth && !fullMaskBlocked}
      <form
        class="aa-reauth-row"
        onsubmit={(e) => {
          e.preventDefault();
          if (!reauthPassphrase.trim()) return;
          void submitDecision(activeReq, true, {
            method: "passphrase",
            passphrase: reauthPassphrase,
            reason: "agentic_autofill_high_risk",
          });
        }}
      >
        <input
          type="password"
          class="aa-input"
          autocomplete="off"
          bind:value={reauthPassphrase}
          placeholder={zh ? "输入主口令完成二次核验..." : "Enter passphrase to verify..."}
          disabled={busyId === activeReq.request_id}
        />
        <button
          type="submit"
          class="aa-btn aa-btn-gold"
          disabled={busyId === activeReq.request_id || !reauthPassphrase.trim()}
        >
          {zh ? "确认代填" : "Confirm"}
        </button>
        {#if biometricEnrolled}
          <button
            type="button"
            class="aa-btn aa-btn-gold"
            disabled={busyId === activeReq.request_id}
            onclick={() =>
              void submitDecision(activeReq, true, {
                method: "biometric",
                reason: "agentic_autofill_high_risk",
              })}
          >
            {zh ? "生物识别" : "Biometric"}
          </button>
        {/if}
        {#if reauthError}
          <span class="aa-err">{reauthError}</span>
        {/if}
      </form>
    {/if}

    {#if showRaw && !fullMaskBlocked}
      <div class="aa-raw-box f-mono" role="region" aria-label={zh ? "原始代登请求详情" : "Raw autofill request"}>
        <div><strong>URL:</strong> {activeReq.raw_request_detail.target_url}</div>
        <div>
          <strong>Client:</strong> {activeReq.raw_request_detail.client_id} ·
          <strong>Intent:</strong> {activeReq.raw_request_detail.intent} ·
          <strong>Time:</strong> {formatRequestedTime(activeReq.raw_request_detail.requested_at_ms)}
        </div>
        <div><strong>Scope:</strong> {activeReq.raw_request_detail.scope_summary}</div>
      </div>
    {/if}
  </div>
{/if}

<style>
  .aa-banner {
    position: fixed;
    top: var(--h-topbar);
    left: 0;
    right: 0;
    z-index: var(--z-notice);
    padding: 8px 18px;
    background: var(--bg-1);
    border-bottom: 1px solid var(--l-g);
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .aa-banner.stacked {
    top: calc(var(--h-topbar) + 38px);
  }
  .aa-banner.risk {
    border-bottom-color: var(--err);
  }

  :global([data-theme="light"]) .aa-banner {
    background: var(--bg-1);
    color: var(--t-1);
  }

  .aa-main-row {
    display: flex;
    align-items: center;
    gap: 12px;
    min-height: 26px;
    flex-wrap: wrap;
  }

  .aa-domain-box {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .aa-badge {
    font-size: 10.5px;
    font-weight: 600;
    padding: 1px 6px;
    border-radius: 4px;
    border: 1px solid var(--l-g);
    color: var(--gold);
    flex-shrink: 0;
  }
  .aa-badge.risk {
    border-color: var(--err);
    color: var(--err);
  }

  .aa-domain {
    font-size: 13.5px;
    letter-spacing: 0.01em;
    font-variant-numeric: tabular-nums;
  }
  .aa-sub {
    color: var(--t-4);
    font-weight: 400;
  }
  .aa-etld {
    color: var(--t-1);
    font-weight: 700;
  }
  .aa-banner.risk .aa-etld {
    color: var(--err);
  }

  .aa-meta {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 11.5px;
    color: var(--t-3);
    min-width: 0;
  }
  .aa-client {
    color: var(--t-2);
    font-weight: 600;
  }
  .aa-sep { color: var(--t-4); }
  .aa-account { color: var(--t-2); }
  .aa-fields { color: var(--gold); }

  .aa-actions {
    margin-left: auto;
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .aa-btn {
    border: 1px solid var(--l-2);
    background: transparent;
    color: var(--t-2);
    font-family: var(--font-sans);
    font-size: 11.5px;
    padding: 2px 8px;
    border-radius: 5px;
    cursor: pointer;
    white-space: nowrap;
  }
  .aa-btn:hover:not(:disabled) {
    border-color: var(--l-g);
    color: var(--gold);
    background: var(--act);
  }
  .aa-btn:disabled {
    opacity: 0.42;
    cursor: not-allowed;
  }
  .aa-btn-gold {
    border-color: var(--l-g);
    color: var(--gold);
  }

  .aa-risk-bar {
    font-size: 11.5px;
    color: var(--err);
    font-weight: 500;
  }

  .aa-reauth-row {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }
  .aa-input {
    width: 220px;
    height: 28px;
    padding: 0 9px;
    border-radius: 5px;
    border: 1px solid var(--l-2);
    background: var(--bg-2);
    color: var(--t-1);
    font-size: 12px;
    outline: none;
  }
  .aa-input:focus { border-color: var(--l-g); }
  .aa-err {
    font-size: 11.5px;
    color: var(--err);
  }

  .aa-raw-box {
    padding: 7px 10px;
    border-radius: 6px;
    border: 1px solid var(--l-1);
    background: var(--bg-2);
    font-size: 11px;
    line-height: 1.45;
    color: var(--t-2);
    word-break: break-all;
  }
</style>
