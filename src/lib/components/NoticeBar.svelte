<!-- Anchor Vault v4.4 · 顶沿 38px 通知条（S6）
     规格书 CH-12 §12.1：本地生成/通道异常使用与外部 MCP 授权条同构的顶沿通知条。
-->
<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import {
    appState,
    clearNotice,
    minimizeAuditIntegrityAlert,
    setMaskingMode,
    showPrivacyMaskBlockedToast,
    showToast,
  } from "../stores/appState.svelte";
  import { openTarget } from "../stores/navigationStore.svelte";
  import { t } from "../i18n";
  import AgenticAutofillBanner from "./autofill/AgenticAutofillBanner.svelte";
  import {
    extractMcpErrorMessage,
    isPrivacyMaskBlockedError,
    listMcpPendingAuth,
    removeMcpAuthRequest,
    resolveMcpAuth,
    subscribeMcpEvents,
    type McpAuthRequestedEvent,
    type McpPendingAuthDto,
  } from "../ipc/mcpBridge";

  let mcpRequests = $state<McpAuthRequestedEvent[]>([]);
  let nowMs = $state(Date.now());
  let busyRequestId = $state<string | null>(null);
  let showRawPayload = $state(false);
  type McpPendingAuthDtoWithRaw = McpPendingAuthDto & { raw_payload_json?: string };
  let rawPayloadDto = $state<McpPendingAuthDtoWithRaw | null>(null);
  let rawPayloadRequestId = $state<string | null>(null);
  let loadingRawPayload = $state(false);
  let unsubMcp: (() => void) | null = null;
  let tickTimer: ReturnType<typeof setInterval> | null = null;
  let showAuditDetail = $state(false);

  const zh = $derived(appState.lang === "zh");
  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");
  const auditAlert = $derived(
    !appState.locked &&
      appState.auditIntegrityAlert?.status === "broken" &&
      !appState.auditAlertMinimized
      ? appState.auditIntegrityAlert
      : null,
  );
  const auditAlertVisible = $derived(Boolean(auditAlert));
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

  // WO-P0-03 · Option A 零 IPC 漂移投影：从 action_summary 的 `[av:*]` 规范元数据标记轻量解析，
  // 缺省/畸形一律安全回退到「单次确认」，不改 ipc.rs / mcpBridge.ts，不新增 DTO 字段。
  type ApprovalTierLabel = "each" | "session" | "standing";
  interface McpAuthProjection {
    tier: ApprovalTierLabel;
    tierLabel: string;
    summaryText: string;
    argvDigest: string | null;
    amountMajor: string | null;
    scope: string | null;
    program: string | null;
    sessionScope: string | null;
    sessionHash: string | null;
    isProd: boolean;
    argvFull: string[] | null;
  }

  function extractAvMarker(summary: string, key: string): string | null {
    const needle = `[av:${key}=`;
    const start = summary.indexOf(needle);
    if (start < 0) return null;
    const rest = summary.slice(start + needle.length);
    const end = rest.indexOf("]");
    if (end < 0) return null;
    const value = rest.slice(0, end).trim();
    return value.length > 0 ? value : null;
  }

  function stripAvMarkers(summary: string): string {
    return summary
      .replace(/\s*\[av:[^\]]*\]/g, "")
      .replace(/\s{2,}/g, " ")
      .trim();
  }

  function parseApprovalTier(raw: string | null): ApprovalTierLabel {
    if (raw === "session" || raw === "standing" || raw === "each") return raw;
    return "each";
  }

  function decodeArgvB64(raw: string | null): string[] | null {
    if (!raw) return null;
    try {
      const b64 = raw.replace(/-/g, "+").replace(/_/g, "/");
      const binary = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
      const parsed: unknown = JSON.parse(
        new TextDecoder().decode(Uint8Array.from(binary, (ch) => ch.charCodeAt(0))),
      );
      return Array.isArray(parsed) && parsed.every((part) => typeof part === "string") ? parsed : null;
    } catch {
      return null;
    }
  }

  function tierLabelFor(tier: ApprovalTierLabel, isZh: boolean): string {
    if (tier === "session") {
      return isZh ? "会话租约·绑定精确参数" : "Session lease · exact binding";
    }
    if (tier === "standing") {
      return isZh ? "只读自动·审计留痕" : "Standing · audited";
    }
    return isZh ? "单次确认" : "Approve each";
  }

  const authProjection = $derived.by(() => {
    if (!activeMcpAuth) return null;
    const rawSummary =
      typeof activeMcpAuth.action_summary === "string" ? activeMcpAuth.action_summary : "";
    const tier = parseApprovalTier(extractAvMarker(rawSummary, "tier"));
    const argvRaw = extractAvMarker(rawSummary, "argv_sha256");
    const isProd = extractAvMarker(rawSummary, "env") === "PROD";
    const stripped = stripAvMarkers(rawSummary);
    const projection: McpAuthProjection = {
      tier,
      tierLabel: tierLabelFor(tier, zh),
      summaryText: stripped || (zh ? "请求授权" : "Authorization request"),
      argvDigest: argvRaw ? argvRaw.slice(0, 12) : null,
      amountMajor: extractAvMarker(rawSummary, "amount_major"),
      scope: extractAvMarker(rawSummary, "scope"),
      program: extractAvMarker(rawSummary, "program"),
      sessionScope: extractAvMarker(rawSummary, "session_scope"),
      sessionHash: extractAvMarker(rawSummary, "session_hash"),
      isProd,
      argvFull: isProd ? decodeArgvB64(extractAvMarker(rawSummary, "argv_b64")) : null,
    };
    return projection;
  });

  // WO-UX-W1-01 · 前端防呆（与 Rust `validate_session_lease_grant` 同构）：仅 session 档位、非消费审批且
  // 携带合法 session_scope + session_hash 才允许渲染长租约按钮；其余一律按 each 单次确认处理。
  const canGrantSessionLease = $derived(
    Boolean(
      authProjection &&
        authProjection.tier === "session" &&
        !authProjection.isProd &&
        !authProjection.amountMajor &&
        authProjection.sessionScope &&
        authProjection.sessionHash,
    ),
  );
  const isEachOnly = $derived(!canGrantSessionLease);

  function guardEachOnlyEnter(e: KeyboardEvent): void {
    if (!isEachOnly || e.key !== "Enter") return;
    const target = e.target;
    if (target instanceof Element && target.closest("[data-mcp-approve-btn]")) {
      e.preventDefault();
      e.stopPropagation();
    }
  }

  $effect(() => {
    if (appState.locked) {
      mcpRequests = [];
      busyRequestId = null;
      showRawPayload = false;
      rawPayloadDto = null;
      rawPayloadRequestId = null;
    }
  });

  $effect(() => {
    const reqId = activeMcpAuth?.request_id ?? null;
    if (!reqId || fullMaskBlocked || reqId !== rawPayloadRequestId) {
      showRawPayload = false;
      rawPayloadDto = null;
      rawPayloadRequestId = reqId;
    }
  });

  const rawPayloadText = $derived.by(() => {
    if (!activeMcpAuth) return "";
    const matched = rawPayloadDto && rawPayloadDto.request_id === activeMcpAuth.request_id;
    const src = matched
      ? {
          request_id: rawPayloadDto!.request_id,
          client_id: rawPayloadDto!.client_id,
          client_name: rawPayloadDto!.client_name,
          entity_id: rawPayloadDto!.entity_id,
          target_entity_label: rawPayloadDto!.target_entity_label,
          secret_kind: rawPayloadDto!.secret_kind,
          env_var_name: rawPayloadDto!.env_var_name,
          allowed_program: rawPayloadDto!.allowed_program,
          action_summary: rawPayloadDto!.action_summary,
          created_at_ms: rawPayloadDto!.created_at_ms,
          expires_at_ms: rawPayloadDto!.expires_at_ms,
          remaining_secs: activeMcpSecs,
        }
      : {
          request_id: activeMcpAuth.request_id,
          client_name: activeMcpAuth.client_name,
          action_summary: activeMcpAuth.action_summary,
          target_entity_label: activeMcpAuth.target_entity_label,
          expires_at_ms: activeMcpAuth.expires_at_ms,
          remaining_secs: activeMcpSecs,
        };
    const rawJson = matched ? (rawPayloadDto!.raw_payload_json ?? "").trim() : "";
    if (!rawJson) return JSON.stringify(src, null, 2);
    let parsed: unknown = rawJson;
    try {
      parsed = JSON.parse(rawJson);
    } catch {
      // 保留原始脱敏文本
    }
    return JSON.stringify({ ...src, raw_payload_json: parsed }, null, 2);
  });

  async function toggleRawPayload(req: McpAuthRequestedEvent): Promise<void> {
    if (fullMaskBlocked || appState.locked) return;
    if (showRawPayload && rawPayloadRequestId === req.request_id) {
      showRawPayload = false;
      return;
    }
    rawPayloadRequestId = req.request_id;
    showRawPayload = true;
    loadingRawPayload = true;
    try {
      const list = await listMcpPendingAuth();
      const matched = list.find((item) => item.request_id === req.request_id) ?? null;
      if (rawPayloadRequestId === req.request_id) {
        rawPayloadDto = matched;
      }
    } catch {
      if (rawPayloadRequestId === req.request_id) {
        rawPayloadDto = null;
      }
    } finally {
      loadingRawPayload = false;
    }
  }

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
      showPrivacyMaskBlockedToast("批准授权", "Approve authorization");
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
      if (isPrivacyMaskBlockedError(err)) {
        showPrivacyMaskBlockedToast("批准授权", "Approve authorization");
      } else {
        showToast(
          extractMcpErrorMessage(err, zh ? "处理 MCP 授权失败" : "Failed to resolve MCP auth"),
        );
      }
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

<div class="nb-stack-host" data-notice-stack-host="true">
{#if auditAlert}
  <div
    class="notice-bar audit-alert-bar"
    data-audit-integrity-banner="true"
    data-reason-code={auditAlert.reason_code ?? "tampered"}
    role="alert"
    aria-live="assertive"
  >
    <span class="nb-icon" aria-hidden="true">
      <svg width="13" height="13" viewBox="0 0 24 24" fill="none">
        <path d="M12 3l8 4v5c0 4.8-3.4 8.2-8 9-4.6-.8-8-4.2-8-9V7l8-4Z" stroke="currentColor" stroke-width="1.6"/>
        <path d="M12 8.5v4.5M12 16h.01" stroke="currentColor" stroke-width="1.6"/>
      </svg>
    </span>
    <div class="nb-copy">
      <strong>
        {zh
          ? "本地安全审计记录疑似遭到外部篡改"
          : "Local security audit log may have been tampered with"}
      </strong>
      {#if auditAlert.human_reason}
        <span>{auditAlert.human_reason}</span>
      {/if}
    </div>
    <div class="nb-actions">
      <button
        type="button"
        class="nb-btn"
        aria-expanded={showAuditDetail}
        onclick={() => { showAuditDetail = !showAuditDetail; }}
      >
        {showAuditDetail ? (zh ? "收起异常" : "Hide") : (zh ? "查看异常" : "Inspect")}
      </button>
      <button
        type="button"
        class="nb-btn nb-btn-gold"
        onclick={() => openTarget({ drawer: "settings", settingsFocusSection: "08" })}
      >
        {zh ? "导出备份" : "Backup"}
      </button>
      <button
        type="button"
        class="nb-btn"
        onclick={() => {
          showAuditDetail = false;
          minimizeAuditIntegrityAlert();
          showToast(
            zh
              ? "已暂且收起，可在「设置 → 安全」查看详情"
              : "Minimized; view details in Settings > Security",
          );
        }}
      >
        {zh ? "暂且收起" : "Minimize"}
      </button>
    </div>
  </div>
  {#if showAuditDetail}
    <div class="nb-raw-panel audit-detail-panel" role="region">
      <div class="nb-raw-head">
        <span>
          {zh ? "审计链异常详情" : "Audit chain anomaly details"}
          {#if typeof auditAlert.broken_at_seq === "number"}
            · #{auditAlert.broken_at_seq}
          {/if}
          {#if auditAlert.broken_event_id}
            · {fullMaskBlocked ? "••••••" : auditAlert.broken_event_id}
          {/if}
        </span>
      </div>
      {#if auditAlert.human_reason}
        <div class="audit-detail-line">{auditAlert.human_reason}</div>
      {/if}
      {#if auditAlert.recommended_actions.length > 0}
        <ul class="audit-actions-list">
          {#each auditAlert.recommended_actions as act (act)}
            <li>{act}</li>
          {/each}
        </ul>
      {/if}
    </div>
  {/if}
{/if}

{#if appState.notice}
  <div
    class="notice-bar"
    class:warn={appState.notice.tone === "warn"}
    class:stacked={auditAlertVisible}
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
    class:prod-brake={authProjection?.isProd}
    class:stacked={Boolean(appState.notice) || auditAlertVisible}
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
      {#if authProjection?.isProd}
        <span class="nb-tier f-mono" data-approval-tier="prod" data-prod-env-badge="true">[PROD]</span>
      {/if}
      {#if authProjection}
        <span
          class="nb-tier f-mono"
          data-approval-tier={authProjection.tier}
          title={zh ? "正交审批档位" : "Orthogonal approval tier"}
        >{authProjection.tierLabel}</span>
      {/if}
      <span
        class="nb-summary"
        title={fullMaskBlocked ? undefined : (authProjection?.summaryText ?? activeMcpAuth.action_summary)}
      >
        {#if fullMaskBlocked}
          •••••• · ••••••
        {:else}
          {authProjection?.summaryText ?? activeMcpAuth.action_summary} · {activeMcpAuth.target_entity_label}
        {/if}
      </span>
      {#if !fullMaskBlocked && authProjection}
        {#if authProjection.argvDigest}
          <span
            class="nb-meta f-mono"
            data-argv-digest={authProjection.argvDigest}
            title={zh ? "绑定规范化 argv 全参数数组 SHA-256 前 12 位" : "Bound normalized argv SHA-256 prefix"}
          >argv #{authProjection.argvDigest}</span>
        {/if}
        {#if authProjection.amountMajor}
          <span
            class="nb-amount f-mono"
            data-amount-major={authProjection.amountMajor}
            title={zh ? "主单位金额（amount_major，与 amount_minor 双栏校核）" : "Major-unit amount (amount_major, reconciled with amount_minor)"}
          >{authProjection.amountMajor}</span>
        {/if}
        {#if authProjection.isProd && authProjection.argvFull}
          <div class="nb-prod-argv f-mono" data-prod-argv="true">argv {JSON.stringify(authProjection.argvFull)}</div>
        {/if}
      {/if}
      <span class="nb-ttl f-mono">{activeMcpSecs}s</span>
      {#if fullMaskBlocked}
        <span class="nb-mask f-mono" data-error-code="PRIVACY_MASK_BLOCKED">
          {zh ? "防窥已阻断" : "Blocked by mask"}
        </span>
        <button
          type="button"
          class="nb-btn nb-btn-gold"
          onclick={() => setMaskingMode("head_tail")}
        >
          {zh ? "解除防窥" : "Unmask"}
        </button>
      {/if}
    </div>
    <div class="nb-actions">
      <button
        type="button"
        class="nb-btn"
        aria-expanded={showRawPayload}
        disabled={fullMaskBlocked}
        title={zh ? "展开查看待审请求完整非敏感字段以核验防注入" : "Inspect full non-secret pending auth fields"}
        onclick={() => { void toggleRawPayload(activeMcpAuth); }}
      >
        {showRawPayload
          ? (zh ? "收起载荷" : "Hide Payload")
          : (zh ? "原始载荷" : "Raw Payload")}
      </button>
      <button
        type="button"
        class="nb-btn nb-btn-gold"
        data-mcp-approve-btn
        disabled={busyRequestId === activeMcpAuth.request_id || fullMaskBlocked}
        title={isEachOnly
          ? (zh ? "高危/单次确认需显式点击本按钮（Enter 键已拦截防误放行）" : "Single-use approval requires an explicit click (Enter blocked)")
          : (zh ? "批准本次 60s 一次性盲句柄" : "Approve single 60s blind handle")}
        onclick={() => { void resolveAuth(activeMcpAuth, true); }}
        onkeydown={guardEachOnlyEnter}
      >
        {zh ? "批准本次" : "Approve Once"}
      </button>
      {#if canGrantSessionLease}
        <button
          type="button"
          class="nb-btn nb-btn-gold"
          data-mcp-approve-btn
          disabled={busyRequestId === activeMcpAuth.request_id || fullMaskBlocked}
          title={zh ? "批准本次并授予 15 分钟同范围租约" : "Approve and grant 15-minute scoped lease"}
          aria-label={zh ? "批准本次并授予 15 分钟同范围租约" : "Approve and grant 15-minute scoped lease"}
          onclick={() => { void resolveAuth(activeMcpAuth, true, 15); }}
          onkeydown={guardEachOnlyEnter}
        >
          {zh ? "批准 15m" : "Approve 15m"}
        </button>
        {#if authProjection?.sessionScope === "inject_env"}
          <button
            type="button"
            class="nb-btn nb-btn-gold"
            data-mcp-approve-btn
            disabled={busyRequestId === activeMcpAuth.request_id || fullMaskBlocked}
            title={zh ? "批准本次并授予 1 小时同范围租约（上限 1h）" : "Approve and grant 1-hour scoped lease (max 1h)"}
            aria-label={zh ? "批准本次并授予 1 小时同范围租约" : "Approve and grant 1-hour scoped lease"}
            onclick={() => { void resolveAuth(activeMcpAuth, true, 60); }}
            onkeydown={guardEachOnlyEnter}
          >
            {zh ? "批准 1h" : "Approve 1h"}
          </button>
        {/if}
      {/if}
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
  {#if showRawPayload && !fullMaskBlocked}
    <div
      class="nb-raw-panel"
      class:stacked={Boolean(appState.notice)}
      role="region"
      aria-label={zh ? "待审 MCP 请求原始载荷（只读 · 已脱敏完整参数）" : "Pending MCP Auth Raw Payload (Read-only, Redacted Full Arguments)"}
    >
      <div class="nb-raw-head">
        <span>
          {zh
            ? "待审请求原始载荷（只读 · 已脱敏完整参数 · 请核验客户端/目标程序/环境变量）"
            : "Pending Auth Raw Payload (Read-only · Redacted Full Arguments · Verify client, program & env var)"}
        </span>
        {#if loadingRawPayload}
          <span class="f-mono">{zh ? "同步中..." : "Syncing..."}</span>
        {/if}
      </div>
      <pre class="nb-raw-pre f-mono">{rawPayloadText}</pre>
    </div>
  {/if}
{/if}
</div>

<AgenticAutofillBanner
  stacked={Boolean(auditAlertVisible || appState.notice || (activeMcpAuth && activeMcpSecs > 0))}
/>

<style>
  .nb-stack-host {
    position: fixed;
    top: var(--h-topbar);
    left: 0;
    right: 0;
    z-index: var(--z-notice);
    display: flex;
    flex-direction: column;
    pointer-events: none;
  }
  .nb-stack-host > * {
    pointer-events: auto;
  }
  .notice-bar {
    position: relative; width: 100%; box-sizing: border-box;
    height: 38px; display: flex; align-items: center; gap: 10px;
    padding: 0 18px;
    background: var(--bg-1); border-bottom: 1px solid var(--err);
    box-shadow: inset 0 -1px 0 rgba(212, 91, 91, 0.22);
  }
  .notice-bar.warn { border-bottom-color: var(--warn); box-shadow: inset 0 -1px 0 rgba(221,160,59,0.2); }

  .nb-icon { color: var(--err); display: inline-flex; flex-shrink: 0; }
  .notice-bar.warn .nb-icon { color: var(--warn); }

  .nb-copy { display: flex; align-items: baseline; gap: 8px; min-width: 0; }
  .nb-copy strong { font-size: 11.5px; font-weight: 600; color: var(--t-1); flex-shrink: 0; }
  .nb-copy span { font-size: 11.5px; line-height: 1.45; color: var(--t-3); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .nb-copy .nb-tier {
    display: inline-flex; align-items: center; flex-shrink: 0;
    height: 16px; padding: 0 6px; border-radius: 999px;
    border: 1px solid var(--l-g); color: var(--t-2);
    font-size: 10px; line-height: 1; white-space: nowrap;
    overflow: visible; text-overflow: clip;
  }
  .nb-copy .nb-tier[data-approval-tier="session"] { color: var(--t-1); border-color: var(--l-2); }
  .nb-copy .nb-tier[data-approval-tier="standing"] { color: var(--t-3); }
  .nb-copy .nb-summary { min-width: 0; }
  .nb-copy .nb-meta {
    flex-shrink: 0; height: 16px; display: inline-flex; align-items: center;
    font-size: 10px; color: var(--t-3); white-space: nowrap;
    overflow: visible; text-overflow: clip;
  }
  .nb-copy .nb-amount {
    flex-shrink: 0; height: 16px; display: inline-flex; align-items: center;
    padding: 0 5px; border: 1px solid var(--l-g); border-radius: 4px;
    font-size: 10px; color: var(--t-1); white-space: nowrap;
    font-variant-numeric: tabular-nums;
    overflow: visible; text-overflow: clip;
  }

  .nb-actions { margin-left: auto; display: flex; align-items: center; gap: 6px; flex-shrink: 0; }
  .nb-btn {
    border: 1px solid var(--l-2); background: transparent; color: var(--t-2);
    font-family: var(--font-sans); font-size: 0.85rem; line-height: 1.45; padding: 2px 8px;
    border-radius: 5px; cursor: pointer;
    transition:
      border-color var(--av-t2, 165ms) ease,
      color var(--av-t2, 165ms) ease,
      background-color var(--av-t2, 165ms) ease;
  }
  .nb-btn:hover { border-color: var(--l-g); color: var(--gold); background: var(--act); }
  .nb-btn:disabled { opacity: 0.45; cursor: not-allowed; }
  .nb-btn-gold { border-color: var(--l-g); color: var(--gold); }
  .notice-bar.stacked { top: auto; }
  .audit-alert-bar {
    border-bottom-color: var(--err);
    background: var(--bg-1);
  }
  .audit-detail-panel {
    border-bottom-color: var(--err);
  }
  .audit-detail-line {
    font-size: 11.5px;
    color: var(--t-1);
    line-height: 1.45;
  }
  .audit-actions-list {
    margin: 0;
    padding-left: 16px;
    font-size: 11px;
    color: var(--t-2);
    line-height: 1.5;
  }
  .mcp-auth-bar { border-bottom-color: var(--gold); box-shadow: inset 0 -1px 0 rgba(216, 166, 72, 0.22); }
  .mcp-auth-bar.stacked { top: auto; }
  .mcp-auth-bar.prod-brake { height: auto; min-height: 38px; padding-top: 6px; padding-bottom: 6px; border-bottom-color: var(--warn); }
  .mcp-auth-bar.prod-brake .nb-copy { flex-wrap: wrap; align-items: center; row-gap: 4px; }
  .nb-icon.mcp { color: var(--gold); }
  .nb-copy .nb-tier[data-approval-tier="prod"] { color: var(--warn); border-color: var(--warn); }
  .nb-prod-argv { flex-basis: 100%; min-width: 0; color: var(--warn); font-size: 10.5px; line-height: 1.45; white-space: pre-wrap; overflow-wrap: anywhere; }
  .nb-ttl { color: var(--gold); font-size: 11px; flex-shrink: 0; font-variant-numeric: tabular-nums; }
  .nb-mask { color: var(--warn); font-size: 10.5px; flex-shrink: 0; }
  .nb-close {
    border: none; background: transparent; color: var(--t-4); display: inline-flex;
    align-items: center; justify-content: center; width: 18px; height: 18px;
    cursor: pointer; padding: 0;
  }
  .nb-close:hover { color: var(--t-1); }
  .nb-raw-panel {
    position: relative;
    width: 100%;
    box-sizing: border-box;
    padding: 8px 18px 10px;
    background: var(--bg-2);
    border-bottom: 1px solid var(--l-g);
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .nb-raw-panel.stacked {
    top: auto;
  }
  .nb-raw-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 10.5px;
    color: var(--t-3);
  }
  .nb-raw-pre {
    margin: 0;
    padding: 8px 10px;
    max-height: 180px;
    overflow: auto;
    font-size: 11px;
    line-height: 1.45;
    color: var(--t-1);
    background: var(--bg-1);
    border: 1px solid var(--l-1);
    border-radius: 6px;
    white-space: pre-wrap;
    word-break: break-all;
  }
</style>
