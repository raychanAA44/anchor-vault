<!-- Anchor Vault WO-UX-W2-02 · W2-01 AgentIdentityCard（NHI 身份卡 / MCP 会话边界卡净化版）
     - 复用共享 CountdownNumber 稳态到期环（严禁里程表滚字）与 formatMaskedValue 金钥末四位遮罩
     - 双主题墨金/暖纸表面、静态状态灯、全防窥时隐藏明文片段与边界敏感名 -->
<script lang="ts">
  import CountdownNumber from "../../shared-ux/shared-ui/primitives/CountdownNumber.svelte";
  import { appState } from "../../stores/appState.svelte";
  import { formatMaskedValue } from "../../vault/masking";

  type Tone = "ok" | "warn" | "err" | "neutral";

  interface Props {
    title?: string;
    issuer?: string;
    kindLabel?: string;
    statusTone?: Tone;
    statusLabel?: string;
    scopes?: string[];
    boundaryLabel?: string;
    riskLabel?: string;
    spendCapLabel?: string;
    secretRef?: string | null;
    expiresAtMs?: number | null;
    auditAtMs?: number | null;
    auditLabel?: string;
    countdownSec?: number | null;
    countdownPeriodSec?: number;
    density?: "full" | "compact";
    actionLabel?: string;
    onAction?: () => void;
  }

  let {
    title = "",
    issuer = "",
    kindLabel = "",
    statusTone = "neutral",
    statusLabel = "",
    scopes = [],
    boundaryLabel = "",
    riskLabel = "",
    spendCapLabel = "",
    secretRef = null,
    expiresAtMs = null,
    auditAtMs = null,
    auditLabel = "",
    countdownSec = null,
    countdownPeriodSec,
    density = "full",
    actionLabel = "",
    onAction,
  }: Props = $props();

  const zh = $derived(appState.lang === "zh");
  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");
  const effectiveMaskMode = $derived(fullMaskBlocked ? "full" : appState.maskingMode);
  const actionDisabled = $derived(appState.locked || fullMaskBlocked);

  const maskedTitle = $derived(fullMaskBlocked ? "••••••" : title || "—");
  const secretDisplay = $derived(
    secretRef ? formatMaskedValue(secretRef, "card", effectiveMaskMode) : "",
  );

  function formatDate(ms: number): string {
    return new Date(ms).toLocaleString(zh ? "zh-CN" : "en-US", {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    });
  }

  const auditText = $derived(
    auditLabel || (auditAtMs ? formatDate(auditAtMs) : ""),
  );

  const daysRemaining = $derived(
    expiresAtMs ? Math.ceil((expiresAtMs - Date.now()) / 86_400_000) : null,
  );
  // 14 天为既有 expiring_soon 风控阈值，环仅指示该窗口内的剩余比例
  const longRingRatio = $derived(
    daysRemaining === null ? 0 : Math.max(0, Math.min(1, daysRemaining / 14)),
  );
  const ringCircumference = 2 * Math.PI * 7;

  const countdownValue = $derived.by(() => {
    const total = Math.max(0, Math.ceil(countdownSec ?? 0));
    const mm = Math.floor(total / 60);
    const ss = total % 60;
    return `${String(mm).padStart(2, "0")}:${String(ss).padStart(2, "0")}`;
  });
  const countdownPeriod = $derived(
    countdownPeriodSec ?? Math.max(60, Math.ceil(countdownSec ?? 0)),
  );
</script>

<section
  class="aic"
  class:compact={density === "compact"}
  data-agent-identity-card={density}
  aria-label={zh ? "身份凭证摘要" : "Identity summary"}
>
  <div class="aic-top">
    <span class="aic-dot" data-tone={statusTone} aria-hidden="true"></span>
    <div class="aic-head">
      <div class="aic-title-row">
        <span class="aic-title">{maskedTitle}</span>
        {#if kindLabel && !fullMaskBlocked}
          <span class="aic-pill">{kindLabel}</span>
        {/if}
        {#if statusLabel}
          <span class="aic-pill" data-tone={statusTone}>{statusLabel}</span>
        {/if}
      </div>
      {#if issuer && !fullMaskBlocked}
        <span class="aic-issuer f-mono">{issuer}</span>
      {/if}
    </div>

    {#if countdownSec !== null && countdownSec !== undefined}
      <span class="aic-countdown">
        <CountdownNumber
          value={countdownValue}
          remainingSec={countdownSec}
          periodSec={countdownPeriod}
          theme={appState.theme}
          density="compact"
        />
      </span>
    {:else if expiresAtMs && daysRemaining !== null}
      <span class="aic-expiry">
        <svg width="18" height="18" viewBox="0 0 18 18" aria-hidden="true">
          <circle cx="9" cy="9" r="7" fill="none" stroke="currentColor" stroke-opacity="0.28" stroke-width="1.75" />
          <circle
            cx="9" cy="9" r="7" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round"
            stroke-dasharray={ringCircumference}
            stroke-dashoffset={ringCircumference * (1 - longRingRatio)}
            transform="rotate(-90 9 9)"
          />
        </svg>
        <span class="aic-days f-mono">
          {daysRemaining <= 0
            ? (zh ? "已过期" : "Expired")
            : `${daysRemaining}d`}
        </span>
      </span>
    {/if}
  </div>

  {#if boundaryLabel && !fullMaskBlocked}
    <div class="aic-boundary f-mono">{boundaryLabel}</div>
  {/if}

  {#if scopes.length > 0 && !fullMaskBlocked}
    <div class="aic-scopes">
      {#each scopes as scope (scope)}
        <span class="aic-scope f-mono">{scope}</span>
      {/each}
    </div>
  {/if}

  <div class="aic-foot">
    {#if secretRef}
      <span class="aic-secret f-mono">
        <span class="aic-secret-lbl">{zh ? "金钥末四位" : "Secret tail"}</span>
        <span>{secretDisplay}</span>
      </span>
    {/if}
    {#if riskLabel}
      <span class="aic-pill" data-tone={statusTone === "ok" ? "ok" : statusTone}>{riskLabel}</span>
    {/if}
    {#if spendCapLabel}
      <span class="aic-pill f-mono">{spendCapLabel}</span>
    {/if}
    {#if density === "full" && auditText}
      <span class="aic-audit f-mono">
        {zh ? "最近稽核" : "Last audit"}: {fullMaskBlocked ? "••••••" : auditText}
      </span>
    {/if}
    {#if actionLabel && onAction}
      <button
        type="button"
        class="btn btn-xs btn-gold aic-action"
        disabled={actionDisabled}
        onclick={onAction}
      >{actionLabel}</button>
    {/if}
  </div>
</section>

<style>
  .aic {
    background: #161411;
    color: var(--t-1);
    border: 1px solid var(--l-1);
    border-radius: 10px;
    box-shadow: var(--dark-ridge);
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 8px;
    min-width: 0;
    transition:
      background-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      border-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
  }
  :global([data-theme="light"]) .aic {
    background: #f5f1e8;
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.9), 0 1px 2px rgba(26, 25, 23, 0.06);
  }
  .aic.compact {
    padding: 8px 10px;
    gap: 6px;
    border-radius: 8px;
  }
  .aic-top {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    min-width: 0;
  }
  .aic-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--t-3);
    flex-shrink: 0;
    margin-top: 5px;
  }
  .aic-dot[data-tone="ok"] { background: var(--ok); }
  .aic-dot[data-tone="warn"] { background: var(--warn); }
  .aic-dot[data-tone="err"] { background: var(--err); }
  .aic-head {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .aic-title-row {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    min-width: 0;
  }
  .aic-title {
    font-size: 13px;
    font-weight: 600;
    color: var(--t-1);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    max-width: 100%;
  }
  .compact .aic-title { font-size: 12px; }
  .aic-issuer {
    font-size: 11px;
    color: var(--t-3);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .aic-pill {
    font-size: 10.5px;
    line-height: 1.5;
    padding: 1px 7px;
    border-radius: 5px;
    border: 1px solid var(--l-2);
    background: transparent;
    color: var(--t-2);
    white-space: nowrap;
  }
  .aic-pill[data-tone="ok"] { border-color: var(--ok); color: var(--ok); }
  .aic-pill[data-tone="warn"] { border-color: var(--warn); color: var(--warn); }
  .aic-pill[data-tone="err"] { border-color: var(--err); color: var(--err); }
  .aic-countdown {
    flex-shrink: 0;
    color: var(--t-1);
    font-size: 12px;
  }
  .aic-expiry {
    flex-shrink: 0;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    color: var(--t-2);
  }
  .aic-days {
    font-size: 12px;
    font-weight: 600;
    font-variant-numeric: tabular-nums;
  }
  .aic-boundary {
    font-size: 11px;
    color: var(--t-2);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .aic-scopes {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
  }
  .aic-scope {
    font-size: 10.5px;
    padding: 1px 7px;
    border-radius: 999px;
    border: 1px solid var(--l-g);
    color: var(--t-2);
  }
  .aic-foot {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .aic-secret {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    color: var(--t-1);
    font-variant-numeric: tabular-nums;
  }
  .aic-secret-lbl { color: var(--t-3); }
  .aic-audit {
    font-size: 10.5px;
    color: var(--t-3);
    font-variant-numeric: tabular-nums;
  }
  .aic-action { margin-left: auto; }
  @media (prefers-reduced-motion: reduce) {
    .aic { transition: none; }
  }
</style>
