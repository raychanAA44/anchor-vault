<!-- WO-UX-W2-01 · W2-03 Invoice Signing Flow 仅取 sheet-morph 净化版
     单 Sheet 内三阶段原位变体（审单摘要 → 按住 650ms 物理摩擦确认 → 审计回执），
     严禁手写签名画布；硬拦 Enter、空格按住充能、失焦/切标签/锁屏立即归零清零。 -->
<script lang="ts" module>
  export interface SpendSheetDisclosure {
    name: string;
    matched: boolean;
    digest?: string;
  }

  export interface SpendSheetReceipt {
    receiptId?: string;
    auditSeq?: number;
    containsCardData?: boolean;
    summary?: string;
  }
</script>

<script lang="ts">
  import { onMount, tick } from "svelte";
  import { appState } from "../../stores/appState.svelte";
  import { registerEscHandler } from "../../stores/navigationStore.svelte";
  import { sharedOverlayCoordinator, EquilibriumSweep } from "../../shared-ux/shared-ui";
  import { PHYSICS_TIMING_MS } from "../../shared-ux/shared-tokens/physics";
  import { formatDisambiguatedCurrency } from "../../vault/currencyDisplay";
  import type { CurrencyCode } from "../../types";

  const OVERLAY_ID = "spend-signing-sheet";
  const HOLD_MS = PHYSICS_TIMING_MS.holdDesktop;

  let {
    mode,
    merchantName = "",
    merchantOrigin = "",
    amountMinor = 0,
    currency = "CNY",
    executionModeLabel = "",
    disclosures = [],
    sdAlg = "",
    signatureChecked = false,
    keyBindingPresent = false,
    onConfirm,
    onReject,
    onClose,
  }: {
    mode: "spend" | "sd_jwt";
    merchantName?: string;
    merchantOrigin?: string;
    amountMinor?: number;
    currency?: string;
    executionModeLabel?: string;
    disclosures?: SpendSheetDisclosure[];
    sdAlg?: string;
    signatureChecked?: boolean;
    keyBindingPresent?: boolean;
    onConfirm?: () => Promise<SpendSheetReceipt | void>;
    onReject?: () => Promise<void> | void;
    onClose?: () => void;
  } = $props();

  const zh = $derived(appState.lang === "zh");
  const fullMask = $derived(Boolean(appState.mask || appState.maskingMode === "full"));
  const blocked = $derived(fullMask || appState.locked);

  let stage = $state<1 | 2 | 3>(1);
  let busy = $state(false);
  let errText = $state<string | null>(null);
  let receipt = $state<SpendSheetReceipt | null>(null);
  let announceText = $state("");
  let sweepKey = $state(0);
  let sweepActive = $state(false);

  let dialogEl = $state<HTMLElement | null>(null);
  let holdBtnEl = $state<HTMLButtonElement | null>(null);
  let doneBtnEl = $state<HTMLButtonElement | null>(null);

  // 按住充能（650ms 物理摩擦）：rAF 驱动进度，松开/失焦/切标签即归零。
  let holding = $state(false);
  let holdProgress = $state(0);
  let holdStartMs = 0;
  let holdRafId = 0;
  let holdFired = false;
  let closedOnce = false;

  function cancelHold(): void {
    holding = false;
    holdProgress = 0;
    holdFired = false;
    if (holdRafId) {
      cancelAnimationFrame(holdRafId);
      holdRafId = 0;
    }
  }

  function clearSensitive(): void {
    cancelHold();
    receipt = null;
    errText = null;
    sweepActive = false;
  }

  function closeSheet(): void {
    cancelHold();
    clearSensitive();
    if (!closedOnce) {
      closedOnce = true;
      onClose?.();
    }
  }

  function holdStep(nowMs: number): void {
    if (!holding || holdFired) return;
    const progress = (nowMs - holdStartMs) / HOLD_MS;
    holdProgress = Math.min(1, Math.max(0, progress));
    if (progress >= 1) {
      holdFired = true;
      cancelHold();
      void runConfirm();
      return;
    }
    holdRafId = requestAnimationFrame(holdStep);
  }

  function startHold(event: PointerEvent | KeyboardEvent): void {
    if (blocked || busy || stage !== 2 || holding || holdFired) return;
    event.preventDefault();
    if (event instanceof PointerEvent) {
      try {
        (event.currentTarget as HTMLElement).setPointerCapture(event.pointerId);
      } catch {
        /* 合成事件容错 */
      }
    }
    holding = true;
    holdProgress = 0;
    holdStartMs = performance.now();
    holdRafId = requestAnimationFrame(holdStep);
    announceText = zh ? "按住确认中，保持按压直至充能完成" : "Hold to confirm; keep pressing until charged";
  }

  function onHoldKeyDown(event: KeyboardEvent): void {
    if (event.key === "Enter") {
      // 硬拦 Enter：防键盘肌肉记忆一键放行，必须按住空格真实摩擦确认。
      event.preventDefault();
      announceText = zh
        ? "已拦截 Enter 键：请按住空格完成摩擦确认"
        : "Enter blocked: hold Space to friction-confirm";
      return;
    }
    if (event.key === " " && !event.repeat) {
      startHold(event);
    }
  }

  function onHoldKeyUp(event: KeyboardEvent): void {
    if (event.key === " " || event.key === "Enter") {
      event.preventDefault();
      if (holding && !holdFired) {
        cancelHold();
        announceText = zh ? "已松开，确认进度已归零" : "Released; confirmation progress reset";
      }
    }
  }

  function onHoldPointerUp(): void {
    if (holding && !holdFired) {
      cancelHold();
      announceText = zh ? "已松开，确认进度已归零" : "Released; confirmation progress reset";
    }
  }

  function extractErr(err: unknown, fallback: string): string {
    if (typeof err === "string" && err.trim()) return err.trim();
    if (err && typeof err === "object") {
      const rec = err as { message?: unknown };
      if (typeof rec.message === "string" && rec.message.trim()) return rec.message.trim();
    }
    return fallback;
  }

  async function runConfirm(): Promise<void> {
    if (busy || blocked) return;
    busy = true;
    errText = null;
    try {
      const result = onConfirm ? await onConfirm() : undefined;
      receipt = result ?? null;
      stage = 3;
      sweepKey += 1;
      sweepActive = true;
      announceText =
        mode === "spend"
          ? zh
            ? "加密审计回执已签发"
            : "Encrypted audit receipt issued"
          : zh
            ? "选择性披露核验完成"
            : "Selective disclosure verification complete";
      void tick().then(() => doneBtnEl?.focus());
    } catch (raw) {
      errText = extractErr(
        raw,
        zh ? "处置失败，请重试或拒绝该申请" : "Action failed; retry or reject this request",
      );
      announceText = errText;
    } finally {
      busy = false;
    }
  }

  async function handleReject(): Promise<void> {
    if (busy) return;
    cancelHold();
    busy = true;
    errText = null;
    try {
      await onReject?.();
      closeSheet();
    } catch (raw) {
      errText = extractErr(raw, zh ? "拒绝处置失败" : "Reject action failed");
      announceText = errText;
    } finally {
      busy = false;
    }
  }

  function gotoStage(next: 1 | 2 | 3): void {
    cancelHold();
    errText = null;
    stage = next;
    announceText =
      next === 1
        ? zh
          ? "审单摘要"
          : "Review summary"
        : next === 2
          ? zh
            ? "物理摩擦确认：按住 650ms 完成确认"
            : "Friction confirm: hold 650ms"
          : zh
            ? "加密审计回执"
            : "Audit receipt";
    if (next === 2) {
      void tick().then(() => holdBtnEl?.focus());
    }
  }

  function onVisibilityChange(): void {
    if (document.hidden) cancelHold();
  }

  $effect(() => {
    if (fullMask) cancelHold();
  });

  $effect(() => {
    if (appState.locked) closeSheet();
  });

  onMount(() => {
    const token = sharedOverlayCoordinator.pushOverlay({
      id: OVERLAY_ID,
      containerEl: dialogEl,
      triggersStageRetreat: true,
      onRequestClose: () => closeSheet(),
    });
    const unregisterEsc = registerEscHandler(OVERLAY_ID, () => {
      closeSheet();
      return true;
    });
    document.addEventListener("visibilitychange", onVisibilityChange);
    window.addEventListener("blur", cancelHold);
    announceText = zh ? "审单摘要" : "Review summary";
    return () => {
      document.removeEventListener("visibilitychange", onVisibilityChange);
      window.removeEventListener("blur", cancelHold);
      unregisterEsc();
      sharedOverlayCoordinator.popOverlay(OVERLAY_ID, token);
      clearSensitive();
    };
  });

  const holdPercent = $derived(Math.round(holdProgress * 100));
  const sheetTitle = $derived(
    mode === "spend"
      ? zh
        ? "原位审单签核"
        : "In-place spend signing"
      : zh
        ? "选择性披露核验视图"
        : "Selective disclosure verification",
  );
  const masked = $derived(fullMask);
</script>

<div class="sss-backdrop">
  <div
    bind:this={dialogEl}
    class="sss-sheet"
    role="dialog"
    aria-modal="true"
    aria-label={sheetTitle}
    tabindex="-1"
  >
    <EquilibriumSweep active={sweepActive && stage === 3} triggerKey={sweepKey} theme={appState.theme} />
    <header class="sss-head">
      <div class="sss-title-col">
        <span class="sss-title">{sheetTitle}</span>
        <span class="sss-sub f-mono">
          {mode === "spend"
            ? zh
              ? "轨 B 消费审批 · 零卡号暴露"
              : "Track B spend approval · zero card exposure"
            : zh
              ? "dc+sd-jwt · 本地只读核验"
              : "dc+sd-jwt · local read-only verification"}
        </span>
      </div>
      <button type="button" class="btn btn-xs" aria-label={zh ? "关闭" : "Close"} onclick={closeSheet}>
        {zh ? "关闭" : "Close"}
      </button>
    </header>

    <div class="sss-steps f-mono" aria-hidden="true">
      <span class:on={stage === 1}>{zh ? "1 审单" : "1 Review"}</span>
      <span class="sss-arrow">→</span>
      <span class:on={stage === 2}>{zh ? "2 摩擦确认" : "2 Hold"}</span>
      <span class="sss-arrow">→</span>
      <span class:on={stage === 3}>{zh ? "3 回执" : "3 Receipt"}</span>
    </div>

    {#if stage === 1}
      <div class="sss-pane" data-stage="review">
        {#if mode === "spend"}
          <dl class="sss-kv">
            <div class="sss-kv-row">
              <dt>{zh ? "商户" : "Merchant"}</dt>
              <dd>{masked ? "••••••••" : merchantName || "—"}</dd>
            </div>
            <div class="sss-kv-row">
              <dt>{zh ? "来源" : "Origin"}</dt>
              <dd class="f-mono">{masked ? "••••••••" : merchantOrigin || "—"}</dd>
            </div>
            <div class="sss-kv-row">
              <dt>{zh ? "金额" : "Amount"}</dt>
              <dd class="f-mono">
                {masked ? "••••••••" : `${formatDisambiguatedCurrency(amountMinor, currency as CurrencyCode)} · ${amountMinor} ${currency}`}
              </dd>
            </div>
            <div class="sss-kv-row">
              <dt>{zh ? "执行模式" : "Execution mode"}</dt>
              <dd>{executionModeLabel || "—"}</dd>
            </div>
          </dl>
          <p class="sss-note f-mono" role="status">
            {zh
              ? "零卡号 / 安全码暴露：本单仅含商户与金额，全程不接触真实卡数据。"
              : "Zero card number / security code exposure: merchant and amount only."}
          </p>
        {:else}
          <dl class="sss-kv">
            <div class="sss-kv-row">
              <dt>{zh ? "算法" : "Algorithm"}</dt>
              <dd class="f-mono">{masked ? "••••" : sdAlg || "—"}</dd>
            </div>
            <div class="sss-kv-row">
              <dt>{zh ? "签名已核验" : "Signature checked"}</dt>
              <dd class="f-mono">{signatureChecked ? "YES" : "NO"}</dd>
            </div>
            <div class="sss-kv-row">
              <dt>{zh ? "含密钥绑定" : "Key binding"}</dt>
              <dd class="f-mono">{keyBindingPresent ? "YES" : "NO"}</dd>
            </div>
          </dl>
          <div class="sss-sub-label">{zh ? "披露声明清单" : "Disclosure checklist"}</div>
          {#if disclosures.length === 0}
            <div class="sss-note f-mono">{zh ? "无披露声明" : "No disclosures"}</div>
          {:else}
            <ul class="sss-disclosures">
              {#each disclosures as item (item.name + item.digest)}
                <li class="sss-disclosure">
                  <span class="sss-badge f-mono" class:unmatched={!item.matched}>
                    {item.matched ? (zh ? "已匹配" : "Matched") : zh ? "未匹配" : "Unmatched"}
                  </span>
                  <span class="sss-disclosure-name">
                    {masked ? "••••••••" : item.name}
                  </span>
                  {#if item.digest && !masked}
                    <span class="sss-digest f-mono">{item.digest.slice(0, 16)}…</span>
                  {/if}
                </li>
              {/each}
            </ul>
          {/if}
        {/if}

        {#if blocked}
          <div class="sss-blocked f-mono" role="alert">
            {zh
              ? "全防窥 / 锁屏态已遮蔽敏感载荷并阻断批准。"
              : "Full mask / locked state hides sensitive payload and blocks approval."}
          </div>
        {/if}

        <div class="sss-actions">
          <button
            type="button"
            class="btn btn-xs sss-reject"
            disabled={busy || blocked}
            onclick={() => void handleReject()}
          >
            {zh ? "拒绝" : "Reject"}
          </button>
          <button
            type="button"
            class="btn btn-xs btn-gold"
            disabled={busy || blocked}
            onclick={() => gotoStage(2)}
          >
            {mode === "spend"
              ? zh
                ? "继续确认"
                : "Continue to confirm"
              : zh
                ? "继续核验"
                : "Continue verification"}
          </button>
        </div>
      </div>
    {:else if stage === 2}
      <div class="sss-pane" data-stage="confirm">
        <p class="sss-note f-mono" role="status">
          {mode === "spend"
            ? zh
              ? `按住 650ms 物理摩擦确认后才签发授权回执；Enter 键已被拦截。`
              : "Hold 650ms to friction-confirm before the receipt is issued; Enter is blocked."
            : zh
              ? "按住 650ms 确认核验结果；Enter 键已被拦截，中途松开即归零。"
              : "Hold 650ms to confirm verification; Enter is blocked and release resets."}
        </p>

        <button
          bind:this={holdBtnEl}
          type="button"
          class="sss-hold"
          class:holding={holding}
          disabled={busy || blocked}
          aria-label={zh ? "按住 650ms 摩擦确认" : "Hold 650ms to friction-confirm"}
          aria-describedby="sss-hold-hint"
          data-hold-ms={HOLD_MS}
          onpointerdown={(e) => startHold(e)}
          onpointerup={onHoldPointerUp}
          onpointercancel={cancelHold}
          onpointerleave={onHoldPointerUp}
          onkeydown={onHoldKeyDown}
          onkeyup={onHoldKeyUp}
          onblur={cancelHold}
        >
          <span class="sss-hold-fill" style={`transform: scaleX(${holdProgress})`}></span>
          <span class="sss-hold-label">
            {#if busy}
              {zh ? "签发中…" : "Issuing…"}
            {:else if holding}
              {zh ? `充能中 ${holdPercent}%` : `Charging ${holdPercent}%`}
            {:else}
              {mode === "spend"
                ? zh
                  ? "按住摩擦确认批准"
                  : "Hold to friction-approve"
                : zh
                  ? "按住摩擦确认核验"
                  : "Hold to friction-verify"}
            {/if}
          </span>
        </button>
        <span id="sss-hold-hint" class="sss-hint f-mono">
          {zh ? "支持指针按住或按住空格键；失焦 / 切标签页即归零" : "Pointer hold or hold Space; blur / tab switch resets"}
        </span>

        {#if errText}
          <div class="sss-err f-mono" role="alert">{errText}</div>
        {/if}
        {#if blocked}
          <div class="sss-blocked f-mono" role="alert">
            {zh
              ? "全防窥 / 锁屏态已阻断确认。"
              : "Full mask / locked state blocks confirmation."}
          </div>
        {/if}

        <div class="sss-actions">
          <button type="button" class="btn btn-xs sss-reject" disabled={busy} onclick={() => void handleReject()}>
            {zh ? "拒绝" : "Reject"}
          </button>
          <button type="button" class="btn btn-xs" disabled={busy} onclick={() => gotoStage(1)}>
            {zh ? "返回修改" : "Back to review"}
          </button>
        </div>
      </div>
    {:else}
      <div class="sss-pane" data-stage="receipt">
        {#if mode === "spend"}
          <dl class="sss-kv">
            <div class="sss-kv-row">
              <dt>receipt_id</dt>
              <dd class="f-mono">{receipt?.receiptId ?? "—"}</dd>
            </div>
            <div class="sss-kv-row">
              <dt>audit_seq</dt>
              <dd class="f-mono">{receipt?.auditSeq ?? "—"}</dd>
            </div>
            <div class="sss-kv-row">
              <dt>contains_card_data</dt>
              <dd class="f-mono">
                {receipt?.containsCardData === undefined
                  ? "—"
                  : receipt.containsCardData
                    ? "YES"
                    : "NO"}
              </dd>
            </div>
          </dl>
        {:else}
          <dl class="sss-kv">
            <div class="sss-kv-row">
              <dt>{zh ? "算法" : "Algorithm"}</dt>
              <dd class="f-mono">{sdAlg || "—"}</dd>
            </div>
            <div class="sss-kv-row">
              <dt>{zh ? "签名已核验" : "Signature checked"}</dt>
              <dd class="f-mono">{signatureChecked ? "YES" : "NO"}</dd>
            </div>
            <div class="sss-kv-row">
              <dt>{zh ? "含密钥绑定" : "Key binding"}</dt>
              <dd class="f-mono">{keyBindingPresent ? "YES" : "NO"}</dd>
            </div>
            {#if receipt?.summary}
              <div class="sss-kv-row">
                <dt>{zh ? "核验摘要" : "Verification summary"}</dt>
                <dd class="f-mono">{receipt.summary}</dd>
              </div>
            {/if}
          </dl>
        {/if}
        <p class="sss-note f-mono" role="status">
          {mode === "spend"
            ? zh
              ? "加密审计回执已落链：contains_card_data: NO 表示全程零真实卡数据暴露。"
              : "Encrypted audit receipt chained: contains_card_data: NO means zero real card exposure."
            : zh
              ? "本地只读核验完成：未匹配哈希不等于伪造，仅表示未在本次披露集中出现。"
              : "Local read-only verification done; unmatched digests are not proof of forgery."}
        </p>
        <div class="sss-actions">
          <button bind:this={doneBtnEl} type="button" class="btn btn-xs btn-gold" onclick={closeSheet}>
            {zh ? "完成" : "Done"}
          </button>
        </div>
      </div>
    {/if}

    <span class="sss-sr-only" aria-live="polite">{announceText}</span>
  </div>
</div>

<style>
  .sss-backdrop {
    position: fixed;
    inset: 0;
    /* 高于右侧抽屉与命令面板 (160~192)，严格低于锁屏 (240) 与防窥幕布 (280) */
    z-index: 210;
    display: flex;
    align-items: flex-end;
    justify-content: center;
    padding: 12px;
    background: rgba(10, 9, 8, 0.55);
  }
  .sss-sheet {
    position: relative;
    width: min(560px, 100%);
    max-height: 88vh;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 14px 16px 16px;
    border: 1px solid var(--l-1);
    border-radius: 14px;
    background: var(--bg-in);
    color: var(--t-1);
    animation: sss-in var(--av-t3-desktop, 260ms) var(--av-ease-retreat, cubic-bezier(0.24, 0.88, 0.32, 1)) 1;
  }
  @keyframes sss-in {
    from {
      opacity: 0;
      transform: translateY(8px);
    }
    to {
      opacity: 1;
      transform: translateY(0);
    }
  }
  .sss-pane {
    display: flex;
    flex-direction: column;
    gap: 8px;
    animation: sss-in var(--av-t3-desktop, 260ms) var(--av-ease-retreat, cubic-bezier(0.24, 0.88, 0.32, 1)) 1;
  }
  .sss-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 8px;
  }
  .sss-title-col {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
  }
  .sss-title {
    font-size: 14px;
    font-weight: 600;
    color: var(--t-1);
  }
  .sss-sub {
    font-size: 10.5px;
    color: var(--t-3);
  }
  .sss-steps {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 10.5px;
    color: var(--t-4);
    padding-bottom: 6px;
    border-bottom: 1px solid var(--l-1);
  }
  .sss-steps .on {
    color: var(--gold);
    font-weight: 600;
  }
  .sss-kv {
    margin: 0;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .sss-kv-row {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 10px;
    padding: 4px 8px;
    border: 1px solid var(--l-1);
    border-radius: 7px;
    background: var(--bg-0);
  }
  .sss-kv dt {
    font-size: 10.5px;
    color: var(--t-3);
    white-space: nowrap;
  }
  .sss-kv dd {
    margin: 0;
    font-size: 11.5px;
    color: var(--t-1);
    text-align: right;
    overflow-wrap: anywhere;
  }
  .sss-note {
    font-size: 11px;
    color: var(--t-3);
    line-height: 1.5;
    margin: 0;
  }
  .sss-blocked {
    font-size: 11px;
    color: var(--err);
    border: 1px solid var(--err);
    background: var(--bg-0);
    border-radius: 7px;
    padding: 5px 8px;
  }
  .sss-err {
    font-size: 11px;
    color: var(--err);
    border: 1px solid var(--err);
    background: var(--bg-0);
    border-radius: 7px;
    padding: 5px 8px;
    overflow-wrap: anywhere;
  }
  .sss-sub-label {
    font-size: 11px;
    font-weight: 600;
    color: var(--t-3);
  }
  .sss-disclosures {
    margin: 0;
    padding: 0;
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .sss-disclosure {
    display: flex;
    align-items: center;
    gap: 8px;
    min-height: 28px;
    padding: 4px 8px;
    border: 1px solid var(--l-1);
    border-radius: 7px;
    background: var(--bg-0);
  }
  .sss-badge {
    font-size: 10px;
    color: var(--gold);
    background: var(--act);
    border-radius: 6px;
    padding: 2px 7px;
    white-space: nowrap;
  }
  .sss-badge.unmatched {
    color: var(--t-3);
    background: var(--bg-in);
  }
  .sss-disclosure-name {
    flex: 1;
    min-width: 0;
    font-size: 11.5px;
    color: var(--t-1);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .sss-digest {
    font-size: 10px;
    color: var(--t-4);
    white-space: nowrap;
  }
  .sss-hold {
    position: relative;
    overflow: hidden;
    width: 100%;
    min-height: 52px;
    border: 1px solid var(--gold);
    border-radius: 10px;
    background: var(--bg-0);
    cursor: pointer;
    touch-action: none;
    user-select: none;
    -webkit-user-select: none;
    -webkit-touch-callout: none;
    padding: 0;
  }
  .sss-hold:disabled {
    border-color: var(--l-2);
    cursor: default;
  }
  .sss-hold-fill {
    position: absolute;
    inset: 0;
    background: var(--gold);
    opacity: 0.28;
    transform-origin: left center;
    transform: scaleX(0);
  }
  .sss-hold-label {
    position: relative;
    display: block;
    text-align: center;
    font-size: 13px;
    font-weight: 600;
    color: var(--gold);
    padding: 14px 12px;
    pointer-events: none;
  }
  .sss-hold:disabled .sss-hold-label {
    color: var(--t-4);
  }
  .sss-hint {
    font-size: 10.5px;
    color: var(--t-4);
    text-align: center;
  }
  .sss-reject {
    border-color: var(--err);
    color: var(--err);
  }
  .sss-reject:hover {
    border-color: var(--err);
    color: var(--err);
    background: var(--bg-0);
  }
  .sss-actions {
    display: flex;
    justify-content: flex-end;
    gap: 6px;
    flex-wrap: wrap;
    padding-top: 2px;
  }
  .sss-sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip: rect(0 0 0 0);
    white-space: nowrap;
  }
  @media (prefers-reduced-motion: reduce) {
    .sss-sheet,
    .sss-pane {
      animation: none;
    }
  }
</style>
