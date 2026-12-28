<!-- Anchor Vault v0.9 · R7-B 24 词主权急救封缄卡（RecoveryFlipCard）
     硬约束：
     1. 严禁单击翻面（clickToFlip=false）：必须通过真实后端二次身份核验（主口令或真实设备生物识别）后才允许解封；
     2. 严格条件渲染（Conditional DOM Mount）：未核验/未翻面时 DOM 中 0 个助记词节点；
     3. 翻面后接入 OverlayCoordinator.scheduleSessionTimeout 10s 自动收回，提前封缄/Esc 后重新打开绝不误关新会话；
     4. 失焦/隐私遮蔽瞬间强制封缄，单次复制接入全局 clipboardLease。
-->
<script lang="ts">
  import { onDestroy, untrack } from "svelte";
  import { appState } from "../../stores/appState.svelte";
  import { clipboardLease } from "../../stores/clipboardLease.svelte";
  import { hasTauriRuntime } from "../../stores/vaultStore.svelte";
  import { dispatchBehavior, sharedOverlayCoordinator } from "../../shared-ux/shared-ui";
  import { createTimerBag, DETENT_TIMING } from "../../motion/detent";
  import VaultIcon from "../VaultIcon.svelte";
  import FlipCardFrame, { type CardMaterial } from "./FlipCardFrame.svelte";

  export type RecoveryReauthRequest = {
    method: "passphrase" | "biometric";
    passphrase?: string;
  };

  export type RecoveryReauthResult = {
    ok: boolean;
    error?: string;
  };

  let {
    cardId = "settings:recovery-seal",
    fingerprint = "SHA256 · 8F4A-91C2",
    forgedDate = "2026-01-18",
    verified = true,
    words = [],
    material = "champagne",
    autoFlipMs = 10000,
    biometricAvailable = false,
    onVerifyReauth,
    onCopyPhrase,
  }: {
    cardId?: string;
    fingerprint?: string;
    forgedDate?: string;
    verified?: boolean;
    words?: string[];
    material?: CardMaterial;
    autoFlipMs?: number;
    biometricAvailable?: boolean;
    onVerifyReauth?: (req: RecoveryReauthRequest) => Promise<RecoveryReauthResult>;
    onCopyPhrase?: (phrase: string, leaseKey: string) => void;
  } = $props();

  const HOLD_MS = DETENT_TIMING.holdRevealMs;
  const timers = createTimerBag();
  let flipped = $state(false);
  let holding = $state(false);
  let reauthOpen = $state(false);
  let reauthed = $state(false);
  let reauthBusy = $state(false);
  let reauthInput = $state("");
  let reauthError = $state("");
  let holdTimer: ReturnType<typeof setTimeout> | null = null;
  let holdSessionToken = 0;

  const revealOverlayId = $derived(`recovery-reveal:${cardId}`);
  const zh = $derived(appState.lang === "zh");
  const leaseKey = $derived(`recovery:${cardId}:phrase`);
  const copied = $derived(clipboardLease.activeId === leaseKey);
  const canRenderWords = $derived(
    flipped && reauthed && !appState.mask && !appState.privacyCurtainActive,
  );
  const displayWords = $derived.by(() => {
    if (!canRenderWords) return [];
    if (words.length >= 24) return words.slice(0, 24);
    return Array.from({ length: 24 }, (_, i) => words[i] ?? "••••••");
  });

  function resealNow(): void {
    cancelHold();
    flipped = false;
    reauthed = false;
    reauthOpen = false;
    reauthInput = "";
    reauthError = "";
  }

  // 翻面解封后接入 OverlayCoordinator.scheduleSessionTimeout 10s 自动收回（token 隔离防误关）
  $effect(() => {
    if (flipped && reauthed) {
      const id = revealOverlayId;
      const delay = Math.min(10_000, Math.max(1000, autoFlipMs));
      const tok = sharedOverlayCoordinator.pushOverlay({
        id,
        triggersStageRetreat: false,
        dismissibleByEsc: true,
        onRequestClose: resealNow,
      });
      const cancelAutoReclaim = sharedOverlayCoordinator.scheduleSessionTimeout(
        id,
        tok,
        delay,
        () => {
          resealNow();
          dispatchBehavior("conceal", {
            gestureId: `recovery:auto-reclaim:${tok}`,
            target: id,
          });
        },
      );
      return () => {
        cancelAutoReclaim();
        sharedOverlayCoordinator.popOverlay(id, tok);
      };
    }
  });

  // 隐私遮蔽或窗体失焦立即强制封缄并撤除二次授权
  $effect(() => {
    if (appState.mask || appState.privacyCurtainActive) {
      untrack(() => {
        if (flipped || reauthed || reauthOpen) resealNow();
      });
    }
  });

  $effect(() => {
    if (!holding) return;
    const onHoldBlur = () => cancelHold();
    const onHoldKey = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") cancelHold();
    };
    window.addEventListener("blur", onHoldBlur);
    window.addEventListener("keydown", onHoldKey, true);
    return () => {
      window.removeEventListener("blur", onHoldBlur);
      window.removeEventListener("keydown", onHoldKey, true);
    };
  });

  function cancelHold() {
    if (holdTimer !== null) {
      timers.clearTimeout(holdTimer);
      holdTimer = null;
    }
    holding = false;
  }

  function startHold(e: PointerEvent) {
    e.stopPropagation();
    if (appState.mask || flipped) return;
    if (!reauthed) {
      reauthOpen = true;
      reauthError = "";
      return;
    }
    cancelHold();
    holdSessionToken += 1;
    const token = holdSessionToken;
    holding = true;
    holdTimer = timers.setTimeout(() => {
      if (token !== holdSessionToken) return;
      holdTimer = null;
      holding = false;
      if (!appState.mask && !appState.privacyCurtainActive && reauthed) {
        flipped = true;
        dispatchBehavior("reveal", {
          gestureId: `recovery:unseal:${token}`,
          target: cardId,
        });
      }
    }, HOLD_MS);
  }

  async function executeReauth(req: RecoveryReauthRequest): Promise<void> {
    if (appState.mask || appState.privacyCurtainActive || reauthBusy) return;
    if (!onVerifyReauth) {
      reauthInput = "";
      reauthError = hasTauriRuntime()
        ? (zh ? "二次鉴权服务未就绪，暂不允许解封" : "Secondary re-auth service unavailable")
        : (zh ? "当前为离线预览态，需在桌面端完成真实二次鉴权" : "Preview mode: desktop re-auth required");
      return;
    }
    reauthBusy = true;
    reauthError = "";
    try {
      const res = await onVerifyReauth(req);
      reauthInput = "";
      if (!res?.ok || appState.mask || appState.privacyCurtainActive) {
        reauthError =
          res?.error?.trim() ||
          (req.method === "biometric"
            ? (zh ? "生物识别未通过或已取消，仍保持封缄态" : "Biometric verification cancelled or failed")
            : (zh ? "主口令核验未通过，仍保持封缄态" : "Passphrase verification failed"));
        return;
      }
      reauthError = "";
      reauthOpen = false;
      reauthed = true;
      flipped = true;
      dispatchBehavior("reveal", {
        gestureId: `recovery:reauth-${req.method}:${Date.now()}`,
        target: cardId,
      });
    } catch {
      reauthInput = "";
      reauthError = zh ? "二次鉴权失败，请重试" : "Verification failed, please try again";
    } finally {
      reauthBusy = false;
    }
  }

  async function submitPassphraseReauth(e: Event): Promise<void> {
    e.preventDefault();
    e.stopPropagation();
    const passphrase = reauthInput;
    if (passphrase.trim().length < 4) {
      reauthError = zh ? "请输入至少 4 位主口令完成二次核验" : "Enter at least 4 characters to verify";
      return;
    }
    await executeReauth({ method: "passphrase", passphrase });
  }

  async function triggerBiometricReauth(e: MouseEvent): Promise<void> {
    e.stopPropagation();
    if (!biometricAvailable || !onVerifyReauth) return;
    await executeReauth({ method: "biometric" });
  }

  function triggerCopy(e: MouseEvent, extendGrace: () => void) {
    e.stopPropagation();
    if (appState.mask || !reauthed || words.length < 24) return;
    extendGrace();
    onCopyPhrase?.(words.slice(0, 24).join(" "), leaseKey);
  }

  onDestroy(() => {
    cancelHold();
    timers.clearAll();
  });
</script>

<div
  class="rc-stage"
  data-recovery-card={cardId}
  data-recovery-reauthed={reauthed ? "true" : "false"}
  data-recovery-flipped={flipped ? "true" : "false"}
>
  <FlipCardFrame
    {cardId}
    bind:flipped
    clickToFlip={false}
    {material}
    autoFlipMs={10000}
    aspectRatio="auto"
    minHeight="258px"
    ariaLabel={zh ? "24 词主权急救封缄卡" : "24-Word Sovereign Recovery Seal"}
  >
    {#snippet front()}
      <div class="rc-front">
        <div class="rc-f-head">
          <div class="rc-f-title-wrap">
            <span class="rc-kicker f-mono">SOVEREIGN SEAL · 24W</span>
            <h4 class="rc-title">{zh ? "主权急救封缄卡" : "Sovereign Recovery Seal"}</h4>
          </div>
          <span class="rc-status" class:is-ok={verified}>
            <span class="rc-dot" aria-hidden="true"></span>
            <span class="f-mono">{verified ? (zh ? "已核验" : "VERIFIED") : (zh ? "待核验" : "UNVERIFIED")}</span>
          </span>
        </div>

        {#if reauthOpen && !reauthed}
          <form
            class="rc-reauth-box"
            data-recovery-reauth-gate="true"
            onsubmit={submitPassphraseReauth}
            data-no-flip
          >
            <div class="rc-reauth-title">
              <VaultIcon name="shield" size={12} />
              <span>{zh ? "查看 24 词前须完成二次身份核验" : "Secondary Re-Auth Required"}</span>
            </div>
            <div class="rc-reauth-row">
              <input
                type="password"
                class="rc-reauth-inp f-mono"
                bind:value={reauthInput}
                placeholder={zh ? "输入主口令验证" : "Master passphrase"}
                data-recovery-reauth-input
              />
              <button
                type="submit"
                class="rc-reauth-btn gold"
                disabled={reauthBusy}
                data-recovery-reauth-submit
              >
                {reauthBusy ? (zh ? "核验中" : "Checking") : (zh ? "验证解封" : "Verify")}
              </button>
              {#if biometricAvailable && onVerifyReauth}
                <button
                  type="button"
                  class="rc-reauth-btn"
                  disabled={reauthBusy}
                  onclick={(e) => void triggerBiometricReauth(e)}
                  data-recovery-reauth-bio
                >
                  {zh ? "生物识别" : "Biometric"}
                </button>
              {/if}
            </div>
            {#if reauthError}
              <div class="rc-reauth-err">{reauthError}</div>
            {/if}
          </form>
        {:else}
          <div class="rc-seal-body" aria-hidden="true">
            <svg class="rc-emblem" width="56" height="56" viewBox="0 0 56 56" fill="none">
              <rect x="4" y="4" width="48" height="48" rx="2" stroke="currentColor" stroke-width="1" stroke-dasharray="3 3" />
              <circle cx="28" cy="28" r="16" stroke="currentColor" stroke-width="1.25" />
              <circle cx="28" cy="28" r="10" stroke="currentColor" stroke-width="0.9" stroke-opacity="0.6" />
              <path d="M28 16v24M16 28h24" stroke="currentColor" stroke-width="0.9" stroke-opacity="0.5" />
              <rect x="24" y="24" width="8" height="8" transform="rotate(45 28 28)" stroke="currentColor" stroke-width="1.25" />
            </svg>
            <div class="rc-meta-col f-mono">
              <div class="rc-meta-item">
                <span class="rc-mk">{zh ? "金库指纹" : "FINGERPRINT"}</span>
                <span class="rc-mv">{appState.mask ? "••••-••••" : fingerprint}</span>
              </div>
              <div class="rc-meta-item">
                <span class="rc-mk">{zh ? "铸造校验" : "SEALED"}</span>
                <span class="rc-mv">{forgedDate}</span>
              </div>
            </div>
          </div>
        {/if}

        <div class="rc-f-foot">
          <span class="rc-lock-note f-mono">
            <VaultIcon name="lock" size={11} />
            <span>{zh ? "二次核验 · 10s 自动收回" : "RE-AUTH · 10S AUTO-RECLAIM"}</span>
          </span>
          <button
            type="button"
            class="rc-hold-btn"
            class:is-holding={holding}
            data-no-flip
            data-recovery-unseal-btn
            disabled={appState.mask}
            title={zh ? "二次身份验证后解封查看 24 词" : "Verify identity to unseal 24 words"}
            aria-label={zh ? "验证解封" : "Verify and unseal"}
            onpointerdown={startHold}
            onpointerup={cancelHold}
            onpointerleave={cancelHold}
            onpointercancel={cancelHold}
          >
            <VaultIcon name="key" size={12} />
            <span>
              {#if holding}
                {zh ? "解封中…" : "Unsealing…"}
              {:else if reauthed}
                {zh ? "长按解封" : "Hold to Unseal"}
              {:else}
                {zh ? "核验解封" : "Verify & Unseal"}
              {/if}
            </span>
            <span class="rc-hold-bar" class:is-charging={holding} style={`transition-duration:${HOLD_MS}ms;`} aria-hidden="true"></span>
          </button>
        </div>
      </div>
    {/snippet}

    {#snippet back({ extendGrace, closeCard })}
      <div class="rc-back">
        {#if canRenderWords}
          <div class="rc-b-grid f-mono" role="list" aria-label={zh ? "24 词助记词" : "24 recovery words"} data-recovery-words-grid="true">
            {#each displayWords as w, idx (idx)}
              <div class="rc-w-cell" role="listitem" data-recovery-word={idx + 1}>
                <span class="rc-w-no">{String(idx + 1).padStart(2, "0")}</span>
                <span class="rc-w-val">{w}</span>
              </div>
            {/each}
          </div>
        {:else}
          <div class="rc-sealed-placeholder f-mono">
            <VaultIcon name="lock" size={14} />
            <span>{zh ? "已封缄 · 助记词未加载" : "Sealed · Words unmounted"}</span>
          </div>
        {/if}

        <div class="rc-b-foot">
          <span class="rc-b-fp f-mono">{appState.mask ? "••••" : fingerprint} · 10s</span>
          <div class="rc-b-acts">
            {#if onCopyPhrase && canRenderWords && words.length >= 24}
              <button
                type="button"
                class="rc-cp-btn"
                class:is-copied={copied}
                data-no-flip
                title={zh ? "受控复制 24 词" : "Copy 24 words"}
                aria-label={zh ? "受控复制 24 词" : "Copy 24 words"}
                onclick={(e) => triggerCopy(e, extendGrace)}
              >
                {#if copied}
                  <span class="f-mono rc-tick"><svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true"><path d="M3.5 8.5 6.5 11.5 12.5 4.5" /></svg> {clipboardLease.remainingSec}s</span>
                {:else}
                  <VaultIcon name="copy" size={12} />
                {/if}
              </button>
            {/if}
            <button
              type="button"
              class="rc-seal-btn"
              data-no-flip
              data-recovery-reseal-btn
              onclick={(e) => {
                e.stopPropagation();
                resealNow();
                closeCard();
              }}
            >
              <VaultIcon name="lock" size={11} />
              <span>{zh ? "立即封缄" : "Reseal"}</span>
            </button>
          </div>
        </div>
      </div>
    {/snippet}
  </FlipCardFrame>
</div>

<style>
  .rc-stage {
    width: 100%;
    max-width: 460px;
  }

  .rc-front,
  .rc-back {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 11px;
  }

  .rc-f-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 10px;
  }
  .rc-f-title-wrap {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .rc-kicker {
    font-size: 10.5px;
    letter-spacing: 0.14em;
    color: var(--fc-accent);
  }
  .rc-title {
    margin: 0;
    font-size: 14.5px;
    font-weight: 700;
    color: var(--fc-fg);
    letter-spacing: 0.01em;
  }
  /* 2026 脱框纯排印状态 */
  .rc-status {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 11px;
    font-weight: 600;
    color: var(--fc-muted);
    padding: 0;
    border: none;
    background: transparent;
    flex-shrink: 0;
  }
  .rc-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--warn);
  }
  .rc-status.is-ok .rc-dot {
    background: var(--ok);
  }
  .rc-status.is-ok {
    color: var(--ok);
  }

  .rc-reauth-box {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 11px 12px;
    border: none;
    border-radius: 10px;
    background: #141210;
  }
  :global([data-theme="light"]) .rc-reauth-box {
    background: #EFEAE0;
  }
  .rc-reauth-title {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 11.5px;
    font-weight: 600;
    color: var(--fc-fg);
  }
  .rc-reauth-row {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .rc-reauth-inp {
    flex: 1;
    min-width: 110px;
    height: 28px;
    padding: 0 9px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: var(--bg-0);
    color: var(--t-1);
    font-size: 11.5px;
    outline: none;
  }
  .rc-reauth-inp:focus {
    border-color: var(--gold);
  }
  .rc-reauth-btn {
    height: 28px;
    padding: 0 10px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: rgba(242, 238, 229, 0.06);
    color: var(--fc-fg);
    font-size: 11px;
    font-weight: 600;
    cursor: pointer;
    white-space: nowrap;
  }
  :global([data-theme="light"]) .rc-reauth-btn {
    background: rgba(26, 25, 23, 0.07);
  }
  .rc-reauth-btn.gold {
    background: var(--gold);
    color: var(--gold-ink);
  }
  .rc-reauth-err {
    font-size: 11px;
    color: var(--err);
  }

  /* 8px 下凹指纹槽 */
  .rc-seal-body {
    display: flex;
    align-items: center;
    gap: 16px;
    padding: 11px 13px;
    border: none;
    border-radius: 8px;
    background: #141210;
  }
  :global([data-theme="light"]) .rc-seal-body {
    background: #EFEAE0;
  }
  .rc-emblem {
    color: var(--fc-accent);
    flex-shrink: 0;
    opacity: 0.9;
  }
  .rc-meta-col {
    display: flex;
    flex-direction: column;
    gap: 8px;
    min-width: 0;
  }
  .rc-meta-item {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .rc-mk {
    font-size: 10.5px;
    color: var(--fc-muted);
    letter-spacing: 0.08em;
  }
  .rc-mv {
    font-size: 12px;
    color: var(--fc-fg);
    font-variant-numeric: tabular-nums;
  }

  .rc-f-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }
  .rc-lock-note {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 11px;
    color: var(--fc-muted);
    font-variant-numeric: tabular-nums;
  }

  .rc-hold-btn {
    position: relative;
    overflow: hidden;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    height: 30px;
    min-width: 96px;
    padding: 0 14px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: var(--gold);
    color: var(--gold-ink);
    font-size: 11.5px;
    font-weight: 600;
    cursor: pointer;
    user-select: none;
    transition: opacity var(--av-t2, 165ms) ease;
  }
  .rc-hold-btn:hover:not(:disabled) {
    opacity: 0.92;
  }
  .rc-hold-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }
  .rc-hold-bar {
    position: absolute;
    left: 0;
    right: 0;
    bottom: 0;
    height: 2px;
    background: var(--gold-ink);
    opacity: 0.55;
    transform-origin: left center;
    transform: scaleX(0);
    pointer-events: none;
    transition-property: transform;
    transition-timing-function: linear;
  }
  .rc-hold-bar.is-charging {
    transform: scaleX(1);
  }

  /* 24 词 4x6 解封态：撤除重框格，6px 微下凹词槽 */
  .rc-b-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 6px 7px;
  }
  .rc-w-cell {
    display: flex;
    align-items: baseline;
    gap: 5px;
    padding: 4px 7px;
    border: none;
    border-radius: 6px;
    background: rgba(242, 238, 229, 0.055);
    min-width: 0;
  }
  :global([data-theme="light"]) .rc-w-cell {
    background: #EFEAE0;
  }
  .rc-w-no {
    font-size: 10.5px;
    color: var(--fc-muted);
    font-variant-numeric: tabular-nums;
    flex-shrink: 0;
  }
  .rc-w-val {
    font-size: 11.5px;
    font-weight: 500;
    color: var(--fc-fg);
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .rc-sealed-placeholder {
    flex: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    font-size: 11.5px;
    color: var(--fc-muted);
  }

  .rc-b-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding-top: 6px;
    border-top: 1px solid var(--l-1);
  }
  .rc-b-fp {
    font-size: 11px;
    color: var(--fc-muted);
    font-variant-numeric: tabular-nums;
  }
  .rc-b-acts {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .rc-cp-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 44px;
    height: 26px;
    padding: 0 7px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: rgba(242, 238, 229, 0.06);
    color: var(--fc-fg);
    cursor: pointer;
    transition: background-color var(--av-t2, 165ms) ease, color var(--av-t2, 165ms) ease;
  }
  :global([data-theme="light"]) .rc-cp-btn {
    background: rgba(26, 25, 23, 0.06);
  }
  .rc-cp-btn:hover {
    background: var(--act);
    color: var(--fc-accent);
  }
  .rc-cp-btn.is-copied {
    color: var(--ok);
    background: color-mix(in srgb, var(--ok) 14%, transparent);
  }
  .rc-tick {
    font-size: 11px;
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }
  .rc-seal-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 4px;
    height: 26px;
    min-width: 82px;
    padding: 0 11px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: var(--act);
    color: var(--fc-accent);
    font-size: 11px;
    font-weight: 600;
    font-variant-numeric: tabular-nums;
    cursor: pointer;
    white-space: nowrap;
    transition: background-color var(--av-t2, 165ms) ease;
  }
  .rc-seal-btn:hover {
    background: color-mix(in srgb, var(--gold) 22%, transparent);
  }
</style>
