<!-- Anchor Vault v0.7 · R5.0 安全微仪式独立组件
     职责：单击隐私复制（30s 剪贴板倒计时微条）+ 长按充能显露（500ms 蓄力 → 5s 自动复掩）
     红线：零父组件 $state 逐帧联动 / 纯 transform+opacity 合成层 / 切页·失焦·锁屏·遮蔽立即清缓冲 / 零假显露
-->
<script lang="ts">
  import { onDestroy } from "svelte";
  import { appState, showToast } from "../../stores/appState.svelte";
  import {
    clipboardLease,
    claimClipboardLease,
    clearClipboardLease,
  } from "../../stores/clipboardLease.svelte";
  import {
    hasTauriRuntime,
    privateCopy,
    revealSecret,
  } from "../../stores/vaultStore.svelte";
  import { t } from "../../i18n";
  import {
    createTimerBag,
    DETENT_TIMING,
    prefersReducedMotion,
  } from "../../motion/detent";
  import type { PrivateCopyRequest, RevealSecretRequest } from "../../types";
  import VaultIcon from "../VaultIcon.svelte";

  let {
    label = "",
    maskedText = "••••••••",
    copyRequest = null,
    revealRequest = null,
    previewPlaintext = null,
    onCopy,
    onReveal,
    holdMs = DETENT_TIMING.holdRevealMs,
    remaskMs = DETENT_TIMING.autoRemaskMs,
    allowCopyWhenMasked = false,
    compact = false,
    toastLabel = "",
    leaseId = "",
  }: {
    label?: string;
    maskedText?: string;
    copyRequest?: PrivateCopyRequest | null;
    revealRequest?: RevealSecretRequest | null;
    previewPlaintext?: string | null;
    onCopy?: () => Promise<number | boolean | void>;
    onReveal?: () => Promise<string | null>;
    holdMs?: number;
    remaskMs?: number;
    allowCopyWhenMasked?: boolean;
    compact?: boolean;
    toastLabel?: string;
    leaseId?: string;
  } = $props();

  const zh = $derived(appState.lang === "zh");
  const canCopy = $derived(Boolean(copyRequest || onCopy));
  const canReveal = $derived(Boolean(revealRequest || onReveal || (!hasTauriRuntime() && previewPlaintext)));

  const timers = createTimerBag();

  // ---- 全局单一剪贴板租约（任意新复制立即抢占复位前序持有者） ----
  const fallbackLeaseId = `pill:${Math.random().toString(36).slice(2, 10)}`;
  const resolvedLeaseId = $derived(leaseId || fallbackLeaseId);
  let copying = $state(false);
  const copyActive = $derived(
    clipboardLease.activeId === resolvedLeaseId && clipboardLease.remainingSec > 0,
  );
  const copyRemainSecs = $derived(copyActive ? clipboardLease.remainingSec : 0);
  const copyTtlSecs = $derived(copyActive ? Math.round(clipboardLease.durationMs / 1000) : 0);
  const copySeq = $derived(clipboardLease.seq);

  // ---- 长按充能显露 + 5s 自动复掩离散态（严禁默认暴露明文） ----
  let charging = $state(false);
  let revealing = $state(false);
  let revealedValue = $state<string | null>(null);
  let revealSeq = $state(0);
  let holdTimerId: ReturnType<typeof setTimeout> | null = null;
  let remaskTimerId: ReturnType<typeof setTimeout> | null = null;

  function clearCopyCountdown(): void {
    clearClipboardLease(resolvedLeaseId);
  }

  function cancelCharge(): void {
    timers.clearTimeout(holdTimerId);
    holdTimerId = null;
    charging = false;
  }

  /** 立即擦除前端明文缓冲并终止全部显露定时器 */
  function wipeRevealedSecret(): void {
    cancelCharge();
    timers.clearTimeout(remaskTimerId);
    remaskTimerId = null;
    revealedValue = null;
  }

  // 锁屏、开启全局隐私遮蔽或窗口切出/隐藏时，强制清零本地明文与倒计时态
  $effect(() => {
    if (appState.locked) {
      wipeRevealedSecret();
      clearClipboardLease();
    } else if (appState.mask) {
      wipeRevealedSecret();
    }
  });

  $effect(() => {
    if (typeof window === "undefined") return;
    const onHide = () => {
      if (document.hidden) wipeRevealedSecret();
    };
    const onBlur = () => {
      wipeRevealedSecret();
    };
    document.addEventListener("visibilitychange", onHide);
    window.addEventListener("blur", onBlur);
    return () => {
      document.removeEventListener("visibilitychange", onHide);
      window.removeEventListener("blur", onBlur);
    };
  });

  onDestroy(() => {
    wipeRevealedSecret();
    clearCopyCountdown();
    timers.clearAll();
  });

  function startCopyCountdown(ttlSecs: number): void {
    const secs = Math.max(5, Math.round(ttlSecs || DETENT_TIMING.defaultCopyTtlSecs));
    claimClipboardLease(resolvedLeaseId, secs * 1000);
  }

  async function handleCopyClick(e: MouseEvent): Promise<void> {
    e.stopPropagation();
    if (!canCopy || copying) return;
    if (appState.mask && !allowCopyWhenMasked) {
      showToast(t("mask_blocked"));
      return;
    }
    copying = true;
    try {
      if (onCopy) {
        const res = await onCopy();
        if (res === false) return;
        const ttl = typeof res === "number" && res > 0 ? res : DETENT_TIMING.defaultCopyTtlSecs;
        startCopyCountdown(ttl);
        return;
      }
      if (copyRequest) {
        const res = await privateCopy(copyRequest, toastLabel || t("copied"));
        if (res?.copied) {
          startCopyCountdown(res.ttl_secs || DETENT_TIMING.defaultCopyTtlSecs);
        } else if (!hasTauriRuntime()) {
          startCopyCountdown(copyRequest.ttl_secs || DETENT_TIMING.defaultCopyTtlSecs);
        }
      }
    } finally {
      copying = false;
    }
  }

  async function executeReveal(): Promise<void> {
    if (!canReveal || revealing || appState.locked) return;
    if (appState.mask) {
      showToast(t("mask_blocked"));
      return;
    }
    revealing = true;
    try {
      let plain: string | null = null;
      if (onReveal) {
        plain = await onReveal();
      } else if (revealRequest && hasTauriRuntime()) {
        const res = await revealSecret(revealRequest);
        plain = typeof res?.plaintext === "string" ? res.plaintext : null;
      } else if (!hasTauriRuntime() && previewPlaintext) {
        plain = previewPlaintext;
      }

      if (plain === null || appState.locked || appState.mask) {
        wipeRevealedSecret();
        return;
      }

      revealedValue = plain;
      revealSeq += 1;
      timers.clearTimeout(remaskTimerId);
      remaskTimerId = timers.setTimeout(() => {
        wipeRevealedSecret();
      }, Math.max(1500, remaskMs));
    } catch {
      wipeRevealedSecret();
      showToast(zh ? "显露失败，已保持遮蔽" : "Reveal failed; kept masked");
    } finally {
      revealing = false;
    }
  }

  function startHoldReveal(): void {
    if (!canReveal || revealing) return;
    if (revealedValue !== null) {
      wipeRevealedSecret();
      return;
    }
    if (appState.mask) {
      showToast(t("mask_blocked"));
      return;
    }
    cancelCharge();
    const effectiveHold = prefersReducedMotion() ? 0 : Math.max(120, holdMs);
    if (effectiveHold === 0) {
      void executeReveal();
      return;
    }
    charging = true;
    holdTimerId = timers.setTimeout(() => {
      holdTimerId = null;
      charging = false;
      void executeReveal();
    }, effectiveHold);
  }

  function handleRevealKeydown(e: KeyboardEvent): void {
    if (e.key !== " " && e.key !== "Enter") return;
    e.preventDefault();
    if (e.repeat) return;
    startHoldReveal();
  }

  function handleRevealKeyup(e: KeyboardEvent): void {
    if (e.key !== " " && e.key !== "Enter") return;
    e.preventDefault();
    if (charging) cancelCharge();
  }
</script>

<div
  class="sa-pill"
  class:compact
  class:revealed={revealedValue !== null}
  class:copied={copyRemainSecs > 0}
>
  {#if label}
    <span class="sa-label">{label}</span>
  {/if}

  <span class="sa-val f-mono" class:is-plain={revealedValue !== null}>
    {revealedValue !== null ? revealedValue : maskedText}
  </span>

  <div class="sa-actions">
    {#if canReveal}
      <button
        type="button"
        class="sa-btn sa-reveal"
        class:charging
        class:on={revealedValue !== null}
        disabled={revealing}
        style={`--sa-hold-ms:${holdMs}ms`}
        onpointerdown={(e) => {
          if (e.button !== 0) return;
          e.stopPropagation();
          startHoldReveal();
        }}
        onpointerup={(e) => { e.stopPropagation(); if (charging) cancelCharge(); }}
        onpointerleave={() => { if (charging) cancelCharge(); }}
        onpointercancel={() => { if (charging) cancelCharge(); }}
        onkeydown={handleRevealKeydown}
        onkeyup={handleRevealKeyup}
        title={revealedValue !== null
          ? (zh ? "点击立即复掩（5s 自动复掩）" : "Click to re-mask (auto 5s)")
          : (zh ? "长按充能显露（5s 自动复掩）" : "Hold to reveal (auto re-mask 5s)")}
        aria-label={revealedValue !== null
          ? (zh ? "立即复掩" : "Re-mask")
          : (zh ? "长按显露" : "Hold to reveal")}
      >
        <VaultIcon name={revealedValue !== null ? "eye_off" : "eye"} size={compact ? 12 : 13} />
        {#if !compact}
          <span class="sa-btn-txt">
            {revealedValue !== null ? (zh ? "复掩" : "Hide") : (zh ? "长按显露" : "Hold")}
          </span>
        {/if}
        <span class="sa-charge-track" aria-hidden="true">
          <span class="sa-charge-fill"></span>
        </span>
      </button>
    {/if}

    {#if canCopy}
      <button
        type="button"
        class="sa-btn sa-copy"
        class:on={copyRemainSecs > 0}
        disabled={copying}
        onclick={handleCopyClick}
        title={copyRemainSecs > 0
          ? (zh ? `已隐私复制 · ${copyRemainSecs}s 后清剪贴板` : `Copied · clears in ${copyRemainSecs}s`)
          : (zh ? "单击隐私复制（30s 自动清空）" : "Private copy (30s auto-clear)")}
        aria-label={zh ? "隐私复制" : "Private copy"}
      >
        <VaultIcon name={copyRemainSecs > 0 ? "check" : "copy"} size={compact ? 12 : 13} />
        {#if copyRemainSecs > 0}
          <span class="sa-ttl f-mono">{copyRemainSecs}s</span>
        {:else if !compact}
          <span class="sa-btn-txt">{zh ? "复制" : "Copy"}</span>
        {/if}
      </button>
    {/if}
  </div>

  <!-- 5s 显露自动复掩微条（纯 transform: scaleX 合成层） -->
  {#if revealedValue !== null}
    {#key revealSeq}
      <span class="sa-bar sa-bar-remask" style={`--sa-dur:${remaskMs}ms`} aria-hidden="true"></span>
    {/key}
  {/if}

  <!-- 30s 隐私复制倒计时微条（纯 transform: scaleX 合成层） -->
  {#if copyRemainSecs > 0 && copyTtlSecs > 0}
    {#key copySeq}
      <span class="sa-bar sa-bar-copy" style={`--sa-dur:${copyTtlSecs}s`} aria-hidden="true"></span>
    {/key}
  {/if}
</div>

<style>
  .sa-pill {
    position: relative;
    display: inline-flex;
    align-items: center;
    gap: 8px;
    min-height: 28px;
    max-width: 100%;
    padding: 0 6px 0 8px;
    border: 1px solid var(--l-1);
    border-radius: 2px;
    background: var(--bg-1);
    overflow: hidden;
    vertical-align: middle;
  }
  .sa-pill.compact {
    min-height: 24px;
    gap: 6px;
    padding: 0 4px 0 6px;
  }
  .sa-pill.revealed,
  .sa-pill.copied {
    border-color: var(--l-2);
  }

  .sa-label {
    font-size: 11px;
    color: var(--t-4);
    white-space: nowrap;
    flex-shrink: 0;
  }

  .sa-val {
    font-size: 12px;
    line-height: 1.4;
    color: var(--t-3);
    letter-spacing: 0.08em;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    min-width: 48px;
    flex: 1 1 auto;
  }
  .sa-val.is-plain {
    color: var(--t-1);
    letter-spacing: 0.02em;
    user-select: text;
  }

  .sa-actions {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  .sa-btn {
    position: relative;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 4px;
    height: 22px;
    padding: 0 7px;
    border: 1px solid var(--l-2);
    border-radius: 2px;
    background: transparent;
    color: var(--t-2);
    font-size: 11px;
    line-height: 1;
    white-space: nowrap;
    cursor: pointer;
    overflow: hidden;
    flex-shrink: 0;
    transition: color 140ms var(--ease-detent), border-color 140ms var(--ease-detent), background-color 140ms var(--ease-detent);
  }
  .sa-pill.compact .sa-btn {
    height: 20px;
    padding: 0 5px;
  }
  .sa-btn:hover:not(:disabled) {
    color: var(--gold);
    border-color: var(--l-g);
    background: var(--hov);
  }
  .sa-btn.on {
    color: var(--gold);
    border-color: var(--gold);
    background: var(--act);
  }
  .sa-btn:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }
  .sa-btn:focus-visible {
    outline: 1px solid var(--gold);
    outline-offset: -1px;
  }

  .sa-btn-txt {
    white-space: nowrap;
  }
  .sa-ttl {
    font-size: 10.5px;
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }

  /* 长按充能条：纯 transform: scaleX 合成层过渡 */
  .sa-charge-track {
    position: absolute;
    left: 0;
    right: 0;
    bottom: 0;
    height: 2px;
    pointer-events: none;
  }
  .sa-charge-fill {
    display: block;
    width: 100%;
    height: 100%;
    background: var(--gold);
    transform-origin: left center;
    transform: scaleX(0);
    opacity: 0;
    transition: transform 90ms linear, opacity 90ms linear;
  }
  .sa-reveal.charging .sa-charge-fill {
    transform: scaleX(1);
    opacity: 1;
    transition: transform var(--sa-hold-ms, 500ms) linear, opacity 80ms linear;
  }

  /* 底沿 1.5px 自动复掩 / 复制清零倒计时微条 */
  @keyframes sa-drain {
    from { transform: scaleX(1); }
    to   { transform: scaleX(0); }
  }
  .sa-bar {
    position: absolute;
    left: 0;
    right: 0;
    bottom: 0;
    height: 2px;
    transform-origin: left center;
    pointer-events: none;
    animation: sa-drain var(--sa-dur, 30s) linear forwards;
  }
  /* 30s 隐私复制倒计时：采用稳健态翡翠/太平洋湖蓝，与按钮/边框视觉分层零冲突 */
  .sa-bar-copy {
    background: var(--ok);
    opacity: 0.95;
  }
  /* 5s 自动复掩倒计时：采用琥珀/赭石告警色，清晰区分显露期与复制期 */
  .sa-bar-remask {
    background: var(--warn);
    opacity: 0.95;
  }

  @media (prefers-reduced-motion: reduce) {
    .sa-btn,
    .sa-charge-fill {
      transition: none !important;
    }
    .sa-bar {
      animation: none !important;
    }
  }
</style>
