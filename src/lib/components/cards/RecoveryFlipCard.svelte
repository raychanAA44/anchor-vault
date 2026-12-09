<!-- Anchor Vault v0.7 · R5.6 第二梯队：24 词主权急救封缄卡（RecoveryFlipCard）
     硬约束：
     1. 严禁单击翻面（clickToFlip=false）：必须按住「长按解封」充能 650ms（纯 CSS scaleX(0->1)）才触发翻面；
     2. 证书宽比例（max-width: 460px，min-height: 258px），背面 4×6 等宽网格（字号 >= 11.5px），零省略号截断；
     3. 自动回翻时钟 12000ms，支持手动「立即封缄」与失焦/隐私遮蔽瞬间强制封缄，单次复制接入全局 clipboardLease。
-->
<script lang="ts">
  import { onDestroy } from "svelte";
  import { appState } from "../../stores/appState.svelte";
  import { clipboardLease } from "../../stores/clipboardLease.svelte";
  import { createTimerBag } from "../../motion/detent";
  import VaultIcon from "../VaultIcon.svelte";
  import FlipCardFrame, { type CardMaterial } from "./FlipCardFrame.svelte";

  let {
    cardId = "settings:recovery-seal",
    fingerprint = "SHA256 · 8F4A-91C2",
    forgedDate = "2026-01-18",
    verified = true,
    words = [],
    material = "champagne",
    autoFlipMs = 12000,
    onCopyPhrase,
  }: {
    cardId?: string;
    fingerprint?: string;
    forgedDate?: string;
    verified?: boolean;
    words?: string[];
    material?: CardMaterial;
    autoFlipMs?: number;
    onCopyPhrase?: (phrase: string, leaseKey: string) => void;
  } = $props();

  const HOLD_MS = 650;
  const timers = createTimerBag();
  let flipped = $state(false);
  let holding = $state(false);
  let holdTimer: ReturnType<typeof setTimeout> | null = null;

  const zh = $derived(appState.lang === "zh");
  const leaseKey = $derived(`recovery:${cardId}:phrase`);
  const copied = $derived(clipboardLease.activeId === leaseKey);
  const displayWords = $derived.by(() => {
    if (words.length >= 24) return words.slice(0, 24);
    return Array.from({ length: 24 }, (_, i) => words[i] ?? "••••••");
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
    cancelHold();
    holding = true;
    holdTimer = timers.setTimeout(() => {
      holdTimer = null;
      holding = false;
      if (!appState.mask) flipped = true;
    }, HOLD_MS);
  }

  function triggerCopy(e: MouseEvent, extendGrace: () => void) {
    e.stopPropagation();
    if (appState.mask || words.length < 24) return;
    extendGrace();
    onCopyPhrase?.(words.slice(0, 24).join(" "), leaseKey);
  }

  onDestroy(() => {
    cancelHold();
    timers.clearAll();
  });
</script>

<div class="rc-stage">
  <FlipCardFrame
    {cardId}
    bind:flipped
    clickToFlip={false}
    {material}
    {autoFlipMs}
    aspectRatio="auto"
    minHeight="258px"
    ariaLabel={zh ? "24 词主权急救封缄卡" : "24-Word Sovereign Recovery Seal"}
  >
    {#snippet front()}
      <div class="rc-front">
        <div class="rc-f-head">
          <div class="rc-f-title-wrap">
            <span class="rc-kicker f-mono">{zh ? "SOVEREIGN SEAL · 24W" : "SOVEREIGN SEAL · 24W"}</span>
            <h4 class="rc-title">{zh ? "主权急救封缄卡" : "Sovereign Recovery Seal"}</h4>
          </div>
          <span class="rc-status" class:is-ok={verified}>
            <span class="rc-dot" aria-hidden="true"></span>
            <span class="f-mono">{verified ? (zh ? "已核验" : "VERIFIED") : (zh ? "待核验" : "UNVERIFIED")}</span>
          </span>
        </div>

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

        <div class="rc-f-foot">
          <span class="rc-lock-note f-mono">
            <VaultIcon name="lock" size={11} />
            <span>{zh ? "24 词冷封缄" : "24-WORD SEAL"}</span>
          </span>
          <button
            type="button"
            class="rc-hold-btn"
            class:is-holding={holding}
            data-no-flip
            disabled={appState.mask}
            title={zh ? "长按 0.65 秒解封查看 24 词" : "Hold 0.65s to unseal"}
            aria-label={zh ? "长按解封" : "Hold to unseal"}
            onpointerdown={startHold}
            onpointerup={cancelHold}
            onpointerleave={cancelHold}
            onpointercancel={cancelHold}
          >
            <VaultIcon name="key" size={12} />
            <span>{holding ? (zh ? "解封中…" : "Unsealing…") : (zh ? "长按解封" : "Hold to Unseal")}</span>
            <span class="rc-hold-bar" class:is-charging={holding} style={`transition-duration:${HOLD_MS}ms;`} aria-hidden="true"></span>
          </button>
        </div>
      </div>
    {/snippet}

    {#snippet back({ extendGrace, closeCard })}
      <div class="rc-back">
        <div class="rc-b-grid f-mono" role="list" aria-label={zh ? "24 词助记词" : "24 recovery words"}>
          {#each displayWords as w, idx (idx)}
            <div class="rc-w-cell" role="listitem">
              <span class="rc-w-no">{String(idx + 1).padStart(2, "0")}</span>
              <span class="rc-w-val">{appState.mask ? "••••••" : w}</span>
            </div>
          {/each}
        </div>

        <div class="rc-b-foot">
          <span class="rc-b-fp f-mono">{appState.mask ? "••••" : fingerprint}</span>
          <div class="rc-b-acts">
            {#if onCopyPhrase && words.length >= 24}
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
                  <span class="f-mono rc-tick">✓ {clipboardLease.remainingSec}s</span>
                {:else}
                  <VaultIcon name="copy" size={12} />
                {/if}
              </button>
            {/if}
            <button
              type="button"
              class="rc-seal-btn"
              data-no-flip
              onclick={(e) => { e.stopPropagation(); closeCard(); }}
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
    gap: 10px;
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
    font-size: 9.5px;
    letter-spacing: 0.14em;
    color: var(--fc-accent);
  }
  .rc-title {
    margin: 0;
    font-size: 14px;
    font-weight: 700;
    color: var(--fc-fg);
    letter-spacing: 0.02em;
  }
  .rc-status {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 10px;
    color: var(--fc-muted);
    padding: 2px 7px;
    border: 1px solid var(--fc-border);
    border-radius: 2px;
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
    border-color: var(--ok);
  }

  .rc-seal-body {
    display: flex;
    align-items: center;
    gap: 16px;
    padding: 10px 12px;
    border: 1px solid var(--fc-border);
    border-radius: 3px;
    background: rgba(127, 127, 127, 0.06);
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
    font-size: 9.5px;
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
    font-size: 10.5px;
    color: var(--fc-muted);
  }

  /* 650ms 长按充能解封钮（纯合成层 scaleX(0->1)） */
  .rc-hold-btn {
    position: relative;
    overflow: hidden;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 28px;
    padding: 0 12px;
    border-radius: 2px;
    border: 1px solid var(--fc-accent);
    background: transparent;
    color: var(--fc-fg);
    font-size: 11.5px;
    font-weight: 600;
    cursor: pointer;
    user-select: none;
    transition: border-color 140ms ease, color 140ms ease;
  }
  .rc-hold-btn:hover:not(:disabled) {
    color: var(--fc-accent);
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
    background: var(--fc-accent);
    transform-origin: left center;
    transform: scaleX(0);
    pointer-events: none;
    transition-property: transform;
    transition-timing-function: linear;
  }
  .rc-hold-bar.is-charging {
    transform: scaleX(1);
  }

  /* 背面 4×6 等宽 24 词精密网格（>= 11.5px，零省略号截断） */
  .rc-b-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 5px 8px;
  }
  .rc-w-cell {
    display: flex;
    align-items: baseline;
    gap: 4px;
    padding: 2.5px 5px;
    border-radius: 2px;
    background: rgba(127, 127, 127, 0.09);
    min-width: 0;
  }
  .rc-w-no {
    font-size: 9.5px;
    color: var(--fc-muted);
    font-variant-numeric: tabular-nums;
    flex-shrink: 0;
  }
  .rc-w-val {
    font-size: 11.5px;
    color: var(--fc-fg);
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }

  .rc-b-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding-top: 4px;
    border-top: 1px solid var(--fc-border);
  }
  .rc-b-fp {
    font-size: 10px;
    color: var(--fc-muted);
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
    min-width: 42px;
    height: 24px;
    padding: 0 6px;
    border-radius: 2px;
    border: 1px solid var(--fc-border);
    background: transparent;
    color: var(--fc-fg);
    cursor: pointer;
    transition: border-color 140ms ease, color 140ms ease;
  }
  .rc-cp-btn:hover {
    border-color: var(--fc-accent);
    color: var(--fc-accent);
  }
  .rc-cp-btn.is-copied {
    border-color: var(--ok);
    color: var(--ok);
  }
  .rc-tick {
    font-size: 9.5px;
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }
  .rc-seal-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 24px;
    padding: 0 9px;
    border-radius: 2px;
    border: 1px solid var(--fc-accent);
    background: transparent;
    color: var(--fc-fg);
    font-size: 11px;
    font-weight: 600;
    cursor: pointer;
    transition: border-color 140ms ease, color 140ms ease;
  }
  .rc-seal-btn:hover {
    color: var(--fc-accent);
  }
</style>
