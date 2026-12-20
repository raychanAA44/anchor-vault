<script lang="ts">
  import { onDestroy } from "svelte";
  import {
    PHYSICS_TIMING_MS,
    type AnchorThemeMode,
  } from "../../shared-tokens/physics";
  import {
    beginGestureBudget,
    dispatchBehavior,
  } from "../behaviorSemantics";
  import {
    sharedClipboardLease,
    sharedClipboardLeaseState,
    type SecretPillState,
  } from "../clipboardLeaseCore.svelte";

  const TRANSIENT_RESET_MS = 1400;

  let {
    leaseId,
    label = "",
    maskedText = "••••••••",
    durationMs = PHYSICS_TIMING_MS.clipboardLeaseDefault,
    theme = "dark",
    density = "compact",
    privacyLocked = false,
    disabled = false,
    onCopy,
    class: className = "",
  }: {
    leaseId: string;
    label?: string;
    maskedText?: string;
    durationMs?: number;
    theme?: AnchorThemeMode;
    density?: "compact" | "touch";
    privacyLocked?: boolean;
    disabled?: boolean;
    onCopy?: () => Promise<boolean | void> | boolean | void;
    class?: string;
  } = $props();

  let localArming = $state(false);
  let transientResetTimer: ReturnType<typeof setTimeout> | null = null;

  const iconSize = $derived(density === "touch" ? 18 : 16);

  const pillState = $derived.by<SecretPillState>(() => {
    if (
      sharedClipboardLeaseState.activeId === leaseId &&
      sharedClipboardLeaseState.remainingSec > 0
    ) {
      return "leased";
    }
    if (localArming) return "arming";
    if (sharedClipboardLeaseState.lastWipedId === leaseId) return "wiped";
    if (sharedClipboardLeaseState.lastRevokedId === leaseId) return "revoked";
    return "idle";
  });

  const remainingSec = $derived(
    pillState === "leased" ? sharedClipboardLeaseState.remainingSec : 0,
  );
  const progressRatio = $derived(
    pillState === "leased" && sharedClipboardLeaseState.durationMs > 0
      ? Math.max(0, Math.min(1, (remainingSec * 1000) / sharedClipboardLeaseState.durationMs))
      : 0,
  );

  function clearTransientTimer(): void {
    if (transientResetTimer !== null) {
      clearTimeout(transientResetTimer);
      transientResetTimer = null;
    }
  }

  function clearArming(): void {
    localArming = false;
    sharedClipboardLease.setArming(leaseId, false);
  }

  // Auto-reset transient `revoked` / `wiped` visual status after 1400ms
  $effect(() => {
    const current = pillState;
    const currentLeaseId = leaseId;
    clearTransientTimer();

    if (current === "revoked" || current === "wiped") {
      transientResetTimer = setTimeout(() => {
        transientResetTimer = null;
        sharedClipboardLease.resetTransientStatus(currentLeaseId);
      }, TRANSIENT_RESET_MS);
    }

    return () => {
      clearTransientTimer();
    };
  });

  async function handleCopyClick(): Promise<void> {
    clearTransientTimer();
    const gestureId = beginGestureBudget(`copy:${leaseId}:${Date.now()}`);

    if (disabled || privacyLocked) {
      dispatchBehavior("block", { gestureId, target: leaseId });
      return;
    }

    // Press tactile depression is carried by CSS :active (T1 = 75ms);
    // do NOT emit a separate "press" sound so the whole gesture keeps Audio <= 1.
    localArming = true;
    sharedClipboardLease.setArming(leaseId, true);

    try {
      const ok = onCopy ? await onCopy() : true;
      if (ok === false) {
        clearArming();
        dispatchBehavior("reject", { gestureId, target: leaseId });
        return;
      }
      clearArming();
      sharedClipboardLease.claim(leaseId, durationMs, label);
      dispatchBehavior("settle", { gestureId, target: leaseId });
    } catch {
      clearArming();
      dispatchBehavior("reject", { gestureId, target: leaseId });
    }
  }

  onDestroy(() => {
    clearTransientTimer();
    clearArming();
  });
</script>

<button
  type="button"
  class={`av-secret-pill is-${pillState} is-${density} ${className}`}
  data-pill-state={pillState}
  data-av-theme={theme}
  data-density={density}
  disabled={disabled || privacyLocked}
  aria-label={label ? `复制 ${label}` : "复制私密内容"}
  onclick={handleCopyClick}
>
  <span class="av-secret-pill-main">
    <span class="av-secret-pill-icon" aria-hidden="true">
      {#if pillState === "leased"}
        <svg
          viewBox="0 0 16 16"
          width={iconSize}
          height={iconSize}
          fill="none"
          stroke="currentColor"
          stroke-width="1.5"
          stroke-linecap="round"
          stroke-linejoin="round"
          shape-rendering="geometricPrecision"
        >
          <path d="M3.5 8.5L6.5 11.5L12.5 4.5" vector-effect="non-scaling-stroke" />
        </svg>
      {:else if pillState === "wiped"}
        <svg
          viewBox="0 0 16 16"
          width={iconSize}
          height={iconSize}
          fill="none"
          stroke="currentColor"
          stroke-width="1.5"
          stroke-linecap="round"
          stroke-linejoin="round"
          shape-rendering="geometricPrecision"
        >
          <path
            d="M8 2.5L13 4.5V8.2C13 11.1 10.9 13.1 8 14C5.1 13.1 3 11.1 3 8.2V4.5L8 2.5Z"
            vector-effect="non-scaling-stroke"
          />
        </svg>
      {:else}
        <svg
          viewBox="0 0 16 16"
          width={iconSize}
          height={iconSize}
          fill="none"
          stroke="currentColor"
          stroke-width="1.5"
          stroke-linecap="round"
          stroke-linejoin="round"
          shape-rendering="geometricPrecision"
        >
          <rect
            x="5.5"
            y="5.5"
            width="7.5"
            height="8"
            rx="1.5"
            vector-effect="non-scaling-stroke"
          />
          <path
            d="M10.5 5.5V4C10.5 3.2 9.8 2.5 9 2.5H4C3.2 2.5 2.5 3.2 2.5 4V9.5C2.5 10.3 3.2 11 4 11H5.5"
            vector-effect="non-scaling-stroke"
          />
        </svg>
      {/if}
    </span>

    <span class="av-secret-pill-text">
      {#if pillState === "leased"}
        <span class="av-tabular">已复制 {remainingSec}s</span>
      {:else if pillState === "arming"}
        <span>准备中…</span>
      {:else if pillState === "revoked"}
        <span>已让渡 · {label || maskedText}</span>
      {:else if pillState === "wiped"}
        <span>已安全清空</span>
      {:else}
        <span>{label || maskedText}</span>
      {/if}
    </span>
  </span>

  {#if pillState === "leased"}
    <span
      class="av-secret-pill-bar"
      aria-hidden="true"
      style:transform={`scaleX(${progressRatio})`}
    ></span>
  {/if}
</button>

<span class="av-sr-only" aria-live="polite" aria-atomic="true">
  {#if sharedClipboardLeaseState.activeId === leaseId || sharedClipboardLeaseState.lastWipedId === leaseId}
    {sharedClipboardLeaseState.liveAnnouncement}
  {/if}
</span>

<style>
  .av-secret-pill {
    position: relative;
    overflow: hidden;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    min-height: 36px;
    padding: 0 12px;
    border-radius: 999px;
    border: 1px solid rgba(202, 168, 98, 0.34);
    background-color: rgba(202, 168, 98, 0.12);
    color: #f2eee5;
    font-size: 13px;
    font-weight: 500;
    cursor: pointer;
    user-select: none;
    transition:
      transform var(--av-t1, 75ms) var(--av-ease-press, cubic-bezier(0.2, 0, 0, 1)),
      opacity var(--av-t1, 75ms) var(--av-ease-press, cubic-bezier(0.2, 0, 0, 1));
  }

  .av-secret-pill.is-touch {
    min-height: 48px;
    min-width: 48px;
    padding: 0 16px;
    font-size: 14px;
    gap: 8px;
  }

  .av-secret-pill:active:not(:disabled) {
    transform: scale(0.97);
  }

  .av-secret-pill:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .av-secret-pill.is-leased {
    border-color: rgba(82, 183, 132, 0.52);
    background-color: rgba(82, 183, 132, 0.16);
    color: #f2eee5;
  }

  .av-secret-pill.is-revoked {
    opacity: 0.82;
  }

  .av-secret-pill.is-wiped {
    border-color: rgba(224, 107, 107, 0.48);
    background-color: rgba(224, 107, 107, 0.14);
    color: #f2eee5;
  }

  /* Light theme (prop or ancestor [data-theme="light"] / [data-av-theme="light"]) */
  .av-secret-pill[data-av-theme="light"],
  :global([data-theme="light"]) .av-secret-pill,
  :global([data-av-theme="light"]) .av-secret-pill {
    background-color: #ece7dc;
    border-color: rgba(115, 80, 14, 0.46);
    color: #1a1917;
  }

  .av-secret-pill[data-av-theme="light"].is-leased,
  :global([data-theme="light"]) .av-secret-pill.is-leased,
  :global([data-av-theme="light"]) .av-secret-pill.is-leased {
    background-color: #e1eceb;
    border-color: rgba(34, 98, 96, 0.58);
    color: #164240;
  }

  .av-secret-pill[data-av-theme="light"].is-wiped,
  :global([data-theme="light"]) .av-secret-pill.is-wiped,
  :global([data-av-theme="light"]) .av-secret-pill.is-wiped {
    background-color: #f6e4e2;
    border-color: rgba(168, 39, 30, 0.58);
    color: #7f1c15;
  }

  .av-secret-pill-main {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    position: relative;
    z-index: 1;
  }

  .av-secret-pill-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }

  .av-tabular {
    font-variant-numeric: tabular-nums;
  }

  .av-secret-pill-bar {
    position: absolute;
    left: 0;
    right: 0;
    bottom: 0;
    height: 2px;
    background-color: currentColor;
    opacity: 0.7;
    transform-origin: left center;
    transition: transform 950ms linear;
  }

  .av-sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    padding: 0;
    margin: -1px;
    overflow: hidden;
    clip: rect(0, 0, 0, 0);
    white-space: nowrap;
    border: 0;
  }

  @media (prefers-reduced-motion: reduce) {
    .av-secret-pill,
    .av-secret-pill-bar {
      transition: none;
    }
    .av-secret-pill:active:not(:disabled) {
      transform: none;
    }
  }

  @media (prefers-reduced-transparency: reduce) {
    /* Dark solid high-contrast fallback (>= 4.5:1) */
    .av-secret-pill {
      background-color: #231f1a;
      border-color: #caa862;
      color: #f2eee5;
    }
    .av-secret-pill.is-leased {
      background-color: #163024;
      border-color: #52b784;
      color: #f2eee5;
    }
    .av-secret-pill.is-wiped {
      background-color: #331919;
      border-color: #e06b6b;
      color: #f2eee5;
    }

    /* Light solid warm-paper high-contrast fallback (>= 4.5:1) */
    .av-secret-pill[data-av-theme="light"],
    :global([data-theme="light"]) .av-secret-pill,
    :global([data-av-theme="light"]) .av-secret-pill {
      background-color: #ece7dc;
      border-color: #73500e;
      color: #1a1917;
    }
    .av-secret-pill[data-av-theme="light"].is-leased,
    :global([data-theme="light"]) .av-secret-pill.is-leased,
    :global([data-av-theme="light"]) .av-secret-pill.is-leased {
      background-color: #e1eceb;
      border-color: #226260;
      color: #164240;
    }
    .av-secret-pill[data-av-theme="light"].is-wiped,
    :global([data-theme="light"]) .av-secret-pill.is-wiped,
    :global([data-av-theme="light"]) .av-secret-pill.is-wiped {
      background-color: #f6e4e2;
      border-color: #a8271e;
      color: #7f1c15;
    }
  }
</style>
