<script lang="ts">
  import {
    mobileState,
    dismissMobileToast,
    triggerToastUndo,
  } from "@mobile/stores/mobileState.svelte";

  interface Props {
    otpDockActive?: boolean;
  }

  let { otpDockActive = false }: Props = $props();

  const bottomOffset = $derived.by(() => {
    const basePx = mobileState.graphFocusBarActive
      ? 164
      : otpDockActive || mobileState.registerOtpDockActive
        ? 154
        : 88;
    const effectivePx = Math.max(basePx, mobileState.keyboardInsetPx + 14);
    return `calc(${effectivePx}px + var(--safe-bottom))`;
  });

  let dragDy = $state(0);
  let dragging = $state(false);
  let activePointerId: number | null = null;
  let startY = 0;
  let samples: { y: number; t: number }[] = [];
  let suppressClick = false;

  function nowMs(): number {
    return typeof performance !== "undefined" ? performance.now() : Date.now();
  }

  function onToastPointerDown(e: PointerEvent): void {
    if (e.pointerType === "mouse" && e.button !== 0) return;
    activePointerId = e.pointerId;
    dragging = true;
    startY = e.clientY;
    dragDy = 0;
    samples = [{ y: e.clientY, t: nowMs() }];
    try {
      (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
    } catch {
      /* 合成事件容错 */
    }
  }

  function onToastPointerMove(e: PointerEvent): void {
    if (!dragging || e.pointerId !== activePointerId) return;
    const rawDy = e.clientY - startY;
    dragDy = rawDy > 0 ? rawDy : Math.max(-8, rawDy * 0.2);
    samples.push({ y: e.clientY, t: nowMs() });
    if (samples.length > 3) samples.shift();
  }

  function finishToastDrag(e: PointerEvent): void {
    if (!dragging || e.pointerId !== activePointerId) return;
    dragging = false;
    activePointerId = null;
    let velocityY = 0;
    if (samples.length >= 2) {
      const first = samples[0];
      const last = samples[samples.length - 1];
      const dt = last.t - first.t;
      if (dt > 0) velocityY = (last.y - first.y) / dt;
    }
    const projected = dragDy + velocityY * 140;
    const shouldDismiss = dragDy >= 32 || projected >= 32;
    if (shouldDismiss) {
      suppressClick = true;
      setTimeout(() => {
        suppressClick = false;
      }, 0);
      dismissMobileToast();
    }
    dragDy = 0;
    samples = [];
  }

  function onToastClickCapture(e: MouseEvent): void {
    if (!suppressClick) return;
    e.preventDefault();
    e.stopPropagation();
  }
</script>

{#if mobileState.toast.visible && !mobileState.locked}
  <div
    class="fixed left-4 right-4 z-[65] pointer-events-none flex justify-center"
    style="bottom: {bottomOffset};"
    role="status"
    aria-live="polite"
    data-testid="mobile-toast"
    data-toast-otp-avoid={otpDockActive || mobileState.registerOtpDockActive ? "true" : "false"}
    data-toast-graph-avoid={mobileState.graphFocusBarActive ? "true" : "false"}
    data-toast-swipe-dy={Math.round(dragDy)}
  >
    <div
      class="pointer-events-auto max-w-full min-h-[48px] rounded-[var(--mr-well,14px)] border-[0.5px] pl-4 pr-2 py-0.5 text-[12.5px] font-medium flex items-center gap-2"
      style="
        background-color: var(--surface-elevated);
        border-color: {mobileState.toast.tone === 'error'
          ? 'var(--err-soft)'
          : mobileState.toast.tone === 'warn'
            ? 'var(--warn-soft)'
            : mobileState.toast.tone === 'success'
              ? 'var(--ok-soft)'
              : 'var(--hairline)'};
        color: var(--ink);
        box-shadow: inset 0 1px 0 var(--specular-lip), var(--dock-shadow);
        touch-action: none;
        transform: translate3d(0, {dragDy}px, 0);
        opacity: {dragging ? Math.max(0.45, 1 - dragDy / 160) : 1};
        transition: {dragging
          ? 'none'
          : 'transform var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)), opacity var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1))'};
      "
      onpointerdown={onToastPointerDown}
      onpointermove={onToastPointerMove}
      onpointerup={finishToastDrag}
      onpointercancel={finishToastDrag}
      onclickcapture={onToastClickCapture}
      role="group"
      aria-label="提示条（下滑关闭）"
      data-toast-card
    >
      <button
        type="button"
        class="min-h-[48px] flex-1 flex items-center gap-2 min-w-0 text-left py-1.5"
        onclick={dismissMobileToast}
      >
        <span
          class="h-2 w-2 rounded-full shrink-0"
          style="background-color: {mobileState.toast.tone === 'error'
            ? 'var(--err)'
            : mobileState.toast.tone === 'warn'
              ? 'var(--warn)'
              : mobileState.toast.tone === 'success'
                ? 'var(--ok)'
                : 'var(--accent)'};"
        ></span>
        <span class="truncate">{mobileState.toast.message}</span>
      </button>
      {#if mobileState.toast.hasUndo}
        <button
          type="button"
          class="touch-target px-3 rounded-xl text-[12px] font-semibold shrink-0 m3-press"
          style="background-color: var(--accent-soft); color: var(--accent);"
          onclick={triggerToastUndo}
          data-toast-undo
        >
          撤销
        </button>
      {/if}
    </div>
  </div>
{/if}
