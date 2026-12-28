<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import { PHYSICS_TIMING_MS } from "@anchor/shared-tokens";
  import { triggerHaptic } from "@mobile/native/androidBridge";

  let {
    label = "右滑确认高危操作",
    confirmedLabel = "已确认执行",
    disabled = false,
    onConfirm,
  }: {
    label?: string;
    confirmedLabel?: string;
    disabled?: boolean;
    onConfirm: () => void;
  } = $props();

  let trackEl = $state<HTMLDivElement | null>(null);
  let progress = $state(0);
  let dragging = $state(false);
  let confirmed = $state(false);

  function abortSlide(): void {
    if (!dragging) return;
    dragging = false;
    progress = 0;
  }

  function updateFromClientX(clientX: number): void {
    if (!trackEl) return;
    const rect = trackEl.getBoundingClientRect();
    const usable = Math.max(1, rect.width - 52);
    const raw = (clientX - rect.left - 26) / usable;
    progress = Math.max(0, Math.min(1, raw));
  }

  function onPointerDown(e: PointerEvent): void {
    if (disabled || confirmed) return;
    // 严格避开左右 24px 系统预测性返回死区
    if (e.clientX < 24 || e.clientX > window.innerWidth - 24) return;
    dragging = true;
    try {
      (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
    } catch {
      /* 合成事件容错 */
    }
    updateFromClientX(e.clientX);
    triggerHaptic("tick");
  }

  function onPointerMove(e: PointerEvent): void {
    if (!dragging || confirmed) return;
    updateFromClientX(e.clientX);
  }

  function onPointerUp(): void {
    if (!dragging) return;
    dragging = false;
    if (progress >= 0.86) {
      progress = 1;
      confirmed = true;
      triggerHaptic("heavy");
      onConfirm();
    } else {
      progress = 0;
    }
  }

  function onWindowKeyDown(e: KeyboardEvent): void {
    if (e.key === "Escape") {
      abortSlide();
    }
  }

  function onVisibilityChange(): void {
    if (document.hidden) abortSlide();
  }

  onMount(() => {
    window.addEventListener("blur", abortSlide);
    window.addEventListener("keydown", onWindowKeyDown);
    window.addEventListener("touchcancel", abortSlide);
    document.addEventListener("visibilitychange", onVisibilityChange);
  });

  onDestroy(() => {
    window.removeEventListener("blur", abortSlide);
    window.removeEventListener("keydown", onWindowKeyDown);
    window.removeEventListener("touchcancel", abortSlide);
    document.removeEventListener("visibilitychange", onVisibilityChange);
    abortSlide();
  });
</script>

<div class="px-2">
  <div
    bind:this={trackEl}
    class="relative h-[52px] w-full rounded-full border select-none overflow-hidden flex items-center"
    style="
      background-color: var(--err-soft);
      border-color: var(--err);
      touch-action: none;
      -webkit-touch-callout: none;
      opacity: {disabled ? 0.5 : 1};
    "
    role="slider"
    tabindex="0"
    aria-label={label}
    aria-valuemin={0}
    aria-valuemax={100}
    aria-valuenow={Math.round(progress * 100)}
    data-hold-ms={PHYSICS_TIMING_MS.holdMobile}
    data-slide-state={confirmed ? "confirmed" : dragging ? "dragging" : "idle"}
    data-slide-progress={progress.toFixed(2)}
    onpointerdown={onPointerDown}
    onpointermove={onPointerMove}
    onpointerup={onPointerUp}
    onpointercancel={abortSlide}
    ontouchcancel={abortSlide}
  >
    <div
      class="absolute inset-y-0 left-0 {dragging ? '' : 'm3-effects'}"
      style="
        width: 100%;
        background-color: var(--err);
        opacity: {0.16 + progress * 0.25};
        transform-origin: left center;
        transform: scaleX({progress});
      "
    ></div>

    <div
      class="w-full text-center text-[13px] font-semibold pointer-events-none px-12 truncate"
      style="color: var(--err);"
    >
      {confirmed ? confirmedLabel : label}
    </div>

    <div
      class="absolute left-0.5 top-0.5 h-12 w-12 rounded-full flex items-center justify-center {dragging ? '' : 'm3-spatial'}"
      style="
        background-color: var(--err);
        color: var(--accent-ink);
        transform: translateX({trackEl ? progress * Math.max(0, trackEl.clientWidth - 52) : 0}px);
      "
    >
      <svg class="pointer-events-none" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision">
        <path d="M5 12h14M13 5l7 7-7 7" />
      </svg>
    </div>
  </div>
</div>
