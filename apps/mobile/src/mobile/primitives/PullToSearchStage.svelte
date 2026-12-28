<script lang="ts">
  import { onDestroy, type Snippet } from "svelte";
  import { computeAsymptoticRubberBand } from "@mobile/utils/springHandoff";
  import { triggerHaptic } from "@mobile/native/androidBridge";

  let {
    onTriggerSearch,
    thresholdPx = 72,
    testId = "pull-to-search-stage",
    children,
  }: {
    onTriggerSearch: () => void;
    thresholdPx?: number;
    testId?: string;
    children: Snippet;
  } = $props();

  const EDGE_DEADZONE = 24;
  const RUBBER_DIMENSION = 140;
  const RUBBER_COEFFICIENT = 0.9;

  let activePointerId = $state<number | null>(null);
  let startX = 0;
  let startY = 0;
  let rawPull = $state(0);
  let armed = $state(false);
  let dragging = $state(false);

  const pullVisual = $derived(
    rawPull > 0 ? computeAsymptoticRubberBand(rawPull, RUBBER_DIMENSION, RUBBER_COEFFICIENT) : 0,
  );
  const revealProgress = $derived(Math.min(1, pullVisual / 64));
  const isRevealed = $derived(dragging || rawPull > 0);

  function detachWindowListeners(): void {
    if (typeof window === "undefined") return;
    window.removeEventListener("pointermove", onPointerMove);
    window.removeEventListener("pointerup", onPointerUp);
    window.removeEventListener("pointercancel", onPointerCancel);
  }

  function reset(): void {
    activePointerId = null;
    rawPull = 0;
    armed = false;
    dragging = false;
    detachWindowListeners();
  }

  function onPointerDown(e: PointerEvent): void {
    if (activePointerId !== null) return;
    if (e.pointerType === "mouse" && e.button !== 0) return;
    if (!e.isPrimary) return;
    if (typeof window === "undefined" || window.scrollY > 0) return;
    if (e.clientX < EDGE_DEADZONE || e.clientX > window.innerWidth - EDGE_DEADZONE) return;
    const target = e.target as Element | null;
    if (target?.closest?.('[data-gesture-exclusive="vertical"]')) return;
    activePointerId = e.pointerId;
    startX = e.clientX;
    startY = e.clientY;
    rawPull = 0;
    armed = false;
    dragging = false;
    window.addEventListener("pointermove", onPointerMove);
    window.addEventListener("pointerup", onPointerUp);
    window.addEventListener("pointercancel", onPointerCancel);
  }

  function onPointerMove(e: PointerEvent): void {
    if (activePointerId === null || e.pointerId !== activePointerId) return;
    const dx = e.clientX - startX;
    const dy = e.clientY - startY;
    if (!dragging) {
      if (dy <= 6) return;
      if (Math.abs(dy) <= Math.abs(dx)) return;
      dragging = true;
    }
    rawPull = Math.max(0, dy);
    if (rawPull >= thresholdPx && !armed) {
      armed = true;
      triggerHaptic("click");
    } else if (rawPull < thresholdPx && armed) {
      armed = false;
    }
  }

  function onPointerUp(e: PointerEvent): void {
    if (activePointerId === null || e.pointerId !== activePointerId) return;
    const shouldTrigger = armed;
    reset();
    if (shouldTrigger) {
      onTriggerSearch();
    }
  }

  function onPointerCancel(e: PointerEvent): void {
    if (activePointerId === null || e.pointerId !== activePointerId) return;
    reset();
  }

  onDestroy(detachWindowListeners);
</script>

<div
  class="relative w-full"
  role="presentation"
  data-testid={testId}
  data-pull-to-search-stage
  data-armed={armed ? "true" : "false"}
  onpointerdown={onPointerDown}
>
  <div
    class="pointer-events-none fixed inset-x-0 top-0 z-40 flex justify-center pt-[calc(8px+var(--safe-top))]"
    aria-hidden="true"
  >
    <div
      class="pull-search-pill px-4 py-1.5 rounded-full border text-[12px] font-semibold"
      style="
        border-color: {armed ? 'var(--accent)' : 'var(--hairline)'};
        background-color: {armed ? 'var(--accent-soft)' : 'var(--surface)'};
        color: {armed ? 'var(--accent)' : 'var(--ink-secondary)'};
        opacity: {isRevealed ? revealProgress : 0};
        transform: translate3d(0, {isRevealed ? 0 : -12}px, 0) scale({isRevealed ? 1 : 0.92});
        box-shadow: inset 0 1px 0 var(--specular-lip);
      "
      data-pull-search-pill
    >
      {armed ? "松手打开秒搜" : "下拉打开秒搜"}
    </div>
  </div>
  {@render children()}
</div>

<style>
  .pull-search-pill {
    transition:
      opacity var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      transform var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      border-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      background-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
  }

  @media (prefers-reduced-motion: reduce) {
    .pull-search-pill {
      transition: none;
      transform: none !important;
    }
  }
</style>
