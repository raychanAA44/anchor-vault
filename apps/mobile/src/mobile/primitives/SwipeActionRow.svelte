<script lang="ts">
  import type { Snippet } from "svelte";

  let {
    actions,
    privacyLocked = false,
    bleed = 0,
    ariaLabel = "快捷操作",
    testId = "swipe-action-row",
    children,
  }: {
    actions: Snippet;
    privacyLocked?: boolean;
    bleed?: number;
    ariaLabel?: string;
    testId?: string;
    children: Snippet;
  } = $props();

  let scrollerEl = $state<HTMLDivElement | null>(null);
  let pointerStartX = 0;
  let pointerStartY = 0;
  let pointerDownScrollLeft = 0;

  const EDGE_BACK_ZONE_PX = 24;
  let edgeBackLocked = $state(false);

  $effect(() => {
    const el = scrollerEl;
    if (!el) return;
    const onTouchStart = (e: TouchEvent): void => {
      const t0 = e.touches[0];
      if (!t0) return;
      const vw = typeof window !== "undefined" ? window.innerWidth : 390;
      edgeBackLocked = t0.clientX < EDGE_BACK_ZONE_PX || t0.clientX > vw - EDGE_BACK_ZONE_PX;
    };
    const onTouchEnd = (): void => {
      edgeBackLocked = false;
    };
    el.addEventListener("touchstart", onTouchStart, { passive: true });
    el.addEventListener("touchend", onTouchEnd, { passive: true });
    el.addEventListener("touchcancel", onTouchEnd, { passive: true });
    return () => {
      el.removeEventListener("touchstart", onTouchStart);
      el.removeEventListener("touchend", onTouchEnd);
      el.removeEventListener("touchcancel", onTouchEnd);
    };
  });

  function prefersReducedMotion(): boolean {
    return (
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches
    );
  }

  function closeActions(): void {
    const el = scrollerEl;
    if (!el || el.scrollLeft <= 0) return;
    el.scrollTo({ left: 0, behavior: prefersReducedMotion() ? "auto" : "smooth" });
  }

  function onPointerDown(e: PointerEvent): void {
    pointerStartX = e.clientX;
    pointerStartY = e.clientY;
    pointerDownScrollLeft = scrollerEl?.scrollLeft ?? 0;
  }

  function onPointerUp(e: PointerEvent): void {
    if ((e.target as Element | null)?.closest?.("[data-swipe-actions]")) return;
    const moved = Math.hypot(e.clientX - pointerStartX, e.clientY - pointerStartY);
    if (pointerDownScrollLeft > 4 && moved < 8) {
      closeActions();
    }
  }

  function onMainClickCapture(e: MouseEvent): void {
    if ((scrollerEl?.scrollLeft ?? 0) > 4) {
      e.preventDefault();
      e.stopPropagation();
      closeActions();
    }
  }
</script>

<div
  class="swipe-row"
  class:is-edge-locked={edgeBackLocked}
  style="margin-left: -{bleed}px; margin-right: -{bleed}px; padding-left: {bleed}px; padding-right: {bleed}px; scroll-padding-inline: {bleed}px;"
  role="group"
  aria-label={ariaLabel}
  data-testid={testId}
  data-swipe-row
  data-privacy-locked={privacyLocked ? "true" : "false"}
  bind:this={scrollerEl}
  onpointerdown={onPointerDown}
  onpointerup={onPointerUp}
>
  <div class="swipe-main" data-swipe-main onclickcapture={onMainClickCapture}>
    {@render children()}
  </div>
  <!-- svelte-ignore a11y_click_events_have_key_events -->
  <!-- svelte-ignore a11y_no_static_element_interactions -->
  <div class="swipe-actions" data-swipe-actions inert={privacyLocked} onclick={() => closeActions()}>
    {@render actions()}
  </div>
</div>

<style>
  .swipe-row {
    display: grid;
    grid-template-columns: 100% max-content;
    overflow-x: auto;
    scroll-snap-type: x mandatory;
    scrollbar-width: none;
    -ms-overflow-style: none;
    overscroll-behavior-x: contain;
    -webkit-overflow-scrolling: touch;
  }
  .swipe-row.is-edge-locked {
    overflow-x: clip;
    touch-action: pan-y;
  }
  .swipe-row::-webkit-scrollbar {
    display: none;
  }
  .swipe-main {
    min-width: 0;
    scroll-snap-align: start;
  }
  .swipe-actions {
    display: flex;
    align-items: stretch;
    gap: 8px;
    padding-left: 8px;
    scroll-snap-align: end;
  }
  .swipe-actions :global(button) {
    min-width: 48px;
    min-height: 48px;
  }
  .swipe-row[data-privacy-locked="true"] .swipe-actions {
    opacity: 0.4;
    pointer-events: none;
  }
</style>
