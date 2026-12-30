<script lang="ts">
  import { mobileState } from "@mobile/stores/mobileState.svelte";
  import { onDestroy, type Snippet } from "svelte";
  import { sharedOverlayCoordinator } from "@anchor/shared-ui";
  import { triggerHaptic } from "@mobile/native/androidBridge";
  import {
    buildVelocitySpringLinear,
    computeAsymptoticRubberBand,
  } from "@mobile/utils/springHandoff";

  type Detent = 38 | 65 | 92;
  type SettleTarget = { kind: "close" } | { kind: "detent"; detent: Detent };

  const EDGE_DEADZONE = 24;
  const SCROLL_TOP_GUARD_MS = 100;

  let {
    open = false,
    title = "",
    subtitle = "",
    initialDetent = 65 as Detent,
    onClose,
    onRequestBack,
    onSessionChange,
    testId = "detent-sheet",
    mode = "detent",
    headerLeading,
    children,
  }: {
    open: boolean;
    title: string;
    subtitle?: string;
    initialDetent?: Detent;
    onClose: () => void;
    onRequestBack?: () => boolean;
    onSessionChange?: (token: number | null) => void;
    testId?: string;
    mode?: "detent" | "tray";
    headerLeading?: Snippet;
    children: Snippet;
  } = $props();

  let detent = $state<Detent>(65);
  let dragStartY = $state<number | null>(null);
  let dragDeltaY = $state(0);
  let kbOffset = $state(0);
  let isSettling = $state(false);
  let dialogEl = $state<HTMLDivElement | null>(null);
  let panelEl = $state<HTMLDivElement | null>(null);
  let scrollEl = $state<HTMLDivElement | null>(null);
  let activeSessionToken = $state<number | null>(null);
  let dragSamples: { y: number; t: number }[] = [];
  let activePointerId: number | null = null;
  let settlingAnim: Animation | null = null;

  const overlayId = $derived(`sheet:${testId}`);
  const isDragging = $derived(dragStartY !== null || dragDeltaY !== 0);
  // 外框固定 92dvh，38 / 65 / 92 档位对应下移 54dvh / 27dvh / 0px（零重排切换）
  const detentY = $derived(
    mode === "tray" || detent === 92 ? "0px" : detent === 65 ? "27dvh" : "54dvh",
  );
  const scrollBottomPad = $derived(
    mode === "tray"
      ? "calc(16px + var(--safe-bottom))"
      : `calc(${92 - detent} * 1dvh + 16px + var(--safe-bottom))`,
  );

  function sampleNow(): number {
    return typeof performance !== "undefined" ? performance.now() : Date.now();
  }

  function prefersReducedMotion(): boolean {
    return (
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches
    );
  }

  function pushDragSample(samples: { y: number; t: number }[], y: number): void {
    samples.push({ y, t: sampleNow() });
    if (samples.length > 3) samples.shift();
  }

  function velocityFromSamples(samples: { y: number; t: number }[]): number {
    if (samples.length < 2) return 0;
    const first = samples[0];
    const last = samples[samples.length - 1];
    const dt = last.t - first.t;
    if (dt <= 0) return 0;
    return (last.y - first.y) / dt;
  }

  // 跟手期 1:1 映射；顶沿过拉与底沿超程改走渐近橡胶带（取代 log1p 36px 硬墙）
  function applyDragBounds(rawDy: number): number {
    if (rawDy < 0) {
      if (detent === 92 || mode === "tray") {
        return -computeAsymptoticRubberBand(-rawDy);
      }
      return -Math.min(240, -rawDy);
    }
    if (rawDy > 320) {
      return 320 + computeAsymptoticRubberBand(rawDy - 320, 96, 0.55);
    }
    return rawDy;
  }

  function lowerStep(): SettleTarget {
    if (mode === "tray") return { kind: "close" };
    if (detent === 92) return { kind: "detent", detent: 65 };
    if (detent === 65) return { kind: "detent", detent: 38 };
    return { kind: "close" };
  }

  function raiseStep(): SettleTarget {
    if (mode === "tray") return { kind: "detent", detent };
    if (detent === 38) return { kind: "detent", detent: 65 };
    return { kind: "detent", detent: 92 };
  }

  function resolveSettleTarget(dy: number, vy: number): SettleTarget {
    const projectedY = dy + vy * 140;
    if (mode === "tray") {
      if (projectedY >= 120 || (vy > 0.55 && dy > 24)) return { kind: "close" };
      return { kind: "detent", detent };
    }
    if (projectedY >= 140) return { kind: "close" };
    if (vy > 0.55 && dy > 24) return lowerStep();
    if (projectedY >= 72) return lowerStep();
    if (vy < -0.55 && dy < -24) return raiseStep();
    if (projectedY <= -64) return raiseStep();
    return { kind: "detent", detent };
  }

  function panelHeightPx(): number {
    if (panelEl && panelEl.offsetHeight > 0) return panelEl.offsetHeight;
    return typeof window !== "undefined" ? window.innerHeight * 0.92 : 720;
  }

  // 外框高度 92dvh，档位下移量 = (92 - detent) / 92 * 面板像素高
  function detentOffsetPx(d: Detent, panelHeight: number): number {
    if (mode === "tray") return 0;
    return ((92 - d) / 92) * panelHeight;
  }

  function cancelSettling(): void {
    if (settlingAnim) {
      settlingAnim.cancel();
      settlingAnim = null;
    }
    isSettling = false;
  }

  function commitSettleTarget(target: SettleTarget): void {
    dragDeltaY = 0;
    dragSamples = [];
    dragStartY = null;
    if (target.kind === "close") {
      triggerHaptic("tick");
      onClose();
      return;
    }
    if (target.detent !== detent) {
      detent = target.detent;
      triggerHaptic("tick");
    }
  }

  function settleDrag(dy: number, vy: number): void {
    const target = resolveSettleTarget(dy, vy);
    const panel = panelEl;

    // 极小位移且无速度：直接回位，零动画
    if (
      target.kind === "detent" &&
      target.detent === detent &&
      Math.abs(dy) < 0.5 &&
      Math.abs(vy) < 0.05
    ) {
      dragDeltaY = 0;
      dragSamples = [];
      dragStartY = null;
      return;
    }

    if (prefersReducedMotion() || !panel || typeof panel.animate !== "function") {
      commitSettleTarget(target);
      return;
    }

    const height = panelHeightPx();
    const startY = detentOffsetPx(detent, height) + dy - kbOffset;
    const targetY =
      target.kind === "close"
        ? height + 40
        : detentOffsetPx(target.detent, height) - kbOffset;

    if (settlingAnim) {
      settlingAnim.cancel();
      settlingAnim = null;
    }

    const distance = Math.abs(targetY - startY);
    const direction = Math.sign(targetY - startY);
    const { easing, durationMs } = buildVelocitySpringLinear(distance, direction * vy);

    isSettling = true;
    if (target.kind === "detent") detent = target.detent;
    dragDeltaY = 0;
    dragSamples = [];
    dragStartY = null;

    let anim: Animation | null = null;
    try {
      anim = panel.animate(
        [
          { transform: `translate3d(0, ${startY}px, 0)` },
          { transform: `translate3d(0, ${targetY}px, 0)` },
        ],
        { duration: durationMs, easing, fill: "both" },
      );
    } catch {
      anim = null;
    }
    if (!anim) {
      isSettling = false;
      if (target.kind === "close") {
        triggerHaptic("tick");
        onClose();
      }
      return;
    }

    const settledAnim = anim;
    settlingAnim = settledAnim;
    settledAnim.onfinish = () => {
      if (settlingAnim === settledAnim) settlingAnim = null;
      isSettling = false;
      if (target.kind === "close") {
        triggerHaptic("tick");
        onClose();
      }
      requestAnimationFrame(() => {
        settledAnim.cancel();
      });
    };
  }

  // 接入全局 OverlayCoordinator：主舞台退避、下层 inert、Esc 退栈与关闭焦点还原
  $effect(() => {
    if (open && dialogEl) {
      detent = mode === "tray" ? 92 : initialDetent;
      dragStartY = null;
      dragDeltaY = 0;
      dragSamples = [];
      activePointerId = null;
      cancelSettling();
      const invokerEl =
        document.activeElement instanceof HTMLElement ? document.activeElement : null;
      const registerOverlaySession = (): number => {
        const token = sharedOverlayCoordinator.pushOverlay({
          id: overlayId,
          containerEl: dialogEl,
          invokerEl,
          dismissibleByEsc: true,
          triggersStageRetreat: true,
          onRequestClose: () => {
            if (onRequestBack?.()) {
              registerOverlaySession();
              return;
            }
            onClose();
          },
        });
        activeSessionToken = token;
        onSessionChange?.(token);
        return token;
      };
      registerOverlaySession();
      return () => {
        const token = activeSessionToken;
        if (token !== null) {
          sharedOverlayCoordinator.popOverlay(overlayId, token);
          activeSessionToken = null;
          onSessionChange?.(null);
        }
      };
    }
    return undefined;
  });

  // 键盘避让：visualViewport 差值写入 --kb-offset（Android interactive-widget 原生收缩时自动归 0）
  $effect(() => {
    if (!open) return;
    const vv = typeof window !== "undefined" ? window.visualViewport : null;
    if (!vv) return;
    const updateKbOffset = (): void => {
      kbOffset = Math.max(0, Math.round(window.innerHeight - vv.height - vv.offsetTop));
      mobileState.keyboardInsetPx = kbOffset;
    };
    updateKbOffset();
    vv.addEventListener("resize", updateKbOffset);
    vv.addEventListener("scroll", updateKbOffset);
    return () => {
      vv.removeEventListener("resize", updateKbOffset);
      vv.removeEventListener("scroll", updateKbOffset);
      kbOffset = 0;
      mobileState.keyboardInsetPx = 0;
    };
  });

  // Phase 0 红线：滚动内容区绑定非被动 { passive: false } touch 顶沿门控
  $effect(() => {
    if (!open || !scrollEl) return;
    const el = scrollEl;
    let startX = 0;
    let startY = 0;
    let startScrollTop = 0;
    let lock: "none" | "pending" | "scroll" | "sheet" = "none";
    let activeTouchId: number | null = null;
    let touchSamples: { y: number; t: number }[] = [];
    let lastScrollTopPositiveAt = -Infinity;

    const resetTouch = (): void => {
      lock = "none";
      activeTouchId = null;
      dragDeltaY = 0;
      touchSamples = [];
    };

    const isScrollTopGuardActive = (): boolean =>
      sampleNow() - lastScrollTopPositiveAt < SCROLL_TOP_GUARD_MS;

    const onScroll = (): void => {
      if (el.scrollTop > 0) lastScrollTopPositiveAt = sampleNow();
    };

    const onTouchStart = (e: TouchEvent): void => {
      cancelSettling();
      if (e.touches.length !== 1) {
        resetTouch();
        return;
      }
      const t = e.touches[0];
      activeTouchId = t.identifier;
      // 左右 24dp 物理边缘死区保护 Android 16 预测性返回
      if (t.clientX < EDGE_DEADZONE || t.clientX > window.innerWidth - EDGE_DEADZONE) {
        lock = "none";
        return;
      }
      startX = t.clientX;
      startY = t.clientY;
      startScrollTop = el.scrollTop;
      touchSamples = [{ y: t.clientY, t: sampleNow() }];
      lock = startScrollTop > 0 || isScrollTopGuardActive() ? "scroll" : "pending";
    };

    const onTouchMove = (e: TouchEvent): void => {
      if (lock === "none" || lock === "scroll" || e.touches.length !== 1) return;
      const t = e.touches[0];
      if (activeTouchId !== null && t.identifier !== activeTouchId) return;
      // 若列表已发生滚动或刚触顶 100ms 内，严禁拦截，全权交由原生滚动消费
      if (startScrollTop > 0 || el.scrollTop > 0 || isScrollTopGuardActive()) {
        lock = "scroll";
        dragDeltaY = 0;
        return;
      }
      const dx = t.clientX - startX;
      const dy = t.clientY - startY;
      if (lock === "pending") {
        if (Math.abs(dx) < 8 && Math.abs(dy) < 8) return;
        if (dy > 0 && Math.abs(dy) > Math.abs(dx)) {
          lock = "sheet";
        } else {
          lock = "scroll";
          return;
        }
      }
      if (lock === "sheet") {
        if (e.cancelable) e.preventDefault();
        pushDragSample(touchSamples, t.clientY);
        dragDeltaY = applyDragBounds(dy);
      }
    };

    const onTouchEnd = (e: TouchEvent): void => {
      if (activeTouchId !== null) {
        for (let i = 0; i < e.touches.length; i += 1) {
          if (e.touches[i].identifier === activeTouchId) return;
        }
      }
      const wasSheet = lock === "sheet";
      const dy = dragDeltaY;
      const vy = velocityFromSamples(touchSamples);
      resetTouch();
      if (wasSheet) settleDrag(dy, vy);
    };

    const onTouchCancel = (): void => {
      resetTouch();
    };

    const onVisibilityChange = (): void => {
      if (document.hidden) resetTouch();
    };

    el.addEventListener("scroll", onScroll, { passive: true });
    el.addEventListener("touchstart", onTouchStart, { passive: false });
    el.addEventListener("touchmove", onTouchMove, { passive: false });
    el.addEventListener("touchend", onTouchEnd, { passive: false });
    el.addEventListener("touchcancel", onTouchCancel, { passive: false });
    document.addEventListener("visibilitychange", onVisibilityChange);

    return () => {
      el.removeEventListener("scroll", onScroll);
      el.removeEventListener("touchstart", onTouchStart);
      el.removeEventListener("touchmove", onTouchMove);
      el.removeEventListener("touchend", onTouchEnd);
      el.removeEventListener("touchcancel", onTouchCancel);
      document.removeEventListener("visibilitychange", onVisibilityChange);
      resetTouch();
    };
  });

  $effect(() => {
    if (!open) return;
    const onVisibilityChange = (): void => {
      if (!document.hidden) return;
      activePointerId = null;
      dragStartY = null;
      dragDeltaY = 0;
      dragSamples = [];
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => document.removeEventListener("visibilitychange", onVisibilityChange);
  });

  onDestroy(() => {
    cancelSettling();
    if (activeSessionToken !== null) {
      sharedOverlayCoordinator.popOverlay(overlayId, activeSessionToken);
      activeSessionToken = null;
      onSessionChange?.(null);
    }
  });

  function setDetent(next: Detent): void {
    cancelSettling();
    detent = next;
    triggerHaptic("tick");
  }

  function onHandlePointerDown(e: PointerEvent): void {
    // 锁单指：第二指触控直接忽略，防跳变
    if (activePointerId !== null) return;
    if (e.clientX < EDGE_DEADZONE || e.clientX > window.innerWidth - EDGE_DEADZONE) return;
    cancelSettling();
    activePointerId = e.pointerId;
    dragStartY = e.clientY;
    dragDeltaY = 0;
    dragSamples = [{ y: e.clientY, t: sampleNow() }];
    try {
      (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
    } catch {
      /* 合成事件容错 */
    }
  }

  function onHandlePointerMove(e: PointerEvent): void {
    if (dragStartY === null || activePointerId === null || e.pointerId !== activePointerId) return;
    pushDragSample(dragSamples, e.clientY);
    dragDeltaY = applyDragBounds(e.clientY - dragStartY);
  }

  function onHandlePointerUp(e: PointerEvent): void {
    if (dragStartY === null || activePointerId === null || e.pointerId !== activePointerId) return;
    const dy = dragDeltaY;
    const vy = velocityFromSamples(dragSamples);
    activePointerId = null;
    dragStartY = null;
    dragDeltaY = 0;
    dragSamples = [];
    settleDrag(dy, vy);
  }

  function onHandlePointerCancel(e: PointerEvent): void {
    if (activePointerId !== null && e.pointerId !== activePointerId) return;
    activePointerId = null;
    dragStartY = null;
    dragDeltaY = 0;
    dragSamples = [];
  }
</script>

{#if open}
  <div
    bind:this={dialogEl}
    class="fixed inset-0 z-50 flex flex-col justify-end"
    style="background-color: var(--scrim);"
    role="dialog"
    aria-modal="true"
    aria-label={title}
    data-testid={testId}
    data-detent={detent}
    data-overlay-session={activeSessionToken ?? ""}
    data-drag-delta-y={Math.round(dragDeltaY)}
  >
    <button
      type="button"
      class="flex-1 w-full cursor-default"
      aria-label="关闭抽屉"
      onclick={onClose}
    ></button>

    <!-- 外框：固定 92dvh，不裁切 overflow，仅承载 GPU transform 与底部裙摆 -->
    <div
      bind:this={panelEl}
      class="w-full flex flex-col relative rounded-t-[28px]"
      class:is-dragging={isDragging || isSettling}
      style="
        background-color: var(--surface);
        --detent-y: {detentY};
        --drag-y: {dragDeltaY}px;
        --kb-offset: {kbOffset}px;
        height: {mode === 'tray' ? 'auto' : 'min(92dvh, calc(100dvh - var(--kb-offset, 0px) - 12px))'};
        max-height: min(92dvh, calc(100dvh - var(--kb-offset, 0px) - 12px));
        box-shadow: inset 0 1px 0 var(--specular-lip), var(--card-shadow);
      "
      data-sheet-panel
      data-mode={mode}
    >
      <!-- 内层裁切壳：承载液态玻璃拉手条与滚动体 -->
      <div
        class="rounded-t-[28px] border-t overflow-hidden flex flex-col flex-1 min-h-0"
        style="border-color: var(--hairline-strong);"
      >
        <!-- 顶部液态磨砂拉手与标题条（规范唯一允许的第二处精准磨砂位） -->
        <div class="liquid-glass border-b shrink-0" data-sheet-glass-handle>
          <div
            role="separator"
            aria-orientation="horizontal"
            aria-label="拖动调整抽屉高度"
            class="mx-6 flex flex-col items-center pt-2.5 pb-1 select-none"
            style="touch-action: none;"
            onpointerdown={onHandlePointerDown}
            onpointermove={onHandlePointerMove}
            onpointerup={onHandlePointerUp}
            onpointercancel={onHandlePointerCancel}
          >
            <div class="h-1 w-10 rounded-full" style="background-color: var(--hairline-strong);"></div>
          </div>

          <div class="flex items-center justify-between gap-2 px-4 pb-2.5">
            {#if headerLeading}
              <div class="shrink-0">{@render headerLeading()}</div>
            {/if}
            <div class="min-w-0 flex-1">
              <h2 class="text-[15.5px] font-semibold truncate" style="color: var(--ink);">{title}</h2>
              {#if subtitle}
                <p class="text-[12px] truncate" style="color: var(--ink-secondary);">{subtitle}</p>
              {/if}
            </div>
            <div class="flex items-center gap-1 shrink-0">
              {#if mode !== "tray"}
                <button
                  type="button"
                  class="touch-target rounded-full m3-effects"
                  style="color: var(--ink-secondary);"
                  onclick={() => setDetent(detent === 92 ? 65 : 92)}
                  aria-label={detent === 92 ? "收窄抽屉高度" : "展开抽屉至全屏"}
                  data-sheet-detent-toggle
                >
                  {#if detent === 92}
                    <svg class="pointer-events-none" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision">
                      <path d="m7 10 5 5 5-5" />
                    </svg>
                  {:else}
                    <svg class="pointer-events-none" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision">
                      <path d="m7 14 5-5 5 5" />
                    </svg>
                  {/if}
                </button>
              {/if}
              <button
                type="button"
                class="touch-target rounded-full m3-effects"
                style="color: var(--ink-secondary);"
                onclick={onClose}
                aria-label="关闭"
                data-sheet-close
              >
                <svg class="pointer-events-none" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" shape-rendering="geometricPrecision">
                  <path d="M18 6 6 18M6 6l12 12" />
                </svg>
              </button>
            </div>
          </div>
        </div>

        <!-- 滚动内容区（严禁磨砂，绑定非被动 touch 顶沿门控） -->
        <div
          bind:this={scrollEl}
          class="flex-1 overflow-y-auto px-4 pt-3"
          style="padding-bottom: {scrollBottomPad};"
          data-sheet-scroll-body
        >
          {@render children()}
        </div>
      </div>
    </div>
  </div>
{/if}
