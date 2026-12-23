<script lang="ts">
  import { onDestroy, type Snippet } from "svelte";
  import { sharedOverlayCoordinator } from "@anchor/shared-ui";
  import { triggerHaptic } from "@mobile/native/androidBridge";

  type Detent = 38 | 65 | 92;

  let {
    open = false,
    title = "",
    subtitle = "",
    initialDetent = 65 as Detent,
    onClose,
    onSessionChange,
    testId = "detent-sheet",
    children,
  }: {
    open: boolean;
    title: string;
    subtitle?: string;
    initialDetent?: Detent;
    onClose: () => void;
    onSessionChange?: (token: number | null) => void;
    testId?: string;
    children: Snippet;
  } = $props();

  let detent = $state<Detent>(65);
  let dragStartY = $state<number | null>(null);
  let dragDeltaY = $state(0);
  let dialogEl = $state<HTMLDivElement | null>(null);
  let scrollEl = $state<HTMLDivElement | null>(null);
  let activeSessionToken = $state<number | null>(null);

  const overlayId = $derived(`sheet:${testId}`);
  // WO-UX-W1-01 · 拖拽跟手期临时停用过渡，松手回弹恢复 `m3-spatial` 既有弹簧曲线
  const isDragging = $derived(dragStartY !== null || dragDeltaY !== 0);

  // 接入全局 OverlayCoordinator：主舞台退避、下层 inert、Esc 退栈与关闭焦点还原
  $effect(() => {
    if (open && dialogEl) {
      detent = initialDetent;
      dragStartY = null;
      dragDeltaY = 0;
      const token = sharedOverlayCoordinator.pushOverlay({
        id: overlayId,
        containerEl: dialogEl,
        invokerEl: document.activeElement instanceof HTMLElement ? document.activeElement : null,
        dismissibleByEsc: true,
        triggersStageRetreat: true,
        onRequestClose: () => {
          onClose();
        },
      });
      activeSessionToken = token;
      onSessionChange?.(token);
      return () => {
        sharedOverlayCoordinator.popOverlay(overlayId, token);
        if (activeSessionToken === token) {
          activeSessionToken = null;
          onSessionChange?.(null);
        }
      };
    }
    return undefined;
  });

  // Phase 0 红线：滚动内容区绑定非被动 { passive: false } touch 顶沿门控
  $effect(() => {
    if (!open || !scrollEl) return;
    const el = scrollEl;
    let startX = 0;
    let startY = 0;
    let startScrollTop = 0;
    let lock: "none" | "pending" | "scroll" | "sheet" = "none";

    const resetTouch = (): void => {
      lock = "none";
      dragDeltaY = 0;
    };

    const onTouchStart = (e: TouchEvent): void => {
      if (e.touches.length !== 1) {
        resetTouch();
        return;
      }
      const t = e.touches[0];
      // 左右 24dp 物理边缘死区保护 Android 16 预测性返回
      if (t.clientX < 24 || t.clientX > window.innerWidth - 24) {
        lock = "none";
        return;
      }
      startX = t.clientX;
      startY = t.clientY;
      startScrollTop = el.scrollTop;
      lock = startScrollTop > 0 ? "scroll" : "pending";
    };

    const onTouchMove = (e: TouchEvent): void => {
      if (lock === "none" || lock === "scroll" || e.touches.length !== 1) return;
      const t = e.touches[0];
      // 若列表已发生滚动（scrollTop > 0），严禁拦截，全权交由原生滚动消费
      if (startScrollTop > 0 || el.scrollTop > 0) {
        lock = "scroll";
        dragDeltaY = 0;
        return;
      }
      const dx = t.clientX - startX;
      const dy = t.clientY - startY;
      if (lock === "pending") {
        if (Math.abs(dx) < 8 && Math.abs(dy) < 8) return;
        if (dy > 0 && Math.abs(dy) > Math.abs(dx) && el.scrollTop <= 0) {
          lock = "sheet";
        } else {
          lock = "scroll";
          return;
        }
      }
      if (lock === "sheet") {
        if (e.cancelable) e.preventDefault();
        dragDeltaY = Math.max(0, Math.min(320, dy));
      }
    };

    const onTouchEnd = (): void => {
      if (lock === "sheet") {
        const dy = dragDeltaY;
        resetTouch();
        if (dy >= 140) {
          triggerHaptic("tick");
          onClose();
        } else if (dy >= 72) {
          if (detent === 92) setDetent(65);
          else if (detent === 65) setDetent(38);
          else onClose();
        }
      } else {
        resetTouch();
      }
    };

    const onTouchCancel = (): void => {
      resetTouch();
    };

    el.addEventListener("touchstart", onTouchStart, { passive: false });
    el.addEventListener("touchmove", onTouchMove, { passive: false });
    el.addEventListener("touchend", onTouchEnd, { passive: false });
    el.addEventListener("touchcancel", onTouchCancel, { passive: false });

    return () => {
      el.removeEventListener("touchstart", onTouchStart);
      el.removeEventListener("touchmove", onTouchMove);
      el.removeEventListener("touchend", onTouchEnd);
      el.removeEventListener("touchcancel", onTouchCancel);
      resetTouch();
    };
  });

  onDestroy(() => {
    if (activeSessionToken !== null) {
      sharedOverlayCoordinator.popOverlay(overlayId, activeSessionToken);
      activeSessionToken = null;
      onSessionChange?.(null);
    }
  });

  function setDetent(next: Detent): void {
    detent = next;
    triggerHaptic("tick");
  }

  function onHandlePointerDown(e: PointerEvent): void {
    if (e.clientX < 24 || e.clientX > window.innerWidth - 24) return;
    dragStartY = e.clientY;
    dragDeltaY = 0;
    try {
      (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
    } catch {
      /* 合成事件容错 */
    }
  }

  function onHandlePointerMove(e: PointerEvent): void {
    if (dragStartY === null) return;
    dragDeltaY = Math.max(-180, Math.min(240, e.clientY - dragStartY));
  }

  function onHandlePointerCancel(): void {
    dragStartY = null;
    dragDeltaY = 0;
  }

  function onHandlePointerUp(): void {
    if (dragStartY === null) return;
    const dy = dragDeltaY;
    dragStartY = null;
    dragDeltaY = 0;
    if (dy >= 140) {
      onClose();
    } else if (dy > 84) {
      if (detent === 92) setDetent(65);
      else if (detent === 65) setDetent(38);
      else onClose();
    } else if (dy < -64) {
      if (detent === 38) setDetent(65);
      else if (detent === 65) setDetent(92);
    }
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

    <div
      class="sheet-enter m3-spatial w-full flex flex-col rounded-t-[28px] border-t overflow-hidden"
      style="
        background-color: var(--surface);
        border-color: var(--hairline-strong);
        max-height: {detent}dvh;
        min-height: {Math.min(detent, 42)}dvh;
        transform: translateY({dragDeltaY}px);
        transition: {isDragging ? "none" : ""};
        box-shadow: inset 0 1px 0 var(--specular-lip), var(--card-shadow);
        padding-bottom: calc(12px + var(--safe-bottom));
      "
      data-sheet-panel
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
          <div class="min-w-0 flex-1">
            <h2 class="text-[15.5px] font-semibold truncate" style="color: var(--ink);">{title}</h2>
            {#if subtitle}
              <p class="text-[12px] truncate" style="color: var(--ink-secondary);">{subtitle}</p>
            {/if}
          </div>
          <div class="flex items-center gap-1 shrink-0">
            <button
              type="button"
              class="touch-target rounded-full m3-effects"
              style="color: var(--ink-secondary);"
              onclick={() => setDetent(detent === 92 ? 65 : 92)}
              aria-label={detent === 92 ? "收窄抽屉高度" : "展开抽屉至全屏"}
              data-sheet-detent-toggle
            >
              {#if detent === 92}
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision">
                  <path d="m7 10 5 5 5-5" />
                </svg>
              {:else}
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision">
                  <path d="m7 14 5-5 5 5" />
                </svg>
              {/if}
            </button>
            <button
              type="button"
              class="touch-target rounded-full m3-effects"
              style="color: var(--ink-secondary);"
              onclick={onClose}
              aria-label="关闭"
              data-sheet-close
            >
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" shape-rendering="geometricPrecision">
                <path d="M18 6 6 18M6 6l12 12" />
              </svg>
            </button>
          </div>
        </div>
      </div>

      <!-- 滚动内容区（严禁磨砂，绑定非被动 touch 顶沿门控） -->
      <div
        bind:this={scrollEl}
        class="flex-1 overflow-y-auto px-4 pt-3 pb-2"
        data-sheet-scroll-body
      >
        {@render children()}
      </div>
    </div>
  </div>
{/if}
