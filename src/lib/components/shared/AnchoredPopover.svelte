<!--
  Anchor Vault v0.8 · R5.2b 第一梯队原语：AnchoredPopover（智能象限翻转锚点浮层）
  - 全局单实例互斥：打开新浮层时自动收起已展开的其他浮层，杜绝同屏双浮层并存
  - 智能象限翻转：打开时自动测量视口边距，越界时自动翻转上下/左右象限并动态切换 transform-origin
  - 仅操作 transform (translate3d + scale) 与 opacity，无毛玻璃滤镜，完整支持 prefers-reduced-motion
  - 自动响应外部点击与 Escape 关闭；日间版沿用 0px 炭黑硬墨印阴影
-->
<script module lang="ts">
  let activePopoverId: symbol | null = null;
  let activePopoverClose: (() => void) | null = null;
</script>

<script lang="ts">
  import { onDestroy, tick, type Snippet } from "svelte";
  import { sharedOverlayCoordinator } from "../../shared-ux/shared-ui";
  import { appState } from "../../stores/appState.svelte";

  type Placement = "bottom-start" | "bottom-end" | "top-start" | "top-end";

  interface Props {
    open: boolean;
    onClose: () => void;
    placement?: Placement;
    width?: string;
    ariaLabel?: string;
    /** Wave 3 非敏悬停预览：hover 时由指针悬停（延迟后）开合，click 时沿用受控 open 语义 */
    triggerMode?: "click" | "hover";
    hoverDelayMs?: number;
    /** 默认 false：锁屏 / 全防窥（⌘.）态硬禁悬停预览，仅显式 opt-in 才放行 */
    allowHoverWhenMasked?: boolean;
    trigger: Snippet;
    content: Snippet;
  }

  let {
    open = false,
    onClose,
    placement = "bottom-start",
    width = "280px",
    ariaLabel = "Anchored details",
    triggerMode = "click",
    hoverDelayMs = 180,
    allowHoverWhenMasked = false,
    trigger,
    content,
  }: Props = $props();

  // ---- Wave 3 非敏悬停预览态（仅 hover 模式生效，click 模式行为零变更） ----
  let hoverOpen = $state(false);
  let hoverTimer: ReturnType<typeof setTimeout> | null = null;
  const hoverHardBlocked = $derived(
    triggerMode === "hover" &&
      !allowHoverWhenMasked &&
      (appState.locked || appState.mask || appState.maskingMode === "full"),
  );
  const isOpen = $derived(triggerMode === "hover" ? hoverOpen && !hoverHardBlocked : open);

  function clearHoverTimer(): void {
    if (hoverTimer) {
      clearTimeout(hoverTimer);
      hoverTimer = null;
    }
  }

  function closeCurrent(): void {
    clearHoverTimer();
    if (triggerMode === "hover") {
      hoverOpen = false;
    } else {
      onClose();
    }
  }

  function onHoverEnter(): void {
    if (triggerMode !== "hover" || hoverHardBlocked || appState.locked) return;
    clearHoverTimer();
    hoverTimer = setTimeout(() => {
      hoverTimer = null;
      if (!hoverHardBlocked && !appState.locked) hoverOpen = true;
    }, Math.max(0, hoverDelayMs));
  }

  function onHoverLeave(): void {
    clearHoverTimer();
    if (triggerMode === "hover") hoverOpen = false;
  }

  // 硬安全门禁：进入锁屏 / 全防窥态瞬间取消待定悬停并立即关闭已开预览。
  $effect(() => {
    if (hoverHardBlocked) {
      clearHoverTimer();
      if (hoverOpen) hoverOpen = false;
      if (triggerMode === "hover" && open) onClose();
    }
  });

  const instanceId = Symbol("anchored-popover");
  const overlayId = `anchored-popover:${Math.random().toString(36).slice(2, 8)}`;

  // Top-Layer Popover API + CSS Anchor Positioning 渐进增强；旧内核平滑回退到 JS 翻边计算。
  const supportsAnchor =
    typeof window !== "undefined" &&
    typeof CSS !== "undefined" &&
    typeof CSS.supports === "function" &&
    CSS.supports("anchor-name: --av") &&
    typeof HTMLElement !== "undefined" &&
    "showPopover" in HTMLElement.prototype;
  const anchorName = `--av-ap-${Math.random().toString(36).slice(2, 8)}`;

  let rootEl: HTMLElement | null = null;
  let fallbackPanelEl = $state<HTMLElement | null>(null);
  let nativePanelEl = $state<HTMLElement | null>(null);
  const activePanelEl = $derived(supportsAnchor ? nativePanelEl : fallbackPanelEl);
  let nativeMounted = $state(false);
  let nativeCloseTimer: ReturnType<typeof setTimeout> | null = null;
  let resolvedPlacement = $state<Placement>("bottom-start");

  function clearNativeCloseTimer(): void {
    if (nativeCloseTimer) {
      clearTimeout(nativeCloseTimer);
      nativeCloseTimer = null;
    }
  }

  // 原生 popover 打开：挂载面板后调用 showPopover() 跃升 Top-Layer。
  $effect(() => {
    if (!supportsAnchor || !isOpen) return;
    clearNativeCloseTimer();
    nativeMounted = true;
    void tick().then(() => {
      if (!isOpen || !nativePanelEl) return;
      if (!nativePanelEl.matches(":popover-open")) {
        try {
          nativePanelEl.showPopover();
        } catch {
          // showPopover 失败时保持已挂载 DOM，不阻断内容渲染。
        }
      }
    });
  });

  // 原生 popover 关闭：hidePopover() 触发 allow-discrete 退场，动画结束后卸载内容。
  $effect(() => {
    if (!supportsAnchor || isOpen || !nativeMounted) return;
    if (nativePanelEl?.matches(":popover-open")) {
      try {
        nativePanelEl.hidePopover();
      } catch {
        // hidePopover 失败时仍按定时器卸载，保证不残留浮层。
      }
    }
    clearNativeCloseTimer();
    nativeCloseTimer = setTimeout(() => {
      nativeMounted = false;
      nativeCloseTimer = null;
    }, 190);
  });

  $effect(() => {
    const containerEl = activePanelEl;
    if (!isOpen || !containerEl) return;
    const tok = sharedOverlayCoordinator.pushOverlay({
      id: overlayId,
      containerEl,
      triggersStageRetreat: false,
      onRequestClose: closeCurrent,
    });
    return () => {
      sharedOverlayCoordinator.popOverlay(overlayId, tok);
    };
  });

  const originMap: Record<Placement, string> = {
    "bottom-start": "top left",
    "bottom-end": "top right",
    "top-start": "bottom left",
    "top-end": "bottom right",
  };

  function resolveQuadrant() {
    resolvedPlacement = placement;
    if (supportsAnchor) return;
    if (!rootEl || !fallbackPanelEl || typeof window === "undefined") return;
    const anchor = rootEl.getBoundingClientRect();
    const panel = fallbackPanelEl.getBoundingClientRect();
    const pad = 12;

    let vertical: "top" | "bottom" = placement.startsWith("top") ? "top" : "bottom";
    let horizontal: "start" | "end" = placement.endsWith("end") ? "end" : "start";

    if (vertical === "bottom" && anchor.bottom + panel.height + pad > window.innerHeight && anchor.top - panel.height - pad > 0) {
      vertical = "top";
    } else if (vertical === "top" && anchor.top - panel.height - pad < 0 && anchor.bottom + panel.height + pad < window.innerHeight) {
      vertical = "bottom";
    }

    if (horizontal === "start" && anchor.left + panel.width + pad > window.innerWidth && anchor.right - panel.width > pad) {
      horizontal = "end";
    } else if (horizontal === "end" && anchor.right - panel.width < pad && anchor.left + panel.width + pad < window.innerWidth) {
      horizontal = "start";
    }

    resolvedPlacement = `${vertical}-${horizontal}` as Placement;
  }

  function onDocPointerDown(e: PointerEvent) {
    if (!isOpen || !rootEl) return;
    if (!rootEl.contains(e.target as Node)) {
      closeCurrent();
    }
  }

  function onDocKeydown(e: KeyboardEvent) {
    if (!isOpen) return;
    if (e.key === "Escape") {
      e.stopPropagation();
      closeCurrent();
    }
  }

  $effect(() => {
    if (!isOpen) {
      if (activePopoverId === instanceId) {
        activePopoverId = null;
        activePopoverClose = null;
      }
      return;
    }

    // 全局单实例互斥：打开本浮层前先关闭其他已展开浮层
    if (activePopoverId && activePopoverId !== instanceId) {
      const prevClose = activePopoverClose;
      activePopoverId = null;
      activePopoverClose = null;
      prevClose?.();
    }
    activePopoverId = instanceId;
    activePopoverClose = closeCurrent;

    resolvedPlacement = placement;
    void tick().then(resolveQuadrant);
    document.addEventListener("pointerdown", onDocPointerDown, true);
    document.addEventListener("keydown", onDocKeydown, true);
    window.addEventListener("resize", resolveQuadrant);
    return () => {
      document.removeEventListener("pointerdown", onDocPointerDown, true);
      document.removeEventListener("keydown", onDocKeydown, true);
      window.removeEventListener("resize", resolveQuadrant);
    };
  });

  onDestroy(() => {
    clearHoverTimer();
    clearNativeCloseTimer();
    hoverOpen = false;
    if (nativePanelEl?.matches(":popover-open")) {
      try {
        nativePanelEl.hidePopover();
      } catch {
        // ignore
      }
    }
    if (activePopoverId === instanceId) {
      activePopoverId = null;
      activePopoverClose = null;
    }
  });
</script>

<!-- svelte-ignore a11y_no_static_element_interactions -->
<span
  bind:this={rootEl}
  class="anchored-popover-root"
  style={supportsAnchor ? `anchor-scope:${anchorName};` : undefined}
  onmouseenter={triggerMode === "hover" ? onHoverEnter : undefined}
  onmouseleave={triggerMode === "hover" ? onHoverLeave : undefined}
>
  <span class="ap-anchor" style={supportsAnchor ? `anchor-name:${anchorName};` : undefined}>
    {@render trigger()}
  </span>

  {#if supportsAnchor}
    {#if nativeMounted}
      <div
        bind:this={nativePanelEl}
        popover="manual"
        class="ap-panel ap-native ap-{resolvedPlacement}"
        style={`width:${width}; position-anchor:${anchorName}; transform-origin:${originMap[resolvedPlacement]};`}
        role="dialog"
        aria-label={ariaLabel}
      >
        {@render content()}
      </div>
    {/if}
  {:else if isOpen}
    <div
      bind:this={fallbackPanelEl}
      class="ap-panel ap-{resolvedPlacement}"
      style={`width:${width}; transform-origin:${originMap[resolvedPlacement]};`}
      role="dialog"
      aria-label={ariaLabel}
    >
      {@render content()}
    </div>
  {/if}
</span>

<style>
  .anchored-popover-root {
    position: relative;
    display: inline-flex;
    align-items: center;
  }

  .ap-anchor {
    display: inline-flex;
    align-items: center;
  }

  .ap-panel {
    position: absolute;
    z-index: 80;
    background: var(--bg-2);
    border: 1px solid var(--l-2);
    border-radius: var(--r-surface, 10px);
    padding: 10px 12px;
    color: var(--t-1);
    box-shadow: 0 10px 26px rgba(0, 0, 0, 0.36), 0 2px 6px rgba(0, 0, 0, 0.2);
    transition: opacity var(--av-t2, 165ms) ease, transform var(--av-t2, 165ms) ease;
    animation: ap-detent-in 140ms var(--ease-detent, cubic-bezier(0.22, 1, 0.36, 1)) both;
  }

  .ap-bottom-start { top: calc(100% + 6px); left: 0; }
  .ap-bottom-end   { top: calc(100% + 6px); right: 0; }
  .ap-top-start    { bottom: calc(100% + 6px); left: 0; }
  .ap-top-end      { bottom: calc(100% + 6px); right: 0; }

  @supports (anchor-name: --av) {
    .ap-panel.ap-native[popover] {
      position: fixed;
      inset: auto;
      margin: 0;
      overflow: visible;
      animation: none;
      opacity: 0;
      transform: translate3d(0, -4px, 0) scale(0.98);
      transition-property: opacity, transform, display, overlay;
      transition-duration: var(--av-t2, 165ms);
      transition-timing-function: ease;
      transition-behavior: allow-discrete;
      position-try-fallbacks: flip-block, flip-inline;
    }

    .ap-panel.ap-native[popover]:popover-open {
      opacity: 1;
      transform: translate3d(0, 0, 0) scale(1);
    }

    @starting-style {
      .ap-panel.ap-native[popover]:popover-open {
        opacity: 0;
        transform: translate3d(0, -4px, 0) scale(0.98);
      }
    }

    .ap-panel.ap-native.ap-bottom-start { top: calc(anchor(bottom) + 6px); left: anchor(left); }
    .ap-panel.ap-native.ap-bottom-end   { top: calc(anchor(bottom) + 6px); right: anchor(right); }
    .ap-panel.ap-native.ap-top-start    { bottom: calc(anchor(top) + 6px); left: anchor(left); }
    .ap-panel.ap-native.ap-top-end      { bottom: calc(anchor(top) + 6px); right: anchor(right); }
  }

  :global(html[data-theme="light"]) .ap-panel {
    border: 1px solid var(--t-1);
    box-shadow: 0 8px 22px rgba(26, 25, 23, 0.12), 0 1px 3px rgba(26, 25, 23, 0.08);
  }

  @keyframes ap-detent-in {
    from {
      opacity: 0;
      transform: translate3d(0, -4px, 0) scale(0.98);
    }
    to {
      opacity: 1;
      transform: translate3d(0, 0, 0) scale(1);
    }
  }

  @media (prefers-reduced-motion: reduce) {
    .ap-panel {
      animation: none !important;
      transition: none !important;
    }
  }
</style>
