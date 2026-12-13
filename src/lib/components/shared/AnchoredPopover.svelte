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

  type Placement = "bottom-start" | "bottom-end" | "top-start" | "top-end";

  interface Props {
    open: boolean;
    onClose: () => void;
    placement?: Placement;
    width?: string;
    ariaLabel?: string;
    trigger: Snippet;
    content: Snippet;
  }

  let {
    open = false,
    onClose,
    placement = "bottom-start",
    width = "280px",
    ariaLabel = "Anchored details",
    trigger,
    content,
  }: Props = $props();

  const instanceId = Symbol("anchored-popover");
  const overlayId = `anchored-popover:${Math.random().toString(36).slice(2, 8)}`;

  $effect(() => {
    if (open) {
      const tok = sharedOverlayCoordinator.pushOverlay({
        id: overlayId,
        containerEl: panelEl,
        triggersStageRetreat: false,
        onRequestClose: onClose,
      });
      return () => {
        sharedOverlayCoordinator.popOverlay(overlayId, tok);
      };
    }
  });
  let rootEl: HTMLElement | null = null;
  let panelEl = $state<HTMLElement | null>(null);
  let resolvedPlacement = $state<Placement>("bottom-start");

  const originMap: Record<Placement, string> = {
    "bottom-start": "top left",
    "bottom-end": "top right",
    "top-start": "bottom left",
    "top-end": "bottom right",
  };

  function resolveQuadrant() {
    resolvedPlacement = placement;
    if (!rootEl || !panelEl || typeof window === "undefined") return;
    const anchor = rootEl.getBoundingClientRect();
    const panel = panelEl.getBoundingClientRect();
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
    if (!open || !rootEl) return;
    if (!rootEl.contains(e.target as Node)) {
      onClose();
    }
  }

  function onDocKeydown(e: KeyboardEvent) {
    if (!open) return;
    if (e.key === "Escape") {
      e.stopPropagation();
      onClose();
    }
  }

  $effect(() => {
    if (!open) {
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
    activePopoverClose = onClose;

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
    if (activePopoverId === instanceId) {
      activePopoverId = null;
      activePopoverClose = null;
    }
  });
</script>

<span bind:this={rootEl} class="anchored-popover-root">
  {@render trigger()}

  {#if open}
    <div
      bind:this={panelEl}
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

  .ap-panel {
    position: absolute;
    z-index: 80;
    background: var(--bg-2);
    border: 1px solid var(--l-2);
    border-radius: 3px;
    padding: 10px 12px;
    color: var(--t-1);
    box-shadow: 0 10px 26px rgba(0, 0, 0, 0.42);
    animation: ap-detent-in 140ms var(--ease-detent, cubic-bezier(0.22, 1, 0.36, 1)) both;
    will-change: transform, opacity;
  }

  .ap-bottom-start { top: calc(100% + 6px); left: 0; }
  .ap-bottom-end   { top: calc(100% + 6px); right: 0; }
  .ap-top-start    { bottom: calc(100% + 6px); left: 0; }
  .ap-top-end      { bottom: calc(100% + 6px); right: 0; }

  :global(html[data-theme="light"]) .ap-panel {
    border: 1px solid var(--t-1);
    box-shadow: 2px 3px 0 #1A1917;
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
    }
  }
</style>
