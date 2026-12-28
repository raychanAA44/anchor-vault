<script lang="ts">
  import type { Snippet } from "svelte";
  import { PHYSICS_TIMING_MS } from "@anchor/shared-tokens";

  let {
    viewKey = 0,
    direction = "forward",
    testId = "tray-morph-viewport",
    children,
  }: {
    viewKey?: string | number;
    direction?: "forward" | "back";
    testId?: string;
    children: Snippet;
  } = $props();

  let innerEl = $state<HTMLDivElement | null>(null);
  let measuredHeight = $state<number | null>(null);
  let transitionsEnabled = $state(false);

  // 单一 ResizeObserver 监听内部容器 borderBoxSize[0].blockSize，只写外框高度，绝不回写被观测子元素
  $effect(() => {
    const target = innerEl;
    if (!target || typeof ResizeObserver === "undefined") return;
    let firstObservation = true;
    const observer = new ResizeObserver((entries) => {
      const entry = entries[0];
      if (!entry) return;
      const borderBox = entry.borderBoxSize?.[0];
      const blockSize = borderBox ? borderBox.blockSize : entry.contentRect.height;
      measuredHeight = Math.round(blockSize);
      if (firstObservation) {
        firstObservation = false;
        requestAnimationFrame(() => {
          transitionsEnabled = true;
        });
      }
    });
    observer.observe(target);
    return () => observer.disconnect();
  });
</script>

<div
  class="tray-morph-frame relative w-full overflow-hidden"
  style="
    height: {measuredHeight !== null ? `${measuredHeight}px` : 'auto'};
    transition: {transitionsEnabled
      ? `height ${PHYSICS_TIMING_MS.T3Mobile}ms var(--av-spring-mobile, cubic-bezier(0.18, 0.96, 0.28, 1))`
      : 'none'};
  "
  data-testid={testId}
  data-tray-morph-viewport
>
  <div bind:this={innerEl} class="w-full">
    {#key viewKey}
      <div class="tray-morph-view" class:is-back={direction === "back"} data-view-key={viewKey}>
        {@render children()}
      </div>
    {/key}
  </div>
</div>

<style>
  .tray-morph-frame {
    will-change: height;
  }

  .tray-morph-view {
    animation: trayMorphIn var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)) both;
  }

  .tray-morph-view.is-back {
    --tray-morph-shift: -6px;
  }

  @keyframes trayMorphIn {
    from {
      opacity: 0;
      transform: translate3d(var(--tray-morph-shift, 6px), 0, 0);
    }
    to {
      opacity: 1;
      transform: translate3d(0, 0, 0);
    }
  }

  @keyframes trayMorphFade {
    from {
      opacity: 0;
    }
    to {
      opacity: 1;
    }
  }

  @media (prefers-reduced-motion: reduce) {
    .tray-morph-frame {
      transition: none !important;
    }

    .tray-morph-view {
      animation-name: trayMorphFade;
    }
  }
</style>
