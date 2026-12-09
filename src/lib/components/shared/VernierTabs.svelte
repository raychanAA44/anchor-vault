<!--
  Anchor Vault v0.7 · R5.1.1 第一梯队原语：VernierTabs（游标卡尺滑轨）
  - 仅操作 transform (translate3d + scaleX) 与 opacity，严禁 left/width 布局动画
  - 完整响应 prefers-reduced-motion 与容器尺寸变化（ResizeObserver）
  - 支持左右方向键切换焦点与回车激活
-->
<script lang="ts">
  import { onDestroy, onMount, tick } from "svelte";
  import { prefersReducedMotion } from "../../motion/detent";

  export interface VernierTabItem {
    key: string;
    label: string;
    badge?: string | number;
    disabled?: boolean;
  }

  interface Props {
    items: VernierTabItem[];
    activeKey: string;
    onSelect: (key: string) => void;
    ariaLabel?: string;
    /** 紧凑模式（用于页内二级切栏）与顶栏标准模式 */
    size?: "nav" | "compact";
    /** 底部游标滑轨偏移（默认贴合元素底沿） */
    indicatorOffset?: number;
  }

  let {
    items,
    activeKey,
    onSelect,
    ariaLabel = "Navigation tabs",
    size = "nav",
    indicatorOffset = 0,
  }: Props = $props();

  let railEl: HTMLElement | null = null;
  let btnEls = new Map<string, HTMLButtonElement>();
  let indicatorX = $state(0);
  let indicatorW = $state(0);
  let ready = $state(false);
  let observer: ResizeObserver | null = null;

  function registerBtn(node: HTMLButtonElement, key: string) {
    btnEls.set(key, node);
    queueMicrotask(syncIndicator);
    return {
      update(nextKey: string) {
        if (nextKey !== key) {
          btnEls.delete(key);
          key = nextKey;
          btnEls.set(key, node);
        }
        queueMicrotask(syncIndicator);
      },
      destroy() {
        btnEls.delete(key);
      },
    };
  }

  function syncIndicator() {
    if (!railEl) return;
    const activeBtn = btnEls.get(activeKey);
    if (!activeBtn) {
      indicatorW = 0;
      return;
    }
    const inset = size === "nav" ? 12 : 6;
    const x = activeBtn.offsetLeft + inset;
    const w = Math.max(12, activeBtn.offsetWidth - inset * 2);
    indicatorX = x;
    indicatorW = w;
    if (!ready) ready = true;
  }

  function handleKeydown(e: KeyboardEvent, idx: number) {
    if (e.key !== "ArrowLeft" && e.key !== "ArrowRight" && e.key !== "Home" && e.key !== "End") {
      return;
    }
    e.preventDefault();
    const enabled = items.filter((it) => !it.disabled);
    if (enabled.length === 0) return;

    let nextIdx = idx;
    if (e.key === "ArrowRight") nextIdx = (idx + 1) % items.length;
    else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + items.length) % items.length;
    else if (e.key === "Home") nextIdx = 0;
    else if (e.key === "End") nextIdx = items.length - 1;

    const target = items[nextIdx];
    if (!target || target.disabled) return;
    onSelect(target.key);
    btnEls.get(target.key)?.focus();
  }

  $effect(() => {
    void activeKey;
    void items.length;
    void tick().then(syncIndicator);
  });

  onMount(() => {
    syncIndicator();
    if (typeof ResizeObserver !== "undefined" && railEl) {
      observer = new ResizeObserver(() => syncIndicator());
      observer.observe(railEl);
    }
  });

  onDestroy(() => {
    observer?.disconnect();
    observer = null;
  });
</script>

<div
  bind:this={railEl}
  class="vernier-tabs"
  class:is-compact={size === "compact"}
  role="tablist"
  aria-label={ariaLabel}
>
  {#each items as item, idx (item.key)}
    {@const isActive = item.key === activeKey}
    <button
      use:registerBtn={item.key}
      type="button"
      role="tab"
      class="vt-tab"
      class:is-active={isActive}
      aria-selected={isActive}
      aria-current={size === "nav" && isActive ? "page" : undefined}
      disabled={item.disabled}
      tabindex={isActive ? 0 : -1}
      onclick={() => { if (!item.disabled) onSelect(item.key); }}
      onkeydown={(e) => handleKeydown(e, idx)}
    >
      <span class="vt-label">{item.label}</span>
      {#if item.badge !== undefined && item.badge !== ""}
        <span class="vt-badge f-mono">{item.badge}</span>
      {/if}
    </button>
  {/each}

  <span
    class="vt-indicator"
    class:is-ready={ready && indicatorW > 0}
    class:no-motion={prefersReducedMotion()}
    style={`transform: translate3d(${indicatorX}px, ${indicatorOffset}px, 0) scaleX(${indicatorW});`}
    aria-hidden="true"
  ></span>
</div>

<style>
  .vernier-tabs {
    position: relative;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  .vernier-tabs.is-compact {
    gap: 2px;
    border-bottom: 1px solid var(--l-1);
  }

  .vt-tab {
    position: relative;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    border: none;
    background: transparent;
    color: var(--t-3);
    font-family: var(--font-sans);
    font-size: 0.96rem;
    font-weight: 500;
    padding: 6px 13px;
    cursor: pointer;
    letter-spacing: 0.03em;
    white-space: nowrap;
    flex-shrink: 0;
    transition: color 130ms var(--ease-detent, cubic-bezier(0.22, 1, 0.36, 1));
  }

  .vernier-tabs.is-compact .vt-tab {
    font-size: 0.86rem;
    padding: 5px 10px;
  }

  .vt-tab:hover:not(:disabled) {
    color: var(--t-1);
  }

  .vt-tab.is-active {
    color: var(--gold);
    font-weight: 600;
  }

  .vt-tab:disabled {
    opacity: 0.4;
    cursor: not-allowed;
  }

  .vt-tab:focus-visible {
    outline: 1px solid var(--gold);
    outline-offset: -1px;
    border-radius: 2px;
  }

  .vt-badge {
    font-size: 0.72rem;
    line-height: 1;
    padding: 2px 5px;
    border-radius: 2px;
    background: var(--bg-3);
    color: var(--t-3);
    border: 1px solid var(--l-1);
    font-variant-numeric: tabular-nums;
  }

  .vt-tab.is-active .vt-badge {
    color: var(--gold);
    border-color: var(--l-g);
    background: var(--act);
  }

  /* 纯合成层游标滑轨：1px 基础宽度 + scaleX(indicatorW) 零重排 */
  .vt-indicator {
    position: absolute;
    left: 0;
    bottom: -8px;
    width: 1px;
    height: 1.5px;
    background: var(--gold);
    transform-origin: left center;
    pointer-events: none;
    opacity: 0;
    will-change: transform, opacity;
    transition:
      transform 190ms var(--ease-detent, cubic-bezier(0.22, 1, 0.36, 1)),
      opacity 120ms ease;
  }

  .vernier-tabs.is-compact .vt-indicator {
    bottom: -1px;
  }

  .vt-indicator.is-ready {
    opacity: 1;
  }

  .vt-indicator.no-motion {
    transition: none;
  }

  @media (prefers-reduced-motion: reduce) {
    .vt-indicator,
    .vt-tab {
      transition: none !important;
    }
  }
</style>
