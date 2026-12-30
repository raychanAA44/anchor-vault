<!--
  Anchor Vault · Wave D4 · 零依赖 Top-Layer 下拉选择原语（AnchoredSelect）
  - 复用 AnchoredPopover（Top-Layer Native Popover + CSS Anchor Positioning + 几何回退）
  - 零毛玻璃 / 零本地存储 / 双主题 WCAG AA，统一细折线箭头与暖金选中标记
  - 完整 combobox / listbox 键盘流：ArrowDown / ArrowUp / Home / End / Enter / Escape
-->
<script lang="ts">
  import { tick } from "svelte";
  import AnchoredPopover from "./AnchoredPopover.svelte";

  export interface AnchoredSelectOption {
    value: string;
    label: string;
    disabled?: boolean;
  }

  interface Props {
    options: AnchoredSelectOption[];
    value?: string;
    onchange?: (next: string) => void;
    placeholder?: string;
    disabled?: boolean;
    ariaLabel?: string;
    id?: string;
    class?: string;
    size?: "sm" | "md";
    [dataAttr: `data-${string}`]: string | boolean | undefined;
  }

  let {
    options,
    value = $bindable(""),
    onchange,
    placeholder = "—",
    disabled = false,
    ariaLabel = "Select",
    id,
    class: className = "",
    size = "md",
    ...rest
  }: Props = $props();

  const uid = Math.random().toString(36).slice(2, 8);
  const baseId = $derived(id ?? `anchored-select-${uid}`);
  const listboxId = $derived(`${baseId}-listbox`);

  let open = $state(false);
  let activeIndex = $state(-1);
  let panelWidth = $state("200px");
  let panelPlacement = $state<"bottom-start" | "bottom-end">("bottom-start");
  let triggerEl = $state<HTMLButtonElement | null>(null);
  let listEl = $state<HTMLDivElement | null>(null);
  let closeFocusOnClose = false;

  const selectedOption = $derived(options.find((opt) => opt.value === value));
  const displayLabel = $derived(selectedOption?.label ?? placeholder);

  function optionId(index: number): string {
    return `${baseId}-opt-${index}`;
  }

  function firstEnabled(from: number, step: 1 | -1): number {
    for (let i = from; i >= 0 && i < options.length; i += step) {
      if (!options[i]?.disabled) return i;
    }
    return -1;
  }

  function updatePanelMetrics(): void {
    const rect = triggerEl?.getBoundingClientRect();
    if (!rect || typeof window === "undefined") {
      panelWidth = "200px";
      panelPlacement = "bottom-start";
      return;
    }
    const maxWidth = Math.max(140, window.innerWidth - 24);
    const width = Math.min(Math.max(Math.round(rect.width), 168), maxWidth);
    panelWidth = `${width}px`;
    panelPlacement = rect.left + width > window.innerWidth - 12 ? "bottom-end" : "bottom-start";
  }

  function scrollActiveIntoView(): void {
    if (activeIndex < 0) return;
    void tick().then(() => {
      const nodes = listEl?.querySelectorAll<HTMLElement>('[role="option"]');
      nodes?.[activeIndex]?.scrollIntoView({ block: "nearest" });
    });
  }

  function openList(): void {
    if (disabled) return;
    closeFocusOnClose = false;
    updatePanelMetrics();
    const selectedIdx = options.findIndex((opt) => opt.value === value && !opt.disabled);
    activeIndex = selectedIdx >= 0 ? selectedIdx : firstEnabled(0, 1);
    open = true;
    scrollActiveIntoView();
  }

  function closeList(focusTrigger: boolean): void {
    closeFocusOnClose = false;
    if (!open) return;
    open = false;
    activeIndex = -1;
    if (focusTrigger) {
      void tick().then(() => triggerEl?.focus());
    }
  }

  function handlePopoverClose(): void {
    const shouldFocus = closeFocusOnClose;
    closeFocusOnClose = false;
    open = false;
    activeIndex = -1;
    if (shouldFocus) {
      void tick().then(() => triggerEl?.focus());
    }
  }

  function choose(next: string): void {
    closeFocusOnClose = false;
    const changed = next !== value;
    value = next;
    open = false;
    activeIndex = -1;
    if (changed) onchange?.(next);
    void tick().then(() => triggerEl?.focus());
  }

  function moveActive(delta: 1 | -1): void {
    if (options.length === 0) return;
    let idx = activeIndex;
    if (idx < 0) idx = delta > 0 ? -1 : options.length;
    for (let step = 0; step < options.length; step++) {
      idx = (idx + delta + options.length) % options.length;
      if (!options[idx]?.disabled) {
        activeIndex = idx;
        break;
      }
    }
    scrollActiveIntoView();
  }

  function handleTriggerClick(): void {
    if (disabled) return;
    if (open) closeList(false);
    else openList();
  }

  function handleKeydown(e: KeyboardEvent): void {
    if (disabled) return;
    switch (e.key) {
      case "ArrowDown": {
        e.preventDefault();
        if (!open) openList();
        else moveActive(1);
        break;
      }
      case "ArrowUp": {
        e.preventDefault();
        if (!open) openList();
        else moveActive(-1);
        break;
      }
      case "Home": {
        if (!open) return;
        e.preventDefault();
        activeIndex = firstEnabled(0, 1);
        scrollActiveIntoView();
        break;
      }
      case "End": {
        if (!open) return;
        e.preventDefault();
        activeIndex = firstEnabled(options.length - 1, -1);
        scrollActiveIntoView();
        break;
      }
      case "Enter":
      case " ": {
        e.preventDefault();
        if (!open) {
          openList();
        } else {
          const opt = options[activeIndex];
          if (opt && !opt.disabled) choose(opt.value);
        }
        break;
      }
      case "Escape": {
        if (!open) return;
        e.preventDefault();
        e.stopPropagation();
        closeFocusOnClose = false;
        closeList(true);
        break;
      }
      case "Tab": {
        if (open) closeList(false);
        break;
      }
    }
  }

  // Escape 在 document capture 阶段先于 AnchoredPopover 监听器执行，标记本次关闭需归还焦点。
  $effect(() => {
    if (!open) return;
    const onKeyCapture = (e: KeyboardEvent) => {
      if (e.key === "Escape") closeFocusOnClose = true;
    };
    window.addEventListener("keydown", onKeyCapture, true);
    return () => {
      closeFocusOnClose = false;
      window.removeEventListener("keydown", onKeyCapture, true);
    };
  });
</script>

<span class="as-root" class:as-disabled={disabled}>
  <AnchoredPopover
    {open}
    onClose={handlePopoverClose}
    placement={panelPlacement}
    width={panelWidth}
    ariaLabel={ariaLabel}
  >
    {#snippet trigger()}
      <button
        bind:this={triggerEl}
        {id}
        type="button"
        class="as-trigger as-{size} {className}"
        role="combobox"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={listboxId}
        aria-label={ariaLabel}
        aria-activedescendant={open && activeIndex >= 0 ? optionId(activeIndex) : undefined}
        {disabled}
        onclick={handleTriggerClick}
        onkeydown={handleKeydown}
        {...rest}
      >
        <span class="as-value" class:is-placeholder={!selectedOption}>{displayLabel}</span>
        <svg
          class="as-chevron"
          width="12"
          height="12"
          viewBox="0 0 16 16"
          fill="none"
          stroke="currentColor"
          stroke-width="1.7"
          stroke-linecap="round"
          stroke-linejoin="round"
          shape-rendering="geometricPrecision"
          aria-hidden="true"
        >
          <path d="M4 6.5 8 10.5 12 6.5" />
        </svg>
      </button>
    {/snippet}

    {#snippet content()}
      <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
      <div
        bind:this={listEl}
        id={listboxId}
        class="as-list"
        role="listbox"
        aria-label={ariaLabel}
        tabindex="-1"
        onkeydown={handleKeydown}
      >
        {#if options.length === 0}
          <div class="as-empty">{placeholder}</div>
        {:else}
          {#each options as opt, i (i)}
            <button
              type="button"
              id={optionId(i)}
              class="as-option"
              class:is-active={i === activeIndex}
              class:is-selected={opt.value === value}
              role="option"
              tabindex="-1"
              aria-selected={opt.value === value}
              aria-disabled={opt.disabled || undefined}
              disabled={opt.disabled}
              onmousedown={(e) => e.preventDefault()}
              onmouseenter={() => {
                if (!opt.disabled) activeIndex = i;
              }}
              onclick={() => {
                if (!opt.disabled) choose(opt.value);
              }}
            >
              <span class="as-option-label">{opt.label}</span>
              {#if opt.value === value}
                <svg
                  class="as-check"
                  width="12"
                  height="12"
                  viewBox="0 0 16 16"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="1.8"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                  shape-rendering="geometricPrecision"
                  aria-hidden="true"
                >
                  <path d="M3.5 8.5 6.5 11.5 12.5 4.5" />
                </svg>
              {/if}
            </button>
          {/each}
        {/if}
      </div>
    {/snippet}
  </AnchoredPopover>
</span>

<style>
  .as-root {
    display: inline-flex;
    width: 100%;
    min-width: 0;
  }

  .as-root :global(.anchored-popover-root),
  .as-root :global(.ap-anchor) {
    display: flex;
    width: 100%;
    min-width: 0;
  }

  .as-trigger {
    display: inline-flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    width: 100%;
    min-width: 0;
    border: 1px solid var(--l-2);
    border-radius: 7px;
    background: var(--bg-in);
    color: var(--t-1);
    font: inherit;
    text-align: left;
    cursor: pointer;
    outline: none;
    box-sizing: border-box;
    transition: border-color 140ms ease, background-color 140ms ease, color 140ms ease;
  }

  .as-trigger.as-md {
    height: 32px;
    padding: 0 9px;
    font-size: 12.5px;
  }

  .as-trigger.as-sm {
    height: 28px;
    padding: 0 7px;
    font-size: 11.5px;
  }

  .as-trigger:hover:not(:disabled) {
    border-color: var(--l-g);
  }

  .as-trigger:focus-visible {
    border-color: var(--gold);
    box-shadow: 0 0 0 2px color-mix(in srgb, var(--gold) 22%, transparent);
  }

  .as-trigger:disabled,
  .as-disabled .as-trigger {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .as-value {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .as-value.is-placeholder {
    color: var(--t-3);
  }

  .as-chevron {
    flex-shrink: 0;
    color: var(--t-3);
    transition: transform 140ms ease, color 140ms ease;
  }

  .as-trigger[aria-expanded="true"] .as-chevron {
    transform: rotate(180deg);
    color: var(--gold);
  }

  .as-list {
    display: flex;
    flex-direction: column;
    gap: 2px;
    max-height: 260px;
    overflow-y: auto;
    outline: none;
  }

  .as-empty {
    padding: 6px 8px;
    color: var(--t-3);
    font-size: 12px;
  }

  .as-option {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    width: 100%;
    min-height: 28px;
    padding: 5px 8px;
    border: 1px solid transparent;
    border-radius: 6px;
    background: transparent;
    color: var(--t-2);
    font: inherit;
    text-align: left;
    cursor: pointer;
    box-sizing: border-box;
  }

  .as-option.is-active {
    background: var(--act);
    color: var(--t-1);
  }

  .as-option.is-selected {
    color: var(--gold);
    font-weight: 600;
  }

  .as-option:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .as-option-label {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .as-check {
    flex-shrink: 0;
    color: var(--gold);
  }

  @media (prefers-reduced-motion: reduce) {
    .as-trigger,
    .as-chevron {
      transition: none !important;
    }
  }
</style>
