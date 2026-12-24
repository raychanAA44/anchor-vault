<!-- WO-UX-W2-01 · W2-02 Assignment Rules Toggle List 净化版
     通用规则开关清单：触感开关走 T2=165ms detent、新增行暖琥珀高亮硬压 T4=360ms 单次；
     仅过渡 transform/opacity/background-color/border-color，双主题语义色 + WCAG AA。 -->
<script lang="ts" module>
  export interface RuleToggleItem {
    id: string;
    title: string;
    subtitle?: string;
    conditions: string[];
    enabled: boolean;
    disabled?: boolean;
    lockedReason?: string;
    tone?: "default" | "warn" | "danger";
    isNew?: boolean;
    meta?: string;
  }
</script>

<script lang="ts">
  let {
    items,
    onToggle,
    onDelete,
    disabled = false,
    emptyText = "暂无规则",
    listLabel = "规则开关列表",
    emptyLabel = "暂无可切换规则",
  }: {
    items: RuleToggleItem[];
    onToggle?: (item: RuleToggleItem, nextEnabled: boolean) => void;
    onDelete?: (item: RuleToggleItem) => void;
    disabled?: boolean;
    emptyText?: string;
    listLabel?: string;
    emptyLabel?: string;
  } = $props();

  let announceText = $state("");

  function isRowDisabled(item: RuleToggleItem): boolean {
    return disabled || Boolean(item.disabled);
  }

  function handleToggle(item: RuleToggleItem): void {
    if (isRowDisabled(item)) {
      if (item.lockedReason) announceText = item.lockedReason;
      return;
    }
    const next = !item.enabled;
    announceText = `${item.title} ${next ? "已开启" : "已关闭"}`;
    onToggle?.(item, next);
  }
</script>

<div class="rtl-wrap" role="group" aria-label={listLabel}>
  {#if items.length === 0}
    <div class="rtl-empty" role="status" aria-label={emptyLabel}>{emptyText}</div>
  {:else}
    <div class="rtl-list">
      {#each items as item (item.id)}
        <div
          class="rtl-row"
          class:is-new={Boolean(item.isNew)}
          class:tone-warn={item.tone === "warn"}
          class:tone-danger={item.tone === "danger"}
          class:is-off={!item.enabled}
        >
          <button
            type="button"
            class="rtl-main"
            role="switch"
            aria-checked={item.enabled}
            aria-disabled={isRowDisabled(item)}
            aria-label={item.title}
            disabled={isRowDisabled(item)}
            onclick={() => handleToggle(item)}
          >
            <span class="rtl-track" class:on={item.enabled} aria-hidden="true">
              <span class="rtl-knob"></span>
            </span>
            <span class="rtl-text">
              <span class="rtl-title">{item.title}</span>
              {#if item.subtitle}
                <span class="rtl-subtitle">{item.subtitle}</span>
              {/if}
              {#if item.conditions.length > 0}
                <span class="rtl-chips">
                  {#each item.conditions as cond (cond)}
                    <span class="rtl-chip f-mono">{cond}</span>
                  {/each}
                </span>
              {/if}
              {#if item.lockedReason}
                <span class="rtl-locked f-mono">{item.lockedReason}</span>
              {/if}
            </span>
            {#if item.meta}
              <span class="rtl-meta f-mono">{item.meta}</span>
            {/if}
          </button>
          {#if onDelete}
            <button
              type="button"
              class="rtl-delete f-mono"
              aria-label={`删除 ${item.title}`}
              disabled={isRowDisabled(item)}
              onclick={() => onDelete?.(item)}
            >
              删除
            </button>
          {/if}
        </div>
      {/each}
    </div>
  {/if}
  <span class="rtl-sr-only" aria-live="polite">{announceText}</span>
</div>

<style>
  .rtl-wrap {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .rtl-empty {
    font-size: 11px;
    color: var(--t-4);
    padding: 4px 2px;
  }
  .rtl-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .rtl-row {
    display: flex;
    align-items: stretch;
    gap: 6px;
    padding: 5px 8px;
    border: 1px solid var(--l-1);
    border-radius: 8px;
    background: var(--bg-0);
    border-left-width: 3px;
  }
  .rtl-row.tone-warn {
    border-left-color: var(--warn);
  }
  .rtl-row.tone-danger {
    border-left-color: var(--err);
  }
  .rtl-row.is-new {
    animation: av-rule-new var(--av-t4, 360ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)) 1;
  }
  @keyframes av-rule-new {
    0% {
      background-color: var(--act);
      border-color: var(--gold);
    }
    70% {
      background-color: var(--act);
      border-color: var(--gold);
    }
    100% {
      background-color: var(--bg-0);
      border-color: var(--l-1);
    }
  }
  .rtl-main {
    flex: 1;
    min-width: 0;
    display: flex;
    align-items: center;
    gap: 9px;
    border: none;
    background: transparent;
    padding: 2px 0;
    cursor: pointer;
    text-align: left;
    color: inherit;
    font-family: inherit;
  }
  .rtl-main:disabled {
    cursor: default;
    opacity: 0.62;
  }
  .rtl-track {
    flex-shrink: 0;
    width: 36px;
    height: 20px;
    border-radius: 999px;
    border: 1px solid var(--l-2);
    background: var(--bg-in);
    position: relative;
    transition:
      background-color var(--av-t2, 165ms) var(--av-ease-detent, cubic-bezier(0.18, 0.96, 0.28, 1)),
      border-color var(--av-t2, 165ms) var(--av-ease-detent, cubic-bezier(0.18, 0.96, 0.28, 1));
  }
  .rtl-track.on {
    background: var(--gold);
    border-color: var(--gold);
  }
  .rtl-knob {
    position: absolute;
    top: 2px;
    left: 2px;
    width: 14px;
    height: 14px;
    border-radius: 50%;
    background: var(--t-2);
    transform: translateX(0);
    transition:
      transform var(--av-t2, 165ms) var(--av-ease-detent, cubic-bezier(0.18, 0.96, 0.28, 1)),
      background-color var(--av-t2, 165ms) var(--av-ease-detent, cubic-bezier(0.18, 0.96, 0.28, 1));
  }
  .rtl-track.on .rtl-knob {
    transform: translateX(16px);
    background: var(--gold-ink);
  }
  .rtl-text {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .rtl-title {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--t-1);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .rtl-row.is-off .rtl-title {
    color: var(--t-3);
  }
  .rtl-subtitle {
    font-size: 10.5px;
    color: var(--t-3);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .rtl-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
  }
  .rtl-chip {
    font-size: 9.5px;
    padding: 0 5px;
    border: 1px solid var(--l-1);
    border-radius: 5px;
    color: var(--t-2);
    background: var(--bg-in);
    white-space: nowrap;
  }
  .rtl-row.tone-danger .rtl-chip {
    border-color: var(--err);
    color: var(--err);
  }
  .rtl-row.tone-warn .rtl-chip {
    border-color: var(--warn);
    color: var(--warn);
  }
  .rtl-locked {
    font-size: 10px;
    color: var(--t-3);
  }
  .rtl-meta {
    flex-shrink: 0;
    font-size: 10px;
    color: var(--t-4);
    white-space: nowrap;
    font-variant-numeric: tabular-nums;
  }
  .rtl-delete {
    flex-shrink: 0;
    align-self: center;
    font-size: 10.5px;
    padding: 3px 8px;
    border: 1px solid var(--l-1);
    border-radius: 7px;
    background: var(--bg-in);
    color: var(--err);
    cursor: pointer;
  }
  .rtl-delete:disabled {
    color: var(--t-4);
    cursor: default;
  }
  .rtl-sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip: rect(0 0 0 0);
    white-space: nowrap;
  }
  @media (prefers-reduced-motion: reduce) {
    .rtl-row.is-new {
      animation: none;
      background-color: var(--act);
      border-color: var(--gold);
    }
    .rtl-track,
    .rtl-knob {
      transition: none;
    }
  }
</style>
