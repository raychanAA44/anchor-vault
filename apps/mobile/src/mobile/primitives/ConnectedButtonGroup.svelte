<script lang="ts">
  import { triggerHaptic } from "@mobile/native/androidBridge";

  type ConnectedOption = { id: string; label: string };

  let {
    options,
    value,
    onChange,
    ariaLabel = "分段选择",
    testId = "connected-button-group",
  }: {
    options: ConnectedOption[];
    value: string;
    onChange: (id: string) => void;
    ariaLabel?: string;
    testId?: string;
  } = $props();

  // 外端全胶囊、未选中内角 8px、选中项形变全胶囊；等宽列保证邻钮宽度零变化
  function radiusFor(index: number, count: number, selected: boolean): string {
    if (selected) return "9999px";
    const isFirst = index === 0;
    const isLast = index === count - 1;
    const tl = isFirst ? "9999px" : "8px";
    const tr = isLast ? "9999px" : "8px";
    const br = isLast ? "9999px" : "8px";
    const bl = isFirst ? "9999px" : "8px";
    return `${tl} ${tr} ${br} ${bl}`;
  }

  function select(id: string): void {
    triggerHaptic("tick");
    onChange(id);
  }
</script>

<div
  class="grid gap-[2px] p-[2px] rounded-full border w-full"
  style="grid-template-columns: repeat({options.length}, minmax(0, 1fr)); background-color: var(--surface-well); border-color: var(--hairline);"
  role="group"
  aria-label={ariaLabel}
  data-testid={testId}
>
  {#each options as option, index (option.id)}
    {@const selected = value === option.id}
    <button
      type="button"
      class="min-h-[48px] min-w-0 px-3 flex items-center justify-center text-[13px] font-semibold"
      style="
        border-radius: {radiusFor(index, options.length, selected)};
        background-color: {selected ? 'var(--accent)' : 'transparent'};
        color: {selected ? 'var(--accent-ink)' : 'var(--ink-secondary)'};
        transition:
          border-radius var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
          background-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
          color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
      "
      aria-pressed={selected}
      onclick={() => select(option.id)}
      data-connected-option={option.id}
    >
      {option.label}
    </button>
  {/each}
</div>
