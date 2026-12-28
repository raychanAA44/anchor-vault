<script lang="ts">
  import { triggerHaptic } from "@mobile/native/androidBridge";

  let {
    checked = false,
    label,
    description = "",
    disabled = false,
    onChange,
    testId = "tactile-switch",
  }: {
    checked?: boolean;
    label: string;
    description?: string;
    disabled?: boolean;
    onChange: (next: boolean) => void;
    testId?: string;
  } = $props();

  function toggle(): void {
    if (disabled) return;
    triggerHaptic("tick");
    onChange(!checked);
  }
</script>

<button
  type="button"
  role="switch"
  aria-checked={checked}
  disabled={disabled}
  class="tactile-switch w-full min-h-[56px] flex items-center justify-between gap-3 px-1 text-left"
  style="opacity: {disabled ? 0.45 : 1};"
  onclick={toggle}
  data-testid={testId}
>
  <span class="min-w-0">
    <span class="block text-[13.5px] font-semibold" style="color: var(--ink);">{label}</span>
    {#if description}
      <span class="block text-[12px]" style="color: var(--ink-muted);">{description}</span>
    {/if}
  </span>
  <span
    class="tactile-switch-track relative shrink-0"
    style="
      width: 52px;
      height: 32px;
      border-radius: 9999px;
      background-color: {checked ? 'var(--accent)' : 'var(--surface-well)'};
      border: 1px solid {checked ? 'var(--accent)' : 'var(--hairline-strong)'};
    "
  >
    <span
      class="tactile-switch-thumb absolute top-1/2 left-[4px]"
      style="
        width: 24px;
        height: 24px;
        margin-top: -12px;
        border-radius: 9999px;
        background-color: {checked ? 'var(--accent-ink)' : 'var(--ink-secondary)'};
        --thumb-x: {checked ? '20px' : '0px'};
      "
    ></span>
  </span>
</button>

<style>
  .tactile-switch-track {
    transition:
      background-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      border-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
  }

  .tactile-switch-thumb {
    transform: translate3d(var(--thumb-x, 0px), 0, 0) scaleX(1);
    transition:
      transform var(--av-t3, 280ms) var(--spring-spatial, cubic-bezier(0.18, 0.96, 0.28, 1)),
      background-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
    will-change: transform;
  }

  .tactile-switch:active:not(:disabled) .tactile-switch-thumb {
    transform: translate3d(var(--thumb-x, 0px), 0, 0) scaleX(1.12);
  }

  @media (prefers-reduced-motion: reduce) {
    .tactile-switch-track,
    .tactile-switch-thumb {
      transition-duration: 0.01ms !important;
    }

    .tactile-switch:active .tactile-switch-thumb {
      transform: translate3d(var(--thumb-x, 0px), 0, 0) scaleX(1) !important;
    }
  }
</style>
