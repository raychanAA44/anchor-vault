<script lang="ts">
  import type { AnchorThemeMode } from "../../shared-tokens/physics";

  /**
   * Steady-state primary digits (zero jitter, tabular-nums) + fine SVG countdown ring.
   * Designated primitive for 6-digit TOTP codes and timed countdown readouts (M00 v1.3 · S1-Fix).
   */
  let {
    value,
    remainingSec = 30,
    periodSec = 30,
    ringSize,
    urgentThresholdSec = 5,
    theme = "dark",
    density = "compact",
    class: className = "",
  }: {
    value: string;
    remainingSec?: number;
    periodSec?: number;
    ringSize?: number;
    urgentThresholdSec?: number;
    theme?: AnchorThemeMode;
    density?: "compact" | "touch";
    class?: string;
  } = $props();

  const resolvedRingSize = $derived(ringSize ?? (density === "touch" ? 24 : 20));
  const safePeriod = $derived(Math.max(1, periodSec));
  const clampedRemain = $derived(Math.max(0, Math.min(safePeriod, remainingSec)));
  const ratio = $derived(clampedRemain / safePeriod);
  const radius = $derived(resolvedRingSize / 2 - 2);
  const circumference = $derived(2 * Math.PI * radius);
  const dashOffset = $derived(circumference * (1 - ratio));
  const isUrgent = $derived(clampedRemain <= urgentThresholdSec);
</script>

<span
  class={`av-countdown-number is-${density} ${isUrgent ? "is-urgent" : ""} ${className}`}
  data-av-theme={theme}
  data-density={density}
>
  <span class="av-countdown-digits">{value}</span>
  <span class="av-countdown-ring-wrap" aria-label={`剩余 ${clampedRemain} 秒`}>
    <svg
      width={resolvedRingSize}
      height={resolvedRingSize}
      viewBox={`0 0 ${resolvedRingSize} ${resolvedRingSize}`}
      shape-rendering="geometricPrecision"
      aria-hidden="true"
    >
      <circle
        cx={resolvedRingSize / 2}
        cy={resolvedRingSize / 2}
        r={radius}
        fill="none"
        stroke="currentColor"
        stroke-opacity="0.28"
        stroke-width="1.75"
      />
      <circle
        cx={resolvedRingSize / 2}
        cy={resolvedRingSize / 2}
        r={radius}
        fill="none"
        stroke="currentColor"
        stroke-width="1.75"
        stroke-linecap="round"
        stroke-dasharray={circumference}
        stroke-dashoffset={dashOffset}
        transform={`rotate(-90 ${resolvedRingSize / 2} ${resolvedRingSize / 2})`}
      />
    </svg>
    <span class="av-countdown-sec">{clampedRemain}s</span>
  </span>
</span>

<style>
  .av-countdown-number {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-variant-numeric: tabular-nums;
  }

  .av-countdown-digits {
    font-variant-numeric: tabular-nums;
    letter-spacing: 0.08em;
    font-weight: 600;
  }

  .av-countdown-number.is-touch .av-countdown-digits {
    font-size: 1.125em;
  }

  .av-countdown-ring-wrap {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 12px;
    color: #c7c0b3;
  }

  .av-countdown-number.is-touch .av-countdown-ring-wrap {
    font-size: 13px;
  }

  .av-countdown-number[data-av-theme="light"] .av-countdown-ring-wrap,
  :global([data-theme="light"]) .av-countdown-ring-wrap,
  :global([data-av-theme="light"]) .av-countdown-ring-wrap {
    color: #49443b;
  }

  .av-countdown-sec {
    font-variant-numeric: tabular-nums;
    min-width: 24px;
  }

  .av-countdown-number.is-urgent .av-countdown-ring-wrap {
    color: #e06b6b;
  }

  .av-countdown-number[data-av-theme="light"].is-urgent .av-countdown-ring-wrap,
  :global([data-theme="light"]) .av-countdown-number.is-urgent .av-countdown-ring-wrap,
  :global([data-av-theme="light"]) .av-countdown-number.is-urgent .av-countdown-ring-wrap {
    color: #a8271e;
  }
</style>
