<script lang="ts">
  /**
   * Vertical digit-strip roll strictly for user-initiated ledger currency/domain switches.
   * Pure compositor `transform: translateY(...)` only; instant static fallback under reduced motion.
   * No permanent `will-change: transform` to prevent low-res bitmap rasterization on mobile WebViews.
   */
  let {
    value,
    class: className = "",
  }: {
    value: string;
    class?: string;
  } = $props();

  const DIGITS = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"] as const;
  const chars = $derived(Array.from(String(value ?? "")));
</script>

<span class={`av-odometer ${className}`} aria-label={value}>
  {#each chars as ch, idx (idx)}
    {#if ch >= "0" && ch <= "9"}
      <span class="av-odometer-slot" aria-hidden="true">
        <span
          class="av-odometer-strip"
          style:transform={`translateY(-${Number(ch) * 10}%)`}
        >
          {#each DIGITS as d (d)}
            <span class="av-odometer-digit">{d}</span>
          {/each}
        </span>
      </span>
    {:else}
      <span class="av-odometer-static" aria-hidden="true">{ch}</span>
    {/if}
  {/each}
</span>

<style>
  .av-odometer {
    display: inline-flex;
    align-items: baseline;
    font-variant-numeric: tabular-nums;
    line-height: 1.15;
  }

  .av-odometer-slot {
    display: inline-block;
    height: 1.15em;
    overflow: hidden;
    vertical-align: bottom;
  }

  .av-odometer-strip {
    display: flex;
    flex-direction: column;
    transition: transform var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
  }

  .av-odometer-digit {
    height: 1.15em;
    line-height: 1.15em;
    text-align: center;
  }

  .av-odometer-static {
    display: inline-block;
    line-height: 1.15em;
  }

  @media (prefers-reduced-motion: reduce) {
    .av-odometer-strip {
      transition: none;
    }
  }
</style>
