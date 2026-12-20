<script lang="ts">
  /**
   * Zero-animation, tabular-nums immediate numeric display for non-primary cascade targets.
   * Guarantees Ambient === 0 in Motion Budget audits.
   */
  let {
    value,
    class: className = "",
  }: {
    value: string | number;
    class?: string;
  } = $props();
</script>

<span class={`av-static-num ${className}`}>{value}</span>

<style>
  .av-static-num {
    display: inline-block;
    font-variant-numeric: tabular-nums;
  }
</style>
