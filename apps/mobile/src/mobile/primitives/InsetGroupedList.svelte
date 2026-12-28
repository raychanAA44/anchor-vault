<script lang="ts">
  import type { Snippet } from "svelte";

  let {
    title = "",
    footer = "",
    testId = "inset-grouped-list",
    children,
  }: {
    title?: string;
    footer?: string;
    testId?: string;
    children: Snippet;
  } = $props();
</script>

<section class="space-y-1.5" data-testid={testId} data-inset-grouped-list>
  {#if title}
    <div class="px-4 text-[12px] font-semibold tracking-wider uppercase" style="color: var(--ink-muted);">
      {title}
    </div>
  {/if}
  <div class="rounded-[var(--mr-card,24px)] overflow-hidden" style="background-color: var(--surface);" data-inset-grouped-surface>
    <div class="inset-grouped-items">{@render children()}</div>
  </div>
  {#if footer}
    <div class="px-4 text-[12px]" style="color: var(--ink-muted);">{footer}</div>
  {/if}
</section>

<style>
  :global(.inset-grouped-items > * + *) {
    position: relative;
  }
  :global(.inset-grouped-items > * + *)::before {
    content: "";
    position: absolute;
    top: 0;
    left: 16px;
    right: 0;
    height: 0.5px;
    background-color: var(--hairline);
    pointer-events: none;
  }
</style>
