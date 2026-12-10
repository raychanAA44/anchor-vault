<!-- Anchor Vault v0.8 · R6.3b 渐进式多标签/关联底座簇 (CompactTagCluster)
     常态最多直出 3 枚高信号锚点，其余收束至带微叠影的 +N 胶囊；
     点击 +N 原位平滑展开全部标签，关联类标签支持点击直达。
-->
<script lang="ts">
  import { appState } from "../../stores/appState.svelte";

  export interface ClusterTag {
    id: string;
    label: string;
    tone?: "default" | "gold" | "sso" | "card" | "warn";
    clickable?: boolean;
    actionType?: "sso_parent" | "card" | "profile" | "domain";
    actionId?: string;
  }

  let {
    tags,
    maxVisible = 3,
    onTagClick,
  }: {
    tags: ClusterTag[];
    maxVisible?: number;
    onTagClick?: (tag: ClusterTag) => void;
  } = $props();

  let expanded = $state(false);
  const zh = $derived(appState.lang === "zh");

  const visibleTags = $derived(expanded ? tags : tags.slice(0, maxVisible));
  const hiddenCount = $derived(Math.max(0, tags.length - maxVisible));

  function handleKeydown(e: KeyboardEvent) {
    if (e.key === "Escape" && expanded) {
      expanded = false;
    }
  }
</script>

<svelte:window onkeydown={handleKeydown} />

{#if tags.length > 0}
  <div class="ctc-wrap" data-tag-cluster="true" data-expanded={expanded ? "true" : "false"}>
    {#each visibleTags as tag (tag.id)}
      {#if tag.clickable && onTagClick}
        <button
          type="button"
          class="ctc-tag clickable"
          class:gold={tag.tone === "gold"}
          class:sso={tag.tone === "sso"}
          class:card={tag.tone === "card"}
          class:warn={tag.tone === "warn"}
          data-tag-item={tag.id}
          onclick={() => onTagClick(tag)}
        >
          {tag.label}
        </button>
      {:else}
        <span
          class="ctc-tag"
          class:gold={tag.tone === "gold"}
          class:sso={tag.tone === "sso"}
          class:card={tag.tone === "card"}
          class:warn={tag.tone === "warn"}
          data-tag-item={tag.id}
        >
          {tag.label}
        </span>
      {/if}
    {/each}

    {#if hiddenCount > 0}
      <button
        type="button"
        class="ctc-more"
        data-tag-expand="true"
        aria-expanded={expanded}
        onclick={() => { expanded = !expanded; }}
      >
        {expanded ? (zh ? "收起" : "Less") : `+${hiddenCount}`}
      </button>
    {/if}
  </div>
{/if}

<style>
  .ctc-wrap {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
  }

  .ctc-tag {
    display: inline-flex;
    align-items: center;
    padding: 3px 9px;
    border-radius: 999px;
    font-size: 11px;
    line-height: 1.3;
    color: var(--ink-2);
    background: rgba(255, 255, 255, 0.04);
    border: 1px solid rgba(255, 255, 255, 0.08);
    transition: border-color 150ms ease, background-color 150ms ease, transform 150ms ease;
  }
  :global([data-theme="light"]) .ctc-tag {
    background: rgba(26, 25, 23, 0.045);
    border-color: rgba(26, 25, 23, 0.11);
  }
  .ctc-tag.clickable {
    cursor: pointer;
  }
  .ctc-tag.clickable:hover {
    border-color: var(--gold);
    color: var(--ink);
    transform: translateY(-1px);
  }
  .ctc-tag.gold {
    color: var(--gold);
    background: rgba(201, 162, 75, 0.1);
    border-color: rgba(201, 162, 75, 0.25);
  }
  .ctc-tag.sso {
    color: #7BB4F8;
    background: rgba(96, 165, 250, 0.1);
    border-color: rgba(96, 165, 250, 0.28);
  }
  :global([data-theme="light"]) .ctc-tag.sso {
    color: #1D4ED8;
    background: rgba(37, 99, 235, 0.08);
    border-color: rgba(37, 99, 235, 0.24);
  }
  .ctc-tag.card {
    color: var(--ink);
    background: rgba(201, 162, 75, 0.07);
    border-color: rgba(201, 162, 75, 0.22);
    font-family: var(--font-mono);
  }
  .ctc-tag.warn {
    color: var(--warn);
    background: rgba(217, 119, 6, 0.12);
    border-color: rgba(217, 119, 6, 0.3);
  }

  .ctc-more {
    position: relative;
    padding: 3px 9px;
    border-radius: 999px;
    font-size: 11px;
    font-family: var(--font-mono);
    color: var(--gold);
    background: rgba(201, 162, 75, 0.09);
    border: 1px solid rgba(201, 162, 75, 0.28);
    box-shadow: 2px 2px 0 rgba(201, 162, 75, 0.16);
    cursor: pointer;
    transition: background-color 150ms ease, transform 150ms ease;
  }
  .ctc-more:hover {
    background: rgba(201, 162, 75, 0.18);
    transform: translateY(-1px);
  }
</style>
