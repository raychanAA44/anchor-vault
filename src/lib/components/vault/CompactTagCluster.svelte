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
    padding: 2px 6px 2px 0;
    border-radius: var(--r-micro, 5px);
    font-size: 11.5px;
    line-height: 1.3;
    color: var(--t-3);
    background: transparent;
    border: none;
    transition: color 140ms ease, background-color 140ms ease, transform 140ms ease;
  }
  .ctc-tag.clickable {
    padding: 3px 9px;
    background: var(--bg-2);
    color: var(--ink-2);
    cursor: pointer;
  }
  .ctc-tag.clickable:hover {
    background: var(--hov);
    color: var(--gold);
    transform: translateY(-1px);
  }
  .ctc-tag.gold {
    padding: 3px 8px;
    color: var(--gold);
    background: var(--act);
  }
  .ctc-tag.sso {
    padding: 3px 8px;
    color: var(--steel);
    background: var(--steel-bg);
  }
  .ctc-tag.card {
    color: var(--ink-2);
    background: transparent;
    font-family: var(--font-mono);
  }
  .ctc-tag.warn {
    padding: 3px 8px;
    color: var(--warn);
    background: rgba(217, 119, 6, 0.12);
  }

  .ctc-more {
    position: relative;
    padding: 3px 8px;
    border-radius: var(--r-micro, 5px);
    font-size: 11px;
    font-family: var(--font-mono);
    color: var(--gold);
    background: var(--act);
    border: none;
    cursor: pointer;
    transition: background-color 140ms ease, transform 140ms ease;
  }
  .ctc-more:hover {
    background: rgba(201, 162, 75, 0.18);
    transform: translateY(-1px);
  }
</style>
