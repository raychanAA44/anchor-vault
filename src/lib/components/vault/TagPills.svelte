<!-- Anchor Vault v0.8 · Phase 1 · 可视化标签胶囊组件
     回车/逗号即建，支持下拉复用已有标签与克制暗金/语义色区分。
-->
<script lang="ts">
  import { appState } from "../../stores/appState.svelte";
  import { isImeComposing } from "../../attachments/uxGuards";
  import VaultIcon from "../VaultIcon.svelte";

  let {
    tags = $bindable<string[]>([]),
    suggestions = [],
    placeholder = "",
  }: {
    tags: string[];
    suggestions?: string[];
    placeholder?: string;
  } = $props();

  const zh = $derived(appState.lang === "zh");
  let draft = $state("");
  let focused = $state(false);

  const filteredSuggestions = $derived.by(() => {
    const q = draft.trim().toLowerCase();
    const used = new Set(tags.map((t) => t.toLowerCase()));
    return suggestions
      .filter((s) => !used.has(s.toLowerCase()) && (!q || s.toLowerCase().includes(q)))
      .slice(0, 8);
  });

  function tagTone(label: string): string {
    let h = 0;
    for (let i = 0; i < label.length; i++) h = (h * 31 + label.charCodeAt(i)) >>> 0;
    const tones = ["gold", "ok", "warn", "neutral"];
    return tones[h % tones.length];
  }

  function addTag(raw: string): void {
    const parts = raw.split(/[,，]/).map((s) => s.trim()).filter(Boolean);
    if (parts.length === 0) return;
    const next = [...tags];
    for (const p of parts) {
      if (!next.some((x) => x.toLowerCase() === p.toLowerCase())) {
        next.push(p);
      }
    }
    tags = next;
    draft = "";
  }

  function removeTag(t: string): void {
    tags = tags.filter((x) => x !== t);
  }

  function onKeydown(e: KeyboardEvent): void {
    if (isImeComposing(e)) return;
    if (e.key === "Enter" || e.key === "," || e.key === "，") {
      e.preventDefault();
      addTag(draft);
    } else if (e.key === "Backspace" && !draft && tags.length > 0) {
      tags = tags.slice(0, -1);
    }
  }
</script>

<div class="tp-wrap">
  <div class="tp-box" class:focused>
    {#each tags as tg (tg)}
      <span class="tp-pill tone-{tagTone(tg)}">
        <VaultIcon name="tag" size={10} />
        <span>{tg}</span>
        <button
          type="button"
          class="tp-x"
          onclick={() => removeTag(tg)}
          aria-label={zh ? `移除标签 ${tg}` : `Remove ${tg}`}
        >
          <VaultIcon name="close" size={9} />
        </button>
      </span>
    {/each}
    <input
      type="text"
      class="tp-input"
      bind:value={draft}
      placeholder={tags.length === 0 ? (placeholder || (zh ? "输入标签后按回车…" : "Type tag and press Enter…")) : ""}
      onfocus={() => { focused = true; }}
      onblur={() => { setTimeout(() => { focused = false; if (draft.trim()) addTag(draft); }, 140); }}
      onkeydown={onKeydown}
    />
  </div>

  {#if focused && filteredSuggestions.length > 0}
    <div class="tp-drop" role="listbox" aria-label={zh ? "已有标签" : "Existing tags"}>
      {#each filteredSuggestions as sg (sg)}
        <button
          type="button"
          class="tp-opt"
          onmousedown={(e) => { e.preventDefault(); addTag(sg); }}
        >
          <VaultIcon name="tag" size={11} />
          <span>{sg}</span>
        </button>
      {/each}
    </div>
  {/if}
</div>

<style>
  .tp-wrap { position: relative; width: 100%; }
  .tp-box {
    display: flex; flex-wrap: wrap; align-items: center; gap: 5px;
    min-height: 32px; padding: 4px 6px;
    border: 1px solid var(--l-2); border-radius: 5px; background: var(--bg-in);
  }
  .tp-box.focused { border-color: var(--gold); }

  .tp-pill {
    display: inline-flex; align-items: center; gap: 4px;
    padding: 1px 6px; border-radius: 5px; border: 1px solid var(--l-2);
    font-size: 0.8rem; line-height: 1.4; color: var(--t-2); background: var(--bg-2);
  }
  .tp-pill.tone-gold { border-color: var(--l-g); color: var(--gold); background: var(--act); }
  .tp-pill.tone-ok   { border-color: rgba(74, 166, 120, 0.45); color: var(--ok); background: rgba(74, 166, 120, 0.08); }
  .tp-pill.tone-warn { border-color: rgba(221, 160, 59, 0.45); color: var(--warn); background: rgba(221, 160, 59, 0.08); }

  .tp-x {
    display: inline-flex; align-items: center; justify-content: center;
    border: none; background: transparent; color: inherit; opacity: 0.7;
    cursor: pointer; padding: 0; margin-left: 1px;
  }
  .tp-x:hover { opacity: 1; }

  .tp-input {
    flex: 1; min-width: 90px; border: none !important; background: transparent !important;
    padding: 2px 4px !important; font-size: 0.85rem; color: var(--t-1); outline: none;
  }

  .tp-drop {
    position: absolute; left: 0; right: 0; top: calc(100% + 3px); z-index: 40;
    background: var(--bg-2); border: 1px solid var(--l-g); border-radius: 5px;
    padding: 4px; display: flex; flex-wrap: wrap; gap: 4px;
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.35);
  }
  .tp-opt {
    display: inline-flex; align-items: center; gap: 4px;
    padding: 2px 8px; border: 1px solid var(--l-1); border-radius: 5px;
    background: var(--bg-1); color: var(--t-2);
    font-family: var(--font-sans); font-size: 0.8rem; cursor: pointer;
  }
  .tp-opt:hover { border-color: var(--l-g); color: var(--gold); background: var(--act); }
</style>
