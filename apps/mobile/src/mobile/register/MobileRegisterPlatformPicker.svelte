<script lang="ts">
  import MobileBrandBadge from "@mobile/primitives/MobileBrandBadge.svelte";
  import {
    vaultStore,
    deleteRegistrationTemplate,
  } from "@shared/stores/vaultStore.svelte";
  import { listAllPlatforms } from "@shared/registry/platformRegistry";
  import { SERVICE_DOMAINS } from "@shared/registry/categoryTaxonomy";
  import type { RegistrationTemplate, ServiceDomain } from "@shared/types";

  interface Props {
    onSelectPlatform: (platformId: string) => void;
    onApplyClone: (accountId: string) => void;
    onApplyTemplate: (template: RegistrationTemplate) => void;
  }

  let { onSelectPlatform, onApplyClone, onApplyTemplate }: Props = $props();

  let searchQuery = $state("");
  let filterDomain = $state<ServiceDomain | "all">("all");
  let showClonePicker = $state(false);

  const allPlatforms = [...listAllPlatforms()].sort(
    (a, b) => b.popularity_rank - a.popularity_rank,
  );

  const filteredPlatforms = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    return allPlatforms
      .filter((p) => {
        if (filterDomain !== "all" && p.domain !== filterDomain) return false;
        if (!q) return true;
        return (
          p.display_name.toLowerCase().includes(q) ||
          p.id.toLowerCase().includes(q) ||
          p.domains.some((d) => d.toLowerCase().includes(q))
        );
      })
      .slice(0, 12);
  });
</script>

<div class="space-y-3" data-reg-platform-wall>
  <input
    type="search"
    bind:value={searchQuery}
    placeholder="搜索 48 平台（Claude / GitHub / 美团 / AWS…）"
    class="w-full h-12 rounded-[var(--mr-control,12px)] px-4 text-[13.5px] reg-well-input"
    style="background-color: var(--surface-well, var(--bg)); color: var(--ink);"
    data-reg-search-input
  />

  <div class="flex items-center gap-1.5 overflow-x-auto no-scrollbar">
    <button
      type="button"
      class="touch-target px-3 rounded-full border text-[12px] font-semibold shrink-0 m3-press"
      style="
        background-color: {filterDomain === 'all' ? 'var(--accent)' : 'var(--surface-elevated)'};
        border-color: {filterDomain === 'all' ? 'var(--accent)' : 'var(--hairline)'};
        color: {filterDomain === 'all' ? 'var(--accent-ink)' : 'var(--ink-secondary)'};
      "
      onclick={() => (filterDomain = "all")}
    >
      热门 Top 12
    </button>
    {#each SERVICE_DOMAINS as dom (dom.id)}
      <button
        type="button"
        class="touch-target px-3 rounded-full border text-[12px] font-semibold shrink-0 m3-press"
        style="
          background-color: {filterDomain === dom.id ? 'var(--accent)' : 'var(--surface-elevated)'};
          border-color: {filterDomain === dom.id ? 'var(--accent)' : 'var(--hairline)'};
          color: {filterDomain === dom.id ? 'var(--accent-ink)' : 'var(--ink-secondary)'};
        "
        onclick={() => (filterDomain = dom.id)}
      >
        {dom.label_zh}
      </button>
    {/each}
  </div>

  <div class="flex items-center gap-2 flex-wrap">
    <button
      type="button"
      class="touch-target px-3 rounded-xl border text-[12px] font-semibold m3-press"
      style="background-color: var(--surface-elevated); border-color: var(--hairline-strong); color: var(--accent);"
      onclick={() => (showClonePicker = !showClonePicker)}
      data-reg-clone-toggle
    >
      复用旧号底座
    </button>
    {#each vaultStore.registrationTemplates as tpl (tpl.id)}
      <div
        class="min-h-[48px] pl-1 pr-1 rounded-[var(--mr-control,12px)] flex items-center gap-0.5"
        style="background-color: var(--surface-elevated);"
      >
        <button
          type="button"
          class="min-h-[48px] inline-flex items-center px-3 text-[12px] font-semibold"
          onclick={() => onApplyTemplate(tpl)}
        >
          {tpl.name}
        </button>
        <button
          type="button"
          class="min-h-[48px] min-w-[48px] inline-flex items-center justify-center text-[14px]"
          style="color: var(--ink-muted);"
          aria-label="删除模板"
          onclick={() => deleteRegistrationTemplate(tpl.id)}
        >
          ×
        </button>
      </div>
    {/each}
  </div>

  {#if showClonePicker}
    <div
      class="rounded-2xl border p-2.5 space-y-1.5"
      style="background-color: var(--surface-elevated); border-color: var(--hairline);"
    >
      <div class="text-[12px] font-semibold px-1" style="color: var(--ink-muted);">选择要复用档案与邮箱的已有账号</div>
      {#each vaultStore.quickAccounts.slice(0, 4) as acc (acc.id)}
        <button
          type="button"
          class="w-full touch-target justify-between px-3 rounded-xl border text-left text-[12.5px] m3-press"
          style="background-color: var(--surface); border-color: var(--hairline);"
          onclick={() => {
            showClonePicker = false;
            onApplyClone(acc.id);
          }}
        >
          <span class="font-semibold truncate">{acc.display_name}</span>
          <span class="text-[12px] mono" style="color: var(--ink-muted);">{acc.login_identifier}</span>
        </button>
      {/each}
    </div>
  {/if}

  <div class="grid grid-cols-3 gap-2">
    {#each filteredPlatforms as p (p.id)}
      <button
        type="button"
        class="rounded-2xl border p-2.5 min-h-[76px] flex flex-col items-center justify-center gap-1.5 text-center m3-press"
        style="background-color: var(--surface-elevated); border-color: var(--hairline);"
        onclick={() => onSelectPlatform(p.id)}
        data-reg-platform-btn={p.id}
      >
        <MobileBrandBadge platformId={p.id} size="md" />
        <span class="text-[12px] font-semibold truncate w-full">{p.display_name}</span>
      </button>
    {/each}
  </div>
</div>

<style>
  .no-scrollbar {
    scrollbar-width: none;
    -ms-overflow-style: none;
  }
  .no-scrollbar::-webkit-scrollbar {
    display: none;
  }
  .reg-well-input {
    border: 1px solid transparent;
    transition: border-color 165ms cubic-bezier(0.22, 1, 0.36, 1);
  }
  .reg-well-input:focus {
    outline: none;
    border-color: var(--accent);
  }
</style>
