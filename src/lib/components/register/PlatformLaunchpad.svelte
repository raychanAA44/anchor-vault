<!-- Anchor Vault v0.8 R6.5b · 注册中心 L1 自动收折平台墙 + 40px 单行摘要条 + 复用旧号 / 模板浮层 -->
<script lang="ts">
  import { appState } from "../../stores/appState.svelte";
  import { vaultStore } from "../../stores/vaultStore.svelte";
  import { SERVICE_DOMAINS, getServiceDomainLabel, getSubcategoryLabel } from "../../registry/categoryTaxonomy";
  import {
    rankPlatformsByActivity,
    searchPlatforms,
    type PlatformUsageSignal,
  } from "../../registry/platformRegistry";
  import type { PlatformSpec, RegistrationTemplate, ServiceDomain } from "../../types";
  import BrandLogo from "../shared/BrandLogo.svelte";
  import AnchoredPopover from "../shared/AnchoredPopover.svelte";
  import AnchoredSelect from "../shared/AnchoredSelect.svelte";
  import VaultIcon from "../VaultIcon.svelte";

  interface Props {
    selectedPlatformId: string;
    selectedSpec: PlatformSpec;
    collapsed: boolean;
    hasPickedPlatform: boolean;
    onToggleExpand: (expanded: boolean) => void;
    onSelectPlatform: (spec: PlatformSpec) => void;
    onReuseAccount: (accountId: string) => void;
    onApplyTemplate: (tpl: RegistrationTemplate) => void;
    onDeleteTemplate: (tplId: string) => void;
    onManualCustom: (name: string, domain: string, serviceDomain: ServiceDomain) => void;
  }

  let {
    selectedPlatformId,
    selectedSpec,
    collapsed,
    hasPickedPlatform,
    onToggleExpand,
    onSelectPlatform,
    onReuseAccount,
    onApplyTemplate,
    onDeleteTemplate,
    onManualCustom,
  }: Props = $props();

  let activeDomain = $state<"all" | ServiceDomain>("all");
  let query = $state("");
  let customOpen = $state(false);
  let customName = $state("");
  let customDomain = $state("");
  let customServiceDomain = $state<ServiceDomain>("workspace");
  let reusePopOpen = $state(false);
  let tplPopOpen = $state(false);

  const zh = $derived(appState.lang === "zh");
  const isFullMask = $derived(appState.mask || appState.maskingMode === "full");
  let reuseSelectValue = $state("");

  const activeAccounts = $derived(
    vaultStore.quickAccounts.filter((a) => a.lifecycle_status === "active"),
  );
  const reuseSelectOptions = $derived(
    activeAccounts.map((acc) => ({
      value: acc.id,
      label: isFullMask ? "•".repeat(16) : `${acc.display_name} · ${acc.login_identifier ?? ""}`,
    })),
  );

  const usageEvents: PlatformUsageSignal[] = $derived(
    vaultStore.quickAccounts.map((a) => ({
      platform_id: a.platform_id,
      occurred_at: a.last_used_at || a.created_at,
      weight: a.use_count ?? 1,
    })),
  );

  const displayedPlatforms = $derived.by((): PlatformSpec[] => {
    const q = query.trim();
    if (q) {
      const hits = searchPlatforms(q);
      return activeDomain === "all" ? hits.slice(0, 16) : hits.filter((p) => p.domain === activeDomain).slice(0, 16);
    }
    return rankPlatformsByActivity({
      usageEvents,
      domain: activeDomain === "all" ? undefined : activeDomain,
    })
      .slice(0, 12)
      .map((r) => r.spec);
  });

  function submitCustom(): void {
    const n = customName.trim();
    const d = customDomain.trim().replace(/^https?:\/\//i, "").replace(/\/.*$/, "");
    if (!n && !d) return;
    onManualCustom(n || d, d || `${n.toLowerCase().replace(/\s+/g, "")}.com`, customServiceDomain);
    customOpen = false;
    customName = "";
    customDomain = "";
  }

  function handleWindowKeydown(e: KeyboardEvent): void {
    if (e.key === "Escape" && !collapsed && hasPickedPlatform) {
      e.preventDefault();
      onToggleExpand(false);
    }
  }
</script>

<svelte:window onkeydown={handleWindowKeydown} />

{#if collapsed}
  <!-- L2 装配态：40px 刚性单行摘要条 -->
  <section
    class="lp-collapsed-bar"
    aria-label={zh ? "已选平台摘要条" : "Selected Platform Bar"}
    data-reg-launchpad-bar
  >
    <div class="lpc-left">
      <BrandLogo spec={selectedSpec} size="xs" />
      <span class="lpc-name">{selectedSpec.display_name}</span>
      <span class="lpc-dom f-mono">{selectedSpec.domains[0] || ""}</span>
      <button
        type="button"
        class="lpc-btn switch"
        onclick={() => onToggleExpand(true)}
        data-reg-switch-platform
      >
        <span>{zh ? "换平台" : "Switch"}</span>
        <VaultIcon name="chevron_down" size={11} />
      </button>
    </div>

    <div class="lpc-right">
      <AnchoredPopover
        open={reusePopOpen}
        onClose={() => { reusePopOpen = false; }}
        placement="bottom-end"
        width="260px"
        ariaLabel={zh ? "复用已有账号" : "Clone Account"}
      >
        {#snippet trigger()}
          <button
            type="button"
            class="lpc-btn"
            onclick={() => { reusePopOpen = !reusePopOpen; tplPopOpen = false; }}
            data-reg-reuse-trigger
          >
            <VaultIcon name="copy" size={11} />
            <span>{zh ? "复用旧号" : "Clone"}</span>
            <VaultIcon name="chevron_down" size={10} />
          </button>
        {/snippet}
        {#snippet content()}
          <div class="lpc-pop">
            <div class="lpc-pop-hd">{zh ? "复用已有账号底座" : "Clone Existing Account"}</div>
            {#each activeAccounts.slice(0, 8) as acc (acc.id)}
              <button
                type="button"
                class="lpc-pop-row"
                disabled={isFullMask}
                onclick={() => {
                  if (isFullMask) return;
                  onReuseAccount(acc.id);
                  reusePopOpen = false;
                }}
                data-reg-reuse-item={isFullMask ? "masked" : acc.id}
              >
                {#if isFullMask}
                  <span class="f-mono">{"•".repeat(4)}</span>
                {:else}
                  <BrandLogo platformId={acc.platform_id} domain={acc.domain} name={acc.display_name} size="xs" />
                {/if}
                <span class="lpc-pop-name">{isFullMask ? "•".repeat(8) : acc.display_name}</span>
                <span class="lpc-pop-sub f-mono">{isFullMask ? "•".repeat(10) : (acc.login_identifier || "")}</span>
              </button>
            {/each}
          </div>
        {/snippet}
      </AnchoredPopover>

      <AnchoredPopover
        open={tplPopOpen}
        onClose={() => { tplPopOpen = false; }}
        placement="bottom-end"
        width="240px"
        ariaLabel={zh ? "注册模板" : "Templates"}
      >
        {#snippet trigger()}
          <button
            type="button"
            class="lpc-btn"
            onclick={() => { tplPopOpen = !tplPopOpen; reusePopOpen = false; }}
            data-reg-tpl-trigger
          >
            <VaultIcon name="history" size={11} />
            <span>{zh ? "模板" : "Templates"}</span>
            <VaultIcon name="chevron_down" size={10} />
          </button>
        {/snippet}
        {#snippet content()}
          <div class="lpc-pop">
            <div class="lpc-pop-hd">{zh ? "快选注册模板" : "Registration Templates"}</div>
            {#each vaultStore.registrationTemplates as tpl (tpl.id)}
              <div class="lpc-tpl-row">
                <button
                  type="button"
                  class="lpc-tpl-apply"
                  onclick={() => {
                    onApplyTemplate(tpl);
                    tplPopOpen = false;
                  }}
                  data-reg-tpl={tpl.id}
                >
                  {tpl.name}
                </button>
                {#if !tpl.id.startsWith("tpl_cn_") && !tpl.id.startsWith("tpl_global_") && !tpl.id.startsWith("tpl_dev_")}
                  <button
                    type="button"
                    class="lpc-tpl-del"
                    onclick={() => onDeleteTemplate(tpl.id)}
                    aria-label={zh ? "删除模板" : "Delete template"}
                  >
                    <VaultIcon name="close" size={10} />
                  </button>
                {/if}
              </div>
            {/each}
          </div>
        {/snippet}
      </AnchoredPopover>
    </div>
  </section>
{:else}
  <!-- L1 展开态：活跃度 Top 12 平台墙 + 6 大聚合域筛选 + 复用旧号 / 模板 -->
  <section
    class="launchpad"
    aria-label={zh ? "平台起手式与快速装配" : "Platform Launchpad"}
    data-reg-launchpad-expanded
  >
    <div class="lp-quick-bar">
      <div class="lp-quick-group">
        <span class="lp-q-lbl">
          <VaultIcon name="copy" size={12} />
          <span>{zh ? "复用旧号" : "Clone"}</span>
        </span>
        <AnchoredSelect
          class="lp-select"
          bind:value={reuseSelectValue}
          options={reuseSelectOptions}
          placeholder={zh ? "选择已有账号…" : "Pick account…"}
          disabled={isFullMask}
          ariaLabel={zh ? "复用已有账号" : "Clone existing account"}
          onchange={(id) => {
            if (isFullMask) return;
            if (id) {
              onReuseAccount(id);
              reuseSelectValue = "";
            }
          }}
          data-reg-reuse-select
        />
      </div>

      <div class="lp-tpl-strip" aria-label={zh ? "注册模板" : "Registration Templates"}>
        <div class="lp-tpl-pills">
          {#each vaultStore.registrationTemplates as tpl (tpl.id)}
            <span class="tpl-chip">
              <button
                type="button"
                class="tpl-apply"
                onclick={() => onApplyTemplate(tpl)}
                data-reg-tpl={tpl.id}
                title={tpl.name}
              >
                {tpl.name}
              </button>
              {#if !tpl.id.startsWith("tpl_cn_") && !tpl.id.startsWith("tpl_global_") && !tpl.id.startsWith("tpl_dev_")}
                <button
                  type="button"
                  class="tpl-del"
                  onclick={() => onDeleteTemplate(tpl.id)}
                  aria-label={zh ? "删除模板" : "Delete template"}
                >
                  <VaultIcon name="close" size={10} />
                </button>
              {/if}
            </span>
          {/each}
        </div>
        {#if hasPickedPlatform}
          <button
            type="button"
            class="lp-collapse-btn"
            onclick={() => onToggleExpand(false)}
            data-reg-collapse-launchpad
          >
            {zh ? "收起" : "Collapse"}
          </button>
        {/if}
      </div>
    </div>

    <div class="lp-filter-bar">
      <div class="lp-search-wrap">
        <VaultIcon name="search" size={13} />
        <input
          type="search"
          class="lp-search"
          bind:value={query}
          placeholder={zh ? "搜索平台或域名" : "Search platform or domain"}
          data-reg-platform-search
        />
      </div>
      <div class="lp-domains" role="tablist" aria-label={zh ? "服务域筛选" : "Domain Filter"}>
        <button
          type="button"
          class="dom-pill"
          class:active={activeDomain === "all"}
          onclick={() => { activeDomain = "all"; }}
        >
          {zh ? "全部" : "All"}
        </button>
        {#each SERVICE_DOMAINS as dom (dom.id)}
          <button
            type="button"
            class="dom-pill"
            class:active={activeDomain === dom.id}
            onclick={() => { activeDomain = dom.id; }}
          >
            {getServiceDomainLabel(dom.id, appState.lang)}
          </button>
        {/each}
      </div>
      <button
        type="button"
        class="lp-custom-btn"
        class:open={customOpen}
        onclick={() => { customOpen = !customOpen; }}
        data-reg-custom-toggle
      >
        {zh ? "+ 自定义" : "+ Custom"}
      </button>
    </div>

    {#if customOpen}
      <div class="lp-custom-row">
        <input
          type="text"
          class="lp-in"
          bind:value={customName}
          placeholder={zh ? "平台名称（如 Linear）" : "Platform name"}
        />
        <input
          type="text"
          class="lp-in f-mono"
          bind:value={customDomain}
          placeholder={zh ? "域名（如 linear.app）" : "Domain (linear.app)"}
        />
        <AnchoredSelect
          class="lp-select"
          size="sm"
          options={SERVICE_DOMAINS.map((dom) => ({ value: dom.id, label: getServiceDomainLabel(dom.id, appState.lang) }))}
          value={customServiceDomain}
          onchange={(v) => { customServiceDomain = v as ServiceDomain; }}
          ariaLabel={zh ? "服务域" : "Service domain"}
        />
        <button type="button" class="lp-ok-btn" onclick={submitCustom}>
          {zh ? "选定" : "Use"}
        </button>
      </div>
    {/if}

    <div class="lp-grid" aria-label={zh ? "活跃度推荐平台" : "Recommended Platforms"}>
      {#each displayedPlatforms as spec (spec.id)}
        {@const isSelected = selectedPlatformId === spec.id}
        <button
          type="button"
          class="plat-tile"
          class:selected={isSelected}
          onclick={() => onSelectPlatform(spec)}
          data-reg-platform={spec.id}
        >
          <BrandLogo spec={spec} size="sm" />
          <span class="plat-info">
            <span class="plat-name">{spec.display_name}</span>
            <span class="plat-sub">{getSubcategoryLabel(spec.subcategory, appState.lang)}</span>
          </span>
        </button>
      {/each}
    </div>
  </section>
{/if}

<style>
  .lp-collapsed-bar {
    height: 40px;
    min-height: 40px;
    max-height: 40px;
    padding: 0 20px;
    background: var(--bg-0);
    border-bottom: 1px solid var(--l-1);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-shrink: 0;
  }
  .lpc-left,
  .lpc-right {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }
  .lpc-name {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--t-1);
    white-space: nowrap;
  }
  .lpc-dom {
    font-size: 11px;
    color: var(--t-3);
    white-space: nowrap;
  }
  .lpc-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 26px;
    padding: 0 10px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: transparent;
    color: var(--t-2);
    font-size: 11.5px;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    transition: background-color 140ms ease, color 140ms ease;
  }
  .lpc-btn:hover {
    background: var(--hov);
    color: var(--t-1);
  }
  .lpc-btn.switch {
    background: var(--act);
    color: var(--gold);
  }
  .lpc-btn.switch:hover {
    background: color-mix(in srgb, var(--gold) 18%, transparent);
    color: var(--gold);
  }
  .lpc-pop {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 7px 8px;
  }
  .lpc-pop-hd {
    font-size: 10.5px;
    font-weight: 600;
    color: var(--t-3);
    padding: 2px 4px 5px;
    border-bottom: 1px solid var(--l-1);
  }
  .lpc-pop-row {
    display: flex;
    align-items: center;
    gap: 7px;
    width: 100%;
    padding: 5px 6px;
    border: 0;
    border-radius: 7px;
    background: transparent;
    color: var(--t-1);
    font-size: 11.5px;
    cursor: pointer;
    text-align: left;
  }
  .lpc-pop-row:hover {
    background: var(--hov);
  }
  .lpc-pop-name {
    font-weight: 500;
    white-space: nowrap;
  }
  .lpc-pop-sub {
    margin-left: auto;
    font-size: 10.5px;
    color: var(--t-3);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .lpc-tpl-row {
    display: flex;
    align-items: center;
    gap: 4px;
  }
  .lpc-tpl-apply {
    flex: 1;
    border: 0;
    border-radius: 7px;
    background: transparent;
    color: var(--t-1);
    font-size: 11.5px;
    padding: 5px 7px;
    text-align: left;
    cursor: pointer;
  }
  .lpc-tpl-apply:hover {
    background: var(--act);
    color: var(--gold);
  }
  .lpc-tpl-del {
    border: 0;
    background: transparent;
    color: var(--t-3);
    padding: 4px 6px;
    cursor: pointer;
  }
  .lpc-tpl-del:hover {
    color: var(--err);
  }

  .launchpad {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 14px 20px;
    background: var(--bg-0);
    border-bottom: 1px solid var(--l-1);
  }
  .lp-quick-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }
  .lp-quick-group {
    display: inline-flex;
    align-items: center;
    gap: 8px;
  }
  .lp-q-lbl {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 11px;
    font-weight: 500;
    color: var(--t-3);
    white-space: nowrap;
  }
  .lp-in {
    height: 28px;
    padding: 0 9px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: var(--bg-in);
    color: var(--t-1);
    font-size: 11.5px;
    outline: none;
  }
  .lp-in:focus {
    border-color: var(--gold);
  }
  .lp-tpl-strip {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }
  .lp-tpl-pills {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .tpl-chip {
    display: inline-flex;
    align-items: center;
    border: 1px solid transparent;
    border-radius: 7px;
    background: var(--bg-in);
    overflow: hidden;
  }
  .tpl-apply {
    border: 0;
    background: transparent;
    color: var(--t-2);
    font-size: 11px;
    padding: 4px 9px;
    cursor: pointer;
  }
  .tpl-apply:hover {
    background: var(--act);
    color: var(--gold);
  }
  .tpl-del {
    border: 0;
    border-left: 1px solid var(--l-1);
    background: transparent;
    color: var(--t-3);
    padding: 4px 6px;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
  }
  .tpl-del:hover {
    color: var(--err);
  }
  .lp-collapse-btn {
    height: 26px;
    padding: 0 10px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: transparent;
    color: var(--t-2);
    font-size: 11px;
    cursor: pointer;
  }
  .lp-collapse-btn:hover {
    background: var(--hov);
    color: var(--gold);
  }
  .lp-filter-bar {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }
  .lp-search-wrap {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 0 10px;
    height: 28px;
    min-width: 190px;
    flex: 1 1 200px;
    max-width: 280px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: var(--bg-in);
    color: var(--t-3);
  }
  .lp-search-wrap:focus-within {
    border-color: var(--gold);
  }
  .lp-search {
    border: 0;
    background: transparent;
    color: var(--t-1);
    font-size: 12px;
    width: 100%;
    outline: none;
  }
  .lp-domains {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
    flex: 1;
  }
  .dom-pill {
    height: 25px;
    padding: 0 10px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: transparent;
    color: var(--t-2);
    font-size: 11px;
    cursor: pointer;
  }
  .dom-pill:hover {
    color: var(--t-1);
    background: var(--hov);
  }
  .dom-pill.active {
    background: var(--act);
    color: var(--gold);
    font-weight: 600;
  }
  .lp-custom-btn {
    height: 26px;
    padding: 0 10px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: transparent;
    color: var(--t-2);
    font-size: 11px;
    cursor: pointer;
    white-space: nowrap;
  }
  .lp-custom-btn.open,
  .lp-custom-btn:hover {
    background: var(--hov);
    color: var(--gold);
  }
  .lp-custom-row {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 10px 12px;
    border-radius: 10px;
    background: var(--bg-1);
    border: none;
    box-shadow: var(--dark-ridge);
    flex-wrap: wrap;
  }
  .lp-ok-btn {
    height: 28px;
    padding: 0 12px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: var(--gold);
    color: var(--gold-ink);
    font-size: 11.5px;
    font-weight: 600;
    cursor: pointer;
  }
  .lp-grid {
    display: grid;
    grid-template-columns: repeat(6, minmax(0, 1fr));
    gap: 8px;
  }
  @media (max-width: 1100px) {
    .lp-grid {
      grid-template-columns: repeat(4, minmax(0, 1fr));
    }
  }
  .plat-tile {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 8px 10px;
    border-radius: 10px;
    border: 1px solid transparent;
    background: var(--bg-1);
    box-shadow: var(--dark-ridge);
    color: var(--t-1);
    cursor: pointer;
    text-align: left;
    min-width: 0;
    transition: transform 140ms ease, background-color 140ms ease;
  }
  .plat-tile:hover {
    background: var(--bg-3);
  }
  .plat-tile.selected {
    border-color: var(--l-g);
    background: var(--act);
  }
  .plat-info {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }
  .plat-name {
    font-size: 12px;
    font-weight: 500;
    color: var(--t-1);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .plat-sub {
    font-size: 10.5px;
    color: var(--t-3);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
</style>
