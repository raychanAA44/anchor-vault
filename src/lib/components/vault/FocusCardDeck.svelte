<!-- Anchor Vault v0.8 · R6.5c 具象叠卡微缩多卡切换器 (FocusCardDeck)
     - 单卡时平滑退化为单张 ServicePassCard，零冗余外壳
     - 同平台多账号时，主位 100% 展开，其余以带平台品牌主色左沿与叠层微阴影的微缩叠卡排布于底沿
     - 悬停纯合成层微探 (translate3d 0, -4px, 0)，点击 320ms cubic-bezier 平滑接管主位
-->
<script lang="ts">
  import { appState } from "../../stores/appState.svelte";
  import { formatMaskedValue } from "../../vault/masking";
  import { getPlatformSpec } from "../../registry/platformRegistry";
  import BrandLogo from "../shared/BrandLogo.svelte";
  import ServicePassCard from "../cards/ServicePassCard.svelte";
  import type { QuickAddAccountRecord, SubscriptionBilling } from "../../types";

  let {
    accounts,
    activeId,
    onSelect,
    onAddSibling,
    getSubscription,
    getProfileName,
    getSsoParent,
    onJumpParent,
    onRequestBilling,
  }: {
    accounts: QuickAddAccountRecord[];
    activeId: string;
    onSelect: (id: string) => void;
    onAddSibling?: () => void;
    getSubscription: (id: string) => SubscriptionBilling | undefined;
    getProfileName: (profileId: string) => string;
    getSsoParent: (acc: QuickAddAccountRecord) => QuickAddAccountRecord | undefined;
    onJumpParent?: (id: string) => void;
    onRequestBilling?: () => void;
  } = $props();

  const zh = $derived(appState.lang === "zh");
  const activeAccount = $derived(accounts.find((a) => a.id === activeId) ?? accounts[0]);
  const siblings = $derived(accounts.filter((a) => a.id !== activeAccount?.id));
  const visibleSiblings = $derived(siblings.slice(0, 3));
  const overflowCount = $derived(Math.max(0, siblings.length - 3));

  function miniBrandColor(acc: QuickAddAccountRecord): string {
    return getPlatformSpec(acc.platform_id || acc.domain)?.brand_color ?? "var(--gold)";
  }
</script>

{#if activeAccount}
  <div class="fcd-root" data-focus-deck={accounts.length > 1 ? "multi" : "single"}>
    {#key activeAccount.id}
      <div class="fcd-stage" data-focus-active={activeAccount.id}>
        <ServicePassCard
          account={activeAccount}
          subscription={getSubscription(activeAccount.id)}
          profileName={getProfileName(activeAccount.profile_id)}
          ssoParent={getSsoParent(activeAccount)}
          {onJumpParent}
          {onRequestBilling}
        />
      </div>
    {/key}

    {#if accounts.length > 1}
      <div class="fcd-rail" role="tablist" aria-label={zh ? "同平台关联账号切换" : "Sibling accounts"}>
        <span class="fcd-rail-label">
          {zh ? `同平台 ${accounts.length} 号` : `${accounts.length} Accounts`}
        </span>
        <div class="fcd-minis">
          {#each visibleSiblings as sib (sib.id)}
            <button
              type="button"
              class="fcd-mini"
              role="tab"
              aria-selected="false"
              data-deck-mini={sib.id}
              data-deck-mini-stacked="true"
              style={`--mini-accent:${miniBrandColor(sib)}`}
              onclick={() => onSelect(sib.id)}
            >
              <BrandLogo platformId={sib.platform_id} domain={sib.domain} name={sib.display_name} size="xs" />
              <span class="fcd-mini-text">
                <span class="fcd-mini-name">{sib.display_name}</span>
                <span class="fcd-mini-sub f-mono">
                  {sib.login_identifier
                    ? formatMaskedValue(sib.login_identifier, sib.login_identifier.includes("@") ? "email" : "phone", appState.maskingMode)
                    : sib.domain}
                </span>
              </span>
            </button>
          {/each}

          {#if overflowCount > 0}
            <span class="fcd-overflow f-mono">+{overflowCount}</span>
          {/if}

          {#if onAddSibling}
            <button
              type="button"
              class="fcd-add-btn"
              title={zh ? "新增同平台小号" : "Add sibling account"}
              aria-label={zh ? "新增同平台小号" : "Add sibling account"}
              onclick={onAddSibling}
            >
              +
            </button>
          {/if}
        </div>
      </div>
    {/if}
  </div>
{/if}

<style>
  .fcd-root {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .fcd-stage {
    animation: fcdFocusIn 320ms cubic-bezier(0.22, 1, 0.36, 1) both;
  }

  @keyframes fcdFocusIn {
    from {
      opacity: 0.72;
      transform: scale(0.975) translate3d(0, 4px, 0);
    }
    to {
      opacity: 1;
      transform: scale(1) translate3d(0, 0, 0);
    }
  }

  .fcd-rail {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }
  .fcd-rail-label {
    font-size: 11px;
    color: var(--muted);
    letter-spacing: 0.03em;
    flex-shrink: 0;
  }
  .fcd-minis {
    display: flex;
    align-items: center;
    gap: 9px;
    flex-wrap: wrap;
    flex: 1;
  }

  .fcd-mini {
    position: relative;
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 6px 11px 6px 10px;
    border-radius: 9px;
    border: 1px solid var(--border);
    border-left: 2.5px solid var(--mini-accent, var(--gold));
    background: var(--surface);
    color: var(--ink);
    cursor: pointer;
    text-align: left;
    opacity: 0.92;
    box-shadow:
      0 2px 0 rgba(0, 0, 0, 0.24),
      2px 4px 0 -1px color-mix(in srgb, var(--surface) 72%, var(--border)),
      2px 5px 10px rgba(0, 0, 0, 0.16);
    transition: transform 200ms cubic-bezier(0.22, 1, 0.36, 1), opacity 180ms ease, border-color 180ms ease;
    will-change: transform;
  }
  :global([data-theme="light"]) .fcd-mini {
    background: #F4EFE4;
    border-color: rgba(26, 25, 23, 0.14);
    border-left: 2.5px solid var(--mini-accent, var(--gold));
    box-shadow:
      0 2px 0 rgba(26, 25, 23, 0.1),
      2px 4px 0 -1px #E8DFCE,
      2px 5px 10px rgba(26, 25, 23, 0.08);
  }
  .fcd-mini:hover {
    transform: translate3d(0, -4px, 0);
    opacity: 1;
    border-color: var(--mini-accent, var(--gold));
  }

  .fcd-mini-text {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
  }
  .fcd-mini-name {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--ink);
    max-width: 144px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .fcd-mini-sub {
    font-size: 10px;
    color: var(--muted);
    max-width: 144px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .fcd-overflow {
    font-size: 11px;
    padding: 4px 8px;
    border-radius: 7px;
    border: 1px solid var(--border);
    color: var(--muted);
    background: var(--surface);
  }

  .fcd-add-btn {
    width: 28px;
    height: 28px;
    border-radius: 8px;
    border: 1px solid var(--border);
    background: transparent;
    color: var(--muted);
    font-size: 15px;
    line-height: 1;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    transition: border-color 160ms ease, color 160ms ease, transform 160ms ease;
  }
  .fcd-add-btn:hover {
    border-color: var(--gold);
    color: var(--gold);
    transform: translate3d(0, -2px, 0);
  }
</style>
