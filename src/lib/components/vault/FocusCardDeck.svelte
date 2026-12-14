<!-- Anchor Vault v0.8 · R7-A 具象叠卡微缩多卡切换器 (FocusCardDeck)
     - 单卡时平滑退化为单张 ServicePassCard，零冗余外壳
     - 同平台多账号时，前台严格封顶展示 4 张（1 主卡 + 最多 3 张叠卡），超出部分以独立末端 +N 叠影卡排布，绝不压盖主卡底沿
     - 后方叠卡露头步距硬性锁定 >= 40px（消费 --av-deck-min-peek），标题与状态徽章完整可见零切字
     - 悬停纯合成层 translate3d(0, -3px, 0)，点击派发 select 语义
-->
<script lang="ts">
  import { PHYSICS_STAGE } from "../../shared-ux/shared-tokens";
  import { dispatchBehavior } from "../../shared-ux/shared-ui";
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
  const maxVisibleSiblings = Math.max(1, PHYSICS_STAGE.focusCardDeckMaxVisible - 1);
  const activeAccount = $derived(accounts.find((a) => a.id === activeId) ?? accounts[0]);
  const siblings = $derived(accounts.filter((a) => a.id !== activeAccount?.id));
  const visibleSiblings = $derived(siblings.slice(0, maxVisibleSiblings));
  const overflowCount = $derived(Math.max(0, siblings.length - maxVisibleSiblings));

  function miniBrandColor(acc: QuickAddAccountRecord): string {
    return getPlatformSpec(acc.platform_id || acc.domain)?.brand_color ?? "#CAA862";
  }

  function statusBadgeText(acc: QuickAddAccountRecord): string {
    if (acc.lifecycle_status === "appealing") return zh ? "申诉中" : "Appealing";
    if (acc.lifecycle_status === "archived") return zh ? "已归档" : "Archived";
    if (acc.lifecycle_status === "deleted_upstream") return zh ? "已注销" : "Deleted";
    return zh ? "正常" : "Active";
  }

  function handleSelectSibling(id: string): void {
    dispatchBehavior("select", { target: id });
    onSelect(id);
  }
</script>

{#if activeAccount}
  <div
    class="fcd-root"
    data-focus-deck={accounts.length > 1 ? "multi" : "single"}
    data-deck-visible-count={1 + visibleSiblings.length}
  >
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
        <div class="fcd-rail-head">
          <span class="fcd-rail-label f-mono">
            {zh ? `同平台 ${accounts.length} 号` : `${accounts.length} Accounts`}
          </span>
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
              onclick={() => handleSelectSibling(sib.id)}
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
              {#if sib.lifecycle_status === "appealing"}
                <span class="fcd-mini-badge is-warn">{statusBadgeText(sib)}</span>
              {:else}
                <span
                  class="fcd-mini-dot"
                  class:is-muted={sib.lifecycle_status === "archived" || sib.lifecycle_status === "deleted_upstream"}
                  title={statusBadgeText(sib)}
                  aria-label={statusBadgeText(sib)}
                ></span>
              {/if}
            </button>
          {/each}

          {#if overflowCount > 0}
            <span class="fcd-overflow f-mono" data-deck-overflow="true">
              {zh ? `其余 +${overflowCount}` : `+${overflowCount} More`}
            </span>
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
    gap: 12px;
  }

  .fcd-stage {
    animation: fcdFocusIn var(--av-t3, 260ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)) both;
  }

  @keyframes fcdFocusIn {
    from {
      opacity: 0.78;
      transform: scale(0.986) translate3d(0, 4px, 0);
    }
    to {
      opacity: 1;
      transform: scale(1) translate3d(0, 0, 0);
    }
  }

  .fcd-rail {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .fcd-rail-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .fcd-rail-label {
    font-size: 11px;
    color: var(--muted);
    letter-spacing: 0.03em;
    font-variant-numeric: tabular-nums;
  }

  .fcd-minis {
    display: flex;
    flex-wrap: nowrap;
    align-items: stretch;
    gap: 8px;
    width: 100%;
  }

  /* 露头步距硬性锁定 >= 40px（消费 --av-deck-min-peek），单行等宽排布，标题与状态徽章完整可见零切字 */
  .fcd-mini {
    position: relative;
    flex: 1 1 0;
    min-width: 0;
    display: inline-flex;
    align-items: center;
    gap: 8px;
    min-height: var(--av-deck-min-peek, 44px);
    padding: 8px 10px;
    border-radius: var(--r-surface, 10px);
    border: 1px solid var(--l-1);
    border-left: 2px solid color-mix(in srgb, var(--mini-accent, #caa862) 55%, transparent);
    background: var(--bg-2);
    color: var(--t-1);
    cursor: pointer;
    text-align: left;
    opacity: 0.94;
    transition:
      transform var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      opacity var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      background-color 140ms ease;
  }

  :global([data-theme="light"]) .fcd-mini {
    background: #F6F2EA;
    border-color: rgba(26, 25, 23, 0.08);
    border-left: 2px solid color-mix(in srgb, var(--mini-accent, #73500e) 38%, rgba(26, 25, 23, 0.12));
  }

  .fcd-mini:hover {
    transform: translate3d(0, -3px, 0);
    opacity: 1;
  }

  .fcd-mini-text {
    flex: 1 1 auto;
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .fcd-mini-name {
    font-size: 12px;
    font-weight: 600;
    line-height: 1.25;
    color: var(--t-1);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .fcd-mini-sub {
    font-size: 11px;
    line-height: 1.2;
    color: var(--muted);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    font-variant-numeric: tabular-nums;
  }

  .fcd-mini-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--ok);
    flex-shrink: 0;
    margin-left: auto;
  }
  .fcd-mini-dot.is-muted {
    background: var(--t-4);
  }

  .fcd-mini-badge {
    font-size: 11px;
    line-height: 1;
    padding: 3px 6px;
    border-radius: var(--r-micro, 5px);
    border: none;
    background: rgba(217, 119, 6, 0.14);
    color: var(--warn);
    white-space: nowrap;
    flex-shrink: 0;
  }

  .fcd-overflow {
    position: relative;
    flex: 0 0 auto;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-height: var(--av-deck-min-peek, 44px);
    padding: 0 12px;
    border-radius: var(--r-surface, 10px);
    border: 1px solid var(--l-1);
    color: var(--t-2);
    background: var(--bg-2);
    box-shadow: 3px 0 0 -1px var(--bg-0), 4px 0 0 -1px var(--l-1), 7px 0 0 -2px var(--bg-0), 8px 0 0 -2px var(--l-1);
    font-size: 11.5px;
    font-weight: 500;
    white-space: nowrap;
    font-variant-numeric: tabular-nums;
    margin-right: 6px;
  }

  .fcd-add-btn {
    width: 28px;
    height: 28px;
    border-radius: var(--r-control, 7px);
    border: 1px solid transparent;
    background: var(--bg-2);
    color: var(--muted);
    font-size: 15px;
    line-height: 1;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    transition: transform var(--av-t1, 75ms) var(--av-ease-press, cubic-bezier(0.2, 0, 0, 1)), color 140ms ease, border-color 140ms ease;
  }

  .fcd-add-btn:hover {
    border-color: var(--gold);
    color: var(--gold);
    transform: translate3d(0, -2px, 0);
  }

  @media (prefers-reduced-motion: reduce) {
    .fcd-stage { animation: none; }
    .fcd-mini, .fcd-add-btn { transition: none; }
    .fcd-mini:hover, .fcd-add-btn:hover { transform: none; }
  }
</style>
