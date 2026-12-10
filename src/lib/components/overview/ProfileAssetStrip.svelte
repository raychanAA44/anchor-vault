<!-- Anchor Vault v0.8 · R6.2 首页 L1 单行档案资产条 + L2 原位展开支付卡扇与通讯快拷
     防膨胀抽离模块：完整复用 PaymentFlipCard.svelte 与 clipboardLease.svelte.ts
-->
<script lang="ts">
  import { appState, openQuickAdd, showToast } from "../../stores/appState.svelte";
  import { clipboardLease, claimClipboardLease } from "../../stores/clipboardLease.svelte";
  import { privateCopy } from "../../stores/vaultStore.svelte";
  import { formatMaskedValue } from "../../vault/masking";
  import VaultIcon from "../VaultIcon.svelte";
  import PaymentFlipCard, { type PaymentFieldKey } from "../cards/PaymentFlipCard.svelte";
  import type { CardMaterial, PhysicalCardState } from "../cards/FlipCardFrame.svelte";

  export interface StripCardItem {
    id: string;
    bankName: string;
    tail4: string;
    exp: string;
    cvv: string;
    zip: string;
    holder: string;
    network: "VISA" | "MC" | "AMEX" | "UNIONPAY" | "CARD";
    material: CardMaterial;
    physicalState: PhysicalCardState;
  }

  export interface StripContactItem {
    id: string;
    kind: "email" | "phone";
    label: string;
    rawValue: string;
  }

  let {
    profileLabel = "全部档案",
    profileAccent = "#D4B476",
    cards = [],
    contacts = [],
    accountCount = 0,
    selectedFilterId = null,
    onSelectFilter,
  }: {
    profileLabel?: string;
    profileAccent?: string;
    cards?: StripCardItem[];
    contacts?: StripContactItem[];
    accountCount?: number;
    selectedFilterId?: string | null;
    onSelectFilter?: (filterId: string | null) => void;
  } = $props();

  const zh = $derived(appState.lang === "zh");
  let expandedSection = $state<"none" | "payments" | "contacts">("none");
  let activeCardIdx = $state(0);
  let flippedCardId = $state<string | null>(null);

  function cardPanDisplay(card: StripCardItem): string {
    const rawPan = `4242 4242 4242 ${card.tail4}`;
    if (appState.maskingMode === "full") {
      return "•••• •••• •••• ••••";
    }
    if (flippedCardId === card.id) {
      return rawPan;
    }
    const maskedTail = formatMaskedValue(rawPan, "card", appState.maskingMode);
    return `•••• •••• ${maskedTail}`;
  }

  const safeIdx = $derived(cards.length > 0 ? Math.min(activeCardIdx, cards.length - 1) : 0);

  function toggleSection(sec: "payments" | "contacts") {
    expandedSection = expandedSection === sec ? "none" : sec;
  }

  function handleCardFieldCopy(card: StripCardItem, field: PaymentFieldKey) {
    const valMap: Record<PaymentFieldKey, string> = {
      pan: `4242 4242 4242 ${card.tail4}`,
      exp: card.exp,
      cvv: card.cvv,
      zip: card.zip,
    };
    const labelMap: Record<PaymentFieldKey, string> = {
      pan: zh ? "卡号" : "PAN",
      exp: zh ? "效期" : "EXP",
      cvv: "CVV",
      zip: zh ? "邮编" : "ZIP",
    };
    const leaseKey = `card:${card.id}:${field}`;
    void privateCopy(
      { text: valMap[field], target_entity_id: card.id, target_field: field, action: "private_copy", context: "overview" },
      `${zh ? "已复制" : "Copied"} · ${labelMap[field]} · 30s`,
    ).catch(() => {
      showToast(`${zh ? "已复制" : "Copied"} · ${labelMap[field]} · 30s`);
    });
    claimClipboardLease(leaseKey, 30_000);
  }

  function copyContact(c: StripContactItem) {
    const leaseKey = `strip:contact:${c.id}`;
    void privateCopy(
      { text: c.rawValue, target_entity_id: c.id, target_field: c.kind, action: "private_copy", context: "overview" },
      `${zh ? "已复制" : "Copied"} · ${c.kind === "email" ? (zh ? "邮箱" : "Email") : (zh ? "手机" : "Phone")} · 30s`,
    ).catch(() => {
      showToast(`${zh ? "已复制" : "Copied"} · ${c.kind === "email" ? (zh ? "邮箱" : "Email") : (zh ? "手机" : "Phone")} · 30s`);
    });
    claimClipboardLease(leaseKey, 30_000);
  }
</script>

<section class="pas-wrap" aria-label={zh ? "当前档案资产条" : "Active profile asset strip"}>
  <!-- L1 常态单行紧凑资产条 -->
  <div class="pas-bar">
    <span class="pas-dot" style={`background:${profileAccent};`} title={profileLabel} aria-hidden="true"></span>

    <div class="pas-pills" role="group" aria-label={zh ? "资产读数与轻展开" : "Asset counters"}>
      <button
        type="button"
        class="pas-pill"
        class:is-open={expandedSection === "payments"}
        onclick={() => toggleSection("payments")}
        aria-expanded={expandedSection === "payments"}
      >
        <VaultIcon name="card" size={12} />
        <span>{zh ? "支付方式" : "Payments"}</span>
        <b class="f-mono">{cards.length}</b>
        <VaultIcon name={expandedSection === "payments" ? "chevron_down" : "chevron_right"} size={11} />
      </button>

      <button
        type="button"
        class="pas-pill"
        class:is-open={expandedSection === "contacts"}
        onclick={() => toggleSection("contacts")}
        aria-expanded={expandedSection === "contacts"}
      >
        <VaultIcon name="phone" size={12} />
        <span>{zh ? "通讯方式" : "Contacts"}</span>
        <b class="f-mono">{contacts.length}</b>
        <VaultIcon name={expandedSection === "contacts" ? "chevron_down" : "chevron_right"} size={11} />
      </button>

      <span class="pas-stat">
        <VaultIcon name="platform_account" size={12} />
        <span>{zh ? "已绑账户" : "Accounts"}</span>
        <b class="f-mono">{accountCount}</b>
      </span>

      {#if selectedFilterId}
        <button
          type="button"
          class="pas-clear"
          onclick={() => onSelectFilter?.(null)}
        >
          <VaultIcon name="close" size={11} />
          <span>{zh ? "清除筛选" : "Clear filter"}</span>
        </button>
      {/if}
    </div>

    <button
      type="button"
      class="pas-add-btn"
      onclick={() => openQuickAdd({ prefillProfileId: appState.activeProfileId === "all" ? undefined : appState.activeProfileId })}
    >
      <VaultIcon name="plus" size={12} />
      <span>{zh ? "添账号" : "Add"}</span>
    </button>
  </div>

  <!-- L2 原位展开：支付卡 Stack & Draw 扇面（完整复用 PaymentFlipCard） -->
  {#if expandedSection === "payments"}
    <div class="pas-drawer" data-expanded="payments">
      <div class="pas-card-stage">
        {#each cards as card, idx (card.id)}
          {@const isFront = idx === safeIdx}
          <div
            class="pas-card-slot"
            class:is-front={isFront}
            class:is-selected={selectedFilterId === card.id}
          >
            <PaymentFlipCard
              cardId={`home:${card.id}`}
              label={card.bankName}
              last4={card.tail4}
              panDisplay={cardPanDisplay(card)}
              onFlipChange={(next) => { flippedCardId = next ? card.id : (flippedCardId === card.id ? null : flippedCardId); }}
              expiry={card.exp}
              cvvDisplay={card.cvv}
              zipDisplay={card.zip}
              holderName={card.holder}
                            material={card.material}
              physicalState={card.physicalState}
              disabled={!isFront}
              onDrawClick={() => { activeCardIdx = idx; }}
              onCopyField={(field) => handleCardFieldCopy(card, field)}
              leaseKeyFor={(field) => `card:${card.id}:${field}`}
            />
            <div class="pas-card-foot">
              <button
                type="button"
                class="pas-filter-btn"
                class:is-active={selectedFilterId === card.id}
                onclick={() => {
                  activeCardIdx = idx;
                  onSelectFilter?.(selectedFilterId === card.id ? null : card.id);
                }}
              >
                <VaultIcon name="filter" size={11} />
                <span>{selectedFilterId === card.id ? (zh ? "已筛选关联账号" : "Filtering linked") : (zh ? "筛出绑定账号" : "Filter linked")}</span>
              </button>
            </div>
          </div>
        {/each}
      </div>
    </div>
  {/if}

  <!-- L2 原位展开：通讯方式快拷胶囊 -->
  {#if expandedSection === "contacts"}
    <div class="pas-drawer" data-expanded="contacts">
      <div class="pas-contact-list">
        {#each contacts as c (c.id)}
          {@const leaseKey = `strip:contact:${c.id}`}
          {@const isCopied = clipboardLease.activeId === leaseKey}
          <div class="pas-contact-chip" class:is-active={selectedFilterId === c.rawValue}>
            <button
              type="button"
              class="pas-contact-main"
              onclick={() => onSelectFilter?.(selectedFilterId === c.rawValue ? null : c.rawValue)}
            >
              <VaultIcon name={c.kind === "email" ? "email" : "phone"} size={13} />
              <span class="pas-contact-val f-mono">{formatMaskedValue(c.rawValue, c.kind, appState.maskingMode)}</span>
            </button>
            <button
              type="button"
              class="pas-cp-btn"
              class:is-copied={isCopied}
              title={zh ? "复制" : "Copy"}
              aria-label={zh ? `复制 ${c.label}` : `Copy ${c.label}`}
              onclick={() => copyContact(c)}
            >
              {#if isCopied}
                <span class="f-mono">✓ {clipboardLease.remainingSec}s</span>
              {:else}
                <VaultIcon name="copy" size={12} />
              {/if}
            </button>
          </div>
        {/each}
      </div>
    </div>
  {/if}
</section>

<style>
  .pas-wrap {
    border: 1px solid var(--l-1);
    background: var(--bg-1);
    border-radius: 5px;
    flex-shrink: 0;
  }
  :global([data-theme="light"]) .pas-wrap {
    background: #fffdf8;
    border-color: #2a2620;
    box-shadow: 2px 2px 0 #1d1b17;
  }

  .pas-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 8px 12px;
    min-height: 42px;
  }
  
  .pas-dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    flex-shrink: 0;
  }
  

  .pas-pills {
    display: flex;
    align-items: center;
    gap: 8px;
    flex: 1;
    min-width: 0;
    flex-wrap: wrap;
  }
  .pas-pill,
  .pas-stat {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 26px;
    padding: 0 9px;
    border-radius: 3px;
    font-size: 0.8rem;
    color: var(--t-2);
    border: 1px solid var(--l-1);
    background: var(--bg-2);
    white-space: nowrap;
  }
  .pas-pill {
    cursor: pointer;
    transition: opacity 0.14s, transform 0.14s;
  }
  .pas-pill:hover {
    color: var(--t-1);
    border-color: var(--gold);
  }
  .pas-pill.is-open {
    color: var(--gold);
    border-color: var(--gold);
    background: color-mix(in srgb, var(--gold) 12%, var(--bg-2));
  }
  .pas-pill b,
  .pas-stat b {
    color: var(--t-1);
    font-weight: 600;
  }
  .pas-clear {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 24px;
    padding: 0 8px;
    border: 1px solid var(--gold);
    background: transparent;
    color: var(--gold);
    border-radius: 3px;
    font-size: 0.76rem;
    cursor: pointer;
  }

  .pas-add-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 28px;
    padding: 0 11px;
    border-radius: 3px;
    border: 1px solid var(--gold);
    background: color-mix(in srgb, var(--gold) 16%, var(--bg-2));
    color: var(--t-1);
    font-size: 0.82rem;
    font-weight: 600;
    cursor: pointer;
    white-space: nowrap;
    flex-shrink: 0;
    transition: opacity 0.14s, transform 0.14s;
  }
  .pas-add-btn:hover {
    opacity: 0.9;
    transform: translateY(-1px);
  }
  :global([data-theme="light"]) .pas-add-btn {
    background: #1d1b17;
    border-color: #1d1b17;
    color: #f6f2e9;
  }

  .pas-drawer {
    border-top: 1px solid var(--l-1);
    padding: 12px;
    background: var(--bg-0);
  }
  :global([data-theme="light"]) .pas-drawer {
    background: #f5f1e8;
    border-top-color: #d6ceb9;
  }

  .pas-card-stage {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 14px;
    align-items: start;
  }
  .pas-card-slot {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .pas-card-foot {
    display: flex;
    justify-content: flex-end;
  }
  .pas-filter-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 24px;
    padding: 0 8px;
    border-radius: 3px;
    border: 1px solid var(--l-1);
    background: var(--bg-1);
    color: var(--t-3);
    font-size: 0.75rem;
    cursor: pointer;
  }
  .pas-filter-btn.is-active,
  .pas-filter-btn:hover {
    border-color: var(--gold);
    color: var(--gold);
  }

  .pas-contact-list {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }
  .pas-contact-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    border: 1px solid var(--l-1);
    background: var(--bg-1);
    border-radius: 4px;
    padding: 4px 6px 4px 10px;
  }
  .pas-contact-chip.is-active {
    border-color: var(--gold);
  }
  .pas-contact-main {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    background: transparent;
    border: none;
    color: var(--t-1);
    font-size: 0.82rem;
    cursor: pointer;
    padding: 0;
  }
  .pas-cp-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 36px;
    height: 24px;
    padding: 0 6px;
    border-radius: 3px;
    border: 1px solid var(--l-1);
    background: var(--bg-2);
    color: var(--t-2);
    font-size: 0.74rem;
    cursor: pointer;
  }
  .pas-cp-btn.is-copied {
    border-color: var(--ok);
    color: var(--ok);
  }
</style>
