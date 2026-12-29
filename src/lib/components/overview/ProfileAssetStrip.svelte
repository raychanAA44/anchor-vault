<!-- Anchor Vault v0.8 · R6.2 首页 L1 单行档案资产条 + L2 原位展开支付卡扇与通讯快拷
     防膨胀抽离模块：完整复用 PaymentFlipCard.svelte 与 clipboardLease.svelte.ts
-->
<script lang="ts">
  import { appState, openQuickAdd, showToast } from "../../stores/appState.svelte";
  import { clipboardLease } from "../../stores/clipboardLease.svelte";
  import { vaultStore } from "../../stores/vaultStore.svelte";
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
    if (appState.maskingMode === "full") {
      return "•••• •••• •••• ••••";
    }
    return `•••• •••• •••• ${card.tail4 || "—"}`;
  }

  const safeIdx = $derived(cards.length > 0 ? Math.min(activeCardIdx, cards.length - 1) : 0);

  function toggleSection(sec: "payments" | "contacts") {
    expandedSection = expandedSection === sec ? "none" : sec;
  }

  async function handleCardFieldCopy(card: StripCardItem, field: PaymentFieldKey) {
    const valMap: Record<PaymentFieldKey, string> = {
      pan: card.tail4,
      exp: card.exp,
      cvv: card.cvv,
      zip: card.zip,
    };
    const labelMap: Record<PaymentFieldKey, string> = {
      pan: zh ? "卡号末4位" : "Card last 4",
      exp: zh ? "效期" : "EXP",
      cvv: "CVV",
      zip: zh ? "邮编" : "ZIP",
    };
    const raw = (valMap[field] ?? "").trim();
    if (!raw || raw === "•••" || raw === "—") {
      showToast(
        zh
          ? "该字段未缓存明文，请前往卡片详情核验冷存储原件"
          : "Field not cached; open card details to verify the cold-stored original",
      );
      return;
    }
    const leaseKey = `card:${card.id}:${field}`;
    const successLabel = `${zh ? "已复制" : "Copied"} · ${labelMap[field]}`;
    try {
      const res = await vaultStore.privateCopy(
        { text: raw, target_entity_id: card.id, target_field: field, action: "private_copy", context: "overview" },
        successLabel,
        { id: leaseKey, durationMs: 30_000, label: labelMap[field] },
      );
      if (res?.copied !== true) {
        showToast(zh ? "复制失败" : "Copy failed");
      }
    } catch (raw) {
      const msg = raw && typeof raw === "object" && "message" in raw ? String((raw as { message: unknown }).message) : "";
      showToast(msg || (zh ? "复制失败" : "Copy failed"));
    }
  }

  async function copyContact(c: StripContactItem) {
    const leaseKey = `strip:contact:${c.id}`;
    const kindLabel = c.kind === "email" ? (zh ? "邮箱" : "Email") : (zh ? "手机" : "Phone");
    const successLabel = `${zh ? "已复制" : "Copied"} · ${kindLabel}`;
    try {
      const res = await vaultStore.privateCopy(
        { text: c.rawValue, target_entity_id: c.id, target_field: c.kind, action: "private_copy", context: "overview" },
        successLabel,
        { id: leaseKey, durationMs: 30_000, label: kindLabel },
      );
      if (res?.copied !== true) {
        showToast(zh ? "复制失败" : "Copy failed");
      }
    } catch (raw) {
      const msg = raw && typeof raw === "object" && "message" in raw ? String((raw as { message: unknown }).message) : "";
      showToast(msg || (zh ? "复制失败" : "Copy failed"));
    }
  }
</script>

<section class="pas-wrap" aria-label={zh ? "当前档案资产条" : "Active profile asset strip"}>
  <!-- L1 常态单行紧凑资产条 -->
  <div class="pas-bar">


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
              onCopyField={card.tail4 ? (field) => void handleCardFieldCopy(card, field) : undefined}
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
          <div class="pas-contact-chip" class:is-active={selectedFilterId === c.id}>
            <button
              type="button"
              class="pas-contact-main"
              onclick={() => onSelectFilter?.(selectedFilterId === c.id ? null : c.id)}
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
                <span class="f-mono"><svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true"><path d="M3.5 8.5 6.5 11.5 12.5 4.5" /></svg> {clipboardLease.remainingSec}s</span>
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
    border: none;
    background: transparent;
    border-radius: var(--r-surface, 10px);
    flex-shrink: 0;
    box-shadow: none;
  }
  :global([data-theme="light"]) .pas-wrap {
    background: transparent;
    border: none;
    box-shadow: none;
  }

  .pas-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 4px 2px;
    min-height: 36px;
  }
  

  .pas-pills {
    display: flex;
    align-items: center;
    gap: 6px;
    flex: 1;
    min-width: 0;
    flex-wrap: wrap;
  }
  .pas-pill,
  .pas-stat {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 28px;
    padding: 0 9px;
    border-radius: var(--r-control, 7px);
    font-size: 12px;
    color: var(--t-2);
    border: none;
    background: transparent;
    white-space: nowrap;
  }
  .pas-pill {
    cursor: pointer;
    transition: background-color 0.14s, color 0.14s;
  }
  .pas-pill:hover {
    color: var(--t-1);
    background: var(--hov);
  }
  .pas-pill.is-open {
    color: var(--gold);
    background: var(--act);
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
    border-radius: var(--r-control, 7px);
    font-size: 11px;
    cursor: pointer;
  }

  .pas-add-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 30px;
    padding: 0 12px;
    border-radius: var(--r-control, 7px);
    border: none;
    background: var(--bg-3);
    color: var(--t-1);
    font-size: 12px;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    flex-shrink: 0;
    transition: background-color 0.14s, color 0.14s;
  }
  .pas-add-btn:hover {
    background: var(--act);
    color: var(--gold);
  }
  :global([data-theme="light"]) .pas-add-btn {
    background: var(--bg-in);
    color: var(--t-1);
  }
  :global([data-theme="light"]) .pas-add-btn:hover {
    background: var(--act);
    color: var(--gold);
  }

  .pas-drawer {
    border-top: 1px solid var(--l-1);
    padding: 12px;
    background: var(--bg-0);
    border-radius: var(--r-surface, 10px);
  }
  /* WO-UX-U3-03 · 渐进增强：轻量进场（纯 opacity + transform，零模糊，旧内核静默瞬切） */
  @media (prefers-reduced-motion: no-preference) {
    .pas-drawer {
      transition:
        opacity var(--av-t2, 165ms) var(--ease-vault, cubic-bezier(0.22, 1, 0.36, 1)),
        transform var(--av-t2, 165ms) var(--ease-vault, cubic-bezier(0.22, 1, 0.36, 1));
    }
    @starting-style {
      .pas-drawer {
        opacity: 0;
        transform: translateY(-4px);
      }
    }
  }
  @media (prefers-reduced-motion: reduce) {
    .pas-drawer {
      transition: none;
    }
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
    border-radius: var(--r-control, 7px);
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
    border-radius: var(--r-control, 7px);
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
    border-radius: var(--r-control, 7px);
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
