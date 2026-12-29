<!-- Anchor Vault v0.8 · R6.3b 融合式紧凑订阅记账模块 (BillingEditorSection)
     - 彻底移除全宽虚线工程框
     - 未设置订阅时收敛为紧贴详情元信息的柔和轻胶囊 (+ 记入订阅)
     - 已设置订阅时以柔和色阶卡片展示显式周期 (/月 /年) 与下次续费倒计时，点击原地平滑展开编辑
-->
<script lang="ts">
  import { onMount } from "svelte";
  import { appState } from "../../stores/appState.svelte";
  import { registerDirtyGuard } from "../../lifecycle/lifecycleGuard";
  import {
    createPreviewCardOptions,
    hasTauriRuntime,
    vaultStore,
    getAccountSubscription,
    upsertSubscription,
  } from "../../stores/vaultStore.svelte";
  import { formatMinorCurrency, formatMajorInput, majorToMinor } from "../../vault/billingLedger";
  import VaultIcon from "../VaultIcon.svelte";
  import type { BillingCycle, CurrencyCode, QuickAddAccountRecord } from "../../types";

  let {
    account,
    externalOpen = $bindable(false),
    onSaved,
  }: {
    account: QuickAddAccountRecord;
    externalOpen?: boolean;
    onSaved?: () => void;
  } = $props();

  const zh = $derived(appState.lang === "zh");
  const existing = $derived(getAccountSubscription(account.id));

  let editing = $state(false);
  let cycle = $state<BillingCycle>("monthly");
  let currency = $state<CurrencyCode>("USD");
  let amountText = $state("20.00");
  let amountError = $state<string | null>(null);
  let paymentMethodId = $state("");
  let nextRenewalDate = $state("2026-12-30");
  let autoRenew = $state(true);

  onMount(() =>
    registerDirtyGuard(
      "billing-editor",
      zh ? "订阅账单配置" : "Subscription Billing",
      () => editing,
    ),
  );

  const cardOptions = $derived(
    hasTauriRuntime()
      ? vaultStore.hydratedCards.map((c) => ({
          id: c.id,
          label: `${c.bank_name} •••• ${c.last4}${c.expired ? (zh ? "（已过期）" : " (Expired)") : ""}`,
        }))
      : createPreviewCardOptions().map((c) => ({ id: c.id, label: c.label })),
  );

  $effect(() => {
    void account.id;
    editing = false;
    amountError = null;
    externalOpen = false;
  });

  $effect(() => {
    if (externalOpen) {
      openEditor();
      externalOpen = false;
    }
  });

  function openEditor() {
    amountError = null;
    if (existing) {
      cycle = existing.cycle;
      currency = existing.currency;
      amountText = formatMajorInput(existing.amount_minor, currency);
      paymentMethodId = existing.payment_method_id ?? (cardOptions[0]?.id ?? "");
      nextRenewalDate = (existing.next_renewal_at ?? "2026-12-30").slice(0, 10);
      autoRenew = existing.auto_renew;
    } else {
      cycle = "monthly";
      currency = "USD";
      amountText = "20.00";
      paymentMethodId = account.payment_method_id ?? (cardOptions[0]?.id ?? "");
      nextRenewalDate = "2027-01-05";
      autoRenew = true;
    }
    editing = true;
  }

  function handleSave() {
    const parsed = Number.parseFloat(amountText);
    if (!Number.isFinite(parsed) || parsed <= 0) {
      amountError = zh ? "请输入大于 0 的有效金额" : "Enter a valid amount greater than 0";
      return;
    }
    const amountMinor = majorToMinor(parsed, currency);
    if (amountMinor <= 0) {
      amountError = zh ? "请输入大于 0 的有效金额" : "Enter a valid amount greater than 0";
      return;
    }
    amountError = null;

    upsertSubscription({
      id: existing?.id ?? `sub_${account.id}`,
      account_id: account.id,
      platform_id: account.platform_id,
      service_domain: account.service_domain,
      service_subcategory: account.service_subcategory,
      label: account.display_name,
      cycle,
      amount_minor: amountMinor,
      currency,
      payment_method_id: paymentMethodId,
      next_renewal_at: `${nextRenewalDate}T00:00:00.000Z`,
      auto_renew: autoRenew,
      status: "active",
    });
    editing = false;
    onSaved?.();
  }

  function cycleSuffix(c: BillingCycle): string {
    if (c === "yearly") return zh ? "年" : "yr";
    if (c === "quarterly") return zh ? "季" : "qtr";
    if (c === "one_time") return zh ? "买断" : "once";
    return zh ? "月" : "mo";
  }

  function cardLabel(id?: string): string {
    if (!id) return zh ? "未指定扣款卡" : "No card";
    return cardOptions.find((c) => c.id === id)?.label ?? id;
  }
</script>

<div class="be-wrap" data-billing-section="true">
  {#if editing}
    <div class="be-editor">
      <div class="be-ed-head">
        <span class="be-ed-title">{zh ? "订阅账单配置" : "Subscription Billing"}</span>
        <button type="button" class="be-ghost" onclick={() => { editing = false; }}>
          {zh ? "取消" : "Cancel"}
        </button>
      </div>

      <div class="be-grid">
        <label class="be-field">
          <span>{zh ? "计费周期" : "Cycle"}</span>
          <select bind:value={cycle}>
            <option value="monthly">{zh ? "按月 (/月)" : "Monthly"}</option>
            <option value="quarterly">{zh ? "按季 (/季)" : "Quarterly"}</option>
            <option value="yearly">{zh ? "按年 (/年)" : "Yearly"}</option>
            <option value="one_time">{zh ? "买断" : "One-time"}</option>
          </select>
        </label>

        <label class="be-field">
          <span>{zh ? "币种" : "Currency"}</span>
          <select bind:value={currency}>
            <option value="USD">USD</option>
            <option value="CNY">CNY</option>
            <option value="JPY">JPY</option>
            <option value="EUR">EUR</option>
            <option value="HKD">HKD</option>
          </select>
        </label>

        <label class="be-field">
          <span>{zh ? "金额" : "Amount"}</span>
          <input
            type="text"
            class="f-mono"
            bind:value={amountText}
            oninput={() => { amountError = null; }}
          />
          {#if amountError}
            <span class="be-err" role="alert">{amountError}</span>
          {/if}
        </label>

        <label class="be-field">
          <span>{zh ? "下次续费日" : "Next Renewal"}</span>
          <input type="date" class="f-mono" bind:value={nextRenewalDate} />
        </label>

        <label class="be-field span-2">
          <span>{zh ? "绑定扣款卡" : "Payment Card"}</span>
          <select bind:value={paymentMethodId}>
            <option value="">{zh ? "未指定扣款卡" : "No card"}</option>
            {#each cardOptions as c (c.id)}
              <option value={c.id}>{c.label}</option>
            {/each}
          </select>
        </label>
      </div>

      <div class="be-ed-foot">
        <label class="be-check">
          <input type="checkbox" bind:checked={autoRenew} />
          <span>{zh ? "自动续费" : "Auto-renew"}</span>
        </label>
        <button type="button" class="be-save" onclick={handleSave}>
          {zh ? "保存至账本" : "Save to Ledger"}
        </button>
      </div>
    </div>
  {:else if existing && (existing.status === "active" || existing.status === "trial")}
    <div class="be-summary">
      <div class="be-sum-left">
        <span class="be-sum-badge">{zh ? "订阅账单" : "Billing"}</span>
        <span class="be-sum-amt f-mono">
          {formatMinorCurrency(existing.amount_minor, existing.currency)} / {cycleSuffix(existing.cycle)}
        </span>
        <span class="be-sum-meta f-mono">
          {cardLabel(existing.payment_method_id)} · {zh ? "续费" : "Renews"} {(existing.next_renewal_at ?? "").slice(0, 10)}
        </span>
      </div>
      <button type="button" class="be-edit-btn" onclick={openEditor}>
        <VaultIcon name="edit" size={11} />
        <span>{zh ? "调整" : "Edit"}</span>
      </button>
    </div>
  {:else}
    <div class="be-pill-row">
      <button type="button" class="be-soft-pill" data-billing-trigger="true" onclick={openEditor}>
        <span>+ {zh ? "记入订阅账单" : "Add Subscription Billing"}</span>
      </button>
    </div>
  {/if}
</div>

<style>
  .be-wrap {
    margin-top: 2px;
  }

  .be-pill-row {
    display: flex;
    align-items: center;
  }
  .be-soft-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 6px 10px;
    margin-left: -10px;
    border-radius: var(--r-control, 7px);
    border: 1px solid transparent;
    background: transparent;
    color: var(--gold);
    font-size: 12px;
    font-weight: 500;
    cursor: pointer;
    transition: background-color 140ms ease, color 140ms ease;
  }
  .be-soft-pill:hover {
    background: var(--act);
  }

  .be-summary {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 11px 14px;
    border-radius: var(--r-surface, 10px);
    background: var(--bg-2);
    border: 1px solid var(--l-1);
  }
  :global([data-theme="light"]) .be-summary {
    background: #F6F2EA;
    border-color: rgba(26, 25, 23, 0.08);
  }
  .be-sum-left {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
    min-width: 0;
  }
  .be-sum-badge {
    font-size: 10.5px;
    padding: 2px 7px;
    border-radius: 5px;
    background: rgba(201, 162, 75, 0.12);
    color: var(--gold);
  }
  .be-sum-amt {
    font-size: 13px;
    font-weight: 600;
    color: var(--t-1);
  }
  .be-sum-meta {
    font-size: 11.5px;
    color: var(--t-3);
  }
  .be-edit-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 5px 10px;
    border-radius: var(--r-control, 7px);
    border: 1px solid transparent;
    background: var(--bg-3);
    color: var(--t-2);
    font-size: 11.5px;
    cursor: pointer;
    flex-shrink: 0;
  }
  .be-edit-btn:hover {
    border-color: var(--gold);
    color: var(--gold);
  }

  .be-editor {
    padding: 12px 14px;
    border-radius: 10px;
    background: var(--bg-2);
    border: 1px solid rgba(201, 162, 75, 0.25);
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  :global([data-theme="light"]) .be-editor {
    background: #FBF8F1;
    border-color: rgba(26, 25, 23, 0.16);
  }
  .be-ed-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .be-ed-title {
    font-size: 12px;
    font-weight: 600;
    color: var(--t-1);
  }
  .be-ghost {
    border: none;
    background: transparent;
    color: var(--t-3);
    font-size: 11.5px;
    cursor: pointer;
  }
  .be-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }
  .be-field {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 11px;
    color: var(--t-3);
  }
  .be-field.span-2 { grid-column: span 2; }
  .be-err {
    font-size: 11px;
    color: var(--err);
    line-height: 1.35;
  }
  .be-field input, .be-field select {
    padding: 6px 8px;
    border-radius: 7px;
    border: 1px solid var(--l-2);
    background: var(--bg-1);
    color: var(--t-1);
    font-size: 12px;
  }
  :global([data-theme="light"]) .be-field input,
  :global([data-theme="light"]) .be-field select {
    background: #FFFFFF;
    color-scheme: light;
  }
  .be-ed-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding-top: 4px;
  }
  .be-check {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 11.5px;
    color: var(--t-2);
    cursor: pointer;
  }
  .be-save {
    padding: 6px 14px;
    border-radius: 7px;
    border: none;
    background: var(--gold);
    color: #14120F;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
  }
</style>
