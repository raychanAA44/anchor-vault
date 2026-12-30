<!-- Anchor Vault WO-V26-01B · 待核销账单面板（轨 B spend_reconciliation_bills 核销 / 作废闭环） -->
<script lang="ts">
  import { onDestroy, untrack } from "svelte";
  import { appState } from "../../stores/appState.svelte";
  import {
    hasTauriRuntime,
    listSubscriptionsV6,
    vaultStore,
  } from "../../stores/vaultStore.svelte";
  import {
    extractR6ErrorMessage,
    R6_PREVIEW_HINT,
    spendGuardListBills,
    spendGuardReconcileBill,
  } from "../../ipc/r6Bridge";
  import type { SpendReconciliationBillDto } from "../../generated/ipcTypes";
  import { formatDisambiguatedCurrency } from "../../vault/currencyDisplay";
  import type { CurrencyCode } from "../../types";
  import AnchoredSelect from "../shared/AnchoredSelect.svelte";

  interface Props {
    refreshToken?: number;
  }

  let { refreshToken = 0 }: Props = $props();

  type StatusFilter = "pending_reconciliation" | "reconciled" | "void" | "all";
  type BillingCycle = "monthly" | "quarterly" | "yearly" | "one_time";

  const zh = $derived(appState.lang === "zh");
  const fullMask = $derived(appState.maskingMode === "full" || appState.mask);
  const isPreview = $derived(!hasTauriRuntime());
  const blocked = $derived(fullMask || isPreview || appState.locked);

  let statusFilter = $state<StatusFilter>("pending_reconciliation");
  let bills = $state<SpendReconciliationBillDto[]>([]);
  let pendingCount = $state(0);
  let reconciledCount = $state(0);
  let voidCount = $state(0);
  let loaded = $state(false);
  let busy = $state(false);
  let err = $state<string | null>(null);
  let ok = $state<string | null>(null);

  let activeBillId = $state<string | null>(null);
  let createSubscription = $state(false);
  let selectedAccountId = $state("");
  let selectedCycle = $state<BillingCycle>("monthly");
  let confirmVoidId = $state<string | null>(null);
  let lastRefreshToken = 0;

  const accountOptions = $derived(
    vaultStore.quickAccounts
      .filter(
        (a) => a.lifecycle_status !== "archived" && a.lifecycle_status !== "deleted_upstream",
      )
      .map((a) => ({
        value: a.id,
        label: a.display_name || a.platform_id || a.id,
      })),
  );

  const cycleOptions = $derived([
    { value: "monthly", label: zh ? "月付" : "Monthly" },
    { value: "quarterly", label: zh ? "季付" : "Quarterly" },
    { value: "yearly", label: zh ? "年付" : "Yearly" },
    { value: "one_time", label: zh ? "一次性" : "One-time" },
  ]);

  const filterItems = $derived([
    {
      id: "pending_reconciliation" as StatusFilter,
      label: zh ? `待核销 ${pendingCount}` : `Pending ${pendingCount}`,
    },
    {
      id: "reconciled" as StatusFilter,
      label: zh ? `已核销 ${reconciledCount}` : `Reconciled ${reconciledCount}`,
    },
    {
      id: "void" as StatusFilter,
      label: zh ? `已作废 ${voidCount}` : `Void ${voidCount}`,
    },
    {
      id: "all" as StatusFilter,
      label: zh
        ? `全部 ${pendingCount + reconciledCount + voidCount}`
        : `All ${pendingCount + reconciledCount + voidCount}`,
    },
  ]);

  function clearSensitiveState(): void {
    bills = [];
    pendingCount = 0;
    reconciledCount = 0;
    voidCount = 0;
    loaded = false;
    err = null;
    ok = null;
    activeBillId = null;
    createSubscription = false;
    selectedAccountId = "";
    selectedCycle = "monthly";
    confirmVoidId = null;
  }

  async function fetchBills(): Promise<void> {
    if (blocked) return;
    busy = true;
    err = null;
    try {
      const res = await spendGuardListBills({ status_filter: statusFilter, limit: 50 });
      bills = res.bills ?? [];
      pendingCount = res.pending_count ?? 0;
      reconciledCount = res.reconciled_count ?? 0;
      voidCount = res.void_count ?? 0;
      loaded = true;
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "读取待核销账单失败" : "Failed to load bills");
    } finally {
      busy = false;
    }
  }

  $effect(() => {
    const filter = statusFilter;
    if (blocked) return;
    untrack(() => {
      void filter;
      void fetchBills();
    });
  });

  $effect(() => {
    const token = refreshToken;
    if (token === lastRefreshToken) return;
    lastRefreshToken = token;
    if (!blocked) untrack(() => void fetchBills());
  });

  $effect(() => {
    if (appState.locked || fullMask) {
      untrack(() => clearSensitiveState());
    }
  });

  onDestroy(() => clearSensitiveState());

  function toggleAction(billId: string): void {
    if (blocked) return;
    activeBillId = activeBillId === billId ? null : billId;
    createSubscription = false;
    selectedAccountId = "";
    selectedCycle = "monthly";
    confirmVoidId = null;
    err = null;
    ok = null;
  }

  async function submitReconcile(bill: SpendReconciliationBillDto): Promise<void> {
    if (busy || blocked) return;
    if (createSubscription && !selectedAccountId) {
      err = zh ? "请选择已纳管账号" : "Select a managed account first";
      return;
    }
    busy = true;
    err = null;
    ok = null;
    try {
      const res = await spendGuardReconcileBill({
        bill_id: bill.bill_id,
        action: {
          kind: "reconcile",
          account_id: createSubscription ? selectedAccountId : undefined,
          cycle: createSubscription ? selectedCycle : undefined,
          create_subscription: createSubscription,
        },
      });
      if (res.created_subscription_id) {
        await listSubscriptionsV6(200).catch(() => undefined);
      }
      ok = res.created_subscription_id
        ? zh
          ? `已核销并写入订阅：${res.bill.merchant_name}`
          : `Reconciled and added to subscriptions: ${res.bill.merchant_name}`
        : zh
          ? `已标记核销：${res.bill.merchant_name}`
          : `Marked reconciled: ${res.bill.merchant_name}`;
      activeBillId = null;
      createSubscription = false;
      selectedAccountId = "";
      selectedCycle = "monthly";
      busy = false;
      await fetchBills();
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "核销失败" : "Reconcile failed");
    } finally {
      busy = false;
    }
  }

  async function submitVoid(bill: SpendReconciliationBillDto): Promise<void> {
    if (busy || blocked) return;
    if (confirmVoidId !== bill.bill_id) {
      confirmVoidId = bill.bill_id;
      activeBillId = null;
      err = null;
      ok = null;
      return;
    }
    busy = true;
    err = null;
    ok = null;
    try {
      const res = await spendGuardReconcileBill({
        bill_id: bill.bill_id,
        action: { kind: "void", create_subscription: false },
      });
      confirmVoidId = null;
      ok = zh ? `已作废：${res.bill.merchant_name}` : `Voided: ${res.bill.merchant_name}`;
      busy = false;
      await fetchBills();
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "作废失败" : "Void failed");
    } finally {
      busy = false;
    }
  }

  function statusLabel(status: string): string {
    if (status === "pending_reconciliation") return zh ? "待核销" : "Pending";
    if (status === "reconciled") return zh ? "已核销" : "Reconciled";
    if (status === "void") return zh ? "已作废" : "Void";
    return status;
  }

  function formatTime(ms: number): string {
    const date = new Date(ms);
    if (Number.isNaN(date.getTime())) return "—";
    return date.toISOString().slice(0, 16).replace("T", " ");
  }
</script>

<section
  class="srp-card"
  data-spend-reconciliation="true"
  aria-label={zh ? "待核销账单" : "Reconciliation bills"}
>
  <header class="srp-head">
    <div class="srp-title-col">
      <span class="srp-title">{zh ? "待核销账单" : "Reconciliation bills"}</span>
      <span class="srp-sub f-mono">
        {zh ? "轨 B 审批生成 · 核销或作废" : "Track B approved · reconcile or void"}
      </span>
    </div>
    <div class="srp-summary f-mono" aria-live="polite">
      {#if fullMask || appState.locked}
        <span>••••••</span>
      {:else}
        <span>{pendingCount} {zh ? "待核销" : "pending"}</span>
        <span>{reconciledCount} {zh ? "已核销" : "reconciled"}</span>
        <span>{voidCount} {zh ? "已作废" : "void"}</span>
      {/if}
    </div>
  </header>

  <div class="srp-pills" role="tablist" aria-label={zh ? "账单状态筛选" : "Bill status filter"}>
    {#each filterItems as item (item.id)}
      <button
        type="button"
        class="srp-pill f-mono"
        class:is-active={statusFilter === item.id}
        role="tab"
        aria-selected={statusFilter === item.id}
        onclick={() => { statusFilter = item.id; }}
        disabled={busy || blocked}
      >{item.label}</button>
    {/each}
  </div>

  {#if err}
    <div class="srp-hint srp-err f-mono" style="display:flex;align-items:center;justify-content:space-between;gap:8px;" role="alert">
      <span>{err}</span>
      <button type="button" class="srp-pill f-mono" onclick={() => void fetchBills()} disabled={busy || blocked}>
        {zh ? "重试" : "Retry"}
      </button>
    </div>
  {/if}
  {#if ok}
    <div class="srp-hint srp-ok f-mono" role="status">{ok}</div>
  {/if}

  {#if blocked}
    <div class="srp-empty f-mono">
      {isPreview
        ? R6_PREVIEW_HINT
        : zh
          ? "金库已锁定或处于全防窥，账单已隐藏"
          : "Vault locked or full privacy mask active"}
    </div>
  {:else if busy && !loaded}
    <div class="srp-empty f-mono">{zh ? "正在读取账单…" : "Loading bills…"}</div>
  {:else if err && !loaded}
    <div class="srp-empty f-mono">{zh ? "账单读取失败，请点击上方重试" : "Failed to load bills; use Retry above"}</div>
  {:else if bills.length === 0}
    <div class="srp-empty f-mono">
      {zh ? "当前筛选下暂无账单" : "No bills in this view"}
    </div>
  {:else}
    <div class="srp-list">
      {#each bills as bill (bill.bill_id)}
        <article class="srp-item" data-bill-id={bill.bill_id}>
          <div class="srp-row">
            <div class="srp-main">
              <div class="srp-name">{bill.merchant_name}</div>
              <div class="srp-meta f-mono">{bill.merchant_origin} · {formatTime(bill.created_at)}</div>
            </div>
            <div class="srp-amt-col">
              <span class="srp-amt f-mono">
                {formatDisambiguatedCurrency(bill.amount_minor, bill.currency as CurrencyCode)}
              </span>
              <span
                class="srp-badge f-mono"
                class:is-pending={bill.status === "pending_reconciliation"}
                class:is-reconciled={bill.status === "reconciled"}
                class:is-void={bill.status === "void"}
              >{statusLabel(bill.status)}</span>
            </div>
          </div>

          {#if bill.status === "pending_reconciliation"}
            <div class="srp-acts">
              <button
                type="button"
                class="srp-btn f-mono"
                onclick={() => toggleAction(bill.bill_id)}
                disabled={busy}
              >{activeBillId === bill.bill_id
                  ? zh ? "收起" : "Close"
                  : zh ? "核销入账" : "Reconcile"}</button>
              <button
                type="button"
                class="srp-btn srp-btn-danger f-mono"
                onclick={() => void submitVoid(bill)}
                disabled={busy}
              >{confirmVoidId === bill.bill_id
                  ? zh ? "确认作废" : "Confirm void"
                  : zh ? "作废" : "Void"}</button>
              {#if confirmVoidId === bill.bill_id}
                <button
                  type="button"
                  class="srp-btn f-mono"
                  onclick={() => { confirmVoidId = null; }}
                  disabled={busy}
                >{zh ? "取消" : "Cancel"}</button>
              {/if}
            </div>

            {#if activeBillId === bill.bill_id}
              <div class="srp-form">
                <label class="srp-check">
                  <input type="checkbox" bind:checked={createSubscription} disabled={busy} />
                  <span>{zh ? "同时写入订阅账本" : "Also create subscription"}</span>
                </label>
                {#if createSubscription}
                  <div class="srp-fields">
                    <AnchoredSelect
                      options={accountOptions}
                      value={selectedAccountId}
                      onchange={(v) => { selectedAccountId = v; }}
                      placeholder={zh ? "选择已纳管账号" : "Select managed account"}
                      ariaLabel={zh ? "已纳管账号" : "Managed account"}
                      disabled={busy}
                    />
                    <AnchoredSelect
                      options={cycleOptions}
                      value={selectedCycle}
                      onchange={(v) => { selectedCycle = v as BillingCycle; }}
                      ariaLabel={zh ? "计费周期" : "Billing cycle"}
                      disabled={busy}
                    />
                  </div>
                {/if}
                <button
                  type="button"
                  class="srp-btn srp-btn-gold f-mono"
                  onclick={() => void submitReconcile(bill)}
                  disabled={busy}
                >{zh ? "确认核销" : "Confirm reconcile"}</button>
              </div>
            {/if}
          {/if}
        </article>
      {/each}
    </div>
  {/if}
</section>

<style>
  .srp-card {
    border: 1px solid var(--l-1);
    border-radius: var(--r-hero, 14px);
    background: var(--bg-1);
    box-shadow: var(--dark-ridge);
    padding: 10px 18px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  :global([data-theme="light"]) .srp-card {
    background: #F6F2EA;
    border: 1px solid rgba(26, 25, 23, 0.08);
    box-shadow: 0 2px 10px rgba(26, 25, 23, 0.035);
  }
  .srp-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }
  .srp-title-col {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }
  .srp-title {
    font-size: 13px;
    font-weight: 600;
    color: var(--t-1);
  }
  .srp-sub {
    font-size: 11px;
    color: var(--t-3);
  }
  .srp-summary {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    font-size: 11px;
    color: var(--t-2);
    font-variant-numeric: tabular-nums;
  }
  .srp-summary span {
    padding: 2px 8px;
    border: 1px solid var(--l-1);
    border-radius: 6px;
  }
  .srp-pills {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .srp-pill {
    padding: 4px 10px;
    border-radius: 999px;
    border: 1px solid var(--l-1);
    background: transparent;
    color: var(--t-2);
    font-size: 11px;
    cursor: pointer;
    transition: opacity 120ms ease;
  }
  .srp-pill:hover:not(:disabled) {
    opacity: 0.82;
  }
  .srp-pill.is-active {
    border-color: var(--gold, #CAA862);
    color: var(--gold, #CAA862);
  }
  .srp-pill:disabled {
    cursor: not-allowed;
    opacity: 0.5;
  }
  .srp-list {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .srp-item {
    border: 1px solid var(--l-1);
    border-radius: 10px;
    padding: 10px 12px;
    display: flex;
    flex-direction: column;
    gap: 8px;
    background: var(--bg-0, transparent);
  }
  .srp-row {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
  }
  .srp-main {
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .srp-name {
    font-size: 13px;
    font-weight: 600;
    color: var(--t-1);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .srp-meta {
    font-size: 11px;
    color: var(--t-3);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .srp-amt-col {
    display: flex;
    flex-direction: column;
    align-items: flex-end;
    gap: 4px;
    white-space: nowrap;
  }
  .srp-amt {
    font-size: 13px;
    font-weight: 600;
    color: var(--t-1);
    font-variant-numeric: tabular-nums;
  }
  .srp-badge {
    font-size: 11px;
    padding: 1px 8px;
    border-radius: 999px;
    border: 1px solid var(--l-1);
    color: var(--t-2);
  }
  .srp-badge.is-pending {
    color: var(--gold, #CAA862);
    border-color: var(--gold, #CAA862);
  }
  .srp-badge.is-reconciled {
    color: var(--ok, #4F9A6A);
    border-color: var(--ok, #4F9A6A);
  }
  .srp-badge.is-void {
    color: var(--err, #C45D5D);
    border-color: var(--err, #C45D5D);
  }
  .srp-acts {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }
  .srp-btn {
    padding: 5px 12px;
    border-radius: 8px;
    border: 1px solid var(--l-1);
    background: transparent;
    color: var(--t-2);
    font-size: 12px;
    cursor: pointer;
    transition: opacity 120ms ease;
  }
  .srp-btn:hover:not(:disabled) {
    opacity: 0.82;
  }
  .srp-btn:disabled {
    cursor: not-allowed;
    opacity: 0.5;
  }
  .srp-btn-gold {
    border-color: var(--gold, #CAA862);
    color: var(--gold, #CAA862);
  }
  .srp-btn-danger {
    border-color: var(--err, #C45D5D);
    color: var(--err, #C45D5D);
  }
  .srp-form {
    border-top: 1px solid var(--l-1);
    padding-top: 8px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .srp-check {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: 12px;
    color: var(--t-2);
  }
  .srp-fields {
    display: grid;
    grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
    gap: 8px;
  }
  .srp-hint {
    font-size: 11.5px;
    line-height: 1.45;
    overflow-wrap: anywhere;
  }
  .srp-err {
    color: var(--err, #C45D5D);
  }
  .srp-ok {
    color: var(--ok, #4F9A6A);
  }
  .srp-empty {
    padding: 10px 2px;
    font-size: 11.5px;
    color: var(--t-3);
  }
  @media (max-width: 640px) {
    .srp-fields {
      grid-template-columns: minmax(0, 1fr);
    }
  }
</style>
