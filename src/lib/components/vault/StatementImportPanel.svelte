<!-- WO-V26-04 · 离线对账单解析与周期扣费识别面板 -->
<script lang="ts">
  import { onDestroy } from "svelte";
  import { appState } from "../../stores/appState.svelte";
  import { hasTauriRuntime, upsertSubscription, vaultStore } from "../../stores/vaultStore.svelte";
  import {
    extractR6ErrorMessage,
    ledgerParseStatement,
    R6_PREVIEW_HINT,
  } from "../../ipc/r6Bridge";
  import type {
    LedgerParseStatementResponse,
    StatementRecurringCandidateDto,
  } from "../../generated/ipcTypes";
  import { formatDisambiguatedCurrency } from "../../vault/currencyDisplay";
  import { majorToMinor, minorToMajor, SUPPORTED_CURRENCIES } from "../../vault/billingLedger";
  import { bytesToBase64 } from "../../vault/watermarkCanvas";
  import type { BillingCycle, CurrencyCode, SubscriptionBilling } from "../../types";
  import AnchoredSelect from "../shared/AnchoredSelect.svelte";

  const MAX_BYTES = 8 * 1024 * 1024;
  const CYCLES: readonly BillingCycle[] = ["monthly", "quarterly", "yearly", "one_time"];

  const zh = $derived(appState.lang === "zh");
  const fullMask = $derived(appState.maskingMode === "full" || appState.mask);
  const isPreview = $derived(!hasTauriRuntime());
  const blocked = $derived(fullMask || appState.locked || isPreview);

  let expanded = $state(false);
  let busy = $state(false);
  let dragOver = $state(false);
  let err = $state<string | null>(null);
  let ok = $state<string | null>(null);
  let result = $state<LedgerParseStatementResponse | null>(null);
  let fileName = $state("");
  let fileEl = $state<HTMLInputElement | null>(null);
  let currencyHint = $state("");
  let lastContentB64: string | null = null;
  let lastFileName = $state("");

  let formOpen = $state(false);
  let draftLabel = $state("");
  let draftAmount = $state("");
  let draftCurrency = $state<CurrencyCode>("USD");
  let draftCycle = $state<BillingCycle>("monthly");
  let draftAccountId = $state("");
  let draftError = $state<string | null>(null);

  const currencyOptions = SUPPORTED_CURRENCIES.map((c) => ({ value: c, label: c }));
  const parseCurrencyOptions = $derived([
    { value: "", label: zh ? "自动识别" : "Auto-detect" },
    ...SUPPORTED_CURRENCIES.map((c) => ({ value: c, label: c })),
  ]);
  const cycleOptions = $derived([
    { value: "monthly", label: zh ? "月付" : "Monthly" },
    { value: "quarterly", label: zh ? "季付" : "Quarterly" },
    { value: "yearly", label: zh ? "年付" : "Yearly" },
    { value: "one_time", label: zh ? "一次性" : "One-time" },
  ]);
  const accountOptions = $derived(
    vaultStore.quickAccounts
      .filter((a) => a.lifecycle_status !== "archived" && a.lifecycle_status !== "deleted_upstream")
      .map((a) => ({ value: a.id, label: a.display_name || a.platform_id || a.id })),
  );
  const totals = $derived(result ? Object.entries(result.totals_by_currency) : []);
  const matchedTx = $derived(
    result ? result.transactions.filter((tx) => Boolean(tx.matched_bill_id)) : [],
  );

  function isSupportedCurrency(code: string): code is CurrencyCode {
    return (SUPPORTED_CURRENCIES as readonly string[]).includes(code);
  }

  function isCycle(value: string): value is BillingCycle {
    return (CYCLES as readonly string[]).includes(value);
  }

  function resetInput(): void {
    if (fileEl) fileEl.value = "";
    dragOver = false;
  }

  function clearSensitiveState(): void {
    result = null;
    fileName = "";
    err = null;
    ok = null;
    busy = false;
    formOpen = false;
    draftLabel = "";
    draftAmount = "";
    draftCurrency = "USD";
    draftCycle = "monthly";
    draftAccountId = "";
    draftError = null;
    currencyHint = "";
    lastContentB64 = null;
    lastFileName = "";
    resetInput();
  }

  function closeExpanded(): void {
    clearSensitiveState();
    expanded = false;
  }

  async function handleFile(file: File): Promise<void> {
    if (blocked) return;
    err = null;
    ok = null;
    if (!/\.(ofx|qfx|csv)$/i.test(file.name)) {
      err = zh ? "仅支持 .ofx / .qfx / .csv 对账单文件" : "Only .ofx / .qfx / .csv statements are supported";
      resetInput();
      return;
    }
    if (file.size > MAX_BYTES) {
      err = zh ? "对账单文件超过 8 MiB 上限" : "Statement exceeds the 8 MiB limit";
      resetInput();
      return;
    }
    busy = true;
    result = null;
    fileName = file.name;
    formOpen = false;
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      lastContentB64 = bytesToBase64(bytes);
      lastFileName = file.name;
    } catch (raw) {
      busy = false;
      err = extractR6ErrorMessage(raw, zh ? "对账单读取失败" : "Statement read failed");
      return;
    }
    await parseStoredContent();
  }

  async function parseStoredContent(): Promise<void> {
    if (blocked || !lastContentB64) return;
    err = null;
    ok = null;
    busy = true;
    result = null;
    formOpen = false;
    try {
      const res = await ledgerParseStatement({
        content_b64: lastContentB64,
        filename: lastFileName || fileName,
        ...(currencyHint ? { currency_hint: currencyHint } : {}),
      });
      if (blocked) {
        clearSensitiveState();
        return;
      }
      result = res;
      ok = zh
        ? `已离线解析 ${res.transaction_count} 笔交易（${res.format.toUpperCase()}）`
        : `Parsed ${res.transaction_count} transactions offline (${res.format.toUpperCase()})`;
    } catch (raw) {
      if (!blocked) {
        const detail =
          raw && typeof raw === "object" && "detail" in raw
            ? String((raw as { detail?: unknown }).detail ?? "")
            : "";
        err =
          detail === "STATEMENT_CURRENCY_REQUIRED"
            ? zh
              ? "CSV 未提供币种信息：请在金额/表头标注币种，或在上方选择默认币种后重试"
              : "CSV has no currency signal: mark it in the amount/header or choose a default currency above, then retry"
            : extractR6ErrorMessage(raw, zh ? "对账单解析失败" : "Statement parsing failed");
      }
    } finally {
      busy = false;
    }
  }

  async function onCurrencyHintChange(next: string): Promise<void> {
    currencyHint = next;
    if (lastContentB64) await parseStoredContent();
  }

  function onPick(event: Event): void {
    const file = (event.target as HTMLInputElement).files?.[0];
    if (!file) return;
    void handleFile(file);
  }

  function onDrop(event: DragEvent): void {
    event.preventDefault();
    dragOver = false;
    if (blocked || busy) return;
    const file = event.dataTransfer?.files?.[0];
    if (!file) return;
    resetInput();
    void handleFile(file);
  }

  function openPicker(): void {
    if (blocked || busy) return;
    fileEl?.click();
  }

  function applyCandidate(cand: StatementRecurringCandidateDto): void {
    if (blocked) return;
    const cur = isSupportedCurrency(cand.currency) ? cand.currency : "USD";
    draftLabel = cand.merchant;
    draftCurrency = cur;
    draftAmount = String(minorToMajor(Math.abs(cand.amount_minor), cur));
    draftCycle = isCycle(cand.inferred_cycle) ? cand.inferred_cycle : "monthly";
    draftAccountId = draftAccountId || accountOptions[0]?.value || "";
    draftError = null;
    formOpen = true;
  }

  function saveDraft(): void {
    if (blocked) return;
    const parsed = Number.parseFloat(draftAmount);
    if (!Number.isFinite(parsed) || parsed <= 0) {
      draftError = zh ? "请输入大于 0 的金额" : "Enter an amount greater than 0";
      return;
    }
    if (!draftLabel.trim()) {
      draftError = zh ? "请输入订阅名称" : "Enter a subscription label";
      return;
    }
    if (!draftAccountId) {
      draftError = zh ? "请选择关联账户" : "Select a linked account";
      return;
    }
    const sub: SubscriptionBilling = {
      id: `sub_stmt_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
      account_id: draftAccountId,
      cycle: draftCycle,
      amount_minor: majorToMinor(parsed, draftCurrency),
      currency: draftCurrency,
      auto_renew: true,
      status: "active",
      label: draftLabel.trim(),
    };
    upsertSubscription(sub);
    ok = zh ? `已填入手工订阅：${sub.label}` : `Subscription created: ${sub.label}`;
    formOpen = false;
    draftError = null;
  }

  $effect(() => {
    if (blocked) clearSensitiveState();
  });

  onDestroy(() => clearSensitiveState());
</script>

<section class="sip-card" data-statement-import="true" aria-label={zh ? "离线对账单导入" : "Offline statement import"}>
  <header class="sip-head">
    <div class="sip-title-col">
      <span class="sip-title">{zh ? "离线对账单解析" : "Offline statement parser"}</span>
      <span class="sip-sub f-mono">{zh ? "OFX / QFX / CSV · 纯只读" : "OFX / QFX / CSV · read-only"}</span>
    </div>
    <button
      type="button"
      class="sip-btn"
      aria-expanded={expanded}
      onclick={() => { expanded ? closeExpanded() : (expanded = true); }}
    >{expanded ? (zh ? "收起" : "Collapse") : (zh ? "展开" : "Expand")}</button>
  </header>

  {#if expanded}
    {#if blocked}
      <div class="sip-empty f-mono">
        {isPreview
          ? R6_PREVIEW_HINT
          : zh
            ? "金库已锁定或处于全防窥，对账单已隐藏"
            : "Vault locked or full privacy mask active"}
      </div>
    {:else}
      <div
        class="sip-drop"
        class:is-over={dragOver}
        role="button"
        tabindex="0"
        aria-label={zh ? "选择或拖入对账单文件" : "Choose or drop a statement file"}
        onclick={openPicker}
        onkeydown={(event) => {
          if (event.key === "Enter" || event.key === " ") {
            event.preventDefault();
            openPicker();
          }
        }}
        ondragover={(event) => {
          event.preventDefault();
          if (!busy) dragOver = true;
        }}
        ondragleave={() => { dragOver = false; }}
        ondrop={onDrop}
      >
        <span>{zh ? "拖入或选择 .ofx / .qfx / .csv 对账单" : "Drop or choose a .ofx / .qfx / .csv statement"}</span>
        <input
          bind:this={fileEl}
          class="sip-file"
          type="file"
          accept=".ofx,.qfx,.csv,text/csv,application/x-ofx"
          onchange={onPick}
        />
      </div>

      <div class="sip-ctx">
        <span>{zh ? "默认币种" : "Default currency"}</span>
        <AnchoredSelect
          options={parseCurrencyOptions}
          value={currencyHint}
          onchange={(next) => { void onCurrencyHintChange(next); }}
          ariaLabel={zh ? "默认币种" : "Default currency"}
        />
      </div>

      {#if err}
        <div class="sip-hint sip-err f-mono" role="alert">{err}</div>
      {/if}
      {#if ok}
        <div class="sip-hint sip-ok f-mono" role="status">{ok}</div>
      {/if}
      {#if busy}
        <div class="sip-empty f-mono">{zh ? "正在离线解析…" : "Parsing offline…"}</div>
      {/if}

      {#if result}
        <div class="sip-summary f-mono">
          <span>{fileName}</span>
          <span>{result.format.toUpperCase()} · {result.transaction_count} {zh ? "笔" : "tx"}</span>
          {#if result.default_currency}
            <span>{result.default_currency}</span>
          {/if}
          {#each totals as [cur, amt] (cur)}
            <span>{cur} {formatDisambiguatedCurrency(amt, cur as CurrencyCode)}</span>
          {/each}
        </div>

        {#if matchedTx.length > 0}
          <div class="sip-section-title">{zh ? "命中待核销账单" : "Matched pending bills"}</div>
          <div class="sip-list">
            {#each matchedTx as tx (tx.fit_id ?? `${tx.date}|${tx.amount_minor}|${tx.description}`)}
              <article class="sip-item">
                <div class="sip-main">
                  <div class="sip-name">{tx.description || tx.merchant_normalized}</div>
                  <div class="sip-meta f-mono">{tx.date} · {tx.matched_bill_id}</div>
                </div>
                <span class="sip-amt f-mono">
                  {#if isSupportedCurrency(tx.currency)}
                    {formatDisambiguatedCurrency(Math.abs(tx.amount_minor), tx.currency)}
                    {tx.currency}
                  {:else}
                    {Math.abs(tx.amount_minor)} {tx.currency || "—"}
                  {/if}
                </span>
              </article>
            {/each}
          </div>
        {/if}

        {#if result.recurring_candidates.length > 0}
          <div class="sip-section-title">
            {zh ? `疑似周期扣费 ${result.recurring_candidates.length}` : `Recurring candidates ${result.recurring_candidates.length}`}
          </div>
          <div class="sip-list">
            {#each result.recurring_candidates as cand (`${cand.merchant}|${cand.currency}|${cand.amount_minor}`)}
              <article class="sip-item">
                <div class="sip-main">
                  <div class="sip-name">{cand.merchant}</div>
                  <div class="sip-meta f-mono">
                    {cand.inferred_cycle} · {cand.occurrence_count}× · {cand.median_interval_days}d · {cand.first_date} → {cand.last_date}
                  </div>
                  {#if cand.matched_bill_id}
                    <div class="sip-bill f-mono">{zh ? "命中账单" : "Bill"} {cand.matched_bill_id}</div>
                  {/if}
                </div>
                <div class="sip-side">
                  <span class="sip-amt f-mono">
                    {#if isSupportedCurrency(cand.currency)}
                      {formatDisambiguatedCurrency(Math.abs(cand.amount_minor), cand.currency)}
                    {:else}
                      {Math.abs(cand.amount_minor)} {cand.currency || "—"}
                    {/if}
                  </span>
                  <button
                    type="button"
                    class="sip-btn sip-btn-gold"
                    onclick={() => { applyCandidate(cand); }}
                    disabled={busy}
                  >{zh ? "填入订阅表单" : "Prefill subscription"}</button>
                </div>
              </article>
            {/each}
          </div>
        {/if}

        {#if formOpen}
          <div class="sip-form">
            <div class="sip-form-grid">
              <label class="sip-field">
                <span>{zh ? "订阅名称" : "Subscription label"}</span>
                <input class="sip-input" type="text" bind:value={draftLabel} maxlength="80" />
              </label>
              <label class="sip-field">
                <span>{zh ? "金额" : "Amount"}</span>
                <input class="sip-input f-mono" type="text" inputmode="decimal" bind:value={draftAmount} maxlength="18" />
              </label>
              <div class="sip-field">
                <span>{zh ? "币种" : "Currency"}</span>
                <AnchoredSelect
                  options={currencyOptions}
                  value={draftCurrency}
                  onchange={(next) => { if (isSupportedCurrency(next)) draftCurrency = next; }}
                  ariaLabel={zh ? "订阅币种" : "Subscription currency"}
                  size="sm"
                />
              </div>
              <div class="sip-field">
                <span>{zh ? "周期" : "Cycle"}</span>
                <AnchoredSelect
                  options={cycleOptions}
                  value={draftCycle}
                  onchange={(next) => { if (isCycle(next)) draftCycle = next; }}
                  ariaLabel={zh ? "订阅周期" : "Subscription cycle"}
                  size="sm"
                />
              </div>
              <div class="sip-field sip-field-wide">
                <span>{zh ? "关联账户" : "Linked account"}</span>
                <AnchoredSelect
                  options={accountOptions}
                  value={draftAccountId}
                  onchange={(next) => { draftAccountId = next; }}
                  placeholder={zh ? "选择账户" : "Select account"}
                  ariaLabel={zh ? "关联账户" : "Linked account"}
                  size="sm"
                />
              </div>
            </div>
            {#if draftError}
              <div class="sip-hint sip-err f-mono" role="alert">{draftError}</div>
            {/if}
            <div class="sip-form-actions">
              <button type="button" class="sip-btn sip-btn-gold" onclick={saveDraft} disabled={busy}>
                {zh ? "保存订阅" : "Save subscription"}
              </button>
              <button type="button" class="sip-btn" onclick={() => { formOpen = false; draftError = null; }}>
                {zh ? "取消" : "Cancel"}
              </button>
            </div>
          </div>
        {/if}
      {/if}
    {/if}
  {/if}
</section>

<style>.sip-card{border:1px solid var(--l-1);border-radius:var(--r-hero,14px);background:var(--bg-1);box-shadow:var(--dark-ridge);padding:10px 18px;display:flex;flex-direction:column;gap:10px;}:global([data-theme="light"]) .sip-card{background:#F6F2EA;border:1px solid rgba(26,25,23,0.08);box-shadow:0 2px 10px rgba(26,25,23,0.035);}.sip-head{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;}.sip-title-col{display:flex;flex-direction:column;gap:2px;min-width:0;}.sip-title{font-size:13px;font-weight:600;color:var(--t-1);}.sip-sub{font-size:11px;color:var(--t-3);}.sip-drop{border:1px solid var(--l-1);border-radius:10px;padding:12px 14px;font-size:12px;color:var(--t-2);background:var(--bg-in);cursor:pointer;display:flex;align-items:center;justify-content:center;transition:border-color 140ms ease,opacity 140ms ease;}.sip-drop.is-over{border-color:var(--gold,#CAA862);opacity:0.9;}.sip-drop:focus-visible{outline:2px solid var(--gold,#CAA862);outline-offset:1px;}.sip-file{position:absolute;width:1px;height:1px;opacity:0;pointer-events:none;}.sip-summary{display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:11px;color:var(--t-2);font-variant-numeric:tabular-nums;}.sip-summary span{padding:2px 8px;border:1px solid var(--l-1);border-radius:6px;white-space:nowrap;}.sip-section-title{font-size:12px;font-weight:600;color:var(--t-2);}.sip-list{display:flex;flex-direction:column;gap:6px;max-height:240px;overflow-y:auto;}.sip-item{border:1px solid var(--l-1);border-radius:10px;padding:8px 12px;display:flex;align-items:flex-start;justify-content:space-between;gap:10px;background:var(--bg-0,transparent);}.sip-main{min-width:0;display:flex;flex-direction:column;gap:2px;}.sip-name{font-size:13px;font-weight:600;color:var(--t-1);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}.sip-meta,.sip-bill{font-size:11px;color:var(--t-3);}.sip-bill{color:var(--gold,#CAA862);}.sip-side{display:flex;flex-direction:column;align-items:flex-end;gap:6px;flex-shrink:0;}.sip-amt{font-size:12px;font-weight:600;color:var(--t-1);white-space:nowrap;font-variant-numeric:tabular-nums;}.sip-btn{padding:4px 10px;border-radius:999px;border:1px solid var(--l-1);background:transparent;color:var(--t-2);font-size:11px;cursor:pointer;transition:opacity 120ms ease;white-space:nowrap;}.sip-btn:hover:not(:disabled){opacity:0.82;}.sip-btn:disabled{cursor:not-allowed;opacity:0.5;}.sip-btn-gold{border-color:var(--gold,#CAA862);color:var(--gold,#CAA862);}.sip-empty{font-size:12px;color:var(--t-3);padding:6px 0;}.sip-hint{font-size:11px;padding:4px 8px;border-radius:6px;border:1px solid var(--l-1);}.sip-err{color:var(--err,#C45D5D);}.sip-ok{color:var(--t-2);}.sip-form{border-top:1px solid var(--l-1);padding-top:8px;display:flex;flex-direction:column;gap:8px;}.sip-form-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;}.sip-field{display:flex;flex-direction:column;gap:4px;font-size:11px;color:var(--t-3);min-width:0;}.sip-field-wide{grid-column:1 / -1;}.sip-input{height:30px;padding:0 8px;border:1px solid var(--l-1);border-radius:7px;background:var(--bg-in);color:var(--t-1);font-size:12px;}.sip-form-actions{display:flex;gap:8px;flex-wrap:wrap;}.sip-ctx{display:flex;align-items:center;gap:8px;font-size:11px;color:var(--t-3);}</style>
