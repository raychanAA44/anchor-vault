<!-- WO-V261-P2-A · 对账单汇总、告警、匹配账单与周期扣费明细子组件（AUD-V26-30 / AUD-V26-50 / AUD-V26-51） -->
<script lang="ts">
  import type {
    LedgerParseStatementResponse,
    ParsedStatementTxDto,
    StatementRecurringCandidateDto,
  } from "../../generated/ipcTypes";
  import { formatDisambiguatedCurrency } from "../../vault/currencyDisplay";
  import { SUPPORTED_CURRENCIES } from "../../vault/billingLedger";
  import type { CurrencyCode } from "../../types";

  interface Props {
    zh: boolean;
    busy: boolean;
    fileName: string;
    result: LedgerParseStatementResponse;
    onApplyCandidate: (cand: StatementRecurringCandidateDto) => void;
  }

  let { zh, busy, fileName, result, onApplyCandidate }: Props = $props();
  let warningsOpen = $state(false);

  const totals = $derived(Object.entries(result.totals_by_currency));
  const matchedTx = $derived<ParsedStatementTxDto[]>(
    result.transactions.filter((tx) => Boolean(tx.matched_bill_id)),
  );
  const skippedRows = $derived(result.skipped_rows ?? 0);
  const skippedDups = $derived(result.skipped_duplicates ?? 0);
  const warnings = $derived(result.warnings ?? []);

  function isSupportedCurrency(code: string): code is CurrencyCode {
    return (SUPPORTED_CURRENCIES as readonly string[]).includes(code);
  }

  function formatCycleLabel(cycle: string): string {
    if (cycle === "monthly") return zh ? "月付" : "Monthly";
    if (cycle === "quarterly") return zh ? "季付" : "Quarterly";
    if (cycle === "yearly") return zh ? "年付" : "Yearly";
    if (cycle === "one_time") return zh ? "一次性" : "One-time";
    return zh ? "周期未明" : "Custom cycle";
  }
</script>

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

{#if skippedRows > 0 || skippedDups > 0}
  <div class="sip-hint sip-warn f-mono" role="status">
    <span>
      {zh
        ? `跳过无效行 ${skippedRows} 条 · 去重重复交易 ${skippedDups} 笔`
        : `Skipped ${skippedRows} invalid row(s) · deduped ${skippedDups} duplicate(s)`}
    </span>
    {#if warnings.length > 0}
      <button type="button" class="sip-btn" onclick={() => { warningsOpen = !warningsOpen; }}>
        {warningsOpen ? (zh ? "收起明细" : "Hide") : (zh ? "查看摘要" : "Details")}
      </button>
    {/if}
  </div>
  {#if warningsOpen && warnings.length > 0}
    <div class="sip-hint sip-ok f-mono">{warnings.join(" · ")}</div>
  {/if}
{/if}

{#if matchedTx.length > 0}
  <div class="sip-section-title">{zh ? "命中待核销账单" : "Matched pending bills"}</div>
  <div class="sip-list">
    {#each matchedTx as tx, idx (`${tx.fit_id ?? `${tx.date}|${tx.amount_minor}|${tx.description}`}|${idx}`)}
      <article class="sip-item">
        <div class="sip-main">
          <div class="sip-name">{tx.description || tx.merchant_normalized}</div>
          <div class="sip-meta f-mono">
            {tx.date} · {zh ? `已匹配待核销账单 #${idx + 1}` : `Matched pending bill #${idx + 1}`}
          </div>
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
    {#each result.recurring_candidates as cand, idx (`${cand.merchant}|${cand.currency}|${cand.amount_minor}|${idx}`)}
      <article class="sip-item">
        <div class="sip-main">
          <div class="sip-name">{cand.merchant}</div>
          <div class="sip-meta f-mono">
            {formatCycleLabel(cand.inferred_cycle)} · {cand.occurrence_count}× · {cand.median_interval_days}d · {cand.first_date} → {cand.last_date}
          </div>
          {#if cand.matched_bill_id}
            <div class="sip-bill f-mono">
              {zh ? "已命中待核销账单" : "Matched pending bill"}
            </div>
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
            onclick={() => { onApplyCandidate(cand); }}
            disabled={busy}
          >{zh ? "填入订阅表单" : "Prefill subscription"}</button>
        </div>
      </article>
    {/each}
  </div>
{/if}

<style>
  .sip-summary{display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:11px;color:var(--t-2);font-variant-numeric:tabular-nums;}
  .sip-summary span{padding:2px 8px;border:1px solid var(--l-1);border-radius:6px;white-space:nowrap;}
  .sip-hint{font-size:11px;padding:4px 8px;border-radius:6px;border:1px solid var(--l-1);display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;}
  .sip-warn{color:var(--warn,#F09847);}
  .sip-ok{color:var(--t-2);}
  .sip-section-title{font-size:12px;font-weight:600;color:var(--t-2);}
  .sip-list{display:flex;flex-direction:column;gap:6px;max-height:240px;overflow-y:auto;}
  .sip-item{border:1px solid var(--l-1);border-radius:10px;padding:8px 12px;display:flex;align-items:flex-start;justify-content:space-between;gap:10px;background:var(--bg-0,transparent);}
  .sip-main{min-width:0;display:flex;flex-direction:column;gap:2px;}
  .sip-name{font-size:13px;font-weight:600;color:var(--t-1);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}
  .sip-meta,.sip-bill{font-size:11px;color:var(--t-3);}
  .sip-bill{color:var(--gold,#CAA862);}
  .sip-side{display:flex;flex-direction:column;align-items:flex-end;gap:6px;flex-shrink:0;}
  .sip-amt{font-size:12px;font-weight:600;color:var(--t-1);white-space:nowrap;font-variant-numeric:tabular-nums;}
  .sip-btn{padding:4px 10px;border-radius:999px;border:1px solid var(--l-1);background:transparent;color:var(--t-2);font-size:11px;cursor:pointer;transition:opacity 120ms ease;white-space:nowrap;}
  .sip-btn:hover:not(:disabled){opacity:0.82;}
  .sip-btn:disabled{cursor:not-allowed;opacity:0.5;}
  .sip-btn-gold{border-color:var(--gold,#CAA862);color:var(--gold,#CAA862);}
</style>
