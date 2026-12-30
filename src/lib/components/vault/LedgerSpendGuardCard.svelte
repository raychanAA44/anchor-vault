<!-- Anchor Vault WO-UX-D2-01 / WO-UX-D3-01 · Agentic Spend Guard（轨 B）限额卡
     账本情境默认折叠通栏；embedded 模式移除折叠顶条供设置安全页签零重复复用；
     锁屏/全防窥/卸载即清零临态审单数据，零新后端命令、零卡号暴露。 -->
<script lang="ts">
  import { onDestroy, onMount, tick, untrack } from "svelte";
  import { appState } from "../../stores/appState.svelte";
  import { navigationStore } from "../../stores/navigationStore.svelte";
  import { hasTauriRuntime } from "../../stores/vaultStore.svelte";
  import {
    extractR6ErrorMessage,
    R6_PREVIEW_HINT,
    spendGuardGetLimits,
    spendGuardResolve,
    spendGuardSetLimits,
    spendGuardSubmit,
  } from "../../ipc/r6Bridge";
  import type {
    SpendExecutionModeDto,
    SpendGuardResolveResponse,
    SpendGuardSubmitResponse,
  } from "../../generated/ipcTypes";
  import RuleToggleList, { type RuleToggleItem } from "../policy/RuleToggleList.svelte";
  import SpendSigningSheet, { type SpendSheetReceipt } from "../spend/SpendSigningSheet.svelte";
  import { formatDisambiguatedCurrency } from "../../vault/currencyDisplay";
  import type { CurrencyCode } from "../../types";
  import AnchoredSelect from "../shared/AnchoredSelect.svelte";

  interface Props {
    embedded?: boolean;
    defaultExpanded?: boolean;
    onBillCreated?: () => void;
  }

  let { embedded = false, defaultExpanded = false, onBillCreated }: Props = $props();

  const zh = $derived(appState.lang === "zh");
  const isPreview = $derived(!hasTauriRuntime());
  const fullMask = $derived(appState.maskingMode === "full" || appState.mask);
  const blocked = $derived(fullMask || isPreview || appState.locked);

  let expanded = $state(untrack(() => defaultExpanded));
  let rootEl = $state<HTMLElement | null>(null);
  let lastFocusSeq = 0;
  let busy = $state(false);
  let err = $state<string | null>(null);
  let ok = $state<string | null>(null);

  let limitsLoaded = $state(false);
  let limitsConfigured = $state(false);
  let singleLimit = $state(0);
  let dailyLimit = $state(0);
  let currency = $state("CNY");
  let allowedText = $state("");
  let blockedText = $state("");

  let actorId = $state("");
  let merchantName = $state("");
  let merchantOrigin = $state("");
  let amountMinor = $state(0);
  let submitCurrency = $state("CNY");
  let execMode = $state<SpendExecutionModeDto>("browser_autofill");
  let createBill = $state(false);
  let submitResult = $state<SpendGuardSubmitResponse | null>(null);
  let resolveResult = $state<SpendGuardResolveResponse | null>(null);
  let sheetOpen = $state(false);

  function splitOrigins(text: string): string[] {
    return text.split(/[\n,，]/).map((s) => s.trim()).filter(Boolean);
  }

  const allowedCount = $derived(splitOrigins(allowedText).length);
  const blockedCount = $derived(splitOrigins(blockedText).length);
  const execModeOptions = $derived([
    { value: "browser_autofill", label: zh ? "浏览器自动填充" : "Browser autofill" },
    { value: "virtual_card", label: zh ? "虚拟卡" : "Virtual card" },
  ]);

  export function clearReviewState(): void {
    actorId = "";
    merchantName = "";
    merchantOrigin = "";
    amountMinor = 0;
    submitCurrency = "CNY";
    execMode = "browser_autofill";
    createBill = false;
    submitResult = null;
    resolveResult = null;
    err = null;
    ok = null;
    sheetOpen = false;
  }

  $effect(() => {
    if (appState.locked || fullMask) clearReviewState();
  });

  // ⌘K 消费护栏指令直达时自动展开并滚动定位至账本护栏卡（embedded 设置宿主不参与账本定位）
  $effect(() => {
    const seq = navigationStore.ledgerSpendGuardOpenSeq;
    if (!embedded && seq > 0 && seq !== lastFocusSeq && !appState.locked) {
      untrack(() => {
        lastFocusSeq = seq;
        expanded = true;
        if (!limitsLoaded && !isPreview) void loadLimits();
        const target = navigationStore.ledgerSpendGuardTarget;
        void tick().then(() => {
          if (!rootEl) return;
          rootEl.scrollIntoView({ block: "nearest" });
          const sel =
            target === "limits"
              ? 'input[type="number"]'
              : target === "resolve"
                ? '.lsg-actions .lsg-btn-gold'
                : '.lsg-grid input';
          const el = rootEl.querySelector<HTMLElement>(sel);
          el?.focus();
        });
      });
    }
  });

  onMount(() => {
    if (!appState.locked && !isPreview) void loadLimits();
  });

  onDestroy(() => clearReviewState());

  async function loadLimits(): Promise<void> {
    if (busy) return;
    busy = true;
    err = null;
    try {
      const res = await spendGuardGetLimits();
      limitsLoaded = true;
      limitsConfigured = Boolean(res.configured && res.limits);
      if (res.limits) {
        singleLimit = res.limits.single_tx_limit_minor;
        dailyLimit = res.limits.daily_limit_minor;
        currency = res.limits.currency;
        allowedText = res.limits.allowed_merchant_origins.join("\n");
        blockedText = res.limits.blocked_merchant_origins.join("\n");
      }
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "读取限额失败" : "Failed to load limits");
    } finally {
      busy = false;
    }
  }

  async function saveLimits(): Promise<void> {
    if (busy || blocked) return;
    busy = true;
    err = null;
    ok = null;
    try {
      const res = await spendGuardSetLimits({
        single_tx_limit_minor: Math.max(0, Math.floor(singleLimit || 0)),
        daily_limit_minor: Math.max(0, Math.floor(dailyLimit || 0)),
        currency: currency.trim() || "CNY",
        allowed_merchant_origins: splitOrigins(allowedText),
        blocked_merchant_origins: splitOrigins(blockedText),
      });
      singleLimit = res.limits.single_tx_limit_minor;
      dailyLimit = res.limits.daily_limit_minor;
      currency = res.limits.currency;
      limitsConfigured = true;
      limitsLoaded = true;
      ok = zh ? "限额已保存" : "Limits saved";
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "保存失败" : "Save failed");
    } finally {
      busy = false;
    }
  }

  // WO-UX-D2-01 · 商户来源可视化：允许/禁止即开关，切换即回写文本域（保存仍走限额按钮）
  const merchantSwitchItems = $derived.by<RuleToggleItem[]>(() => [
    ...splitOrigins(allowedText).map((origin) => ({
      id: `allowed:${origin}`,
      title: origin,
      enabled: true,
      tone: "default" as const,
      conditions: [zh ? "允许商户" : "Allowed merchant"],
    })),
    ...splitOrigins(blockedText).map((origin) => ({
      id: `blocked:${origin}`,
      title: origin,
      enabled: false,
      tone: "danger" as const,
      conditions: [zh ? "禁止商户" : "Blocked merchant"],
    })),
  ]);

  function handleMerchantToggle(item: RuleToggleItem, nextEnabled: boolean): void {
    if (blocked) return;
    const origin = item.title;
    const allowed = splitOrigins(allowedText).filter((o) => o !== origin);
    const blockedList = splitOrigins(blockedText).filter((o) => o !== origin);
    (nextEnabled ? allowed : blockedList).push(origin);
    allowedText = [...new Set(allowed)].join("\n");
    blockedText = [...new Set(blockedList)].join("\n");
  }

  /** 确保存在待审申请：已提交则复用，否则按当前快捷审单表单先提交（真实 IPC，失败上抛）。 */
  async function ensurePending(): Promise<SpendGuardSubmitResponse> {
    if (submitResult) return submitResult;
    if (!actorId.trim() || !merchantName.trim() || !merchantOrigin.trim()) {
      throw new Error(
        zh ? "请先填写处置标识、商户名称与来源" : "Enter actor id, merchant name and origin first",
      );
    }
    const res = await spendGuardSubmit({
      idempotency_key: `fe-${Date.now()}`,
      actor_id: actorId.trim(),
      merchant_name: merchantName.trim(),
      merchant_origin: merchantOrigin.trim(),
      amount_minor: Math.max(0, Math.floor(amountMinor || 0)),
      currency: submitCurrency.trim() || "CNY",
      execution_mode: execMode,
    });
    submitResult = res;
    return res;
  }

  async function doSubmit(): Promise<void> {
    if (busy || blocked) return;
    busy = true;
    err = null;
    ok = null;
    try {
      const res = await ensurePending();
      ok = zh ? `申请已提交 · ${res.request.id}` : `Submitted · ${res.request.id}`;
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "提交失败" : "Submit failed");
    } finally {
      busy = false;
    }
  }

  // WO-UX-D2-01 · Sheet 摩擦确认通过后轨 B 批准（复用既有 resolve IPC，错误上抛由 Sheet 展示）
  async function approveViaSheet(): Promise<SpendSheetReceipt> {
    if (!actorId.trim()) {
      throw new Error(
        zh ? "请先填写处置标识后再审单签核" : "Enter actor id before signing",
      );
    }
    const pending = await ensurePending();
    const res = await spendGuardResolve({
      request_id: pending.request.id,
      decision: "approve",
      actor_id: actorId.trim(),
      create_reconciliation_bill: createBill,
    });
    resolveResult = res;
    if (res.reconciliation_bill) onBillCreated?.();
    if (!res.receipt) {
      throw new Error(zh ? "处置未返回授权回执" : "No authorization receipt returned");
    }
    return {
      receiptId: res.receipt.receipt_id,
      auditSeq: res.audit_seq,
      containsCardData: res.receipt.contains_card_data,
    };
  }

  async function rejectViaSheet(): Promise<void> {
    if (!actorId.trim()) {
      throw new Error(zh ? "请先填写处置标识后再拒绝" : "Enter actor id before rejecting");
    }
    const pending = await ensurePending();
    resolveResult = await spendGuardResolve({
      request_id: pending.request.id,
      decision: "reject",
      actor_id: actorId.trim(),
      create_reconciliation_bill: false,
    });
  }
</script>

<section
  bind:this={rootEl}
  class="lsg-card"
  class:lsg-embedded={embedded}
  data-ledger-spend-guard="true"
  data-embedded={embedded ? "true" : undefined}
  aria-label={zh ? "代理消费护栏" : "Agentic spend guard"}
>
  {#if !embedded}
    <div class="lsg-head">
      <div class="lsg-title-col">
        <span class="lsg-title">{zh ? "代理消费护栏" : "Agentic spend guard"}</span>
        <span class="lsg-sub f-mono">{zh ? "轨 B · 账本原位限额与审单" : "Track B · limits & signing in ledger"}</span>
      </div>
      <div class="lsg-summary f-mono" aria-live="polite">
        {#if fullMask || appState.locked}
          <span>••••••</span>
        {:else if limitsConfigured}
          <span>{zh ? "单笔" : "Single"} {formatDisambiguatedCurrency(singleLimit, currency as CurrencyCode)}</span>
          <span>{zh ? "日累计" : "Daily"} {formatDisambiguatedCurrency(dailyLimit, currency as CurrencyCode)}</span>
          <span>{zh ? "允许商户" : "Allowed"} {allowedCount}</span>
          <span>{zh ? "禁止商户" : "Blocked"} {blockedCount}</span>
        {:else if limitsLoaded}
          <span>{zh ? "尚未配置限额" : "No limits set"}</span>
        {:else}
          <span>{isPreview ? R6_PREVIEW_HINT : zh ? "读取中…" : "Loading…"}</span>
        {/if}
      </div>
      <button
        type="button"
        class="lsg-toggle"
        aria-expanded={expanded}
        onclick={() => { expanded = !expanded; }}
      >{expanded ? (zh ? "收起" : "Collapse") : (zh ? "编辑限额" : "Edit limits")}</button>
    </div>
  {/if}

  {#if embedded || expanded}
    <div class="lsg-body">
      {#if isPreview}
        <div class="lsg-hint f-mono" role="status">{R6_PREVIEW_HINT} · {zh ? "预览只读" : "Preview read-only"}</div>
      {/if}
      {#if fullMask}
        <div class="lsg-err f-mono" role="alert">
          {zh ? "全防窥模式下已禁用限额保存与审单，请先解除防窥。" : "Saving limits and signing are disabled in full shield mode; turn off the shield first."}
        </div>
      {/if}
      {#if err}
        <div class="lsg-err f-mono" role="alert">{err}</div>
      {/if}
      {#if ok}
        <div class="lsg-hint f-mono" role="status">{ok}</div>
      {/if}

      {#if !fullMask}
      <div class="lsg-row">
        <label class="lsg-field lsg-grow">
          <span>{zh ? "单笔限额（最小货币单位）" : "Single limit (minor units)"}</span>
          <input class="lsg-input f-mono" type="number" min="0" bind:value={singleLimit} disabled={blocked} />
        </label>
        <label class="lsg-field lsg-grow">
          <span>{zh ? "日累计限额（最小货币单位）" : "Daily limit (minor units)"}</span>
          <input class="lsg-input f-mono" type="number" min="0" bind:value={dailyLimit} disabled={blocked} />
        </label>
        <label class="lsg-field lsg-grow">
          <span>{zh ? "币种" : "Currency"}</span>
          <input class="lsg-input f-mono" bind:value={currency} autocomplete="off" spellcheck={false} disabled={blocked} />
        </label>
      </div>
      <label class="lsg-field">
        <span>{zh ? "允许商户来源（每行或逗号分隔）" : "Allowed merchant origins (one per line or comma separated)"}</span>
        <textarea class="lsg-textarea f-mono" bind:value={allowedText} rows="2" autocomplete="off" spellcheck={false} disabled={blocked}></textarea>
      </label>
      <label class="lsg-field">
        <span>{zh ? "禁止商户来源（每行或逗号分隔）" : "Blocked merchant origins (one per line or comma separated)"}</span>
        <textarea class="lsg-textarea f-mono" bind:value={blockedText} rows="2" autocomplete="off" spellcheck={false} disabled={blocked}></textarea>
      </label>
      {#if !fullMask}
        <RuleToggleList
          items={merchantSwitchItems}
          disabled={blocked}
          emptyText={zh ? "暂无商户规则（在上方文本域逐行填写来源）" : "No merchant rules yet (add origins above)"}
          listLabel={zh ? "允许与禁止商户规则" : "Allowed and blocked merchant rules"}
          onToggle={handleMerchantToggle}
        />
      {/if}
      <div class="lsg-actions">
        <button type="button" class="lsg-btn" onclick={() => void loadLimits()} disabled={busy || blocked}>{zh ? "重新读取" : "Reload"}</button>
        <button type="button" class="lsg-btn lsg-btn-gold" onclick={() => void saveLimits()} disabled={busy || blocked}>{zh ? "保存限额" : "Save limits"}</button>
      </div>

      <div class="lsg-sub-label">{zh ? "快捷审单" : "Quick review"}</div>
      <div class="lsg-hint f-mono">{zh ? "零真实卡号与安全码暴露给代理，仅人工盯防时直填处置。" : "No real card number or security code is exposed to agents; humans review and decide."}</div>
      <div class="lsg-grid">
        <input class="lsg-input f-mono" bind:value={actorId} placeholder={zh ? "处置标识" : "Actor id"} autocomplete="off" spellcheck={false} disabled={blocked} />
        <input class="lsg-input f-mono" bind:value={merchantName} placeholder={zh ? "商户名称" : "Merchant name"} autocomplete="off" spellcheck={false} disabled={blocked} />
        <input class="lsg-input f-mono" bind:value={merchantOrigin} placeholder={zh ? "商户来源" : "Merchant origin"} autocomplete="off" spellcheck={false} disabled={blocked} />
        <input class="lsg-input f-mono" type="number" min="0" bind:value={amountMinor} placeholder={zh ? "金额（最小货币单位）" : "Amount (minor units)"} disabled={blocked} />
        <input class="lsg-input f-mono" bind:value={submitCurrency} placeholder={zh ? "币种" : "Currency"} autocomplete="off" spellcheck={false} disabled={blocked} />
        <AnchoredSelect
          options={execModeOptions}
          value={execMode}
          onchange={(next) => { if (next === "browser_autofill" || next === "virtual_card") execMode = next; }}
          ariaLabel={zh ? "执行方式" : "Execution mode"}
          disabled={blocked}
          size="sm"
        />
      </div>
      <label class="lsg-check-inline">
        <input type="checkbox" bind:checked={createBill} disabled={blocked} />
        <span>{zh ? "生成对账单" : "Create reconciliation bill"}</span>
      </label>
      <div class="lsg-actions">
        <button type="button" class="lsg-btn" onclick={() => void doSubmit()} disabled={busy || blocked || !actorId.trim() || !merchantName.trim() || !merchantOrigin.trim()}>{zh ? "提交申请" : "Submit"}</button>
        <button
          type="button"
          class="lsg-btn lsg-btn-gold"
          onclick={() => { sheetOpen = true; }}
          disabled={busy || blocked || !actorId.trim() || !merchantName.trim() || !merchantOrigin.trim()}
        >{zh ? "原位审单签核" : "In-place signing"}</button>
      </div>
      {#if submitResult}
        <div class="lsg-meta f-mono">{submitResult.request.id} · {submitResult.request.status} · {submitResult.request.merchant_name} · {formatDisambiguatedCurrency(submitResult.request.amount_minor, submitResult.request.currency as CurrencyCode)}</div>
      {/if}
      {#if resolveResult?.receipt}
        <div class="lsg-meta f-mono">
          {zh ? "回执" : "Receipt"} {resolveResult.receipt.receipt_id} · {resolveResult.receipt.merchant_name} ·
          {formatDisambiguatedCurrency(resolveResult.receipt.amount_minor, resolveResult.receipt.currency as CurrencyCode)} ·
          {zh ? "含卡数据" : "Contains card data"} {resolveResult.receipt.contains_card_data ? "YES" : "NO"}
        </div>
      {/if}
      {/if}
    </div>
  {/if}

  {#if sheetOpen}
    <SpendSigningSheet
      mode="spend"
      merchantName={submitResult?.request.merchant_name ?? merchantName}
      merchantOrigin={submitResult?.request.merchant_origin ?? merchantOrigin}
      amountMinor={submitResult?.request.amount_minor ?? amountMinor}
      currency={submitResult?.request.currency ?? submitCurrency}
      executionModeLabel={(submitResult?.request.execution_mode ?? execMode) === "virtual_card"
        ? zh ? "虚拟卡" : "Virtual card"
        : zh ? "浏览器自动填充" : "Browser autofill"}
      onConfirm={approveViaSheet}
      onReject={rejectViaSheet}
      onClose={() => { sheetOpen = false; }}
    />
  {/if}
</section>

<style>
  .lsg-card {
    border: 1px solid var(--l-1);
    border-radius: var(--r-hero, 14px);
    background: var(--bg-1);
    box-shadow: var(--dark-ridge);
    padding: 10px 18px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  :global([data-theme="light"]) .lsg-card {
    background: #F6F2EA;
    border: 1px solid rgba(26, 25, 23, 0.08);
    box-shadow: 0 2px 10px rgba(26, 25, 23, 0.035);
  }
  .lsg-card.lsg-embedded {
    border: none;
    border-radius: 0;
    background: transparent;
    box-shadow: none;
    padding: 0;
    gap: 8px;
  }
  :global([data-theme="light"]) .lsg-card.lsg-embedded {
    background: transparent;
    border: none;
    box-shadow: none;
  }
  .lsg-head {
    display: flex;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
  }
  .lsg-title-col {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
  }
  .lsg-title {
    font-size: 13.5px;
    font-weight: 600;
    color: var(--t-1);
  }
  .lsg-sub {
    font-size: 10.5px;
    color: var(--t-3);
  }
  .lsg-summary {
    flex: 1;
    min-width: 0;
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    font-size: 11px;
    color: var(--t-2);
    font-variant-numeric: tabular-nums;
  }
  .lsg-summary span {
    padding: 2px 8px;
    border: 1px solid var(--l-1);
    border-radius: 6px;
    background: var(--bg-0);
    white-space: nowrap;
  }
  .lsg-toggle {
    flex-shrink: 0;
    height: 28px;
    padding: 0 12px;
    border: 1px solid var(--l-2);
    border-radius: 7px;
    background: transparent;
    color: var(--gold);
    font-size: 11px;
    font-weight: 600;
    cursor: pointer;
    transition:
      border-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      background-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
  }
  .lsg-toggle:hover {
    border-color: var(--gold);
    background: var(--act);
  }
  .lsg-body {
    display: flex;
    flex-direction: column;
    gap: 8px;
    border-top: 1px solid var(--l-1);
    padding-top: 10px;
  }
  .lsg-card.lsg-embedded .lsg-body {
    border-top: none;
    padding-top: 0;
  }
  .lsg-sub-label {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--t-3);
    letter-spacing: 0.03em;
    margin-top: 4px;
  }
  .lsg-hint {
    font-size: 11px;
    color: var(--t-3);
    line-height: 1.45;
    overflow-wrap: anywhere;
  }
  .lsg-err {
    font-size: 11px;
    color: var(--err);
    line-height: 1.45;
    overflow-wrap: anywhere;
  }
  .lsg-meta {
    font-size: 11px;
    color: var(--t-2);
    line-height: 1.45;
    overflow-wrap: anywhere;
  }
  .lsg-row {
    display: flex;
    gap: 6px;
    align-items: stretch;
    flex-wrap: wrap;
  }
  .lsg-grow { flex: 1; min-width: 0; }
  .lsg-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 6px;
  }
  .lsg-field {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 11.5px;
    color: var(--t-3);
    line-height: 1.45;
    min-width: 0;
  }
  .lsg-input {
    border: 1px solid transparent;
    border-radius: 7px;
    background: var(--bg-in);
    color: var(--t-1);
    font-size: 12px;
    padding: 6px 10px;
    outline: none;
    min-height: 32px;
    min-width: 0;
    width: 100%;
    box-sizing: border-box;
    transition: border-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
  }
  .lsg-input:focus { border-color: var(--gold); }
  .lsg-input:disabled { color: var(--t-3); opacity: 0.6; }
  .lsg-textarea {
    border: 1px solid transparent;
    border-radius: 7px;
    background: var(--bg-in);
    color: var(--t-1);
    font-size: 11.5px;
    padding: 8px 10px;
    outline: none;
    width: 100%;
    min-width: 0;
    box-sizing: border-box;
    resize: vertical;
    overflow-wrap: anywhere;
    transition: border-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
  }
  .lsg-textarea:focus { border-color: var(--gold); }
  .lsg-textarea:disabled { color: var(--t-3); opacity: 0.6; }
  .lsg-actions {
    display: flex;
    gap: 6px;
    flex-wrap: wrap;
    margin-top: 2px;
  }
  .lsg-btn {
    height: 28px;
    padding: 0 12px;
    border: 1px solid var(--l-2);
    border-radius: 7px;
    background: transparent;
    color: var(--t-1);
    font-size: 11px;
    font-weight: 600;
    cursor: pointer;
    transition:
      border-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      background-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
  }
  .lsg-btn:hover:not(:disabled) {
    border-color: var(--gold);
    background: var(--hov);
  }
  .lsg-btn-gold {
    border-color: var(--gold);
    color: var(--gold);
  }
  .lsg-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }
  .lsg-check-inline {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 11.5px;
    color: var(--t-2);
    line-height: 1.45;
    cursor: pointer;
  }
  .lsg-check-inline input[type="checkbox"] {
    appearance: none;
    -webkit-appearance: none;
    width: 15px;
    height: 15px;
    border-radius: 4px;
    border: 1px solid var(--l-2);
    background: var(--bg-in);
    cursor: pointer;
    flex-shrink: 0;
    position: relative;
    transition: background-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
  }
  .lsg-check-inline input[type="checkbox"]:checked {
    background: var(--gold);
    border-color: var(--gold);
  }
  .lsg-check-inline input[type="checkbox"]:checked::after {
    content: "";
    position: absolute;
    left: 4px;
    top: 1.5px;
    width: 4px;
    height: 8px;
    border: solid var(--gold-ink);
    border-width: 0 1.8px 1.8px 0;
    transform: rotate(45deg);
  }
  @media (prefers-reduced-motion: reduce) {
    .lsg-toggle,
    .lsg-btn,
    .lsg-input,
    .lsg-textarea,
    .lsg-check-inline input[type="checkbox"] {
      transition: none;
    }
  }
</style>
