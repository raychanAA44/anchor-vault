<!-- Anchor Vault WO-UX-W2-02 · W2-05 PaymentCardInput（支付卡录入净化版）
     - 复用 binLookup / validators / masking 本地原语，零网络请求
     - 卡号自动分组严格保光标；CVV 仅条件挂载，锁屏/全防窥/切后台/卸载即清零
     - onChange 回调只外发末四位、发卡组织与校验结论，绝不外发完整卡号与安全码明文 -->
<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import { appState } from "../../stores/appState.svelte";
  import {
    detectBrandFromDigits,
    formatCardNumber4,
    lookupBinOffline,
  } from "../../vault/binLookup";
  import {
    cardError,
    cvvError,
    digitsOnly,
    expiryError,
    extractLast4,
    isValidCardNumber,
    parseExpiry,
  } from "../../vault/validators";
  import { formatMaskedValue } from "../../vault/masking";

  interface PaymentCardPayload {
    last4: string;
    brand: string;
    issuer: string;
    expiry: string;
    valid: boolean;
    cvvValid: boolean;
  }

  interface Props {
    cardNumber?: string;
    expiry?: string;
    cvv?: string;
    showCvv?: boolean;
    enableCvv?: boolean;
    disabled?: boolean;
    compact?: boolean;
    idPrefix?: string;
    onChange?: (payload: PaymentCardPayload) => void;
  }

  let {
    cardNumber = $bindable(""),
    expiry = $bindable(""),
    cvv = $bindable(""),
    showCvv = $bindable(false),
    enableCvv = true,
    disabled = false,
    compact = false,
    idPrefix,
    onChange,
  }: Props = $props();

  const autoId = `pci-${Math.random().toString(36).slice(2, 7)}`;
  const pid = $derived(idPrefix ?? autoId);

  const zh = $derived(appState.lang === "zh");
  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");
  const inputDisabled = $derived(disabled || appState.locked);
  const cvvMounted = $derived(showCvv && enableCvv && !fullMaskBlocked && !appState.locked);

  let touchedCard = $state(false);
  let touchedExpiry = $state(false);
  let touchedCvv = $state(false);

  const cardDigits = $derived(digitsOnly(cardNumber));
  const formattedCard = $derived(formatCardNumber4(cardDigits));
  const brand = $derived(detectBrandFromDigits(cardDigits));
  const binInfo = $derived(lookupBinOffline(cardDigits));
  const last4 = $derived(extractLast4(cardDigits));
  const tailDisplay = $derived(
    last4.length === 4
      ? formatMaskedValue(cardDigits, "card", fullMaskBlocked ? "full" : appState.maskingMode)
      : "",
  );
  const issuerLabel = $derived.by(() => {
    if (binInfo?.issuer) return binInfo.issuer;
    const fallback: Record<string, string> = {
      visa: "Visa",
      mastercard: "Mastercard",
      amex: "American Express",
      unionpay: "UnionPay",
      jcb: "JCB",
      discover: "Discover",
    };
    return fallback[brand] ?? "";
  });

  function passesLuhn(digits: string): boolean {
    if (digits.length < 12) return false;
    let sum = 0;
    let alternate = false;
    for (let i = digits.length - 1; i >= 0; i -= 1) {
      let n = Number(digits[i]);
      if (alternate) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      sum += n;
      alternate = !alternate;
    }
    return sum % 10 === 0;
  }

  const cardBaseError = $derived(cardError(cardDigits, appState.lang));
  const luhnOk = $derived(cardDigits.length >= 12 && passesLuhn(cardDigits));
  const cardErrText = $derived.by(() => {
    if (!cardDigits) return "";
    if (cardBaseError) return touchedCard || cardDigits.length >= 12 ? cardBaseError : "";
    if (!luhnOk) {
      return touchedCard || cardDigits.length >= 12
        ? zh
          ? "卡号未通过本地 Luhn 校验"
          : "Card failed local Luhn check"
        : "";
    }
    return "";
  });

  const expiryBaseError = $derived(expiryError(expiry, appState.lang));
  const expiryParsed = $derived(parseExpiry(expiry));
  const expiryExpired = $derived.by(() => {
    if (!expiryParsed) return false;
    const now = new Date();
    return (
      expiryParsed.year < now.getFullYear() ||
      (expiryParsed.year === now.getFullYear() && expiryParsed.month < now.getMonth() + 1)
    );
  });
  const expiryErrText = $derived.by(() => {
    if (!digitsOnly(expiry)) return "";
    if (expiryBaseError) return touchedExpiry || digitsOnly(expiry).length >= 4 ? expiryBaseError : "";
    if (expiryExpired) return zh ? "该卡已过期" : "Card expired";
    return "";
  });

  const cvvBaseError = $derived(cvvError(cvv, appState.lang));
  const cvvErrText = $derived(touchedCvv ? cvvBaseError : "");
  const cvvValid = $derived(cvv === "" || cvvBaseError === "");

  const cardFaceValid = $derived(
    isValidCardNumber(cardDigits) && luhnOk && expiryParsed !== null && !expiryExpired,
  );

  function caretAfterDigits(formatted: string, digitCount: number): number {
    if (digitCount <= 0) return 0;
    let seen = 0;
    for (let i = 0; i < formatted.length; i += 1) {
      if (/\d/.test(formatted[i])) {
        seen += 1;
        if (seen === digitCount) return i + 1;
      }
    }
    return formatted.length;
  }

  function handleCardInput(event: Event): void {
    const input = event.currentTarget as HTMLInputElement;
    const raw = input.value;
    const caret = input.selectionStart ?? raw.length;
    const digitsBefore = digitsOnly(raw.slice(0, caret)).length;
    const nextDigits = digitsOnly(raw).slice(0, 19);
    cardNumber = nextDigits;
    const target = caretAfterDigits(formatCardNumber4(nextDigits), digitsBefore);
    requestAnimationFrame(() => {
      if (input.isConnected) input.setSelectionRange(target, target);
    });
  }

  function formatExpiryDigits(digits: string): string {
    const d = digits.slice(0, 4);
    return d.length > 2 ? `${d.slice(0, 2)}/${d.slice(2)}` : d;
  }

  function handleExpiryInput(event: Event): void {
    const input = event.currentTarget as HTMLInputElement;
    const raw = input.value;
    const caret = input.selectionStart ?? raw.length;
    const digitsBefore = digitsOnly(raw.slice(0, caret)).length;
    const next = formatExpiryDigits(digitsOnly(raw));
    expiry = next;
    const target = caretAfterDigits(next, digitsBefore);
    requestAnimationFrame(() => {
      if (input.isConnected) input.setSelectionRange(target, target);
    });
  }

  function handleCvvInput(event: Event): void {
    const input = event.currentTarget as HTMLInputElement;
    cvv = digitsOnly(input.value).slice(0, 4);
  }

  function wipeSensitive(): void {
    cvv = "";
    touchedCvv = false;
    if (showCvv) showCvv = false;
  }

  function toggleCvv(): void {
    if (inputDisabled || fullMaskBlocked) return;
    if (showCvv) {
      wipeSensitive();
    } else {
      showCvv = true;
    }
  }

  $effect(() => {
    if ((appState.locked || fullMaskBlocked) && (cvv || showCvv)) {
      wipeSensitive();
    }
  });

  let lastPayloadKey = "";
  $effect(() => {
    const payload: PaymentCardPayload = {
      last4: last4.length === 4 ? last4 : "",
      brand,
      issuer: issuerLabel,
      expiry,
      valid: cardFaceValid,
      cvvValid,
    };
    const key = JSON.stringify(payload);
    if (key === lastPayloadKey) return;
    lastPayloadKey = key;
    onChange?.(payload);
  });

  function handleVisibilityChange(): void {
    if (document.hidden) wipeSensitive();
  }

  onMount(() => {
    document.addEventListener("visibilitychange", handleVisibilityChange);
  });

  onDestroy(() => {
    document.removeEventListener("visibilitychange", handleVisibilityChange);
    wipeSensitive();
  });
</script>

<div class="pci" class:compact data-payment-card-input="true">
  <div class="pci-row">
    <label class="pci-field pci-card-field" for={`${pid}-card`}>
      <span class="pci-lbl">{zh ? "卡号" : "Card number"}</span>
      <input
        id={`${pid}-card`}
        type="text"
        inputmode="numeric"
        autocomplete="cc-number"
        class="pci-in f-mono"
        value={formattedCard}
        placeholder="•••• •••• •••• ••••"
        disabled={inputDisabled}
        aria-invalid={cardErrText ? "true" : undefined}
        aria-describedby={cardErrText ? `${pid}-card-err` : undefined}
        oninput={handleCardInput}
        onblur={() => { touchedCard = true; }}
        data-pci-card-input
      />
    </label>
    <label class="pci-field pci-exp-field" for={`${pid}-expiry`}>
      <span class="pci-lbl">{zh ? "效期" : "Expiry"}</span>
      <input
        id={`${pid}-expiry`}
        type="text"
        inputmode="numeric"
        autocomplete="cc-exp"
        class="pci-in f-mono"
        value={expiry}
        placeholder="MM/YY"
        disabled={inputDisabled}
        aria-invalid={expiryErrText ? "true" : undefined}
        aria-describedby={expiryErrText ? `${pid}-exp-err` : undefined}
        oninput={handleExpiryInput}
        onblur={() => { touchedExpiry = true; }}
        data-pci-expiry-input
      />
    </label>
    {#if enableCvv}
      <div class="pci-field pci-cvv-field">
        <span class="pci-lbl" id={`${pid}-cvv-lbl`}>{zh ? "安全码" : "CVV"}</span>
        {#if cvvMounted}
          <input
            id={`${pid}-cvv`}
            type="password"
            inputmode="numeric"
            autocomplete="cc-csc"
            maxlength="4"
            class="pci-in f-mono"
            value={cvv}
            placeholder="•••"
            disabled={inputDisabled}
            aria-labelledby={`${pid}-cvv-lbl`}
            aria-invalid={cvvErrText ? "true" : undefined}
            aria-describedby={cvvErrText ? `${pid}-cvv-err` : undefined}
            oninput={handleCvvInput}
            onblur={() => { touchedCvv = true; }}
            data-pci-cvv-input
          />
          <button
            type="button"
            class="pci-mini-btn"
            disabled={inputDisabled}
            onclick={toggleCvv}
          >{zh ? "收起并清零" : "Hide & clear"}</button>
        {:else}
          <button
            type="button"
            class="pci-mini-btn pci-mount-btn"
            disabled={inputDisabled || fullMaskBlocked}
            onclick={toggleCvv}
            data-pci-cvv-mount
          >{zh ? "临时展开安全码" : "Show CVV briefly"}</button>
        {/if}
      </div>
    {/if}
  </div>

  {#if issuerLabel || tailDisplay}
    <div class="pci-summary f-mono" aria-live="polite">
      {#if issuerLabel}
        <span>{issuerLabel}</span>
      {/if}
      {#if tailDisplay}
        <span>{tailDisplay}</span>
      {/if}
      {#if cardFaceValid}
        <span class="pci-ok">{zh ? "本地校验通过" : "Local check passed"}</span>
      {/if}
    </div>
  {/if}

  <div aria-live="polite">
    {#if cardErrText}
      <p class="pci-err" id={`${pid}-card-err`} role="alert">{cardErrText}</p>
    {/if}
    {#if expiryErrText}
      <p class="pci-err" id={`${pid}-exp-err`} role="alert">{expiryErrText}</p>
    {/if}
    {#if cvvMounted && cvvErrText}
      <p class="pci-err" id={`${pid}-cvv-err`} role="alert">{cvvErrText}</p>
    {/if}
  </div>
</div>

<style>
  .pci {
    display: flex;
    flex-direction: column;
    gap: 6px;
    min-width: 0;
  }
  .pci-row {
    display: flex;
    align-items: flex-end;
    gap: 8px;
    flex-wrap: wrap;
  }
  .pci-field {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }
  .pci-card-field { flex: 1 1 200px; }
  .pci-exp-field { flex: 0 1 92px; }
  .pci-cvv-field { flex: 0 1 118px; }
  .pci-lbl {
    font-size: 11px;
    font-weight: 500;
    color: var(--t-3);
  }
  .pci-in {
    width: 100%;
    box-sizing: border-box;
    height: 32px;
    padding: 0 10px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: var(--bg-in, #0d0c0a);
    color: var(--t-1);
    font-size: 12.5px;
    letter-spacing: 0.06em;
    font-variant-numeric: tabular-nums;
    outline: none;
    transition: border-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
  }
  :global([data-theme="light"]) .pci-in {
    background: #eae4d8;
  }
  .pci-in:focus { border-color: var(--gold); }
  .pci-in:disabled { opacity: 0.5; }
  .compact .pci-in { height: 28px; font-size: 12px; }
  .pci-mini-btn {
    height: 32px;
    padding: 0 10px;
    border-radius: 7px;
    border: 1px solid var(--l-2);
    background: transparent;
    color: var(--t-2);
    font-size: 11px;
    cursor: pointer;
    white-space: nowrap;
    transition:
      background-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
  }
  .compact .pci-mini-btn { height: 28px; }
  .pci-mini-btn:hover:not(:disabled) {
    background: var(--hov);
    color: var(--t-1);
  }
  .pci-mini-btn:disabled { opacity: 0.45; cursor: not-allowed; }
  .pci-summary {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    font-size: 11px;
    color: var(--t-2);
    font-variant-numeric: tabular-nums;
  }
  .pci-ok { color: var(--ok); }
  .pci-err {
    margin: 0;
    font-size: 11px;
    line-height: 1.45;
    color: var(--err);
  }
  @media (prefers-reduced-motion: reduce) {
    .pci-in,
    .pci-mini-btn { transition: none; }
  }
</style>
