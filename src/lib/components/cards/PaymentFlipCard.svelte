<!-- Anchor Vault v0.8 · R5.4 支付银行卡双面实体卡（总览卡包 & 资产库复用）
     正面：发卡行名（严格去重尾号）、EMV 芯片几何纹、脱敏/显露卡号、有效期与状态印章。
     背面：哑光磁条、完整卡号/效期/CVV/随卡邮编直拷，共享全局单一 clipboardLease.svelte.ts 倒计时。
-->
<script lang="ts">
  import { appState } from "../../stores/appState.svelte";
  import { clipboardLease } from "../../stores/clipboardLease.svelte";
  import VaultIcon from "../VaultIcon.svelte";
  import FlipCardFrame, { type CardMaterial, type PhysicalCardState } from "./FlipCardFrame.svelte";

  export type PaymentFieldKey = "pan" | "exp" | "cvv" | "zip";

  let {
    cardId,
    label,
    last4 = "",
    panDisplay = "",
    expiry = "••/••",
    cvvDisplay = "•••",
    zipDisplay = "•••••",
    holderName = "",
    currency = "",
    material = "obsidian",
    physicalState = "normal",
    expiringDays = null,
    flipped = $bindable(false),
    disabled = false,
    tucked = false,
    leasePrefix = "",
    leaseKeyFor,
    onFlipChange,
    onDrawClick,
    onCopyField,
  }: {
    cardId: string;
    label: string;
    last4?: string;
    panDisplay?: string;
    expiry?: string;
    cvvDisplay?: string;
    zipDisplay?: string;
    holderName?: string;
    currency?: string;
    material?: CardMaterial;
    physicalState?: PhysicalCardState;
    expiringDays?: number | null;
    flipped?: boolean;
    disabled?: boolean;
    tucked?: boolean;
    leasePrefix?: string;
    leaseKeyFor?: (field: PaymentFieldKey) => string;
    onFlipChange?: (next: boolean) => void;
    onDrawClick?: () => void;
    onCopyField?: (field: PaymentFieldKey, label: string) => void;
  } = $props();

  const zh = $derived(appState.lang === "zh");
  const cleanTitle = $derived.by(() => {
    if (appState.mask) return "••••••";
    // 去重：标题已含尾号时不再重复拼尾号
    return label.replace(/\s*[•*]{2,4}\s*\d{4}\s*$/, "").trim() || label;
  });
  const tail4 = $derived.by(() => {
    if (last4 && /^\d{4}$/.test(last4)) return last4;
    const m = label.match(/(\d{4})\s*$/);
    return m ? m[1] : "••••";
  });
  const frontPan = $derived(
    appState.mask
      ? "•••• •••• •••• ••••"
      : (panDisplay || `•••• •••• •••• ${tail4}`)
  );
  const backPan = $derived(
    appState.mask
      ? "•••• ••••"
      : (panDisplay || `•••• ${tail4}`)
  );

  function leaseKey(field: PaymentFieldKey): string {
    if (leaseKeyFor) return leaseKeyFor(field);
    return leasePrefix ? `${leasePrefix}:${field}` : `card:${cardId}:${field}`;
  }
  function isCopied(field: PaymentFieldKey): boolean {
    return clipboardLease.activeId === leaseKey(field);
  }
  function triggerCopy(field: PaymentFieldKey, fieldLabel: string, extendGrace?: () => void) {
    extendGrace?.();
    onCopyField?.(field, fieldLabel);
  }
</script>

<FlipCardFrame
  {cardId}
  bind:flipped
  {disabled}
  {material}
  {physicalState}
  {expiringDays}
  ariaLabel={appState.mask ? (zh ? "银行卡" : "Payment card") : label}
  {onFlipChange}
  {onDrawClick}
>
  {#snippet front()}
    <div class="pc-front">
      <div class="pc-head">
        <span class="pc-title">{cleanTitle}</span>
        {#if currency && physicalState === "normal"}
          <span class="pc-cur f-mono">{currency}</span>
        {/if}
      </div>

      {#if !tucked}
        <div class="pc-mid">
          <svg class="pc-chip" width="32" height="24" viewBox="0 0 34 26" fill="none" aria-hidden="true">
            <polygon points="6,1 28,1 33,6 33,20 28,25 6,25 1,20 1,6" fill="none" stroke="currentColor" stroke-width="1.25" stroke-linejoin="round" />
            <line x1="1" y1="9" x2="33" y2="9" stroke="currentColor" stroke-width="1" />
            <line x1="1" y1="17" x2="33" y2="17" stroke="currentColor" stroke-width="1" />
            <line x1="12" y1="1" x2="12" y2="9" stroke="currentColor" stroke-width="1" />
            <line x1="12" y1="17" x2="12" y2="25" stroke="currentColor" stroke-width="1" />
            <line x1="22" y1="1" x2="22" y2="9" stroke="currentColor" stroke-width="1" />
            <line x1="22" y1="17" x2="22" y2="25" stroke="currentColor" stroke-width="1" />
          </svg>
        </div>

        <div class="pc-pan f-mono">{frontPan}</div>

        <div class="pc-foot f-mono">
          <span>EXP ••/••</span>
          {#if holderName}
            <span class="pc-holder">{appState.mask ? "••••" : holderName}</span>
          {/if}
        </div>
      {/if}
    </div>
  {/snippet}

  {#snippet back({ extendGrace })}
    <div class="pc-back">
      <div class="pc-stripe" aria-hidden="true"></div>

      <div class="pc-back-grid f-mono">
        <div class="pc-b-row pc-b-wide">
          <span class="pc-bk">{zh ? "卡号" : "PAN"}</span>
          <span class="pc-bv">{backPan}</span>
          {#if onCopyField}
            <button
              type="button"
              class="pc-cp"
              class:is-copied={isCopied("pan")}
              title={zh ? "复制卡号" : "Copy PAN"}
              aria-label={zh ? "复制卡号" : "Copy PAN"}
              onclick={(e) => { e.stopPropagation(); triggerCopy("pan", zh ? "卡号" : "PAN", extendGrace); }}
            >
              {#if isCopied("pan")}
                <span class="pc-tick"><svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true"><path d="M3.5 8.5 6.5 11.5 12.5 4.5" /></svg> {clipboardLease.remainingSec}s</span>
              {:else}
                <VaultIcon name="copy" size={11} />
              {/if}
            </button>
          {/if}
        </div>

        <div class="pc-b-row">
          <span class="pc-bk">CVV</span>
          <span class="pc-bv">{appState.mask ? "•••" : cvvDisplay}</span>
          {#if onCopyField}
            <button
              type="button"
              class="pc-cp"
              class:is-copied={isCopied("cvv")}
              title={zh ? "复制 CVV" : "Copy CVV"}
              aria-label={zh ? "复制 CVV" : "Copy CVV"}
              onclick={(e) => { e.stopPropagation(); triggerCopy("cvv", "CVV", extendGrace); }}
            >
              {#if isCopied("cvv")}
                <span class="pc-tick"><svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true"><path d="M3.5 8.5 6.5 11.5 12.5 4.5" /></svg> {clipboardLease.remainingSec}s</span>
              {:else}
                <VaultIcon name="copy" size={11} />
              {/if}
            </button>
          {/if}
        </div>

        <div class="pc-b-row">
          <span class="pc-bk">{zh ? "邮编" : "ZIP"}</span>
          <span class="pc-bv">{appState.mask ? "•••••" : zipDisplay}</span>
          {#if onCopyField}
            <button
              type="button"
              class="pc-cp"
              class:is-copied={isCopied("zip")}
              title={zh ? "复制邮编" : "Copy ZIP"}
              aria-label={zh ? "复制邮编" : "Copy ZIP"}
              onclick={(e) => { e.stopPropagation(); triggerCopy("zip", zh ? "邮编" : "ZIP", extendGrace); }}
            >
              {#if isCopied("zip")}
                <span class="pc-tick"><svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true"><path d="M3.5 8.5 6.5 11.5 12.5 4.5" /></svg> {clipboardLease.remainingSec}s</span>
              {:else}
                <VaultIcon name="copy" size={11} />
              {/if}
            </button>
          {/if}
        </div>
      </div>

      <div class="pc-back-foot f-mono">
        <span>EXP {appState.mask ? "••/••" : expiry}</span>
        {#if onCopyField}
          <button
            type="button"
            class="pc-cp"
            class:is-copied={isCopied("exp")}
            title={zh ? "复制有效期" : "Copy expiry"}
            aria-label={zh ? "复制有效期" : "Copy expiry"}
            onclick={(e) => { e.stopPropagation(); triggerCopy("exp", zh ? "效期" : "EXP", extendGrace); }}
          >
            {#if isCopied("exp")}
              <span class="pc-tick"><svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true"><path d="M3.5 8.5 6.5 11.5 12.5 4.5" /></svg> {clipboardLease.remainingSec}s</span>
            {:else}
              <VaultIcon name="copy" size={11} />
            {/if}
          </button>
        {/if}
      </div>
    </div>
  {/snippet}
</FlipCardFrame>

<style>
  .pc-front, .pc-back {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }
  .pc-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .pc-title {
    font-size: 12px;
    font-weight: 600;
    letter-spacing: 0.02em;
    color: var(--fc-fg);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .pc-cur {
    font-size: 10px;
    color: var(--fc-accent);
    letter-spacing: 0.08em;
    flex-shrink: 0;
  }
  .pc-mid {
    display: flex;
    align-items: center;
    margin: 2px 0;
  }
  .pc-chip {
    color: var(--fc-chip);
    opacity: 0.9;
  }
  .pc-pan {
    font-size: 12.5px;
    letter-spacing: 0.11em;
    font-variant-numeric: tabular-nums;
    color: var(--fc-fg);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .pc-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    font-size: 10.5px;
    font-variant-numeric: tabular-nums;
    color: var(--fc-muted);
  }
  .pc-holder {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    max-width: 55%;
  }

  /* 背面排版：独立行 + 定宽复制槽（48px），触发成功态 30s 时 0px 位移零截断 */
  .pc-stripe {
    height: 14px;
    margin: -2px -14px 3px;
    background: var(--fc-stripe);
    border-top: 1px solid rgba(255, 255, 255, 0.06);
    border-bottom: 1px solid rgba(255, 255, 255, 0.08);
  }
  .pc-back-grid {
    display: grid;
    grid-template-columns: 1fr;
    gap: 3px;
    align-items: center;
  }
  .pc-b-wide {
    grid-column: 1 / -1;
  }
  .pc-b-row {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
    padding: 1.5px 5px;
    border-radius: 3px;
    background: rgba(127, 127, 127, 0.09);
  }
  .pc-bk {
    font-size: 9px;
    color: var(--fc-muted);
    min-width: 22px;
    flex-shrink: 0;
  }
  .pc-bv {
    font-size: 10px;
    color: var(--fc-fg);
    font-variant-numeric: tabular-nums;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    flex: 1;
    min-width: 0;
  }
  .pc-back-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 10.5px;
    color: var(--fc-muted);
    font-variant-numeric: tabular-nums;
  }
  .pc-cp {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 42px;
    height: 18px;
    padding: 0 4px;
    border-radius: 5px;
    border: 1px solid var(--fc-border);
    background: transparent;
    color: var(--fc-fg);
    cursor: pointer;
    flex-shrink: 0;
    transition: border-color 140ms ease, color 140ms ease;
  }
  .pc-cp:hover {
    border-color: var(--fc-accent);
    color: var(--fc-accent);
  }
  .pc-cp.is-copied {
    border-color: var(--ok);
    color: var(--ok);
  }
  .pc-tick {
    font-size: 9px;
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }
</style>
