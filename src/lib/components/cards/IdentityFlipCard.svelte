<!-- Anchor Vault v0.8 · R5.4 个人证件/护照双面实体卡（资产库身份详情）
     正面：雅宋姓名、地区码与证件尾号。
     背面：完整证件号、签发/有效期、多套地址+邮编切换直拷与冷块原图受控入口。
-->
<script lang="ts">
  import { appState } from "../../stores/appState.svelte";
  import { clipboardLease } from "../../stores/clipboardLease.svelte";
  import { openDocumentPrivacyDrawer } from "../../stores/navigationStore.svelte";
  import VaultIcon from "../VaultIcon.svelte";
  import FlipCardFrame, { type PhysicalCardState } from "./FlipCardFrame.svelte";

  export interface IdentityAddrItem {
    id: string;
    label: string;
    line: string;
    postalCode: string;
  }

  let {
    entityId,
    displayName,
    englishName = "",
    regionCode = "US",
    docType = "PASSPORT",
    docLast4 = "••••",
    docNumber = "",
    dob = "",
    issueDate = "",
    expiryDate = "",
    addresses = [],
    hasColdScan = false,
    physicalState = "normal",
    expiringDays = null,
    flipped = $bindable(false),
    onCopyField,
    onOpenColdScan,
  }: {
    entityId: string;
    displayName: string;
    englishName?: string;
    regionCode?: string;
    docType?: string;
    docLast4?: string;
    docNumber?: string;
    dob?: string;
    issueDate?: string;
    expiryDate?: string;
    addresses?: IdentityAddrItem[];
    hasColdScan?: boolean;
    physicalState?: PhysicalCardState;
    expiringDays?: number | null;
    flipped?: boolean;
    onCopyField?: (value: string, fieldKey: string, label: string) => void;
    onOpenColdScan?: () => void;
  } = $props();

  const zh = $derived(appState.lang === "zh");
  const privacyBlocked = $derived(appState.maskingMode === "full" || appState.mask || appState.locked);
  let addrIdx = $state(0);

  const curAddr = $derived(addresses[addrIdx] ?? addresses[0] ?? null);
  const docDisplay = $derived(
    appState.mask
      ? "••••••••"
      : (docNumber || `•••• ${docLast4}`)
  );

  function leaseKey(fieldKey: string): string {
    return `id:${entityId}:${fieldKey}`;
  }
  function isCopied(fieldKey: string): boolean {
    return clipboardLease.activeId === leaseKey(fieldKey);
  }
  function doCopy(value: string, fieldKey: string, label: string, extendGrace: () => void) {
    if (!value) return;
    extendGrace();
    onCopyField?.(value, leaseKey(fieldKey), label);
  }
</script>

<FlipCardFrame
  cardId={`identity:${entityId}`}
  bind:flipped
  material="champagne"
  {physicalState}
  {expiringDays}
  ariaLabel={appState.mask ? (zh ? "个人证件卡" : "Identity document") : displayName}
>
  {#snippet front()}
    <div class="id-front">
      <div class="id-head">
        <span class="id-doc-type f-mono">{docType}</span>
        <span class="id-region f-mono">{regionCode || "—"}</span>
      </div>

      <div class="id-main">
        <div class="id-name">{appState.mask ? "••••••" : displayName}</div>
        {#if englishName && englishName !== displayName}
          <div class="id-en f-mono">{appState.mask ? "••••••" : englishName}</div>
        {/if}
      </div>

      <div class="id-foot f-mono">
        <span>NO. •••• {appState.mask ? "••••" : docLast4}</span>
        {#if dob}
          <span>DOB {appState.mask ? "••••-••-••" : dob}</span>
        {/if}
      </div>
    </div>
  {/snippet}

  {#snippet back({ extendGrace })}
    <div class="id-back">
      <div class="id-b-top f-mono">
        <span class="id-bk">{zh ? "证件号" : "DOC"}</span>
        <span class="id-bv">{docDisplay}</span>
        {#if onCopyField && (docNumber || docLast4 !== "••••")}
          <button
            type="button"
            class="id-cp"
            class:is-copied={isCopied("doc")}
            title={zh ? "复制证件号" : "Copy document number"}
            aria-label={zh ? "复制证件号" : "Copy document number"}
            onclick={(e) => { e.stopPropagation(); doCopy(docNumber || docLast4, "doc", zh ? "证件号" : "Doc No.", extendGrace); }}
          >
            {#if isCopied("doc")}
              <span class="id-tick"><svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true"><path d="M3.5 8.5 6.5 11.5 12.5 4.5" /></svg> {clipboardLease.remainingSec}s</span>
            {:else}
              <VaultIcon name="copy" size={11} />
            {/if}
          </button>
        {/if}
      </div>

      <div class="id-dates f-mono">
        <span>{zh ? "签发" : "ISS"} {issueDate || "—"}</span>
        <span>{zh ? "有效" : "EXP"} {expiryDate || "—"}</span>
      </div>

      {#if curAddr}
        <div class="id-addr-box">
          <div class="id-addr-head">
            <span class="id-addr-lbl f-mono">{curAddr.label}</span>
            {#if addresses.length > 1}
              <div class="id-addr-sw" data-no-flip>
                {#each addresses.slice(0, 3) as a, i (a.id)}
                  <button
                    type="button"
                    class="id-sw-btn f-mono"
                    class:on={addrIdx === i}
                    onclick={(e) => { e.stopPropagation(); extendGrace(); addrIdx = i; }}
                  >{i + 1}</button>
                {/each}
              </div>
            {/if}
          </div>
          <div class="id-addr-row">
            <span class="id-addr-line">{appState.mask ? "••••••••" : curAddr.line}</span>
            <button
              type="button"
              class="id-cp"
              class:is-copied={isCopied(`addr:${curAddr.id}`)}
              title={zh ? "复制地址" : "Copy address"}
              aria-label={zh ? "复制地址" : "Copy address"}
              onclick={(e) => { e.stopPropagation(); doCopy(curAddr.line, `addr:${curAddr.id}`, zh ? "地址" : "Address", extendGrace); }}
            >
              {#if isCopied(`addr:${curAddr.id}`)}
                <span class="id-tick"><svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true"><path d="M3.5 8.5 6.5 11.5 12.5 4.5" /></svg> {clipboardLease.remainingSec}s</span>
              {:else}
                <VaultIcon name="copy" size={11} />
              {/if}
            </button>
            {#if curAddr.postalCode}
              <button
                type="button"
                class="id-cp id-zip f-mono"
                class:is-copied={isCopied(`zip:${curAddr.id}`)}
                title={zh ? "复制邮编" : "Copy ZIP"}
                aria-label={zh ? "复制邮编" : "Copy ZIP"}
                onclick={(e) => { e.stopPropagation(); doCopy(curAddr.postalCode, `zip:${curAddr.id}`, zh ? "邮编" : "ZIP", extendGrace); }}
              >
                {#if isCopied(`zip:${curAddr.id}`)}
                  <span class="id-tick"><svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true"><path d="M3.5 8.5 6.5 11.5 12.5 4.5" /></svg> {clipboardLease.remainingSec}s</span>
                {:else}
                  {curAddr.postalCode}
                {/if}
              </button>
            {/if}
          </div>
        </div>
      {/if}

      <div class="id-back-foot f-mono">
        <span>{regionCode || "—"} · {docType}</span>
        <div class="id-back-actions">
          {#if hasColdScan && onOpenColdScan}
            <button
              type="button"
              class="id-scan-btn"
              onclick={(e) => { e.stopPropagation(); extendGrace(); onOpenColdScan?.(); }}
            >
              <VaultIcon name="lock" size={10} />
              <span>{zh ? "原件冷块" : "Cold Scan"}</span>
            </button>
          {/if}
          <button
            type="button"
            class="id-privacy-btn"
            data-identity-privacy-btn="true"
            disabled={privacyBlocked}
            title={privacyBlocked
              ? zh
                ? "全防窥 / 锁屏态已禁用隐私工具"
                : "Privacy tools disabled in full-mask / locked state"
              : zh
                ? "隐私工具：EXIF 擦除 / 防盗水印 / 只读 SD-JWT"
                : "Privacy tools: EXIF strip / watermark / SD-JWT"}
            aria-label={zh ? "隐私工具" : "Privacy tools"}
            onclick={(e) => {
              e.stopPropagation();
              if (privacyBlocked) return;
              extendGrace();
              openDocumentPrivacyDrawer({ triggerEl: e.currentTarget as HTMLElement });
            }}
          >
            <VaultIcon name="eye_off" size={10} />
            <span>{zh ? "隐私工具" : "Privacy tools"}</span>
          </button>
        </div>
      </div>
    </div>
  {/snippet}
</FlipCardFrame>

<style>
  .id-front, .id-back {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }
  .id-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .id-doc-type {
    font-size: 9.5px;
    letter-spacing: 0.14em;
    color: var(--fc-accent);
    text-transform: uppercase;
  }
  .id-region {
    font-size: 10px;
    padding: 1px 6px;
    border: 1px solid var(--fc-border);
    color: var(--fc-fg);
    border-radius: 5px;
  }
  .id-main {
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding: 4px 0;
  }
  .id-name {
    font-family: var(--font-serif, "Noto Serif SC", Georgia, serif);
    font-size: 18px;
    font-weight: 600;
    letter-spacing: 0.04em;
    color: var(--fc-fg);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .id-en {
    font-size: 10.5px;
    letter-spacing: 0.06em;
    color: var(--fc-muted);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .id-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 10.5px;
    font-variant-numeric: tabular-nums;
    color: var(--fc-muted);
    border-top: 1px solid rgba(127, 127, 127, 0.22);
    padding-top: 6px;
  }

  /* 背面 */
  .id-b-top {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 3px 6px;
    border-radius: 3px;
    background: rgba(127, 127, 127, 0.09);
  }
  .id-bk { font-size: 9.5px; color: var(--fc-muted); flex-shrink: 0; }
  .id-bv {
    flex: 1;
    min-width: 0;
    font-size: 11.5px;
    color: var(--fc-fg);
    font-variant-numeric: tabular-nums;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .id-dates {
    display: flex;
    justify-content: space-between;
    font-size: 10px;
    color: var(--fc-muted);
    font-variant-numeric: tabular-nums;
  }
  .id-addr-box {
    display: flex;
    flex-direction: column;
    gap: 3px;
    padding: 4px 6px;
    border: 1px solid rgba(127, 127, 127, 0.22);
    border-radius: 3px;
  }
  .id-addr-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .id-addr-lbl { font-size: 9.5px; color: var(--fc-accent); }
  .id-addr-sw { display: flex; gap: 3px; }
  .id-sw-btn {
    width: 16px;
    height: 15px;
    font-size: 9.5px;
    border: 1px solid var(--fc-border);
    background: transparent;
    color: var(--fc-muted);
    cursor: pointer;
    border-radius: 5px;
  }
  .id-sw-btn.on {
    border-color: var(--fc-accent);
    color: var(--fc-accent);
  }
  .id-addr-row {
    display: flex;
    align-items: center;
    gap: 4px;
    min-width: 0;
  }
  .id-addr-line {
    flex: 1;
    min-width: 0;
    font-size: 10.5px;
    color: var(--fc-fg);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .id-back-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    font-size: 9.5px;
    color: var(--fc-muted);
  }
  .id-back-actions {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }
  .id-cp, .id-scan-btn, .id-privacy-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 3px;
    height: 18px;
    padding: 0 5px;
    border-radius: 5px;
    border: 1px solid var(--fc-border);
    background: transparent;
    color: var(--fc-fg);
    font-size: 9.5px;
    cursor: pointer;
    flex-shrink: 0;
  }
  .id-cp:hover, .id-scan-btn:hover, .id-privacy-btn:hover:not(:disabled) {
    border-color: var(--fc-accent);
    color: var(--fc-accent);
  }
  .id-privacy-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }
  .id-cp.is-copied {
    border-color: var(--ok);
    color: var(--ok);
  }
  .id-tick { font-variant-numeric: tabular-nums; white-space: nowrap; }
</style>
