<!-- Anchor Vault v0.8 · R5.4 SIM / eSIM / VoIP 通讯双面实体卡（资产库手机详情）
     正面：运营商、归属地、脱敏号、eSIM/SIM/VoIP 徽标及极简发丝触点纹。
     背面：ICCID/EID、遮蔽态 PIN/PUK 直拷、保号周期与 联 N 计数。
-->
<script lang="ts">
  import { appState } from "../../stores/appState.svelte";
  import { clipboardLease } from "../../stores/clipboardLease.svelte";
  import VaultIcon from "../VaultIcon.svelte";
  import FlipCardFrame, { type PhysicalCardState } from "./FlipCardFrame.svelte";

  let {
    entityId,
    carrier = "Carrier",
    regionCode = "US",
    countryCode = "+1",
    maskedNumber = "••• ••••",
    rawNumber = "",
    lineBadge = "eSIM",
    iccid = "",
    eid = "",
    pin = "",
    puk = "",
    keepAliveCycle = "",
    linkedCount = 0,
    physicalState = "normal",
    expiringDays = null,
    flipped = $bindable(false),
    onCopyField,
  }: {
    entityId: string;
    carrier?: string;
    regionCode?: string;
    countryCode?: string;
    maskedNumber?: string;
    rawNumber?: string;
    lineBadge?: string;
    iccid?: string;
    eid?: string;
    pin?: string;
    puk?: string;
    keepAliveCycle?: string;
    linkedCount?: number;
    physicalState?: PhysicalCardState;
    expiringDays?: number | null;
    flipped?: boolean;
    onCopyField?: (value: string, fieldKey: string, label: string) => void;
  } = $props();

  const zh = $derived(appState.lang === "zh");

  function leaseKey(fieldKey: string): string {
    return `sim:${entityId}:${fieldKey}`;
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
  cardId={`sim:${entityId}`}
  bind:flipped
  material="jade"
  {physicalState}
  {expiringDays}
  ariaLabel={appState.mask ? (zh ? "通讯卡" : "SIM card") : `${carrier} ${maskedNumber}`}
>
  {#snippet front()}
    <div class="sim-front">
      <div class="sim-head">
        <span class="sim-carrier">{appState.mask ? "••••••" : carrier}</span>
        <span class="sim-badges f-mono">
          <span class="sim-type">{lineBadge}</span>
          {#if regionCode}
            <span class="sim-reg">{regionCode}</span>
          {/if}
        </span>
      </div>

      <div class="sim-mid">
        <!-- 极简发丝 SIM 触点纹 SVG -->
        <svg class="sim-pad" width="34" height="24" viewBox="0 0 36 26" fill="none" aria-hidden="true">
          <path d="M5 1H27L35 9V21C35 23.2 33.2 25 31 25H5C2.8 25 1 23.2 1 21V5C1 2.8 2.8 1 5 1Z" stroke="currentColor" stroke-width="1.15" />
          <line x1="12" y1="1" x2="12" y2="25" stroke="currentColor" stroke-width="0.9" />
          <line x1="24" y1="1" x2="24" y2="25" stroke="currentColor" stroke-width="0.9" />
          <line x1="1" y1="10" x2="12" y2="10" stroke="currentColor" stroke-width="0.9" />
          <line x1="1" y1="16" x2="12" y2="16" stroke="currentColor" stroke-width="0.9" />
          <line x1="24" y1="10" x2="35" y2="10" stroke="currentColor" stroke-width="0.9" />
          <line x1="24" y1="16" x2="35" y2="16" stroke="currentColor" stroke-width="0.9" />
        </svg>
        <div class="sim-num f-mono">
          {appState.mask ? `${countryCode} ••• ••••` : `${countryCode} ${maskedNumber}`}
        </div>
      </div>

      <div class="sim-foot f-mono">
        <span>{keepAliveCycle || (zh ? "常态保号" : "Active")}</span>
        <span>{zh ? `联 ${linkedCount}` : `${linkedCount} linked`}</span>
      </div>
    </div>
  {/snippet}

  {#snippet back({ extendGrace })}
    <div class="sim-back">
      <div class="sim-b-row f-mono">
        <span class="sim-bk">{iccid ? "ICCID" : "EID"}</span>
        <span class="sim-bv">{appState.mask ? "••••••••••••" : (iccid || eid || "—")}</span>
        {#if onCopyField && (iccid || eid)}
          <button
            type="button"
            class="sim-cp"
            class:is-copied={isCopied("iccid")}
            title={zh ? "复制 ICCID/EID" : "Copy ICCID/EID"}
            aria-label={zh ? "复制 ICCID/EID" : "Copy ICCID/EID"}
            onclick={(e) => { e.stopPropagation(); doCopy(iccid || eid, "iccid", iccid ? "ICCID" : "EID", extendGrace); }}
          >
            {#if isCopied("iccid")}
              <span class="sim-tick"><svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true"><path d="M3.5 8.5 6.5 11.5 12.5 4.5" /></svg> {clipboardLease.remainingSec}s</span>
            {:else}
              <VaultIcon name="copy" size={11} />
            {/if}
          </button>
        {/if}
      </div>

      <div class="sim-pin-grid f-mono">
        <div class="sim-b-row">
          <span class="sim-bk">PIN</span>
          <span class="sim-bv">{pin ? "••••" : "—"}</span>
          {#if onCopyField && pin}
            <button
              type="button"
              class="sim-cp"
              class:is-copied={isCopied("pin")}
              title={zh ? "复制 PIN" : "Copy PIN"}
              aria-label={zh ? "复制 PIN" : "Copy PIN"}
              onclick={(e) => { e.stopPropagation(); doCopy(pin, "pin", "PIN", extendGrace); }}
            >
              {#if isCopied("pin")}
                <span class="sim-tick"><svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true"><path d="M3.5 8.5 6.5 11.5 12.5 4.5" /></svg> {clipboardLease.remainingSec}s</span>
              {:else}
                <VaultIcon name="copy" size={11} />
              {/if}
            </button>
          {/if}
        </div>
        <div class="sim-b-row">
          <span class="sim-bk">PUK</span>
          <span class="sim-bv">{puk ? "••••••••" : "—"}</span>
          {#if onCopyField && puk}
            <button
              type="button"
              class="sim-cp"
              class:is-copied={isCopied("puk")}
              title={zh ? "复制 PUK" : "Copy PUK"}
              aria-label={zh ? "复制 PUK" : "Copy PUK"}
              onclick={(e) => { e.stopPropagation(); doCopy(puk, "puk", "PUK", extendGrace); }}
            >
              {#if isCopied("puk")}
                <span class="sim-tick"><svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true"><path d="M3.5 8.5 6.5 11.5 12.5 4.5" /></svg> {clipboardLease.remainingSec}s</span>
              {:else}
                <VaultIcon name="copy" size={11} />
              {/if}
            </button>
          {/if}
        </div>
      </div>

      <div class="sim-back-foot f-mono">
        <span>{keepAliveCycle || (zh ? "保号中" : "Active")} · {zh ? `联 ${linkedCount}` : `${linkedCount} linked`}</span>
        {#if onCopyField && rawNumber}
          <button
            type="button"
            class="sim-cp"
            class:is-copied={isCopied("num")}
            title={zh ? "复制号码" : "Copy number"}
            aria-label={zh ? "复制号码" : "Copy number"}
            onclick={(e) => { e.stopPropagation(); doCopy(rawNumber, "num", zh ? "号码" : "Number", extendGrace); }}
          >
            {#if isCopied("num")}
              <span class="sim-tick"><svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true"><path d="M3.5 8.5 6.5 11.5 12.5 4.5" /></svg> {clipboardLease.remainingSec}s</span>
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
  .sim-front, .sim-back {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }
  .sim-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .sim-carrier {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--fc-fg);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .sim-badges {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }
  .sim-type {
    font-size: 9.5px;
    padding: 1px 5px;
    border: 1px solid var(--fc-accent);
    color: var(--fc-accent);
    border-radius: 5px;
  }
  .sim-reg {
    font-size: 9.5px;
    color: var(--fc-muted);
  }
  .sim-mid {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .sim-pad {
    color: var(--fc-chip);
    flex-shrink: 0;
    opacity: 0.9;
  }
  .sim-num {
    font-size: 13.5px;
    font-weight: 600;
    letter-spacing: 0.06em;
    font-variant-numeric: tabular-nums;
    color: var(--fc-fg);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .sim-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 10px;
    font-variant-numeric: tabular-nums;
    color: var(--fc-muted);
    border-top: 1px solid rgba(127, 127, 127, 0.22);
    padding-top: 6px;
  }

  /* 背面 */
  .sim-pin-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 6px;
  }
  .sim-b-row {
    display: flex;
    align-items: center;
    gap: 5px;
    min-width: 0;
    padding: 3px 6px;
    border-radius: 3px;
    background: rgba(127, 127, 127, 0.09);
  }
  .sim-bk {
    font-size: 9.5px;
    color: var(--fc-muted);
    flex-shrink: 0;
  }
  .sim-bv {
    flex: 1;
    min-width: 0;
    font-size: 10.5px;
    color: var(--fc-fg);
    font-variant-numeric: tabular-nums;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .sim-back-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 10px;
    color: var(--fc-muted);
    font-variant-numeric: tabular-nums;
  }
  .sim-cp {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 20px;
    height: 18px;
    padding: 0 4px;
    border-radius: 5px;
    border: 1px solid var(--fc-border);
    background: transparent;
    color: var(--fc-fg);
    cursor: pointer;
    flex-shrink: 0;
  }
  .sim-cp:hover {
    border-color: var(--fc-accent);
    color: var(--fc-accent);
  }
  .sim-cp.is-copied {
    border-color: var(--ok);
    color: var(--ok);
  }
  .sim-tick { font-size: 9.5px; font-variant-numeric: tabular-nums; white-space: nowrap; }
</style>
