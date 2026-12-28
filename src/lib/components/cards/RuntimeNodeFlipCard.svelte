<!-- Anchor Vault v0.8 · R5.6 第二梯队：节点/代理运行态凭证卡（RuntimeNodeFlipCard）
     适用：资产库 网络与密钥类实体（代理节点 proxy_node / SSH 密钥 ssh_key / 云主机等）详情顶部
     硬约束：
     1. 正面低敏识别（Mask-by-Default）：节点代号、人类可读属性微标（禁 snake_case）、地区、隔离组、到期读数与发丝拓扑微纹；
     2. 背面高敏运维直拷（5s 自动回翻）：独立行 + 42px 定宽复制槽，共享全局唯一 clipboardLease.svelte.ts；
     3. 继承 FlipCardFrame 双主题材质与 Physical State Overlays（已过期邮戳 / 冻结斜纹锁徽 / 临期琥珀读数）。
-->
<script lang="ts">
  import { appState } from "../../stores/appState.svelte";
  import { clipboardLease } from "../../stores/clipboardLease.svelte";
  import VaultIcon from "../VaultIcon.svelte";
  import FlipCardFrame, { type CardMaterial, type PhysicalCardState } from "./FlipCardFrame.svelte";

  export type RuntimeNodeField = "endpoint" | "fingerprint" | "secret";

  let {
    entityId,
    title,
    kindBadge = "住宅",
    regionCode = "US",
    groupLabel = "",
    statusDotColor = "var(--ok)",
    endpointMasked = "SOCKS5 ··· :1080",
    endpointRaw = "",
    fingerprintLabel = "出口 / 子网",
    fingerprintValue = "—",
    secretLabel = "凭据",
    secretTail = "••••",
    hasSecret = false,
    material = "titanium",
    physicalState = "normal",
    expiringDays = null,
    leaseKeyFor,
    onCopyField,
  }: {
    entityId: string;
    title: string;
    kindBadge?: string;
    regionCode?: string;
    groupLabel?: string;
    statusDotColor?: string;
    endpointMasked?: string;
    endpointRaw?: string;
    fingerprintLabel?: string;
    fingerprintValue?: string;
    secretLabel?: string;
    secretTail?: string;
    hasSecret?: boolean;
    material?: CardMaterial;
    physicalState?: PhysicalCardState;
    expiringDays?: number | null;
    leaseKeyFor?: (field: RuntimeNodeField) => string;
    onCopyField?: (field: RuntimeNodeField, rawValue: string, label: string, leaseKey: string) => void;
  } = $props();

  let flipped = $state(false);
  const zh = $derived(appState.lang === "zh");

  function leaseKey(field: RuntimeNodeField): string {
    return leaseKeyFor ? leaseKeyFor(field) : `node:${entityId}:${field}`;
  }
  function isCopied(field: RuntimeNodeField): boolean {
    return clipboardLease.activeId === leaseKey(field);
  }
  function triggerCopy(
    e: MouseEvent,
    field: RuntimeNodeField,
    val: string,
    lbl: string,
    extendGrace: () => void,
  ) {
    e.stopPropagation();
    if (appState.mask) return;
    extendGrace();
    onCopyField?.(field, val, lbl, leaseKey(field));
  }
</script>

<FlipCardFrame
  cardId={`node:${entityId}`}
  bind:flipped
  {material}
  {physicalState}
  {expiringDays}
  ariaLabel={appState.mask ? (zh ? "运行态凭证卡" : "Runtime credential card") : title}
>
  {#snippet front()}
    <div class="rn-front">
      <div class="rn-head">
        <span class="rn-title">{appState.mask ? "••••••" : title}</span>
        {#if physicalState === "normal"}
          <span class="rn-badges f-mono">
            <span class="rn-kind">{kindBadge}</span>
            {#if regionCode}<span class="rn-reg">{regionCode}</span>{/if}
          </span>
        {/if}
      </div>

      <!-- 极简发丝电路/拓扑几何微纹 -->
      <div class="rn-mid">
        <svg class="rn-topo" width="44" height="22" viewBox="0 0 44 22" fill="none" aria-hidden="true">
          <circle cx="5" cy="11" r="2.2" stroke="currentColor" stroke-width="1.15" />
          <circle cx="22" cy="5" r="2.2" stroke="currentColor" stroke-width="1.15" />
          <circle cx="22" cy="17" r="2.2" stroke="currentColor" stroke-width="1.15" />
          <circle cx="39" cy="11" r="2.2" fill="currentColor" />
          <path d="M7.5 10L19.8 5.8M7.5 12L19.8 16.2M24.2 5.8L36.8 10.2M24.2 16.2L36.8 11.8" stroke="currentColor" stroke-width="1" stroke-opacity="0.7" />
        </svg>
        <span class="rn-ep f-mono">{appState.mask ? "••• :••••" : endpointMasked}</span>
      </div>

      <div class="rn-foot f-mono">
        <span class="rn-grp">
          <span class="rn-dot" style={`background:${statusDotColor}`} aria-hidden="true"></span>
          <span>{groupLabel || (zh ? "独立节点" : "Isolated")}</span>
        </span>
        <span class="rn-fp">{appState.mask ? "••••" : fingerprintValue}</span>
      </div>
    </div>
  {/snippet}

  {#snippet back({ extendGrace })}
    <div class="rn-back">
      <div class="rn-b-head f-mono">
        <span>{kindBadge} · {regionCode}</span>
        <span>{appState.mask ? "••••" : title}</span>
      </div>

      <div class="rn-b-list f-mono">
        <div class="rn-b-row">
          <span class="rn-bk">{zh ? "端点" : "EP"}</span>
          <span class="rn-bv">{appState.mask ? "••••••" : endpointMasked}</span>
          {#if onCopyField && endpointRaw}
            <button
              type="button"
              class="rn-cp"
              class:is-copied={isCopied("endpoint")}
              title={zh ? "复制端点" : "Copy endpoint"}
              aria-label={zh ? "复制端点" : "Copy endpoint"}
              onclick={(e) => triggerCopy(e, "endpoint", endpointRaw, zh ? "端点" : "Endpoint", extendGrace)}
            >
              {#if isCopied("endpoint")}
                <span class="rn-tick"><svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true"><path d="M3.5 8.5 6.5 11.5 12.5 4.5" /></svg> {clipboardLease.remainingSec}s</span>
              {:else}
                <VaultIcon name="copy" size={11} />
              {/if}
            </button>
          {/if}
        </div>

        <div class="rn-b-row">
          <span class="rn-bk">{fingerprintLabel}</span>
          <span class="rn-bv">{appState.mask ? "••••••" : fingerprintValue}</span>
          {#if onCopyField && fingerprintValue && fingerprintValue !== "—"}
            <button
              type="button"
              class="rn-cp"
              class:is-copied={isCopied("fingerprint")}
              title={zh ? "复制指纹" : "Copy fingerprint"}
              aria-label={zh ? "复制指纹" : "Copy fingerprint"}
              onclick={(e) => triggerCopy(e, "fingerprint", fingerprintValue, fingerprintLabel, extendGrace)}
            >
              {#if isCopied("fingerprint")}
                <span class="rn-tick"><svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true"><path d="M3.5 8.5 6.5 11.5 12.5 4.5" /></svg> {clipboardLease.remainingSec}s</span>
              {:else}
                <VaultIcon name="copy" size={11} />
              {/if}
            </button>
          {/if}
        </div>

        <div class="rn-b-row">
          <span class="rn-bk">{secretLabel}</span>
          <span class="rn-bv">{appState.mask ? "••••" : (hasSecret ? secretTail : "—")}</span>
          {#if onCopyField && hasSecret}
            <button
              type="button"
              class="rn-cp"
              class:is-copied={isCopied("secret")}
              title={zh ? "复制凭据" : "Copy secret"}
              aria-label={zh ? "复制凭据" : "Copy secret"}
              onclick={(e) => triggerCopy(e, "secret", "", secretLabel, extendGrace)}
            >
              {#if isCopied("secret")}
                <span class="rn-tick"><svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true"><path d="M3.5 8.5 6.5 11.5 12.5 4.5" /></svg> {clipboardLease.remainingSec}s</span>
              {:else}
                <VaultIcon name="copy" size={11} />
              {/if}
            </button>
          {/if}
        </div>
      </div>
    </div>
  {/snippet}
</FlipCardFrame>

<style>
  .rn-front,
  .rn-back {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }

  .rn-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .rn-title {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--fc-fg);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .rn-badges {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }
  .rn-kind {
    font-size: 9.5px;
    padding: 1px 5px;
    border-radius: 5px;
    border: 1px solid var(--fc-accent);
    color: var(--fc-accent);
  }
  .rn-reg {
    font-size: 9.5px;
    color: var(--fc-muted);
  }

  .rn-mid {
    display: flex;
    align-items: center;
    gap: 10px;
    margin: 4px 0;
  }
  .rn-topo {
    color: var(--fc-accent);
    flex-shrink: 0;
    opacity: 0.85;
  }
  .rn-ep {
    font-size: 11.5px;
    color: var(--fc-fg);
    font-variant-numeric: tabular-nums;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .rn-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    font-size: 10px;
    color: var(--fc-muted);
    font-variant-numeric: tabular-nums;
  }
  .rn-grp {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .rn-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    flex-shrink: 0;
  }
  .rn-fp {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    max-width: 48%;
  }

  /* 背面独立行 + 42px 定宽复制槽 */
  .rn-b-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    font-size: 9.5px;
    color: var(--fc-muted);
    padding-bottom: 3px;
    border-bottom: 1px solid var(--fc-border);
  }
  .rn-b-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
    margin-top: 4px;
  }
  .rn-b-row {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
    padding: 2px 5px;
    border-radius: 3px;
    background: rgba(127, 127, 127, 0.09);
  }
  .rn-bk {
    font-size: 9px;
    color: var(--fc-muted);
    min-width: 28px;
    flex-shrink: 0;
  }
  .rn-bv {
    font-size: 10px;
    color: var(--fc-fg);
    font-variant-numeric: tabular-nums;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    flex: 1;
    min-width: 0;
  }
  .rn-cp {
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
  .rn-cp:hover {
    border-color: var(--fc-accent);
    color: var(--fc-accent);
  }
  .rn-cp.is-copied {
    border-color: var(--ok);
    color: var(--ok);
  }
  .rn-tick {
    font-size: 9px;
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }
</style>
