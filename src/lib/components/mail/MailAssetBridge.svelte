<!-- Anchor Vault v0.8 R6.5c · 邮箱中枢资产桥接条（未入库账单合并原子「入库并记账」+ 固定金额槽不截断 + Toast 撤销） -->
<script lang="ts">
  import {
    appState,
    openQuickAdd,
    openRegisterWithPrefill,
    showToast,
  } from "../../stores/appState.svelte";
  import {
    vaultStore,
    getMailBillingMetadata,
    getUnmanagedMailSummary,
    syncMailBillingToLedger,
    syncMailBillingAndCreateAccount,
  } from "../../stores/vaultStore.svelte";
  import {
    beginGestureBudget,
    dispatchBehavior,
    EquilibriumSweep,
    recordMotionChannel,
  } from "../../shared-ux/shared-ui";
  import { resolvePlatformByDomainOrName } from "../../registry/platformRegistry";
  import { formatDisambiguatedCurrency } from "../../vault/currencyDisplay";
  import BrandLogo from "../shared/BrandLogo.svelte";
  import VaultIcon from "../VaultIcon.svelte";

  interface Props {
    mailId: string;
    senderAddress: string;
    recipientEmail: string;
    subject: string;
  }

  let { mailId, senderAddress, recipientEmail, subject }: Props = $props();

  const zh = $derived(appState.lang === "zh");

  const senderDomain = $derived.by(() => {
    const raw = (senderAddress || "").trim().toLowerCase();
    const at = raw.lastIndexOf("@");
    if (at < 0) return "";
    const host = raw.slice(at + 1).replace(/>.*$/, "").trim();
    const parts = host.split(".");
    return parts.length >= 2 ? parts.slice(-2).join(".") : host;
  });

  const matchedPlatform = $derived(
    resolvePlatformByDomainOrName(senderDomain) ?? resolvePlatformByDomainOrName(subject),
  );

  const isManaged = $derived.by(() => {
    if (!senderDomain && !matchedPlatform) return true;
    const targetId = matchedPlatform?.id?.toLowerCase() ?? "";
    const targetDom = (matchedPlatform?.domains[0] ?? senderDomain).toLowerCase();
    return vaultStore.quickAccounts.some((a) => {
      if (a.lifecycle_status === "deleted_upstream") return false;
      const pid = (a.platform_id || "").toLowerCase();
      const dom = (a.domain || "").toLowerCase();
      return (targetId && pid === targetId) || (targetDom && dom === targetDom);
    });
  });

  const billingMeta = $derived(getMailBillingMetadata(mailId));
  const isBillingSynced = $derived(vaultStore.syncedMailIds.includes(mailId));

  let undoMap = $state<Record<string, () => void>>({});
  let atomicMap = $state<Record<string, boolean>>({});
  let eqSweepActive = $state(false);
  let eqSweepKey = $state(0);
  let lastBudgetGestureId = $state("");

  function dispatchToastUndo(toastText: string): void {
    window.dispatchEvent(
      new CustomEvent("vault://toast-action", {
        detail: {
          toastText,
          label: zh ? "撤销" : "Undo",
          onClick: () => handleUndoBilling(),
        },
      }),
    );
  }

  function handleQuickAdd(): void {
    openQuickAdd({
      prefillPlatformId: matchedPlatform?.id,
      prefillEmail: recipientEmail || undefined,
    });
  }

  function handleGoRegister(): void {
    openRegisterWithPrefill({
      prefillPlatformId: matchedPlatform?.id,
      prefillEmail: recipientEmail || undefined,
    });
  }

  function handleAtomicSyncAndCreate(): void {
    const gid = beginGestureBudget("mail:atomic-sync");
    lastBudgetGestureId = gid;
    const res = syncMailBillingAndCreateAccount(mailId);
    if (!res) return;
    undoMap = { ...undoMap, [mailId]: res.undo };
    atomicMap = { ...atomicMap, [mailId]: true };
    // Primary (<= 1): 卡片收束或末项清零扫光
    dispatchBehavior("resolve", {
      gestureId: gid,
      channel: "primary",
      target: `mail-bridge:${mailId}`,
    });
    if (getUnmanagedMailSummary().count === 0) {
      eqSweepKey += 1;
      eqSweepActive = true;
    }
    const msg = zh
      ? `已入库并记账：${res.label}`
      : `Saved & synced: ${res.label}`;
    // Secondary (<= 1): 右下角 Undo Toast
    recordMotionChannel(gid, "secondary", "reveal");
    showToast(msg);
    dispatchToastUndo(msg);
  }

  function handleSyncBilling(): void {
    const res = syncMailBillingToLedger(mailId);
    if (!res) return;
    undoMap = { ...undoMap, [mailId]: res.undo };
    const msg = zh
      ? `已同步至订阅账本：${res.label}`
      : `Synced to ledger: ${res.label}`;
    showToast(msg);
    dispatchToastUndo(msg);
  }

  function handleUndoBilling(): void {
    const fn = undoMap[mailId];
    if (!fn) return;
    const wasAtomic = Boolean(atomicMap[mailId]);
    fn();
    const nextUndo = { ...undoMap };
    delete nextUndo[mailId];
    undoMap = nextUndo;
    const nextAtomic = { ...atomicMap };
    delete nextAtomic[mailId];
    atomicMap = nextAtomic;
    showToast(
      wasAtomic
        ? (zh ? "已撤销入库与记账" : "Account & billing sync undone")
        : (zh ? "已撤销本次账单同步" : "Billing sync undone"),
    );
  }

  function fmtCycle(cycle: string): string {
    if (cycle === "yearly") return zh ? "/年" : "/yr";
    if (cycle === "quarterly") return zh ? "/季" : "/qtr";
    if (cycle === "one_time") return zh ? "买断" : "once";
    return zh ? "/月" : "/mo";
  }
</script>

{#if !isManaged || billingMeta}
  <div class="mail-bridge-stack" data-mail-bridge={mailId}>
    <!-- 未入库且无账单（如 Figma 登录/欢迎邮件）：保留漏录 3 步入库 / 去辅助开号 -->
    {#if !isManaged && !billingMeta && (matchedPlatform || senderDomain)}
      {@const dom = matchedPlatform?.domains[0] ?? senderDomain}
      {@const pname = matchedPlatform?.display_name ?? senderDomain}
      <div class="mb-card unmanaged" data-mail-bridge-unmanaged>
        <div class="mb-left">
          <BrandLogo domain={dom} name={pname} size="sm" />
          <div class="mb-info">
            <div class="mb-title">
              {zh ? `未纳管平台 · ${pname}` : `Unmanaged · ${pname}`}
            </div>
            <div class="mb-sub f-mono">
              {dom}{recipientEmail ? ` → ${recipientEmail}` : ""}
            </div>
          </div>
        </div>
        <div class="mb-acts">
          <button
            type="button"
            class="mb-btn gold"
            onclick={handleQuickAdd}
            data-mail-bridge-quickadd
          >
            {zh ? "3 步入库" : "Quick Add"}
          </button>
          <button
            type="button"
            class="mb-btn"
            onclick={handleGoRegister}
            data-mail-bridge-register
          >
            {zh ? "去辅助开号" : "Register"}
          </button>
        </div>
      </div>
    {/if}

    <!-- 账单邮件：未纳管时合并为单一卡片「入库并记账」；已纳管时显示「同步至订阅账本」 -->
    {#if billingMeta}
      {@const isAtomicPending = !isManaged && !isBillingSynced}
      <div
        class="mb-card billing"
        class:atomic={isAtomicPending}
        class:synced={isBillingSynced}
        data-mail-bridge-billing
        data-mail-bridge-atomic={isAtomicPending ? "true" : "false"}
        data-mail-budget-gesture={lastBudgetGestureId}
      >
        <EquilibriumSweep active={eqSweepActive} triggerKey={eqSweepKey} theme={appState.theme} />
        <div class="mb-left">
          <BrandLogo domain={billingMeta.domain} name={billingMeta.platformName} size="sm" />
          <div class="mb-info">
            <div class="mb-title-row">
              <span class="mb-title-name">{billingMeta.platformName}</span>
              <span class="mb-sep" aria-hidden="true">·</span>
              <span class="mb-amount f-mono" data-mail-billing-amount>
                {formatDisambiguatedCurrency(billingMeta.amountMinor, billingMeta.currency)}{fmtCycle(billingMeta.cycle)}
              </span>
            </div>
            <div class="mb-sub f-mono">
              {#if isAtomicPending}
                {zh ? "未纳管账单 · 下次续费" : "Unmanaged · Renews"} {billingMeta.nextRenewalAt.slice(0, 10)}
              {:else}
                {zh ? "下次续费" : "Next renewal"} {billingMeta.nextRenewalAt.slice(0, 10)}
              {/if}
            </div>
          </div>
        </div>
        <div class="mb-acts">
          {#if isBillingSynced}
            <span class="mb-synced-tag" data-mail-bridge-synced>
              <VaultIcon name="check" size={11} />
              <span>
                {atomicMap[mailId]
                  ? (zh ? "已入库并记账" : "Saved & Synced")
                  : (zh ? "已同步至账本" : "Synced")}
              </span>
            </span>
            {#if undoMap[mailId]}
              <button
                type="button"
                class="mb-btn"
                onclick={handleUndoBilling}
                data-mail-bridge-undo
              >
                {zh ? "撤销" : "Undo"}
              </button>
            {/if}
          {:else if isAtomicPending}
            <button
              type="button"
              class="mb-btn gold"
              onclick={handleAtomicSyncAndCreate}
              data-mail-bridge-atomic-sync
            >
              {zh ? "入库并记账" : "Save & Sync"}
            </button>
          {:else}
            <button
              type="button"
              class="mb-btn gold"
              onclick={handleSyncBilling}
              data-mail-bridge-sync
            >
              {zh ? "同步至订阅账本" : "Sync to Ledger"}
            </button>
          {/if}
        </div>
      </div>
    {/if}
  </div>
{/if}

<style>
  .mail-bridge-stack {
    display: flex;
    flex-direction: column;
    gap: 8px;
    margin-bottom: 10px;
  }
  .mb-card {
    position: relative;
    overflow: hidden;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 10px 12px;
    border-radius: 10px;
    border: none;
    background: var(--bg-3);
    box-shadow: var(--dark-ridge);
    transition:
      opacity var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      transform var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
  }
  :global([data-theme="light"]) .mb-card {
    box-shadow: 0 1px 3px rgba(26, 25, 23, 0.045);
  }
  .mb-card.unmanaged {
    background: color-mix(in srgb, var(--gold) 8%, var(--bg-3));
  }
  .mb-card.billing {
    background: color-mix(in srgb, var(--ok) 7%, var(--bg-3));
  }
  .mb-card.billing.atomic {
    background: color-mix(in srgb, var(--gold) 9%, var(--bg-3));
  }
  .mb-left {
    display: flex;
    align-items: center;
    gap: 9px;
    min-width: 0;
    flex: 1;
  }
  .mb-info {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
    flex: 1;
  }
  .mb-title {
    font-size: 12px;
    font-weight: 600;
    color: var(--t-1);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .mb-title-row {
    display: flex;
    align-items: baseline;
    gap: 5px;
    min-width: 0;
    font-size: 12px;
    font-weight: 600;
    color: var(--t-1);
  }
  .mb-title-name {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .mb-sep {
    flex-shrink: 0;
    color: var(--t-3);
  }
  .mb-amount {
    flex-shrink: 0;
    white-space: nowrap;
    font-variant-numeric: tabular-nums;
    color: var(--t-1);
  }
  .mb-sub {
    font-size: 11px;
    color: var(--t-3);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .mb-acts {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }
  .mb-btn {
    height: 26px;
    padding: 0 11px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: var(--bg-in);
    color: var(--t-1);
    font-size: 11.5px;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    transition: background-color 140ms ease, color 140ms ease;
  }
  .mb-btn:hover {
    background: var(--hov);
    color: var(--gold);
  }
  .mb-btn.gold {
    background: var(--gold);
    color: var(--gold-ink);
    font-weight: 600;
  }
  .mb-btn.gold:hover {
    opacity: 0.92;
    color: var(--gold-ink);
  }
  .mb-synced-tag {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 11px;
    font-weight: 600;
    color: var(--ok);
    white-space: nowrap;
  }
</style>
