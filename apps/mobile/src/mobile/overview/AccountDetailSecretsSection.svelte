<script lang="ts">
  import { SecretActionPill } from "@anchor/shared-ui";
  import { formatDisambiguatedCurrency } from "@shared/vault/currencyDisplay";
  import { formatMaskedValue } from "@shared/vault/masking";
  import type { BillingCycle, SubscriptionBilling } from "@shared/types";
  import type { getAccountFieldHistory, vaultStore } from "@shared/stores/vaultStore.svelte";
  import { getCardDisplayLabel, maskLoginIdentifier } from "@mobile/stores/mobileAssetsStore.svelte";
  import { mobileState, closeTopSheet, jumpToVaultByCard } from "@mobile/stores/mobileState.svelte";
  import { triggerHaptic } from "@mobile/native/androidBridge";

  interface Props {
    account: (typeof vaultStore.quickAccounts)[number];
    recoveryNote: string;
    isFullShield: boolean;
    sub: SubscriptionBilling | undefined;
    fieldHistory: ReturnType<typeof getAccountFieldHistory>;
    profileName: string;
    ssoRelatedAccounts: { id: string; name: string; role: string }[];
    historyExpanded: boolean;
    onToggleHistory: () => void;
    onCopyVal: (leaseId: string, label: string, raw: string) => Promise<boolean>;
    onGoTo: (view: "recovery" | "rebind" | "sub_edit") => void;
  }

  let {
    account,
    recoveryNote,
    isFullShield,
    sub,
    fieldHistory,
    profileName,
    ssoRelatedAccounts,
    historyExpanded,
    onToggleHistory,
    onCopyVal,
    onGoTo,
  }: Props = $props();

  function cycleLabel(c: BillingCycle): string {
    return c === "yearly" ? "/年" : c === "quarterly" ? "/季" : c === "one_time" ? "一次性" : "/月";
  }

  function normalizeHistoryLabel(raw: string): string {
    return raw === "运维备注" ? "备注" : raw;
  }
</script>

{#snippet copyPill(leaseId: string, label: string, raw: string)}
  <SecretActionPill {leaseId} label="复制" maskedText="复制" durationMs={30_000} density="touch" theme={mobileState.theme} privacyLocked={isFullShield} onCopy={() => onCopyVal(leaseId, label, raw)} class="w-full justify-center" />
{/snippet}

{#if account.login_identifier || account.password_value || recoveryNote}
  <div class="rounded-[var(--mr-card,24px)] overflow-hidden d-card" data-detail-overview-card>
    {#if account.login_identifier}
      {@const lId = `det:${account.id}:login`}
      <div class="w-full px-3.5 py-2 min-h-[60px] flex items-center justify-between gap-2" data-detail-copy-login>
        <div class="min-w-0">
          <div class="text-[12px] d-muted">登录账号</div>
          <div class="text-[13.5px] mono truncate">{maskLoginIdentifier(account.login_identifier, mobileState.maskMode)}</div>
        </div>
        <div class="w-[112px] shrink-0 flex justify-end">{@render copyPill(lId, "登录账号", account.login_identifier || "")}</div>
      </div>
    {/if}
    {#if account.password_value}
      {@const pId = `det:${account.id}:pwd`}
      <div class="w-full px-3.5 py-2 min-h-[60px] flex items-center justify-between gap-2" style="border-top: {account.login_identifier ? '0.5px solid var(--hairline)' : 'none'};" data-detail-copy-pwd>
        <div class="min-w-0">
          <div class="text-[12px] d-muted">登录密码</div>
          <div class="text-[13.5px] mono truncate">{formatMaskedValue(account.password_value, "password", mobileState.maskMode)}</div>
        </div>
        <div class="w-[112px] shrink-0 flex justify-end">{@render copyPill(pId, "登录密码", account.password_value || "")}</div>
      </div>
    {/if}
    {#if recoveryNote}
      <div class="px-3.5 py-2.5 space-y-1" style="border-top: {account.login_identifier || account.password_value ? '0.5px solid var(--hairline)' : 'none'};">
        <div class="text-[12px] d-muted">备注</div>
        <div class="text-[13px] d-sec" data-detail-note-text>{recoveryNote}</div>
      </div>
    {/if}
  </div>
{/if}

<div class="grid grid-cols-2 gap-2 mt-3.5">
  <button type="button" class="touch-target d-ctl d-quick m3-press" style="background-color: var(--accent-soft); color: var(--accent);" onclick={() => onGoTo("recovery")} data-detail-open-recovery>找回与支持包</button>
  <button type="button" class="touch-target d-ctl d-quick m3-press d-card" style="color: var(--ink);" onclick={() => onGoTo("rebind")} data-detail-open-rebind>改绑 / 生命周期</button>
</div>

<div class="rounded-[16px] p-3.5 space-y-2.5 mt-3.5 d-card">
  <div class="flex items-center justify-between gap-2">
    <div>
      <div class="text-[12px] d-muted">订阅账单</div>
      {#if sub}
        <div class="text-[14px] font-semibold mono whitespace-nowrap">{formatDisambiguatedCurrency(sub.amount_minor, sub.currency)}{cycleLabel(sub.cycle)}<span class="text-[12px] font-normal ml-1.5 d-muted">下次 {sub.next_renewal_at}</span></div>
      {:else}
        <div class="text-[12.5px] d-sec">未登记付费订阅</div>
      {/if}
    </div>
    <button type="button" class="touch-target px-3 rounded-xl text-[12px] font-semibold" style="color: var(--accent);" onclick={() => onGoTo("sub_edit")} data-detail-sub-toggle>{sub ? "调整" : "记一笔"}</button>
  </div>
</div>

<div class="rounded-[16px] overflow-hidden mt-3.5 d-card">
  <button type="button" class="w-full touch-target justify-between px-3.5 text-[12.5px] font-semibold" onclick={onToggleHistory} data-detail-history-toggle data-history-count={fieldHistory.length}>
    <span>变更历史（{fieldHistory.length}）</span>
    <span class="text-[12px] d-muted">{historyExpanded ? "收起" : "展开"}</span>
  </button>
  {#if historyExpanded}
    <div class="px-3.5 pb-3 space-y-2 border-t pt-2.5" style="border-color: var(--hairline);">
      {#if fieldHistory.length === 0}
        <div class="text-[12px] d-muted">暂无字段修改记录</div>
      {:else}
        {#each fieldHistory.slice(0, 6) as h (h.id)}
          <div class="text-[12px] space-y-0.5">
            <div class="flex justify-between"><span class="font-semibold" style="color: var(--accent);">{normalizeHistoryLabel(h.field_label)}</span><span class="mono d-muted">{h.changed_at.slice(0, 10)}</span></div>
            <div class="mono truncate d-sec">{h.old_value || "空"} → {h.new_value || "空"}</div>
          </div>
        {/each}
      {/if}
    </div>
  {/if}
</div>

{#if profileName || account.payment_method_id || ssoRelatedAccounts.length > 0}
  <div class="pt-1 space-y-1.5 mt-3.5" data-detail-related-strip>
    <div class="text-[12px] font-medium d-muted">关联资产穿透</div>
    <div class="flex flex-wrap gap-1.5">
      {#if profileName}<span class="rounded-full px-3 py-1.5 text-[12px] font-medium" style="background-color: var(--surface-pill); color: var(--ink-secondary);">档案 · {profileName}</span>{/if}
      {#if account.payment_method_id}
        <button type="button" class="min-h-[48px] rounded-full px-3 text-[12px] font-semibold m3-press" style="background-color: var(--accent-soft); color: var(--accent);" onclick={() => { const cid = account.payment_method_id!; closeTopSheet(); jumpToVaultByCard(cid); }} data-related-card-pill={account.payment_method_id}>扣款卡 · {getCardDisplayLabel(account.payment_method_id)}</button>
      {/if}
      {#each ssoRelatedAccounts as rel (rel.id)}
        <button type="button" class="min-h-[48px] rounded-full px-3 text-[12px] font-semibold m3-press" style="background-color: var(--sso-soft); color: var(--sso);" onclick={() => { mobileState.selectedAccountId = rel.id; triggerHaptic("tick"); }} data-related-sso-pill={rel.id}>{rel.role} · {rel.name}</button>
      {/each}
    </div>
  </div>
{/if}

<style>
  .d-card { background-color: var(--surface-elevated); }
  .d-muted { color: var(--ink-muted); }
  .d-sec { color: var(--ink-secondary); }
  .d-ctl { border-radius: var(--mr-control, 12px); }
  .d-quick { padding: 0 12px; font-size: 12.5px; font-weight: 600; }
</style>
