<script lang="ts">
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import MobileBrandBadge from "@mobile/primitives/MobileBrandBadge.svelte";
  import TrayMorphViewport from "@mobile/primitives/TrayMorphViewport.svelte";
  import ConnectedButtonGroup from "@mobile/primitives/ConnectedButtonGroup.svelte";
  import RebindFormBody from "@mobile/vault/RebindFormBody.svelte";
  import RecoveryKitBody from "@mobile/vault/RecoveryKitBody.svelte";
  import { vaultStore, getAccountFieldHistory, getAccountSubscription, updateEntityField, upsertSubscription } from "@shared/stores/vaultStore.svelte";
  import { formatDisambiguatedCurrency } from "@mobile/utils/currencyDisplay";
  import { formatMajorInput, getCurrencyMinorDigits, majorToMinor, SUPPORTED_CURRENCIES } from "@shared/vault/billingLedger";
  import { SecretActionPill } from "@anchor/shared-ui";
  import { formatMaskedValue } from "@shared/vault/masking";
  import type { BillingCycle, CurrencyCode } from "@shared/types";
  import { getCardDisplayLabel, maskLoginIdentifier } from "@mobile/stores/mobileAssetsStore.svelte";
  import { mobileState, closeTopSheet, showMobileToast, jumpToVaultByCard } from "@mobile/stores/mobileState.svelte";
  import { copySensitiveToClipboard, triggerHaptic } from "@mobile/native/androidBridge";

  type SubView = "overview" | "edit" | "sub_edit" | "rebind" | "recovery";
  const CURRENCY_OPTS: { id: string; label: string }[] = SUPPORTED_CURRENCIES.map((c) => ({ id: c, label: c }));
  const CYCLE_OPTS: { id: string; label: string }[] = [
    { id: "monthly", label: "/月" }, { id: "yearly", label: "/年" }, { id: "quarterly", label: "/季" },
  ];

  const account = $derived(vaultStore.quickAccounts.find((a) => a.id === mobileState.selectedAccountId) ?? null);
  const isFullShield = $derived(mobileState.maskMode === "full");
  const fieldHistory = $derived(account ? getAccountFieldHistory(account.id) : []);
  const sub = $derived(account ? getAccountSubscription(account.id) : undefined);
  const profileName = $derived.by(() => {
    if (!account) return "";
    return vaultStore.profiles.find((p) => p.id === account.profile_id)?.name ?? account.profile_id;
  });
  const ssoRelatedAccounts = $derived.by(() => {
    if (!account) return [];
    const list: { id: string; name: string; role: string }[] = [];
    if (account.auth_provider_account_id) {
      const parent = vaultStore.quickAccounts.find((a) => a.id === account.auth_provider_account_id);
      if (parent) list.push({ id: parent.id, name: parent.display_name, role: "SSO 主账号" });
    }
    for (const child of vaultStore.quickAccounts) {
      if (child.auth_provider_account_id === account.id) list.push({ id: child.id, name: child.display_name, role: "SSO 子账号" });
    }
    return list;
  });

  let subView = $state<SubView>("overview");
  let navDir = $state<"forward" | "back">("forward");
  let historyExpanded = $state(false);
  let draftName = $state("");
  let draftLogin = $state("");
  let draftNote = $state("");
  let subAmountYuan = $state("20");
  let subCycle = $state<BillingCycle>("monthly");
  let subCurrency = $state<CurrencyCode>("USD");
  const subAmountStep = $derived(getCurrencyMinorDigits(subCurrency) === 0 ? "1" : "0.01");

  function setSubCurrency(id: string): void {
    const next = id as CurrencyCode;
    const parsed = Number.parseFloat(subAmountYuan);
    subCurrency = next;
    if (Number.isFinite(parsed)) subAmountYuan = formatMajorInput(majorToMinor(parsed, next), next);
  }

  function resetDrafts(): void {
    if (!account) return;
    draftName = account.display_name;
    draftLogin = account.login_identifier || "";
    draftNote = vaultStore.recoveryNotes[account.id] ?? "";
    if (sub) {
      subAmountYuan = formatMajorInput(sub.amount_minor, sub.currency);
      subCycle = sub.cycle;
      subCurrency = sub.currency;
    } else {
      subAmountYuan = "20.00";
      subCycle = "monthly";
      subCurrency = "USD";
    }
  }

  function resetToOverview(): void {
    subView = "overview";
    navDir = "back";
    resetDrafts();
  }

  let lastAccountId: string | null = null;
  $effect(() => {
    const acc = account;
    const id = acc?.id ?? null;
    if (id !== lastAccountId) {
      lastAccountId = id;
      subView = "overview";
      navDir = "back";
      historyExpanded = false;
    }
    if (acc) resetDrafts();
  });

  $effect(() => {
    if (mobileState.locked || isFullShield || mobileState.sheetStack.at(-1) !== "account_detail") {
      if (subView !== "overview") resetToOverview();
    }
  });

  function goTo(next: SubView): void {
    navDir = "forward";
    subView = next;
    triggerHaptic("tick");
  }

  function cycleLabel(c: BillingCycle): string {
    return c === "yearly" ? "/年" : c === "quarterly" ? "/季" : c === "one_time" ? "一次性" : "/月";
  }

  function normalizeHistoryLabel(raw: string): string {
    return raw === "运维备注" ? "备注" : raw;
  }

  async function copyVal(leaseId: string, label: string, val: string): Promise<boolean> {
    const ok = await copySensitiveToClipboard(leaseId, val, 30_000, { skipLeaseClaim: true });
    if (ok) showMobileToast(`已隐私复制 ${label}（30s 自动清空）`, "success");
    return ok;
  }

  function saveInlineEdits(): void {
    if (!account) return;
    let changed = false;
    if (draftName.trim() && draftName.trim() !== account.display_name) {
      changed = updateEntityField(account.id, "display_name", draftName.trim()) || changed;
    }
    if (draftLogin.trim() !== (account.login_identifier || "")) {
      changed = updateEntityField(account.id, "login_identifier", draftLogin.trim()) || changed;
    }
    const oldNote = vaultStore.recoveryNotes[account.id] ?? "";
    if (draftNote.trim() !== oldNote) {
      changed = updateEntityField(account.id, "note", draftNote.trim()) || changed;
    }
    resetToOverview();
    triggerHaptic("click");
    showMobileToast(changed ? "已保存修改并写入变更历史" : "内容无变化", changed ? "success" : "default");
  }

  function saveInlineSubscription(): void {
    if (!account) return;
    const num = Number.parseFloat(subAmountYuan);
    if (!Number.isFinite(num) || num <= 0) {
      showMobileToast("请输入有效订阅金额", "warn");
      return;
    }
    const nextDate = new Date(Date.now() + 14 * 86400_000).toISOString().slice(0, 10);
    upsertSubscription({
      id: sub?.id ?? `sub_${account.id}`,
      account_id: account.id,
      platform_id: account.platform_id,
      label: sub?.label ?? account.display_name,
      amount_minor: majorToMinor(num, subCurrency),
      currency: subCurrency,
      cycle: subCycle,
      next_renewal_at: sub?.next_renewal_at ?? nextDate,
      payment_method_id: account.payment_method_id ?? sub?.payment_method_id ?? "card_1",
      service_domain: account.service_domain,
      service_subcategory: account.service_subcategory,
      status: "active",
      auto_renew: true,
    });
    resetToOverview();
    triggerHaptic("click");
    showMobileToast("已同步订阅账单至活态账本", "success");
  }

  function handleSheetClose(): void {
    resetToOverview();
    closeTopSheet();
  }
</script>
{#snippet headerLeading()}
{#if subView !== "overview"}
<button type="button" class="touch-target rounded-full m3-effects" style="color: var(--ink-secondary);" onclick={resetToOverview} aria-label="返回详情" data-detail-back-btn>
<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision"><path d="M19 12H5M11 6l-6 6 6 6" /></svg>
</button>
{/if}
{/snippet}
{#snippet copyPill(leaseId: string, label: string, raw: string)}
<SecretActionPill leaseId={leaseId} label="复制" maskedText="复制" durationMs={30_000} density="touch" theme={mobileState.theme} privacyLocked={isFullShield} onCopy={() => copyVal(leaseId, label, raw)} class="w-full justify-center" />
{/snippet}
<DetentSheet
open={mobileState.sheetStack.at(-1) === "account_detail" && Boolean(account)}
title={account ? account.display_name : "账号详情"}
subtitle={subView === "overview" ? "只读防误触直拷态 · 轻点字段即拷贝" : subView === "edit" ? "原地轻编辑模式 · 保存自动记录变更历史" : subView === "sub_edit" ? "订阅账单原地记一笔" : subView === "rebind" ? "单手改绑与生命周期" : "找回与支持包"}
mode="tray"
headerLeading={subView !== "overview" ? headerLeading : undefined}
onClose={handleSheetClose}
onRequestBack={() => { if (subView !== "overview") { resetToOverview(); return true; } return false; }}
testId="account-detail-sheet"
>
{#if account}
<div class="space-y-3.5 pb-5" data-detail-account-id={account.id}>
<div class="flex items-center gap-3 pb-2.5 border-b" style="border-color: var(--hairline);">
<div class="h-12 w-12 rounded-[14px] flex items-center justify-center shrink-0 d-card"><MobileBrandBadge platformId={account.platform_id} size="lg" /></div>
<div class="min-w-0 flex-1">
<div class="text-[15px] font-semibold truncate">{account.display_name}</div>
<div class="text-[12px] mono truncate d-muted">{account.domain}</div>
</div>
{#if subView === "overview"}
<button type="button" class="touch-target px-3.5 rounded-[var(--mr-control,12px)] text-[12px] font-semibold m3-press shrink-0 d-card" style="color: var(--ink);" onclick={() => goTo("edit")} data-detail-edit-toggle>编辑</button>
{/if}
</div>
<TrayMorphViewport viewKey={subView} direction={navDir} testId="account-detail-morph">
{#if subView === "overview"}
{#if account.login_identifier || account.password_value || vaultStore.recoveryNotes[account.id]}
<div class="rounded-[var(--mr-card,24px)] overflow-hidden d-card" data-detail-overview-card>
{#if account.login_identifier}
{@const lId = `det:${account.id}:login`}
<div class="w-full px-3.5 py-2 min-h-[60px] flex items-center justify-between gap-2" data-detail-copy-login>
<div class="min-w-0"><div class="text-[12px] d-muted">登录账号</div><div class="text-[13.5px] mono truncate">{maskLoginIdentifier(account.login_identifier, mobileState.maskMode)}</div></div>
<div class="w-[112px] shrink-0 flex justify-end">{@render copyPill(lId, "登录账号", account.login_identifier || "")}</div>
</div>
{/if}
{#if account.password_value}
{@const pId = `det:${account.id}:pwd`}
<div class="w-full px-3.5 py-2 min-h-[60px] flex items-center justify-between gap-2" style="border-top: {account.login_identifier ? '0.5px solid var(--hairline)' : 'none'};" data-detail-copy-pwd>
<div class="min-w-0"><div class="text-[12px] d-muted">登录密码</div><div class="text-[13.5px] mono truncate">{formatMaskedValue(account.password_value, "password", mobileState.maskMode)}</div></div>
<div class="w-[112px] shrink-0 flex justify-end">{@render copyPill(pId, "登录密码", account.password_value || "")}</div>
</div>
{/if}
{#if vaultStore.recoveryNotes[account.id]}
<div class="px-3.5 py-2.5 space-y-1" style="border-top: {account.login_identifier || account.password_value ? '0.5px solid var(--hairline)' : 'none'};">
<div class="text-[12px] d-muted">备注</div>
<div class="text-[13px] d-sec" data-detail-note-text>{vaultStore.recoveryNotes[account.id]}</div>
</div>
{/if}
</div>
{/if}
<div class="grid grid-cols-2 gap-2 mt-3.5">
<button type="button" class="touch-target d-ctl d-quick m3-press" style="background-color: var(--accent-soft); color: var(--accent);" onclick={() => goTo("recovery")} data-detail-open-recovery>找回与支持包</button>
<button type="button" class="touch-target d-ctl d-quick m3-press d-card" style="color: var(--ink);" onclick={() => goTo("rebind")} data-detail-open-rebind>改绑 / 生命周期</button>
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
<button type="button" class="touch-target px-3 rounded-xl text-[12px] font-semibold" style="color: var(--accent);" onclick={() => goTo("sub_edit")} data-detail-sub-toggle>{sub ? "调整" : "记一笔"}</button>
</div>
</div>
<div class="rounded-[16px] overflow-hidden mt-3.5 d-card">
<button type="button" class="w-full touch-target justify-between px-3.5 text-[12.5px] font-semibold" onclick={() => (historyExpanded = !historyExpanded)} data-detail-history-toggle data-history-count={fieldHistory.length}>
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
{:else if subView === "edit"}
<div class="space-y-3 rounded-[var(--mr-card,24px)] p-3.5 d-card" data-detail-edit-form>
<div class="space-y-1">
<label class="d-label" for="ed-name">账号称呼</label>
<input id="ed-name" type="text" bind:value={draftName} class="d-input text-[13.5px]" data-detail-input-name />
</div>
<div class="space-y-1">
<label class="d-label" for="ed-login">登录标识</label>
<input id="ed-login" type="text" bind:value={draftLogin} class="d-input text-[13px] mono" data-detail-input-login />
</div>
<div class="space-y-1">
<label class="d-label" for="ed-note">备注</label>
<textarea id="ed-note" rows="2" bind:value={draftNote} placeholder="记录用途、恢复线索或团队协定" class="d-well rounded-[var(--mr-control,12px)] px-3 py-2.5 text-[13px]" data-detail-input-note></textarea>
</div>
<button type="button" class="touch-target w-full rounded-xl text-[13.5px] font-semibold m3-press d-accent" onclick={saveInlineEdits} data-detail-save-btn>保存修改并写入历史</button>
</div>
{:else if subView === "sub_edit"}
<div class="space-y-3 rounded-[var(--mr-card,24px)] p-3.5 d-card" data-detail-sub-form>
<div class="space-y-1.5">
<label class="d-label" for="ed-sub-amount">订阅金额</label>
<input id="ed-sub-amount" type="number" step={subAmountStep} bind:value={subAmountYuan} class="d-input text-[13px] mono" data-detail-sub-amount />
</div>
<div class="space-y-1.5">
<div class="d-label">币种</div>
<ConnectedButtonGroup options={CURRENCY_OPTS} value={subCurrency} onChange={setSubCurrency} ariaLabel="订阅币种" testId="detail-sub-currency" />
</div>
<div class="space-y-1.5">
<div class="d-label">计费周期</div>
<ConnectedButtonGroup options={CYCLE_OPTS} value={subCycle} onChange={(id) => (subCycle = id as BillingCycle)} ariaLabel="计费周期" testId="detail-sub-cycle" />
</div>
<button type="button" class="touch-target w-full rounded-xl text-[12.5px] font-semibold m3-press d-accent" onclick={saveInlineSubscription} data-detail-sub-save>保存订阅至账本</button>
</div>
{:else if subView === "rebind"}
<RebindFormBody account={account} onDone={resetToOverview} onCancel={resetToOverview} />
{:else if subView === "recovery"}
<RecoveryKitBody account={account} onClose={resetToOverview} />
{/if}
</TrayMorphViewport>
</div>
{/if}
</DetentSheet>

<style>
  .d-card { background-color: var(--surface-elevated); }
  .d-well { background-color: var(--surface-well, var(--bg)); color: var(--ink); }
  .d-muted { color: var(--ink-muted); }
  .d-sec { color: var(--ink-secondary); }
  .d-ctl { border-radius: var(--mr-control, 12px); }
  .d-quick { padding: 0 12px; font-size: 12.5px; font-weight: 600; }
  .d-label { display: block; font-size: 12px; font-weight: 500; color: var(--ink-muted); }
  .d-input { width: 100%; height: 48px; border-radius: var(--mr-control, 12px); padding: 0 12px; background-color: var(--surface-well, var(--bg)); color: var(--ink); }
  .d-accent { background-color: var(--accent); color: var(--accent-ink); }
</style>
