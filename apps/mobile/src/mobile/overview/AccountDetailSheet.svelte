<script lang="ts">
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import MobileBrandBadge from "@mobile/primitives/MobileBrandBadge.svelte";
  import {
    vaultStore,
    getAccountFieldHistory,
    getAccountSubscription,
    updateEntityField,
    upsertSubscription,
  } from "@shared/stores/vaultStore.svelte";
  import { formatDisambiguatedCurrency } from "@mobile/utils/currencyDisplay";
  import { SecretActionPill } from "@anchor/shared-ui";
  import { formatMaskedValue } from "@shared/vault/masking";
  import type { BillingCycle, CurrencyCode } from "@shared/types";
  import {
    getCardDisplayLabel,
    maskLoginIdentifier,
  } from "@mobile/stores/mobileAssetsStore.svelte";
  import {
    mobileState,
    closeTopSheet,
    showMobileToast,
    openRebindSheet,
    openRecoveryKitSheet,
    jumpToVaultByCard,
  } from "@mobile/stores/mobileState.svelte";
  import { copySensitiveToClipboard, triggerHaptic } from "@mobile/native/androidBridge";

  const account = $derived(
    vaultStore.quickAccounts.find((a) => a.id === mobileState.selectedAccountId) ?? null,
  );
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
      if (child.auth_provider_account_id === account.id) {
        list.push({ id: child.id, name: child.display_name, role: "SSO 子账号" });
      }
    }
    return list;
  });

  let editing = $state(false);
  let historyExpanded = $state(false);
  let editingSub = $state(false);

  let draftName = $state("");
  let draftLogin = $state("");
  let draftNote = $state("");

  let subAmountYuan = $state("20");
  let subCycle = $state<BillingCycle>("monthly");
  let subCurrency = $state<CurrencyCode>("USD");

  $effect(() => {
    if (account) {
      editing = false;
      editingSub = false;
      historyExpanded = false;
      draftName = account.display_name;
      draftLogin = account.login_identifier || "";
      draftNote = vaultStore.recoveryNotes[account.id] ?? "";
      if (sub) {
        subAmountYuan = (sub.amount_minor / 100).toFixed(2);
        subCycle = sub.cycle;
        subCurrency = sub.currency;
      } else {
        subAmountYuan = "20.00";
        subCycle = "monthly";
        subCurrency = "USD";
      }
    }
  });

  function cycleLabel(c: BillingCycle): string {
    return c === "yearly" ? "/年" : c === "quarterly" ? "/季" : c === "one_time" ? "一次性" : "/月";
  }

  function normalizeHistoryLabel(raw: string): string {
    return raw === "运维备注" ? "备注" : raw;
  }

  async function copyVal(leaseId: string, label: string, val: string): Promise<boolean> {
    const ok = await copySensitiveToClipboard(leaseId, val, 30_000, { skipLeaseClaim: true });
    if (ok) {
      showMobileToast(`已隐私复制 ${label}（30s 自动清空）`, "success");
    }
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
    editing = false;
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
      amount_minor: Math.round(num * 100),
      currency: subCurrency,
      cycle: subCycle,
      next_renewal_at: sub?.next_renewal_at ?? nextDate,
      payment_method_id: account.payment_method_id ?? sub?.payment_method_id ?? "card_1",
      service_domain: account.service_domain,
      service_subcategory: account.service_subcategory,
      status: "active",
      auto_renew: true,
    });
    editingSub = false;
    triggerHaptic("click");
    showMobileToast("已同步订阅账单至活态账本", "success");
  }
</script>

<DetentSheet
  open={mobileState.sheetStack.at(-1) === "account_detail" && Boolean(account)}
  title={account ? account.display_name : "账号详情"}
  subtitle={editing ? "原地轻编辑模式 · 保存自动记录变更历史" : "只读防误触直拷态 · 轻点字段即拷贝"}
  initialDetent={92}
  onClose={() => closeTopSheet()}
  testId="account-detail-sheet"
>
  {#if account}
    <div class="space-y-3.5 pb-5" data-detail-account-id={account.id}>
      <!-- 顶部实体卡头与编辑切换 -->
      <div class="flex items-center gap-3 pb-2.5 border-b" style="border-color: var(--hairline);">
        <div
          class="h-12 w-12 rounded-[14px] flex items-center justify-center shrink-0"
          style="background-color: var(--surface-elevated);"
        >
          <MobileBrandBadge platformId={account.platform_id} size="lg" />
        </div>
        <div class="min-w-0 flex-1">
          <div class="text-[15px] font-semibold truncate">{account.display_name}</div>
          <div class="text-[12px] mono truncate" style="color: var(--ink-muted);">{account.domain}</div>
        </div>
        <button
          type="button"
          class="touch-target px-3.5 rounded-[var(--mr-control,12px)] text-[12px] font-semibold m3-press shrink-0"
          style="
            background-color: {editing ? 'var(--accent-soft)' : 'var(--surface-elevated)'};
            color: {editing ? 'var(--accent)' : 'var(--ink)'};
          "
          onclick={() => (editing = !editing)}
          data-detail-edit-toggle
        >
          {editing ? "取消" : "编辑"}
        </button>
      </div>

      {#if editing}
        <!-- 原地轻编辑表单 -->
        <div class="space-y-3 rounded-[var(--mr-card,20px)] p-3.5" style="background-color: var(--surface-elevated);" data-detail-edit-form>
          <div class="space-y-1">
            <label class="text-[12px] font-medium" style="color: var(--ink-muted);" for="ed-name">账号称呼</label>
            <input
              id="ed-name"
              type="text"
              bind:value={draftName}
              class="w-full h-12 rounded-[var(--mr-control,12px)] px-3 text-[13.5px]"
              style="background-color: var(--surface-well, var(--bg)); color: var(--ink);"
              data-detail-input-name
            />
          </div>
          <div class="space-y-1">
            <label class="text-[12px] font-medium" style="color: var(--ink-muted);" for="ed-login">登录标识</label>
            <input
              id="ed-login"
              type="text"
              bind:value={draftLogin}
              class="w-full h-12 rounded-[var(--mr-control,12px)] px-3 text-[13px] mono"
              style="background-color: var(--surface-well, var(--bg)); color: var(--ink);"
              data-detail-input-login
            />
          </div>
          <div class="space-y-1">
            <label class="text-[12px] font-medium" style="color: var(--ink-muted);" for="ed-note">备注</label>
            <textarea
              id="ed-note"
              rows="2"
              bind:value={draftNote}
              placeholder="记录用途、恢复线索或团队协定"
              class="w-full rounded-[var(--mr-control,12px)] px-3 py-2.5 text-[13px]"
              style="background-color: var(--surface-well, var(--bg)); color: var(--ink);"
              data-detail-input-note
            ></textarea>
          </div>
          <button
            type="button"
            class="touch-target w-full rounded-xl text-[13.5px] font-semibold m3-press"
            style="background-color: var(--accent); color: var(--accent-ink);"
            onclick={saveInlineEdits}
            data-detail-save-btn
          >
            保存修改并写入历史
          </button>
        </div>
      {:else}
        <!-- 只读防误触直拷字段 -->
        {#if account.login_identifier}
          {@const lId = `det:${account.id}:login`}
          <div
            class="w-full rounded-[16px] px-3.5 py-2 min-h-[60px] flex items-center justify-between gap-2"
            style="background-color: var(--surface-elevated);"
            data-detail-copy-login
          >
            <div class="min-w-0">
              <div class="text-[12px]" style="color: var(--ink-muted);">登录账号</div>
              <div class="text-[13.5px] mono truncate">
                {maskLoginIdentifier(account.login_identifier, mobileState.maskMode)}
              </div>
            </div>
            <div class="w-[112px] shrink-0 flex justify-end">
              <SecretActionPill
                leaseId={lId}
                label="复制"
                maskedText="复制"
                durationMs={30_000}
                density="touch"
                theme={mobileState.theme}
                privacyLocked={isFullShield}
                onCopy={() => copyVal(lId, "登录账号", account.login_identifier || "")}
                class="w-full justify-center"
              />
            </div>
          </div>
        {/if}

        {#if account.password_value}
          {@const pId = `det:${account.id}:pwd`}
          <div
            class="w-full rounded-[16px] px-3.5 py-2 min-h-[60px] flex items-center justify-between gap-2"
            style="background-color: var(--surface-elevated);"
            data-detail-copy-pwd
          >
            <div class="min-w-0">
              <div class="text-[12px]" style="color: var(--ink-muted);">登录密码</div>
              <div class="text-[13.5px] mono truncate">
                {formatMaskedValue(account.password_value, "password", mobileState.maskMode)}
              </div>
            </div>
            <div class="w-[112px] shrink-0 flex justify-end">
              <SecretActionPill
                leaseId={pId}
                label="复制"
                maskedText="复制"
                durationMs={30_000}
                density="touch"
                theme={mobileState.theme}
                privacyLocked={isFullShield}
                onCopy={() => copyVal(pId, "登录密码", account.password_value || "")}
                class="w-full justify-center"
              />
            </div>
          </div>
        {/if}

        {#if vaultStore.recoveryNotes[account.id]}
          <div class="rounded-[16px] px-3.5 py-2.5 space-y-1" style="background-color: var(--surface-elevated);">
            <div class="text-[12px]" style="color: var(--ink-muted);">备注</div>
            <div class="text-[13px]" style="color: var(--ink-secondary);" data-detail-note-text>
              {vaultStore.recoveryNotes[account.id]}
            </div>
          </div>
        {/if}
      {/if}

      <!-- 快捷行动：找回与支持包 + 单手改绑 -->
      <div class="grid grid-cols-2 gap-2">
        <button
          type="button"
          class="touch-target rounded-[var(--mr-control,12px)] px-3 text-[12.5px] font-semibold m3-press"
          style="background-color: var(--accent-soft); color: var(--accent);"
          onclick={() => openRecoveryKitSheet(account.id)}
          data-detail-open-recovery
        >
          找回与支持包
        </button>
        <button
          type="button"
          class="touch-target rounded-[var(--mr-control,12px)] px-3 text-[12.5px] font-semibold m3-press"
          style="background-color: var(--surface-elevated); color: var(--ink);"
          onclick={() => openRebindSheet(account.id)}
          data-detail-open-rebind
        >
          改绑 / 生命周期
        </button>
      </div>

      <!-- 融合式订阅账单摘要行 -->
      <div class="rounded-[16px] p-3.5 space-y-2.5" style="background-color: var(--surface-elevated);">
        <div class="flex items-center justify-between gap-2">
          <div>
            <div class="text-[12px]" style="color: var(--ink-muted);">订阅账单</div>
            {#if sub}
              <div class="text-[14px] font-semibold mono whitespace-nowrap">
                {formatDisambiguatedCurrency(sub.amount_minor, sub.currency)}{cycleLabel(sub.cycle)}
                <span class="text-[12px] font-normal ml-1.5" style="color: var(--ink-muted);">
                  下次 {sub.next_renewal_at}
                </span>
              </div>
            {:else}
              <div class="text-[12.5px]" style="color: var(--ink-secondary);">未登记付费订阅</div>
            {/if}
          </div>
          <button
            type="button"
            class="touch-target px-3 rounded-xl text-[12px] font-semibold"
            style="color: var(--accent);"
            onclick={() => (editingSub = !editingSub)}
            data-detail-sub-toggle
          >
            {editingSub ? "收起" : sub ? "调整" : "记一笔"}
          </button>
        </div>

        {#if editingSub}
          <div class="grid grid-cols-3 gap-2 pt-1">
            <input
              type="number"
              step="0.01"
              bind:value={subAmountYuan}
              class="h-12 rounded-[var(--mr-control,12px)] px-2.5 text-[13px] mono"
              style="background-color: var(--surface-well, var(--bg)); color: var(--ink);"
            />
            <select
              bind:value={subCurrency}
              class="h-12 rounded-[var(--mr-control,12px)] px-2 text-[12.5px] mono"
              style="background-color: var(--surface-well, var(--bg)); color: var(--ink);"
            >
              <option value="USD">USD</option>
              <option value="CNY">CNY</option>
              <option value="EUR">EUR</option>
              <option value="JPY">JPY</option>
              <option value="HKD">HKD</option>
            </select>
            <select
              bind:value={subCycle}
              class="h-12 rounded-[var(--mr-control,12px)] px-2 text-[12.5px]"
              style="background-color: var(--surface-well, var(--bg)); color: var(--ink);"
            >
              <option value="monthly">/月</option>
              <option value="yearly">/年</option>
              <option value="quarterly">/季</option>
            </select>
          </div>
          <button
            type="button"
            class="touch-target w-full rounded-xl text-[12.5px] font-semibold m3-press"
            style="background-color: var(--accent); color: var(--accent-ink);"
            onclick={saveInlineSubscription}
          >
            保存订阅至账本
          </button>
        {/if}
      </div>

      <!-- 变更历史折叠区 -->
      <div class="rounded-[16px] overflow-hidden" style="background-color: var(--surface-elevated);">
        <button
          type="button"
          class="w-full touch-target justify-between px-3.5 text-[12.5px] font-semibold"
          onclick={() => (historyExpanded = !historyExpanded)}
          data-detail-history-toggle
          data-history-count={fieldHistory.length}
        >
          <span>变更历史（{fieldHistory.length}）</span>
          <span class="text-[12px]" style="color: var(--ink-muted);">{historyExpanded ? "收起" : "展开"}</span>
        </button>
        {#if historyExpanded}
          <div class="px-3.5 pb-3 space-y-2 border-t pt-2.5" style="border-color: var(--hairline);">
            {#if fieldHistory.length === 0}
              <div class="text-[12px]" style="color: var(--ink-muted);">暂无字段修改记录</div>
            {:else}
              {#each fieldHistory.slice(0, 6) as h (h.id)}
                <div class="text-[12px] space-y-0.5">
                  <div class="flex justify-between">
                    <span class="font-semibold" style="color: var(--accent);">{normalizeHistoryLabel(h.field_label)}</span>
                    <span class="mono" style="color: var(--ink-muted);">{h.changed_at.slice(0, 10)}</span>
                  </div>
                  <div class="mono truncate" style="color: var(--ink-secondary);">
                    {h.old_value || "空"} → {h.new_value || "空"}
                  </div>
                </div>
              {/each}
            {/if}
          </div>
        {/if}
      </div>

      <!-- 底沿无硬框关联资产穿透胶囊 -->
      {#if profileName || account.payment_method_id || ssoRelatedAccounts.length > 0}
        <div class="pt-1 space-y-1.5" data-detail-related-strip>
          <div class="text-[12px] font-medium" style="color: var(--ink-muted);">关联资产穿透</div>
          <div class="flex flex-wrap gap-1.5">
            {#if profileName}
              <span
                class="rounded-full px-3 py-1.5 text-[12px] font-medium"
                style="background-color: var(--surface-pill); color: var(--ink-secondary);"
              >
                档案 · {profileName}
              </span>
            {/if}
            {#if account.payment_method_id}
              <button
                type="button"
                class="min-h-[48px] rounded-full px-3 text-[12px] font-semibold m3-press"
                style="background-color: var(--accent-soft); color: var(--accent);"
                onclick={() => {
                  const cid = account.payment_method_id!;
                  closeTopSheet();
                  jumpToVaultByCard(cid);
                }}
                data-related-card-pill={account.payment_method_id}
              >
                扣款卡 · {getCardDisplayLabel(account.payment_method_id)}
              </button>
            {/if}
            {#each ssoRelatedAccounts as rel (rel.id)}
              <button
                type="button"
                class="min-h-[48px] rounded-full px-3 text-[12px] font-semibold m3-press"
                style="background-color: var(--sso-soft); color: var(--sso);"
                onclick={() => {
                  mobileState.selectedAccountId = rel.id;
                  triggerHaptic("tick");
                }}
                data-related-sso-pill={rel.id}
              >
                {rel.role} · {rel.name}
              </button>
            {/each}
          </div>
        </div>
      {/if}
    </div>
  {/if}
</DetentSheet>
