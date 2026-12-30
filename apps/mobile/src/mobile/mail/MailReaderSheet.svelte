<script lang="ts">
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import MobileBrandBadge from "@mobile/primitives/MobileBrandBadge.svelte";
  import {
    vaultStore,
    getMailSanitizedBody,
    getMailBillingMetadata,
    syncMailBillingAndCreateAccount,
    getUnmanagedMailSummary,
  } from "@shared/stores/vaultStore.svelte";
  import { resolvePlatformByDomainOrName } from "@shared/registry/platformRegistry";
  import {
    EquilibriumSweep,
    SecretActionPill,
    StaticNumericTransition,
    beginGestureBudget,
    dispatchBehavior,
    recordMotionChannel,
    sharedClipboardLeaseState,
  } from "@anchor/shared-ui";
  import {
    mobileState,
    closeTopSheet,
    openSheet,
    openRegisterSheet,
    showMobileToast,
  } from "@mobile/stores/mobileState.svelte";
  import { copySensitiveToClipboard, syncPhysicsAuditTelemetry, triggerHaptic } from "@mobile/native/androidBridge";
  import type { CurrencyCode, MailSanitizedBodyResponse } from "@shared/types";
  import { formatDisambiguatedCurrency } from "@shared/vault/currencyDisplay";

  const isOpen = $derived(mobileState.sheetStack.at(-1) === "mail_reader");
  const isFullShield = $derived(mobileState.maskMode === "full");

  const mailItem = $derived(
    vaultStore.mailMessages.find((m) => m.message.id === mobileState.selectedMailId) ?? null,
  );

  let bodyResp = $state<MailSanitizedBodyResponse | null>(null);
  let bodyLoading = $state(false);
  let bodyError = $state<string | null>(null);
  let bodyReqSeq = 0;
  let remoteImgConfirmed = $state(false);
  let rawSourceConfirmed = $state(false);
  let signalsExpanded = $state(false);
  let bridgeEquilibrium = $state(false);

  function loadSanitizedBody(id: string): void {
    const seq = ++bodyReqSeq;
    bodyLoading = true;
    bodyError = null;
    bodyResp = null;
    void getMailSanitizedBody(id)
      .then((res) => {
        if (seq !== bodyReqSeq || !isOpen || mobileState.selectedMailId !== id) return;
        bodyResp = res;
        bodyLoading = false;
      })
      .catch(() => {
        if (seq !== bodyReqSeq || !isOpen || mobileState.selectedMailId !== id) return;
        bodyLoading = false;
        bodyError = "正文净化加载失败，请重试";
      });
  }

  $effect(() => {
    const id = mobileState.selectedMailId;
    bodyReqSeq += 1;
    remoteImgConfirmed = false;
    rawSourceConfirmed = false;
    signalsExpanded = false;
    bridgeEquilibrium = false;
    bodyResp = null;
    bodyLoading = false;
    bodyError = null;
    if (isOpen && id) {
      loadSanitizedBody(id);
    }
  });

  const senderInfo = $derived.by(() => {
    const from = mailItem?.message.from as { name?: string; address?: string } | undefined;
    const address = from?.address ?? "";
    const name = from?.name || address.split("@")[0] || "发件人";
    const at = address.lastIndexOf("@");
    const host = at >= 0 ? address.slice(at + 1).toLowerCase() : "";
    const to = mailItem?.message.to_addresses?.[0] ?? "ops@us-core.io";
    return { name, address, host, to };
  });

  const platformSpec = $derived(
    mailItem
      ? resolvePlatformByDomainOrName(senderInfo.host) ??
          resolvePlatformByDomainOrName(mailItem.message.subject)
      : null,
  );

  const billingMeta = $derived(
    mailItem ? getMailBillingMetadata(mailItem.message.id) : null,
  );

  const isBillingSynced = $derived(
    mailItem ? vaultStore.syncedMailIds.includes(mailItem.message.id) : false,
  );

  const isUnmanaged = $derived.by(() => {
    if (!mailItem) return false;
    void vaultStore.quickAccounts.length;
    const sum = getUnmanagedMailSummary();
    return sum.items.some((x) => x.id === mailItem.message.id);
  });

  // 规则信号计数（0 时彻底静默隐藏，不留空壳）
  const ruleSignalList = $derived.by(() => {
    const sig = bodyResp?.extracted_signals;
    if (!sig) return [] as { label: string; value: string }[];
    const out: { label: string; value: string }[] = [];
    if (sig.ticket_numbers?.length) out.push({ label: "工单编号", value: sig.ticket_numbers.join(", ") });
    if (sig.merchant) out.push({ label: "识别商户", value: sig.merchant });
    if (typeof sig.amount_minor === "number") out.push({ label: "识别金额", value: formatDisambiguatedCurrency(sig.amount_minor, (sig.currency ?? "USD") as CurrencyCode) });
    if (sig.error_codes?.length) out.push({ label: "错误码", value: sig.error_codes.join(", ") });
    return out;
  });

  // 底部「关联资产」实时反查（与 vaultStore.quickAccounts 响应联动）
  const relatedAssets = $derived.by(() => {
    if (!mailItem) return [];
    const pid = platformSpec?.id?.toLowerCase() ?? "";
    const host = senderInfo.host.toLowerCase();
    return vaultStore.quickAccounts.filter((a) => {
      if (a.lifecycle_status === "deleted_upstream") return false;
      const ak = a.platform_id.toLowerCase();
      const dom = a.domain.toLowerCase();
      return (pid && ak === pid) || (host && (dom === host || host.endsWith(`.${dom}`)));
    });
  });

  function formatCycleZh(cycle: string): string {
    if (cycle === "yearly") return "年";
    if (cycle === "quarterly") return "季";
    if (cycle === "one_time") return "次";
    return "月";
  }

  async function handleCopyOtp(): Promise<boolean> {
    if (!mailItem?.otp_masked_hint) return false;
    const raw = mailItem.otp_masked_hint.replace(/\s+/g, "");
    const ok = await copySensitiveToClipboard(`mail_otp:${mailItem.message.id}`, raw, 30_000, { skipLeaseClaim: true });
    if (ok) {
      showMobileToast(`已复制验证码 ${mailItem.otp_masked_hint}（30s 清空）`, "success", 2200);
    }
    return ok;
  }

  function handleAtomicBillingSync(): void {
    if (!mailItem) return;
    const res = syncMailBillingAndCreateAccount(mailItem.message.id);
    if (!res) return;
    const gid = beginGestureBudget("mobile:mail:atomic-sync");
    const remainingUnmanaged = getUnmanagedMailSummary().count;
    bridgeEquilibrium = remainingUnmanaged === 0;
    dispatchBehavior("resolve", {
      gestureId: gid,
      target: mailItem.message.id,
    });
    recordMotionChannel(gid, "secondary", "reveal");
    syncPhysicsAuditTelemetry();
    showMobileToast(
      `已入库并记账：${res.label}`,
      "success",
      4500,
      () => {
        bridgeEquilibrium = false;
        res.undo();
      },
      "已撤销入库并记账，全部指标已回滚",
    );
  }

  function handleQuickAddFromMail(): void {
    mobileState.quickAddPresetPlatform = platformSpec?.id ?? "custom";
    mobileState.quickAddPresetEmail = senderInfo.to;
    closeTopSheet();
    openSheet("quick_add");
  }

  function handleRegisterFromMail(): void {
    closeTopSheet();
    openRegisterSheet({
      platformId: platformSpec?.id,
      email: senderInfo.to,
      source: "mail_bridge",
    });
  }
</script>

<DetentSheet
  open={isOpen}
  title={senderInfo.name}
  subtitle={senderInfo.address}
  initialDetent={92}
  onClose={() => closeTopSheet()}
  testId="mail-reader-sheet"
>
  {#if mailItem}
    {@const readerOtpLeaseId = `mail_otp:${mailItem.message.id}`}
    {@const isOtpCopied = sharedClipboardLeaseState.activeId === readerOtpLeaseId && sharedClipboardLeaseState.remainingSec > 0}
    <div class="space-y-3.5 pb-6" data-mail-reader-id={mailItem.message.id}>
      <!-- 1. 邮件主题与零追踪拦截状态条 -->
      <div class="space-y-2">
        <div class="flex items-start gap-2.5">
          <MobileBrandBadge platformId={platformSpec?.id ?? "custom"} size="md" />
          <div class="min-w-0 flex-1">
            <h2 class="text-[15px] font-bold leading-snug">{mailItem.message.subject}</h2>
            <div class="text-[12px] mono mt-0.5" style="color: var(--ink-muted);">
              收件：{senderInfo.to}
            </div>
          </div>
        </div>

        <div class="flex flex-wrap items-center gap-1.5">
          <span
            class="rounded-[6px] px-2.5 py-0.5 text-[12px] font-semibold"
            style="background-color: var(--ok-soft); color: var(--ok);"
          >
            零追踪净化阅读
          </span>
          {#if (bodyResp?.blocked_resource_count ?? mailItem.blocked_resource_count) > 0}
            <span
              class="rounded-[6px] px-2.5 py-0.5 text-[12px] font-semibold"
              style="background-color: var(--warn-soft); color: var(--warn);"
              data-mail-blocked-badge
            >
              已拦截 {bodyResp?.blocked_resource_count ?? mailItem.blocked_resource_count} 项追踪资源
            </span>
          {/if}
        </div>
      </div>

      <!-- 2. 单租约 OTP 直拷卡 -->
      {#if mailItem.otp_active && mailItem.otp_masked_hint}
        <div
          class="rounded-[var(--mr-card,24px)] p-3.5 flex items-center justify-between gap-3"
          style="background-color: var(--surface-well, var(--bg));"
          data-reader-otp-card
        >
          <div>
            <div class="text-[12px]" style="color: var(--ink-muted);">一次性验证码（单租约保护）</div>
            <div class="text-[20px] mono font-bold tracking-widest mt-0.5">
              {isFullShield ? "••• •••" : mailItem.otp_masked_hint}
            </div>
          </div>
          <div class="min-w-[96px] max-w-[116px] shrink-0 flex justify-end" data-reader-copy-otp>
            <SecretActionPill
              leaseId={readerOtpLeaseId}
              label="复制验证码"
              maskedText="复制验证码"
              durationMs={30_000}
              density="touch"
              theme={mobileState.theme}
              privacyLocked={isFullShield}
              onCopy={handleCopyOtp}
              class="w-full justify-center"
            />
          </div>
        </div>
      {/if}

      <!-- 3. MailAssetBridge 桥接卡（账单原子入库记账 / 未纳管双钮） -->
      {#if billingMeta}
        <div
          class="rounded-[var(--mr-card,24px)] p-3.5 space-y-2.5"
          style="
            background-color: {isBillingSynced ? 'var(--ok-soft)' : 'var(--surface-elevated)'};
          "
          data-mail-billing-bridge
        >
          <div class="flex items-center justify-between gap-2">
            <div class="min-w-0">
              <div class="text-[13px] font-semibold truncate">{billingMeta.platformName}</div>
              <div class="text-[12px]" style="color: var(--ink-muted);">
                {isBillingSynced ? "已写入卡包账号壳与多币种账本" : "检测到未入库周期订阅账单"}
              </div>
            </div>
            <span
              class="text-[15px] mono font-bold shrink-0 whitespace-nowrap tabular-nums"
              style="color: {isBillingSynced ? 'var(--ok)' : 'var(--accent)'};"
              data-mail-billing-amount
            >
              {formatDisambiguatedCurrency(billingMeta.amountMinor, billingMeta.currency)}/{formatCycleZh(billingMeta.cycle)}
            </span>
          </div>

          {#if isBillingSynced}
            {#if bridgeEquilibrium}
              <div class="relative overflow-hidden rounded-xl px-2.5 py-1.5 text-[12px] font-semibold" style="color: var(--ok);" data-mail-billing-synced-tag>
                <EquilibriumSweep active={true} triggerKey={mailItem.message.id} theme={mobileState.theme} />
                <span class="inline-flex items-center gap-1.5"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true"><path d="m5 12 4.5 4.5L19 7" /></svg>已入库并记账 · 待审漏录已清零</span>
              </div>
            {:else}
              <div class="text-[12px] font-semibold inline-flex items-center gap-1.5" style="color: var(--ok);" data-mail-billing-synced-tag>
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true"><path d="m5 12 4.5 4.5L19 7" /></svg>已入库并记账
              </div>
            {/if}
          {:else}
            <button
              type="button"
              class="touch-target w-full rounded-xl text-[13px] font-semibold m3-press"
              style="background-color: var(--accent); color: var(--accent-ink);"
              onclick={handleAtomicBillingSync}
              data-mail-atomic-sync-btn
            >
              入库并记账
            </button>
          {/if}
        </div>
      {:else if isUnmanaged}
        <div
          class="rounded-[var(--mr-card,24px)] p-3.5 space-y-2.5"
          style="background-color: var(--surface-elevated);"
          data-mail-unmanaged-bridge
        >
          <div class="flex items-center gap-2">
            <MobileBrandBadge platformId={platformSpec?.id ?? "custom"} size="sm" />
            <div class="min-w-0">
              <div class="text-[12.5px] font-semibold">未纳管平台 · {platformSpec?.display_name ?? senderInfo.name}</div>
              <div class="text-[12px]" style="color: var(--ink-muted);">
                可 3 步快速建档或直达 2026 政策注册工作台
              </div>
            </div>
          </div>
          <div class="grid grid-cols-2 gap-2">
            <button
              type="button"
              class="touch-target rounded-xl text-[12.5px] font-semibold m3-press"
              style="background-color: var(--accent); color: var(--accent-ink);"
              onclick={handleQuickAddFromMail}
              data-mail-bridge-quickadd
            >
              3 步速录
            </button>
            <button
              type="button"
              class="touch-target rounded-[var(--mr-control,12px)] text-[12.5px] font-semibold m3-press"
              style="background-color: var(--surface-pill); color: var(--ink);"
              onclick={handleRegisterFromMail}
              data-mail-bridge-register
            >
              去辅助开号
            </button>
          </div>
        </div>
      {/if}

      <!-- 4. 规则信号（0 时彻底静默隐藏，严禁留空壳） -->
      {#if ruleSignalList.length > 0}
        <div
          class="rounded-[16px] overflow-hidden"
          style="background-color: var(--surface-elevated);"
          data-mail-rule-signals
        >
          <button
            type="button"
            class="w-full touch-target justify-between px-3.5 text-[12.5px] font-semibold"
            onclick={() => (signalsExpanded = !signalsExpanded)}
          >
            <span>规则信号 · {ruleSignalList.length}</span>
            <span class="text-[12px]" style="color: var(--ink-muted);">{signalsExpanded ? "收起" : "展开"}</span>
          </button>
          {#if signalsExpanded}
            <div class="px-3.5 pb-3 space-y-1.5 border-t pt-2" style="border-color: var(--hairline);">
              {#each ruleSignalList as sig}
                <div class="flex items-center justify-between text-[12px]">
                  <span style="color: var(--ink-muted);">{sig.label}</span>
                  <span class="mono font-semibold">{sig.value}</span>
                </div>
              {/each}
            </div>
          {/if}
        </div>
      {/if}

      <!-- 5. 净化正文阅读与远图/源码二级确认 -->
      <div
        class="rounded-[var(--mr-card,24px)] p-4 space-y-3"
        style="background-color: var(--surface-elevated);"
      >
        {#if bodyLoading}
          <div class="text-[12.5px] py-2" style="color: var(--ink-muted);" role="status">正在离线净化邮件正文…</div>
        {:else if bodyError}
          <div class="flex items-center justify-between gap-2 py-1" role="alert">
            <span class="text-[12.5px]" style="color: var(--danger, #c45d5d);">{bodyError}</span>
            <button
              type="button"
              class="touch-target px-3 rounded-[var(--mr-control,12px)] text-[12px] font-semibold m3-press"
              style="background-color: var(--surface-pill); color: var(--ink);"
              onclick={() => { if (mobileState.selectedMailId) loadSanitizedBody(mobileState.selectedMailId); }}
            >重试</button>
          </div>
        {:else}
          <div class="text-[13px] leading-relaxed whitespace-pre-wrap" style="color: var(--ink);">
            {bodyResp?.plain_preview || "（该邮件无纯文本正文）"}
          </div>
        {/if}

        <div class="flex flex-wrap gap-2 pt-2 border-t" style="border-color: var(--hairline);">
          <button
            type="button"
            class="touch-target px-3 rounded-[var(--mr-control,12px)] text-[12px] font-semibold m3-press"
            style="background-color: var(--surface-pill); color: var(--ink-secondary);"
            onclick={() => {
              remoteImgConfirmed = !remoteImgConfirmed;
              triggerHaptic("tick");
            }}
            data-mail-remote-img-btn
          >
            {remoteImgConfirmed ? "已确认：保持拦截追踪像素" : "加载远图（需确认）"}
          </button>
          <button
            type="button"
            class="touch-target px-3 rounded-[var(--mr-control,12px)] text-[12px] font-semibold m3-press"
            style="background-color: var(--surface-pill); color: var(--ink-secondary);"
            onclick={() => {
              rawSourceConfirmed = !rawSourceConfirmed;
              triggerHaptic("tick");
            }}
            data-mail-raw-source-btn
          >
            {rawSourceConfirmed ? "收起纯文本源码" : "查看纯文本源码"}
          </button>
        </div>

        {#if rawSourceConfirmed}
          <pre
            class="rounded-xl p-2.5 text-[12px] mono overflow-x-auto"
            style="background-color: var(--surface); color: var(--ink-muted);"
          >{`From: ${senderInfo.address}\nTo: ${senderInfo.to}\nSubject: ${mailItem.message.subject}\nSHA-256: ${bodyResp?.sanitized_html_sha256 || "未就绪（净化未返回摘要）"}`}</pre>
        {/if}
      </div>

      <!-- 6. 底沿「关联资产」实时反查 -->
      <div
        class="rounded-[16px] p-3.5 space-y-2"
        style="background-color: var(--surface-elevated);"
        data-mail-related-assets
        data-related-count={String(relatedAssets.length)}
      >
        <div class="text-[12.5px] font-semibold flex items-center gap-1">关联资产 · <StaticNumericTransition value={relatedAssets.length} /></div>
        {#if relatedAssets.length === 0}
          <div class="text-[12px]" style="color: var(--ink-muted);">
            暂未在卡包中检索到匹配该发件域的已纳管账号
          </div>
        {:else}
          <div class="space-y-1.5">
            {#each relatedAssets as acc (acc.id)}
              <button
                type="button"
                class="w-full touch-target justify-between px-3 rounded-[var(--mr-control,12px)] text-left m3-press"
                style="background-color: var(--surface);"
                onclick={() => {
                  mobileState.selectedAccountId = acc.id;
                  openSheet("account_detail");
                }}
                data-mail-related-row={acc.id}
              >
                <div class="flex items-center gap-2 min-w-0">
                  <MobileBrandBadge platformId={acc.platform_id} size="sm" />
                  <span class="text-[12.5px] font-semibold truncate">{acc.display_name}</span>
                  {#if acc.needs_credentials}
                    <span
                      class="rounded px-1.5 py-0.5 text-[12px] font-semibold shrink-0"
                      style="background-color: var(--warn-soft); color: var(--warn);"
                    >
                      待补凭据
                    </span>
                  {/if}
                </div>
                <span class="text-[12px] shrink-0" style="color: var(--accent);">详情 ›</span>
              </button>
            {/each}
          </div>
        {/if}
      </div>
    </div>
  {/if}
</DetentSheet>
