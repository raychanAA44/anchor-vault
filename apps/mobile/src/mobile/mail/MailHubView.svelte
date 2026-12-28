<script lang="ts">
  import { onMount } from "svelte";
  import MobileBrandBadge from "@mobile/primitives/MobileBrandBadge.svelte";
  import {
    vaultStore,
    listMailChannels,
    searchMailMessages,
    getUnmanagedMailSummary,
    getMailBillingMetadata,
    markMailRead,
  } from "@shared/stores/vaultStore.svelte";
  import { resolvePlatformByDomainOrName } from "@shared/registry/platformRegistry";
  import { SecretActionPill, StaticNumericTransition, sharedClipboardLeaseState } from "@anchor/shared-ui";
  import SwipeActionRow from "@mobile/primitives/SwipeActionRow.svelte";
  import { formatDisambiguatedCurrency } from "@mobile/utils/currencyDisplay";
  import {
    mobileState,
    openMailReaderSheet,
    showMobileToast,
  } from "@mobile/stores/mobileState.svelte";
  import { copySensitiveToClipboard, triggerHaptic } from "@mobile/native/androidBridge";
  import type { MailMessageListItem } from "@shared/types";

  type MailFilter = "all" | "unmanaged" | "verification_code" | "billing_receipt" | "appeal_update" | "account_notice";

  let activeFilter = $state<MailFilter>("all");
  let selectedChannelInfo = $state<string | null>(null);

  const isFullShield = $derived(mobileState.maskMode === "full");

  onMount(() => {
    void listMailChannels();
    void searchMailMessages({});
  });

  // 严格过滤掉任何桌面端本地守护进程通道（如 Proton Bridge），仅保留移动端原生直连通道
  const mobileChannels = $derived(
    vaultStore.mailChannels.filter(
      (c) => !/proton/i.test(c.channel.protocol) && !/bridge/i.test(c.channel.host ?? ""),
    ),
  );

  const hasProxyBoundChannel = $derived(mobileChannels.some((c) => Boolean(c.proxy_name)));

  const unmanagedSummary = $derived.by(() => {
    // 响应 quickAccounts / mailMessages 变动
    void vaultStore.quickAccounts.length;
    void vaultStore.mailMessages.length;
    return getUnmanagedMailSummary();
  });

  const unmanagedIdSet = $derived(new Set(unmanagedSummary.items.map((m) => m.id)));

  const filteredMessages = $derived.by(() => {
    const all = vaultStore.mailMessages;
    if (activeFilter === "all") return all;
    if (activeFilter === "unmanaged") {
      return all.filter((item) => unmanagedIdSet.has(item.message.id));
    }
    return all.filter((item) => item.message.event_class === activeFilter);
  });

  const FILTER_TABS = $derived<{ id: MailFilter; label: string; count?: number }[]>([
    { id: "all", label: "全部", count: vaultStore.mailMessages.length },
    { id: "unmanaged", label: "待审漏录", count: unmanagedSummary.count },
    { id: "verification_code", label: "验证码" },
    { id: "billing_receipt", label: "账单" },
    { id: "appeal_update", label: "申诉" },
    { id: "account_notice", label: "通知" },
  ]);

  function extractFromAddress(item: MailMessageListItem): { name: string; address: string; host: string } {
    const from = item.message.from as { name?: string; address?: string } | undefined;
    const address = from?.address ?? "";
    const name = from?.name || address.split("@")[0] || "发件人";
    const at = address.lastIndexOf("@");
    const host = at >= 0 ? address.slice(at + 1).toLowerCase() : "";
    return { name, address, host };
  }

  function resolveMailPlatformId(item: MailMessageListItem): string {
    const { host } = extractFromAddress(item);
    const spec = resolvePlatformByDomainOrName(host) ?? resolvePlatformByDomainOrName(item.message.subject);
    return spec?.id ?? "custom";
  }

  function eventBadge(eventClass: string): { label: string; color: string; bg: string } {
    if (eventClass === "verification_code") {
      return { label: "验证码", color: "var(--accent)", bg: "var(--accent-soft)" };
    }
    if (eventClass === "billing_receipt") {
      return { label: "账单", color: "var(--ok)", bg: "var(--ok-soft)" };
    }
    if (eventClass === "appeal_update") {
      return { label: "申诉", color: "var(--err)", bg: "var(--err-soft)" };
    }
    return { label: "通知", color: "var(--ink-secondary)", bg: "var(--surface-pill)" };
  }

  function formatRelativeTime(ts: number): string {
    const diffMin = Math.max(1, Math.round((Date.now() - ts) / 60_000));
    if (diffMin < 60) return `${diffMin} 分钟前`;
    const diffHr = Math.round(diffMin / 60);
    if (diffHr < 24) return `${diffHr} 小时前`;
    return `${Math.round(diffHr / 24)} 天前`;
  }

  async function copyRowOtp(item: MailMessageListItem): Promise<boolean> {
    const rawCode = (item.otp_masked_hint || "").replace(/\s+/g, "");
    if (!rawCode) return false;
    const ok = await copySensitiveToClipboard(`mail_otp:${item.message.id}`, rawCode, 30_000, { skipLeaseClaim: true });
    if (ok) {
      showMobileToast(`已复制验证码 ${item.otp_masked_hint}（30s 后自动清空）`, "success", 2200);
    }
    return ok;
  }

  async function markRowRead(item: MailMessageListItem): Promise<void> {
    if (item.message.is_read) return;
    const updated = await markMailRead({ message_id: item.message.id, is_read: true });
    if (!updated) {
      item.message.is_read = true;
    }
    triggerHaptic("tick");
    showMobileToast("已标记为已读", "success", 1600);
  }

  function handleSyncTrigger(): void {
    if (mobileState.systemVpnActive && hasProxyBoundChannel && !mobileState.vpnWarningAcknowledged) {
      triggerHaptic("error");
      showMobileToast("请先确认顶部系统 VPN 代理隔离警示", "warn", 2400);
      return;
    }
    void searchMailMessages({});
    triggerHaptic("click");
    showMobileToast("隔离邮箱拉取完成（本地只读缓存）", "success", 2000);
  }
</script>

<div class="mobile-page-pad pt-2 space-y-3" data-testid="mail-hub-view">
  <!-- 1. 移动端隔离邮箱通道条（仅 OAuth / IMAP / Cloudflare Routing，0 Proton Bridge） -->
  <section
    class="rounded-[var(--mr-card,24px)] p-3.5 space-y-2.5"
    style="background-color: var(--surface);"
    data-mail-channel-bar
  >
    <div class="flex items-center justify-between gap-2">
      <div class="flex items-center gap-2 min-w-0">
        <span class="text-[12.5px] font-semibold">隔离通道 ({mobileChannels.length})</span>
      </div>
      <button
        type="button"
        class="touch-target px-3 rounded-[var(--mr-control,12px)] text-[12px] font-semibold shrink-0 m3-press"
        style="background-color: var(--surface-elevated); color: var(--accent);"
        onclick={handleSyncTrigger}
        data-mail-sync-btn
      >
        安全拉取
      </button>
    </div>

    <div class="flex items-center gap-2 overflow-x-auto no-scrollbar">
      {#each mobileChannels as ch (ch.channel.id)}
        {@const hasProxy = Boolean(ch.proxy_name)}
        <button
          type="button"
          class="min-h-[48px] px-3 py-1.5 rounded-[14px] flex items-center gap-2 shrink-0 text-left m3-press"
          style="
            background-color: {selectedChannelInfo === ch.channel.id ? 'var(--accent-soft)' : 'var(--surface-elevated)'};
            box-shadow: {!hasProxy ? 'inset 3px 0 0 var(--warn)' : 'none'};
          "
          onclick={() => {
            selectedChannelInfo = selectedChannelInfo === ch.channel.id ? null : ch.channel.id;
            triggerHaptic("tick");
          }}
          data-mail-channel={ch.channel.id}
        >
          <span
            class="h-2 w-2 rounded-full shrink-0"
            style="background-color: {hasProxy ? 'var(--ok)' : 'var(--warn)'};"
          ></span>
          <div class="leading-tight">
            <div class="text-[12px] font-semibold mono">{ch.mailbox_address}</div>
            <div class="text-[12px]" style="color: {hasProxy ? 'var(--ink-muted)' : 'var(--warn)'};">
              {#if hasProxy}
                独立代理 · {ch.proxy_name}
              {:else}
                直连通道 · 无独立代理
              {/if}
            </div>
          </div>
        </button>
      {/each}
    </div>

    {#if selectedChannelInfo}
      {@const ch = mobileChannels.find((c) => c.channel.id === selectedChannelInfo)}
      {#if ch}
        <div
          class="rounded-[var(--mr-control,12px)] px-3 py-2 text-[12px] leading-relaxed"
          style="background-color: var(--surface-well, var(--bg)); color: var(--ink-secondary);"
        >
          {#if ch.proxy_name}
            独立出口 <span class="mono font-semibold">{ch.proxy_name}</span> 已绑定，关联 {ch.bound_account_count} 个账号，仅只读拉取邮件摘要。
          {:else}
            当前通道未绑定独立代理（直连模式），建议仅接收低敏感日常通知；移动端不运行桌面端本地守护进程。
          {/if}
        </div>
      {/if}
    {/if}
  </section>

  <!-- 2. 系统 VPN 代理隔离警示条（仅在系统 VPN 活跃且存在代理绑定邮箱时显现） -->
  {#if mobileState.systemVpnActive && hasProxyBoundChannel}
    <section
      class="rounded-[var(--mr-card,24px)] px-3.5 py-3 flex items-center justify-between gap-2.5"
      style="background-color: var(--warn-soft);"
      data-mail-vpn-warning
    >
      <div class="min-w-0">
        <div class="text-[12.5px] font-semibold" style="color: var(--warn);">
          检测到系统全局 VPN 活跃
        </div>
        <div class="text-[12px] mt-0.5" style="color: var(--ink-secondary);">
          独立代理流量可能被接管，请确认隔离环境后再拉取。
        </div>
      </div>
      {#if !mobileState.vpnWarningAcknowledged}
        <button
          type="button"
          class="touch-target px-3 rounded-xl text-[12px] font-semibold shrink-0 m3-press"
          style="background-color: var(--warn); color: var(--accent-ink);"
          onclick={() => {
            mobileState.vpnWarningAcknowledged = true;
            triggerHaptic("click");
            showMobileToast("已确认 VPN 隔离风险，允许本次拉取", "warn", 2000);
          }}
          data-mail-vpn-ack-btn
        >
          已知晓继续拉取
        </button>
      {:else}
        <span class="text-[12px] font-semibold shrink-0" style="color: var(--warn);">已放行</span>
      {/if}
    </section>
  {/if}

  <!-- 3. 流体事件筛选胶囊条（待审漏录单一事实源） -->
  <div class="flex items-center gap-1.5 overflow-x-auto no-scrollbar pb-0.5" data-mail-filter-strip>
    {#each FILTER_TABS as tab (tab.id)}
      {@const active = activeFilter === tab.id}
      <button
        type="button"
        class="touch-target px-3.5 rounded-[var(--mr-control,12px)] text-[12.5px] font-semibold shrink-0 whitespace-nowrap m3-press"
        style="
          background-color: {active ? 'var(--accent)' : 'var(--surface)'};
          color: {active ? 'var(--accent-ink)' : tab.id === 'unmanaged' && (tab.count ?? 0) > 0 ? 'var(--warn)' : 'var(--ink-secondary)'};
        "
        onclick={() => {
          activeFilter = tab.id;
          triggerHaptic("tick");
        }}
        data-mail-filter={tab.id}
        data-unmanaged-count={tab.id === "unmanaged" ? String(tab.count ?? 0) : undefined}
      >
        {tab.label}{#if typeof tab.count === "number"} (<StaticNumericTransition value={tab.count} />){/if}
      </button>
    {/each}
  </div>

  <!-- 4. 邮件列表卡片 -->
  <div class="space-y-2.5" data-mail-list>
    {#if filteredMessages.length === 0}
      <div
        class="rounded-[var(--mr-card,24px)] p-6 text-center text-[13px]"
        style="background-color: var(--surface); color: var(--ink-muted);"
      >
        当前筛选下暂无邮件记录
      </div>
    {/if}

    {#each filteredMessages as item (item.message.id)}
      {@const sender = extractFromAddress(item)}
      {@const platId = resolveMailPlatformId(item)}
      {@const badge = eventBadge(item.message.event_class)}
      {@const isUnmanaged = unmanagedIdSet.has(item.message.id)}
      {@const billingMeta = getMailBillingMetadata(item.message.id)}
      {@const isSyncedBill = vaultStore.syncedMailIds.includes(item.message.id)}
      {@const otpLeaseId = `mail_otp:${item.message.id}`}
      {@const isOtpCopied = sharedClipboardLeaseState.activeId === otpLeaseId && sharedClipboardLeaseState.remainingSec > 0}
      <SwipeActionRow
        bleed={16}
        privacyLocked={isFullShield}
        ariaLabel={`${sender.name} 邮件快捷操作`}
        testId={`mail-swipe-${item.message.id}`}
      >
      <div
        class="rounded-[var(--mr-card,24px)] p-3.5 space-y-2.5"
        style="
          background-color: var(--surface);
        "
        data-mail-row={item.message.id}
      >
        <div
          role="button"
          tabindex="0"
          class="flex items-start gap-3 text-left cursor-pointer"
          onclick={() => openMailReaderSheet(item.message.id)}
          onkeydown={(e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              openMailReaderSheet(item.message.id);
            }
          }}
          data-mail-open={item.message.id}
        >
          <MobileBrandBadge platformId={platId} size="md" />
          <div class="min-w-0 flex-1 space-y-1">
            <div class="flex items-center justify-between gap-2">
              <div class="flex items-center gap-1.5 min-w-0">
                <span class="text-[13.5px] font-semibold truncate">{sender.name}</span>
                <span
                  class="rounded-[6px] px-1.5 py-0.5 text-[12px] font-semibold shrink-0"
                  style="background-color: {badge.bg}; color: {badge.color};"
                >
                  {badge.label}
                </span>
                {#if isUnmanaged}
                  <span
                    class="rounded-[6px] px-1.5 py-0.5 text-[12px] font-semibold shrink-0"
                    style="background-color: var(--warn-soft); color: var(--warn);"
                  >
                    未纳管
                  </span>
                {/if}
              </div>
              <span class="text-[12px] shrink-0 whitespace-nowrap" style="color: var(--ink-muted);">
                {formatRelativeTime(item.message.received_at)}
              </span>
            </div>

            <div class="text-[13px] font-medium leading-snug line-clamp-2" style="color: var(--ink);">
              {item.message.subject}
            </div>

            <div class="flex items-center justify-between gap-2 text-[12px]" style="color: var(--ink-muted);">
              <span class="mono truncate">{sender.host}</span>
              {#if billingMeta}
                <span
                  class="mono font-semibold shrink-0 whitespace-nowrap tabular-nums inline-flex items-center gap-1"
                  style="color: {isSyncedBill ? 'var(--ok)' : 'var(--accent)'};"
                >
                  {#if isSyncedBill}
                    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" shape-rendering="geometricPrecision">
                      <path d="m5 12.5 4.2 4.2L19 7" />
                    </svg>
                    <span>已记账 ·</span>
                  {/if}
                  <span>{formatDisambiguatedCurrency(billingMeta.amountMinor, billingMeta.currency ?? "USD")}/月</span>
                </span>
              {/if}
            </div>
          </div>
        </div>

        {#if item.otp_active && item.otp_masked_hint}
          <div
            class="rounded-[14px] px-3 py-1.5 flex items-center justify-between gap-2"
            style="background-color: var(--surface-well, var(--bg));"
          >
            <div class="flex items-center gap-2 min-w-0">
              <span class="text-[12px]" style="color: var(--ink-muted);">活跃验证码</span>
              <span class="text-[14px] mono font-bold tracking-wider">
                {isFullShield ? "••• •••" : item.otp_masked_hint}
              </span>
            </div>
            <div
              class="min-w-[96px] max-w-[116px] shrink-0 flex justify-end whitespace-nowrap"
              role="presentation"
              onclick={(e) => e.stopPropagation()}
              onkeydown={(e) => e.stopPropagation()}
              data-mail-row-copy-otp={item.message.id}
            >
              <SecretActionPill
                leaseId={otpLeaseId}
                label="直拷"
                maskedText="直拷"
                durationMs={30_000}
                density="touch"
                theme={mobileState.theme}
                privacyLocked={isFullShield}
                onCopy={() => copyRowOtp(item)}
                class="w-full justify-center whitespace-nowrap"
              />
            </div>
          </div>
        {/if}
      </div>
      {#snippet actions()}
        <button
          type="button"
          class="touch-target min-h-[48px] min-w-[48px] px-3 rounded-[var(--mr-control,12px)] text-[12px] font-semibold m3-press"
          style="background-color: var(--accent); color: var(--accent-ink);"
          onclick={() => openMailReaderSheet(item.message.id)}
          data-mail-action-peek={item.message.id}
        >
          速览
        </button>
        <button
          type="button"
          class="touch-target min-h-[48px] min-w-[48px] px-3 rounded-[var(--mr-control,12px)] text-[12px] font-semibold m3-press"
          style="background-color: var(--surface-elevated); color: var(--ink); border: 1px solid var(--hairline); opacity: {item.message.is_read ? 0.5 : 1};"
          disabled={item.message.is_read}
          onclick={() => markRowRead(item)}
          data-mail-action-read={item.message.id}
        >
          已读
        </button>
      {/snippet}
      </SwipeActionRow>
    {/each}
  </div>
</div>

<style>
  .no-scrollbar {
    scrollbar-width: none;
    -ms-overflow-style: none;
  }
  .no-scrollbar::-webkit-scrollbar {
    display: none;
  }
</style>
