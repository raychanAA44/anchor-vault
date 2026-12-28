<script lang="ts">
  import { SecretActionPill, sharedClipboardLeaseState } from "@anchor/shared-ui";
  import MobileBrandBadge from "@mobile/primitives/MobileBrandBadge.svelte";
  import PullToSearchStage from "@mobile/primitives/PullToSearchStage.svelte";
  import InsetGroupedList from "@mobile/primitives/InsetGroupedList.svelte";
  import LiveEventCapsule from "@mobile/now/LiveEventCapsule.svelte";
  import WalletCardFan from "@mobile/now/WalletCardFan.svelte";
  import { getPlatformSpec } from "@shared/registry/platformRegistry";
  import {
    getScopedQuickAccounts,
    getScopedEssentials,
    computeVaultSecurityAudit,
  } from "@shared/stores/vaultStore.svelte";
  import { formatMaskedValue } from "@shared/vault/masking";
  import { maskLoginIdentifier } from "@mobile/stores/mobileAssetsStore.svelte";
  import {
    mobileState,
    openSheet,
    showMobileToast,
  } from "@mobile/stores/mobileState.svelte";
  import { copySensitiveToClipboard, triggerHaptic } from "@mobile/native/androidBridge";
  import {
    getMobileAuditNowMs,
    mobileAuditDispositionState,
    summarizeMobileVaultDispositions,
  } from "@mobile/stores/mobileAuditDispositionStore.svelte";

  const scopeId = $derived(mobileState.activeProfileId ?? "all");
  const scopedAccounts = $derived(getScopedQuickAccounts(scopeId));
  const hotAccounts = $derived(scopedAccounts.slice(0, 4));
  const scopedEssentials = $derived(getScopedEssentials(scopeId));
  const wifiList = $derived(scopedEssentials.filter((e) => e.kind === "wifi"));
  const primaryWifi = $derived(wifiList[0] ?? null);
  const auditSummary = $derived(computeVaultSecurityAudit(scopeId, "zh"));
  const auditDisposed = $derived.by(() => {
    void mobileAuditDispositionState.dispositions;
    void mobileAuditDispositionState.clockOffsetMs;
    return summarizeMobileVaultDispositions(auditSummary.items, getMobileAuditNowMs());
  });
  const alertCount = $derived(auditDisposed.needsActionCount);
  const isFullShield = $derived(mobileState.maskMode === "full");

  function getBrandWashColor(platformId: string): string {
    const spec = getPlatformSpec(platformId);
    return spec?.brand_color || "#CAA862";
  }

  function getAuthTag(authMethod: string): string {
    if (authMethod === "passkey") return "Passkey";
    if (authMethod === "sso") return "SSO";
    if (authMethod === "email_otp") return "邮箱免密";
    if (authMethod === "phone_otp") return "短信免密";
    return "口令";
  }

  function getCopyButtonLabel(acc: (typeof scopedAccounts)[number]): string {
    if (acc.auth_method === "password" && acc.password_value) return "复制密码";
    if (acc.auth_method === "phone_otp") return "复制手机号";
    return "复制账号";
  }

  function openAccountDetail(accountId: string): void {
    mobileState.selectedAccountId = accountId;
    openSheet("account_detail");
  }

  async function quickCopyAccount(acc: (typeof scopedAccounts)[number]): Promise<boolean> {
    const leaseId = `now:acc:${acc.id}`;
    const isPwdCopy = acc.auth_method === "password" && Boolean(acc.password_value);
    const secretVal = isPwdCopy ? acc.password_value! : acc.login_identifier || acc.domain;
    const label = isPwdCopy ? "密码" : acc.auth_method === "phone_otp" ? "手机号" : "登录账号";
    const ok = await copySensitiveToClipboard(leaseId, secretVal, 30_000, { skipLeaseClaim: true });
    if (ok) {
      showMobileToast(`已隐私复制 ${acc.display_name} ${label}（30s 自动清空）`, "success");
    }
    return ok;
  }

  function openWifiQr(): void {
    if (primaryWifi) {
      mobileState.selectedWifiId = primaryWifi.id;
    }
    triggerHaptic("tick");
    openSheet("wifi_qr");
  }
</script>

<PullToSearchStage onTriggerSearch={() => openSheet("search")}>
<div class="px-4 pt-2 pb-[114px] space-y-5" data-testid="now-home-view">
  <LiveEventCapsule />

  <!-- 首屏核心刚需：高频通行卡 2×2 Bento 前置，412×915 首屏完整可见于 LiquidDock 之上 -->
  <section class="space-y-2.5" data-testid="now-bento-grid">
    <div class="flex items-center justify-between px-0.5">
      <span class="text-[12px] font-semibold tracking-wider uppercase" style="color: var(--ink-muted);">
        高频通行卡（{scopedAccounts.length}）
      </span>
      <button
        type="button"
        class="touch-target inline-flex items-center justify-center min-h-[48px] text-[12px] font-semibold px-3 rounded-lg m3-press"
        style="color: var(--accent);"
        onclick={() => openSheet("search")}
        data-now-open-search
      >
        全部检索
      </button>
    </div>

    <div class="grid grid-cols-2 gap-2.5">
      {#each hotAccounts as acc (acc.id)}
        {@const brandHex = getBrandWashColor(acc.platform_id)}
        {@const leaseId = `now:acc:${acc.id}`}
        {@const isCopied = sharedClipboardLeaseState.activeId === leaseId && sharedClipboardLeaseState.remainingSec > 0}
        {@const copyLabel = getCopyButtonLabel(acc)}

        <div
          role="button"
          tabindex="0"
          class="rounded-[var(--mr-card,20px)] p-3.5 flex flex-col justify-between gap-3 text-left specular-card relative overflow-hidden cursor-pointer"
          style="
            background-color: var(--surface);
            box-shadow: {isCopied ? 'inset 0 0 0 1px var(--accent), var(--card-shadow)' : 'inset 0 1px 0 var(--specular-lip), var(--card-shadow)'};
          "
          onclick={() => openAccountDetail(acc.id)}
          onkeydown={(e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              openAccountDetail(acc.id);
            }
          }}
          data-bento-account={acc.id}
          data-bento-platform={acc.platform_id}
        >
          <div
            class="pointer-events-none absolute -top-6 -left-6 h-24 w-24 rounded-full"
            style="background: radial-gradient(circle, {brandHex}{mobileState.theme === 'light' ? '0a' : '12'} 0%, transparent 70%);"
          ></div>

          <div class="relative z-10 flex items-start justify-between gap-2">
            <MobileBrandBadge platformId={acc.platform_id} size="md" />
            <span
              class="rounded-[6px] px-2 py-0.5 text-[12px] font-semibold shrink-0"
              style="
                background-color: {acc.auth_method === 'sso' ? 'var(--sso-soft)' : acc.auth_method === 'passkey' ? 'var(--accent-soft)' : 'transparent'};
                color: {acc.auth_method === 'sso' ? 'var(--sso)' : acc.auth_method === 'passkey' ? 'var(--accent)' : 'var(--ink-secondary)'};
              "
            >
              {getAuthTag(acc.auth_method)}
            </span>
          </div>

          <div class="relative z-10 min-w-0 space-y-0.5">
            <div class="text-[14px] font-semibold truncate">{acc.display_name}</div>
            <div class="text-[12px] mono truncate" style="color: var(--ink-muted);" data-bento-masked-id>
              {maskLoginIdentifier(acc.login_identifier || acc.domain, mobileState.maskMode)}
            </div>
          </div>

          <!-- 独立拦截冒泡容器，内嵌 48dp 触控版 SecretActionPill -->
          <div
            class="relative z-10 w-full"
            role="presentation"
            onclick={(e) => e.stopPropagation()}
            onkeydown={(e) => e.stopPropagation()}
            data-bento-copy={acc.id}
          >
            <SecretActionPill
              {leaseId}
              label={copyLabel}
              maskedText={copyLabel}
              durationMs={30_000}
              density="touch"
              theme={mobileState.theme}
              privacyLocked={isFullShield}
              onCopy={() => quickCopyAccount(acc)}
              class="w-full justify-center"
            />
          </div>
        </div>
      {/each}
    </div>
  </section>

  <!-- 实体卡包紧随高频卡下方，自然露头 -->
  <WalletCardFan />

  <InsetGroupedList testId="now-inset-grouped-list">
    {#if primaryWifi}
      <button
        type="button"
        class="w-full px-4 py-3 min-h-[68px] flex items-center justify-between gap-3 text-left m3-press"
        style="background-color: transparent;"
        onclick={openWifiQr}
        data-open-wifi-btn
      >
        <div class="flex items-center gap-3 min-w-0">
          <div
            class="h-11 w-11 rounded-2xl flex items-center justify-center shrink-0"
            style="background-color: var(--accent-soft); color: var(--accent);"
          >
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision">
              <path d="M5 12.55a11 11 0 0 1 14.08 0" />
              <path d="M8.53 16.11a6 6 0 0 1 6.95 0" />
              <circle cx="12" cy="20" r="1" fill="currentColor" />
            </svg>
          </div>
          <div class="min-w-0">
            <div class="text-[13.5px] font-semibold truncate">
              离网 Wi-Fi 码 · {primaryWifi.label}
            </div>
            <div class="text-[12px] mono truncate" style="color: var(--ink-muted);">
              {formatMaskedValue(primaryWifi.ssid || primaryWifi.label, "generic", mobileState.maskMode)} · 零外网 SVG 扫码直连
            </div>
          </div>
        </div>
        <span
          class="text-[12.5px] font-semibold shrink-0 whitespace-nowrap"
          style="color: var(--accent);"
        >
          亮码 →
        </span>
      </button>
    {/if}

    <button
      type="button"
      class="w-full px-4 py-3 min-h-[56px] flex items-center justify-between gap-3 text-left m3-press"
      style="background-color: {alertCount === 0 ? 'var(--ok-soft)' : 'transparent'};"
      onclick={() => openSheet("security_signal")}
      data-open-security-btn
      data-now-audit-needs-action={String(alertCount)}
    >
      <div class="flex items-center gap-2.5 min-w-0">
        <span
          class="h-2.5 w-2.5 rounded-full shrink-0"
          style="background-color: {alertCount > 0 ? 'var(--warn)' : 'var(--ok)'};"
        ></span>
        <div class="min-w-0">
          <div class="text-[13px] font-semibold truncate">
            {alertCount > 0 ? `安全体检 · ${alertCount} 项风险待审` : `金库安全体检 · ${auditDisposed.statusLabelZh}`}
          </div>
          <div class="text-[12px] truncate" style="color: var(--ink-muted);">
            {alertCount > 0 ? `综合评分 ${auditSummary.signal.score} 分 · 复查弱口令、2FA 缺失与凭证复用` : "秩序评分 100 · 6 维本地安全规则均衡守卫"}
          </div>
        </div>
      </div>
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="color: var(--ink-muted);" shape-rendering="geometricPrecision">
        <path d="m9 18 6-6-6-6" />
      </svg>
    </button>
  </InsetGroupedList>
</div>
</PullToSearchStage>
