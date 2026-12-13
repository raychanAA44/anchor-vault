<!-- Anchor Vault v0.8 · R6.3b 多态原生数字服务通行卡 (ServicePassCard)
     按所属一级服务域自动分流三种原生矢量形态：
     - engineering (infrastructure): 紧凑工程铭牌 + 坐标刻度/分支发丝矢量底纹
     - pass (media / commerce): 电子票根/会员通卡 + 左右微弧切口/穿孔线 + 极克制品牌漫反射微光
     - identity (workspace / social / finance): 凭证流光横卡 + 几何轨道微纹 + SSO 父账号徽章
-->
<script lang="ts">
  import { appState } from "../../stores/appState.svelte";
  import { getPlatformSpec } from "../../registry/platformRegistry";
  import { getServiceDomainLabel, getSubcategoryLabel } from "../../registry/categoryTaxonomy";
  import { formatMinorCurrency } from "../../vault/billingLedger";
  import { formatMaskedValue } from "../../vault/masking";
  import BrandLogo from "../shared/BrandLogo.svelte";
  import VaultIcon from "../VaultIcon.svelte";
  import type { QuickAddAccountRecord, ServiceDomain, SubscriptionBilling } from "../../types";

  export type PassVariant = "engineering" | "pass" | "identity";

  export function resolvePassVariant(domain: ServiceDomain): PassVariant {
    if (domain === "infrastructure") return "engineering";
    if (domain === "media" || domain === "commerce") return "pass";
    return "identity";
  }

  let {
    account,
    variant,
    subscription,
    profileName = "",
    ssoParent,
    onJumpParent,
    onRequestBilling,
  }: {
    account: QuickAddAccountRecord;
    variant?: PassVariant;
    subscription?: SubscriptionBilling;
    profileName?: string;
    ssoParent?: QuickAddAccountRecord;
    onJumpParent?: (id: string) => void;
    onRequestBilling?: () => void;
  } = $props();

  const zh = $derived(appState.lang === "zh");
  const mode = $derived<PassVariant>(variant ?? resolvePassVariant(account.service_domain));
  const spec = $derived(getPlatformSpec(account.platform_id));
  const brandColor = $derived(spec?.brand_color ?? "#C9A24B");

  const authLabel = $derived.by(() => {
    if (account.auth_method === "sso") return "SSO";
    if (account.auth_method === "passkey") return "Passkey";
    if (account.auth_method === "email_otp") return zh ? "邮件验证" : "Email OTP";
    if (account.auth_method === "phone_otp") return zh ? "手机验证" : "Phone OTP";
    return zh ? "账密" : "Password";
  });

  const cycleSuffix = $derived.by(() => {
    if (!subscription) return "";
    if (subscription.cycle === "yearly") return zh ? "年" : "yr";
    if (subscription.cycle === "quarterly") return zh ? "季" : "qtr";
    if (subscription.cycle === "one_time") return zh ? "买断" : "once";
    return zh ? "月" : "mo";
  });

  const statusTone = $derived(
    account.lifecycle_status === "appealing"
      ? "warn"
      : account.lifecycle_status === "archived" || account.lifecycle_status === "deleted_upstream"
        ? "muted"
        : "ok",
  );

  const statusText = $derived.by(() => {
    if (account.lifecycle_status === "appealing") return zh ? "申诉冷却中" : "Appealing";
    if (account.lifecycle_status === "archived") return zh ? "已归档" : "Archived";
    if (account.lifecycle_status === "deleted_upstream") return zh ? "已注销" : "Deleted";
    return zh ? "运行正常" : "Healthy";
  });
</script>

<div
  class="spc-card"
  class:spc-eng={mode === "engineering"}
  class:spc-pass={mode === "pass"}
  class:spc-id={mode === "identity"}
  data-pass-variant={mode}
  data-pass-account={account.id}
  style:--spc-brand={brandColor}
>
  <!-- R7-A · ArtifactSurface 双主题光学脊线与克制品牌漫反射（0 零毛玻璃） -->
  <span class="spc-ridge" aria-hidden="true"></span>
  <!-- 形态专属纯内联 SVG 矢量微纹 -->
  {#if mode === "engineering"}
    <svg class="spc-bg-svg" viewBox="0 0 420 132" preserveAspectRatio="none" aria-hidden="true">
      <!-- 顶部细工程标尺刻度 -->
      <line x1="0" y1="14" x2="420" y2="14" stroke="currentColor" stroke-width="0.6" stroke-opacity="0.14" />
      {#each [24, 56, 88, 120, 152, 184, 216, 248, 280, 312, 344, 376, 404] as x}
        <line x1={x} y1="10" x2={x} y2="14" stroke="currentColor" stroke-width="0.7" stroke-opacity="0.16" />
      {/each}
      <!-- 右下极简 Git 分支 / 拓扑发丝路径 -->
      <path d="M275 112 C 308 112, 314 78, 348 78 L 402 78" fill="none" stroke="currentColor" stroke-width="1" stroke-opacity="0.12" />
      <path d="M275 112 L 402 112" fill="none" stroke="currentColor" stroke-width="1" stroke-opacity="0.1" />
      <circle cx="275" cy="112" r="3" fill="none" stroke="currentColor" stroke-width="1" stroke-opacity="0.18" />
      <circle cx="348" cy="78" r="2.8" fill="none" stroke="currentColor" stroke-width="1" stroke-opacity="0.18" />
      <circle cx="394" cy="112" r="2.5" fill="none" stroke="currentColor" stroke-width="1" stroke-opacity="0.14" />
    </svg>

    <div class="spc-eng-top">
      <div class="spc-brand-row">
        <BrandLogo platformId={account.platform_id} domain={account.domain} name={account.display_name} size="md" />
        <div class="spc-title-col">
          <div class="spc-title">{account.display_name}</div>
          <div class="spc-sub f-mono">
            {account.domain || "service.local"}
            {#if account.original_login_id}
              <span class="spc-sep">·</span>
              <span>@{account.original_login_id}</span>
            {/if}
          </div>
        </div>
      </div>
      <div class="spc-eng-badges">
        <span class="spc-chip f-mono">{authLabel}</span>
        <span class="spc-chip subtle">{getSubcategoryLabel(account.service_subcategory, appState.lang, account.service_domain)}</span>
      </div>
    </div>

    <div class="spc-eng-foot">
      <span class="spc-status" class:warn={statusTone === "warn"} class:muted={statusTone === "muted"}>
        <i class="spc-dot"></i>
        {statusText}
      </span>
      <span class="spc-foot-meta f-mono">
        {account.login_identifier
          ? formatMaskedValue(account.login_identifier, account.login_identifier.includes("@") ? "email" : "phone", appState.maskingMode)
          : "—"}
      </span>
    </div>

  {:else if mode === "pass"}
    <div class="spc-ambient" aria-hidden="true"></div>
    <span class="spc-notch left" aria-hidden="true"></span>
    <span class="spc-notch right" aria-hidden="true"></span>

    <div class="spc-pass-grid">
      <div class="spc-pass-main">
        <div class="spc-brand-row">
          <BrandLogo platformId={account.platform_id} domain={account.domain} name={account.display_name} size="lg" />
          <div class="spc-title-col">
            <div class="spc-title">{account.display_name}</div>
            <div class="spc-sub">
              <span>{getServiceDomainLabel(account.service_domain, appState.lang)}</span>
              <span class="spc-sep">·</span>
              <span>{getSubcategoryLabel(account.service_subcategory, appState.lang, account.service_domain)}</span>
              {#if profileName}
                <span class="spc-sep">·</span>
                <span>{profileName}</span>
              {/if}
            </div>
          </div>
        </div>
        <div class="spc-pass-id f-mono">
          {account.login_identifier
            ? formatMaskedValue(account.login_identifier, account.login_identifier.includes("@") ? "email" : "phone", appState.maskingMode)
            : account.domain}
        </div>
      </div>

      <div class="spc-perf" aria-hidden="true"></div>

      <div class="spc-pass-stub">
        {#if subscription && (subscription.status === "active" || subscription.status === "trial")}
          <span class="spc-stub-k">{zh ? "有效订阅" : "ACTIVE PASS"}</span>
          <span class="spc-stub-price f-mono">
            {formatMinorCurrency(subscription.amount_minor, subscription.currency)}
            <small>/{cycleSuffix}</small>
          </span>
          {#if subscription.next_renewal_at}
            <span class="spc-stub-date f-mono">{subscription.next_renewal_at.slice(0, 10)}</span>
          {/if}
        {:else}
          <span class="spc-stub-k">{zh ? "会员通卡" : "MEMBER PASS"}</span>
          {#if onRequestBilling}
            <button type="button" class="spc-stub-add" onclick={onRequestBilling}>
              + {zh ? "记入订阅" : "Add Billing"}
            </button>
          {:else}
            <span class="spc-stub-free">{zh ? "免费账户" : "Free Tier"}</span>
          {/if}
        {/if}
      </div>
    </div>

  {:else}
    <!-- identity: workspace / social / finance -->
    <svg class="spc-bg-svg" viewBox="0 0 420 132" preserveAspectRatio="none" aria-hidden="true">
      <ellipse cx="366" cy="24" rx="84" ry="44" fill="none" stroke="currentColor" stroke-width="0.8" stroke-opacity="0.11" />
      <ellipse cx="366" cy="24" rx="126" ry="66" fill="none" stroke="currentColor" stroke-width="0.7" stroke-opacity="0.07" />
    </svg>

    <div class="spc-id-top">
      <div class="spc-brand-row">
        <BrandLogo platformId={account.platform_id} domain={account.domain} name={account.display_name} size="md" />
        <div class="spc-title-col">
          <div class="spc-title">{account.display_name}</div>
          <div class="spc-sub">
            <span>{getServiceDomainLabel(account.service_domain, appState.lang)}</span>
            <span class="spc-sep">·</span>
            <span>{getSubcategoryLabel(account.service_subcategory, appState.lang, account.service_domain)}</span>
            {#if account.domain}
              <span class="spc-sep">·</span>
              <span class="f-mono">{account.domain}</span>
            {/if}
          </div>
        </div>
      </div>

      <span class="spc-status" class:warn={statusTone === "warn"} class:muted={statusTone === "muted"}>
        <i class="spc-dot"></i>
        {statusText}
      </span>
    </div>

    <div class="spc-id-foot">
      {#if account.auth_method === "sso" && ssoParent}
        <button
          type="button"
          class="spc-sso-pill"
          onclick={() => onJumpParent?.(ssoParent.id)}
        >
          <BrandLogo platformId={ssoParent.platform_id} domain={ssoParent.domain} name={ssoParent.display_name} size="xs" />
          <span>{zh ? `由 ${ssoParent.display_name} 登录` : `Sign in via ${ssoParent.display_name}`}</span>
          <VaultIcon name="chevron_right" size={11} />
        </button>
      {:else}
        <span class="spc-entry-pill f-mono">
          <span class="spc-entry-k">{authLabel}</span>
          <span>
            {account.login_identifier
              ? formatMaskedValue(account.login_identifier, account.login_identifier.includes("@") ? "email" : "phone", appState.maskingMode)
              : "—"}
          </span>
        </span>
      {/if}

      <div class="spc-id-right">
        {#if profileName}
          <span class="spc-prof-pill">{profileName}</span>
        {/if}
        {#if subscription && (subscription.status === "active" || subscription.status === "trial")}
          <span class="spc-price-pill f-mono">
            {formatMinorCurrency(subscription.amount_minor, subscription.currency)}/{cycleSuffix}
          </span>
        {/if}
      </div>
    </div>
  {/if}
</div>

<style>
  .spc-card {
    position: relative;
    overflow: hidden;
    border-radius: var(--r-hero, 14px);
    border: 1px solid var(--l-1);
    background: var(--bg-3);
    color: var(--ink);
    min-height: 128px;
    padding: 17px 20px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 14px;
    transition: border-color 180ms ease, transform 240ms cubic-bezier(0.22, 1, 0.36, 1);
  }
  :global([data-theme="light"]) .spc-card {
    background: #FAF7F0;
    border-color: rgba(26, 25, 23, 0.12);
    box-shadow: 0 4px 18px rgba(26, 25, 23, 0.045);
  }

  .spc-bg-svg {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    pointer-events: none;
    color: var(--ink);
  }

  /* Engineering nameplate */
  .spc-eng {
    background:
      linear-gradient(135deg, rgba(201, 162, 75, 0.06) 0%, transparent 55%),
      var(--bg-3);
    border-color: rgba(201, 162, 75, 0.18);
  }
  :global([data-theme="light"]) .spc-eng {
    background:
      linear-gradient(135deg, rgba(140, 106, 36, 0.045) 0%, transparent 55%),
      #FAF7F0;
    border-color: rgba(26, 25, 23, 0.12);
  }
  .spc-eng-top, .spc-eng-foot, .spc-id-top, .spc-id-foot {
    position: relative;
    z-index: 1;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }
  .spc-eng-foot, .spc-id-foot {
    padding-top: 10px;
    border-top: 1px solid rgba(255, 255, 255, 0.06);
  }
  :global([data-theme="light"]) .spc-eng-foot,
  :global([data-theme="light"]) .spc-id-foot {
    border-top-color: rgba(26, 25, 23, 0.08);
  }

  .spc-brand-row {
    display: flex;
    align-items: center;
    gap: 12px;
    min-width: 0;
  }
  .spc-title-col {
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .spc-title {
    font-size: 15.5px;
    font-weight: 600;
    color: var(--ink);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .spc-sub {
    font-size: 11.5px;
    color: var(--muted);
    display: flex;
    align-items: center;
    gap: 5px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .spc-sep { opacity: 0.45; }

  .spc-eng-badges {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }
  .spc-chip {
    font-size: 11px;
    padding: 3px 8px;
    border-radius: var(--r-micro, 5px);
    background: var(--act);
    color: var(--gold);
    border: none;
    letter-spacing: 0.02em;
  }
  .spc-chip.subtle {
    background: rgba(255, 255, 255, 0.05);
    color: var(--ink-2);
    border: none;
  }
  :global([data-theme="light"]) .spc-chip.subtle {
    background: rgba(26, 25, 23, 0.04);
  }

  .spc-status {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 11.5px;
    color: var(--ok);
  }
  .spc-status.warn { color: var(--warn); }
  .spc-status.muted { color: var(--muted); }
  .spc-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: currentColor;
    display: inline-block;
  }
  .spc-foot-meta {
    font-size: 12px;
    color: var(--ink-2);
  }

  /* Pass (Ticket / Membership stub) */
  .spc-pass {
    padding: 0;
    min-height: 126px;
  }
  .spc-ambient {
    position: absolute;
    inset: 0;
    background: radial-gradient(circle at 14% 24%, color-mix(in srgb, var(--spc-brand) calc(var(--av-dark-glow-alpha, 0.08) * 100%), transparent) 0%, transparent 64%);
    pointer-events: none;
  }
  .spc-notch {
    position: absolute;
    top: 50%;
    width: 12px;
    height: 12px;
    border-radius: 50%;
    background: var(--bg);
    border: 1px solid var(--border);
    transform: translateY(-50%);
    z-index: 2;
  }
  .spc-notch.left { left: -7px; }
  .spc-notch.right { right: -7px; }

  .spc-pass-grid {
    position: relative;
    z-index: 1;
    display: flex;
    align-items: stretch;
    min-height: 126px;
  }
  .spc-pass-main {
    flex: 1;
    padding: 16px 18px 14px 20px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 10px;
    min-width: 0;
  }
  .spc-pass-id {
    font-size: 11.5px;
    color: var(--muted);
  }
  .spc-perf {
    width: 1px;
    margin: 12px 0;
    border-left: 1px dashed rgba(255, 255, 255, 0.14);
  }
  :global([data-theme="light"]) .spc-perf {
    border-left-color: rgba(26, 25, 23, 0.18);
  }
  .spc-pass-stub {
    width: 148px;
    flex-shrink: 0;
    padding: 14px 18px 14px 14px;
    display: flex;
    flex-direction: column;
    justify-content: center;
    align-items: flex-end;
    gap: 4px;
    text-align: right;
  }
  .spc-stub-k {
    font-size: 11px;
    letter-spacing: 0.06em;
    color: var(--muted);
  }
  .spc-stub-price {
    font-size: 17px;
    font-weight: 700;
    color: var(--gold);
    line-height: 1.15;
  }
  .spc-stub-price small {
    font-size: 11px;
    font-weight: 500;
    color: var(--ink-2);
    margin-left: 1px;
  }
  .spc-stub-date {
    font-size: 11px;
    color: var(--muted);
  }
  .spc-stub-free {
    font-size: 12px;
    color: var(--muted);
  }
  .spc-stub-add {
    margin-top: 3px;
    padding: 4px 10px;
    border-radius: var(--r-control, 7px);
    border: 1px solid transparent;
    background: var(--act);
    color: var(--gold);
    font-size: 11px;
    cursor: pointer;
    transition: background-color 140ms ease, border-color 140ms ease;
  }
  .spc-stub-add:hover {
    background: rgba(201, 162, 75, 0.2);
    border-color: var(--gold);
  }

  /* Identity credential */
  .spc-id {
    background:
      linear-gradient(125deg, color-mix(in srgb, var(--spc-brand) calc(var(--av-dark-glow-alpha, 0.08) * 100%), transparent) 0%, transparent 52%),
      var(--surface-2);
  }
  :global([data-theme="light"]) .spc-id {
    background:
      linear-gradient(125deg, color-mix(in srgb, var(--spc-brand) calc(var(--av-light-glow-max-alpha, 0.045) * 100%), transparent) 0%, transparent 52%),
      #FBF8F1;
  }
  .spc-sso-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border-radius: var(--r-control, 7px);
    border: none;
    background: var(--steel-bg);
    color: var(--steel);
    font-size: 11.5px;
    cursor: pointer;
    transition: background-color 140ms ease, color 140ms ease;
  }
  .spc-sso-pill:hover {
    background: var(--steel-bd);
  }
  .spc-entry-pill {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-size: 11.5px;
    color: var(--ink-2);
  }
  .spc-entry-k {
    padding: 2px 6px;
    border-radius: 4px;
    background: rgba(255, 255, 255, 0.05);
    color: var(--muted);
    font-size: 11px;
  }
  :global([data-theme="light"]) .spc-entry-k {
    background: rgba(26, 25, 23, 0.06);
  }
  .spc-id-right {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }
  .spc-prof-pill, .spc-price-pill {
    font-size: 11px;
    padding: 2px 8px;
    border-radius: var(--r-micro, 5px);
    background: rgba(255, 255, 255, 0.05);
    border: none;
    color: var(--ink-2);
  }
  :global([data-theme="light"]) .spc-prof-pill {
    background: rgba(26, 25, 23, 0.05);
  }
  .spc-price-pill {
    color: var(--gold);
    background: var(--act);
  }

  .spc-ridge {
    pointer-events: none;
    position: absolute;
    top: 0;
    left: 0;
    right: 0;
    height: 1px;
    z-index: 2;
    background: linear-gradient(
      90deg,
      transparent 0%,
      rgba(255, 248, 235, var(--av-dark-ridge-alpha, 0.1)) 20%,
      rgba(255, 248, 235, var(--av-dark-ridge-alpha, 0.1)) 80%,
      transparent 100%
    );
  }
  :global([data-theme="light"]) .spc-ridge {
    background: linear-gradient(
      90deg,
      transparent 0%,
      rgba(26, 25, 23, 0.08) 20%,
      rgba(26, 25, 23, 0.08) 80%,
      transparent 100%
    );
  }
  :global([data-theme="light"]) .spc-ambient {
    background: radial-gradient(circle at 14% 24%, color-mix(in srgb, var(--spc-brand) calc(var(--av-light-glow-max-alpha, 0.045) * 100%), transparent) 0%, transparent 64%);
  }
  .spc-stub-price, .spc-price-pill {
    font-variant-numeric: tabular-nums;
  }
</style>
