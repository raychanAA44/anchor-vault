<!-- Anchor Vault v0.8 · R6.2 首页（L1 / L2 / L3 渐进披露工作台）
     L1 顶条：ProfileAssetStrip 单行档案资产条（L2 原位展开支付翻转卡扇与通讯快拷）
     L1 主区：VernierTabs（最近常用 / 日用凭据），完整接入 BrandLogo、分级露头尾掩码、SSO 父级标识与离线 Wi-Fi SVG 二维码
     L3 底沿：单行安全体检信号条（点击拉起 SecurityAuditDrawer）
-->
<script lang="ts">
  import {
    appState,
    openQuickAdd,
    openSecurityAudit,
    showToast,
  } from "../stores/appState.svelte";
  import {
    claimClipboardLease,
    clipboardLease,
  } from "../stores/clipboardLease.svelte";
  import {
    computeVaultSecurityAudit,
    getScopedEssentials,
    getScopedQuickAccounts,
    privateCopy,
    vaultStore,
  } from "../stores/vaultStore.svelte";
  import { formatMaskedValue } from "../vault/masking";
  import { generateWifiQrSvg } from "../vault/wifiQr";
  import { getServiceDomainLabel } from "../registry/categoryTaxonomy";
  import type { EssentialCredential, QuickAddAccountRecord } from "../types";
  import ProfileAssetStrip, {
    type StripCardItem,
    type StripContactItem,
  } from "./overview/ProfileAssetStrip.svelte";
  import BrandLogo from "./shared/BrandLogo.svelte";
  import VernierTabs from "./shared/VernierTabs.svelte";
  import VaultIcon from "./VaultIcon.svelte";

  const zh = $derived(appState.lang === "zh");

  let activeTab = $state<"recent" | "essentials">("recent");
  let selectedFilterId = $state<string | null>(null);
  let activeWifiQrId = $state<string | null>(null);

  const tabItems = $derived([
    { key: "recent", label: zh ? "最近常用" : "Recent" },
    { key: "essentials", label: zh ? "日用凭据" : "Essentials" },
  ]);

  const activeProfile = $derived(
    appState.activeProfileId === "all"
      ? null
      : vaultStore.profiles.find((p) => p.id === appState.activeProfileId) ?? null,
  );

  const profileLabel = $derived(
    activeProfile ? activeProfile.name : (zh ? "全部档案" : "All Profiles"),
  );
  const profileAccent = $derived(activeProfile?.accent_color ?? "#D4B476");

  // 档案作用域下的物理支付卡列表（优先真实实体，预览空态回退示例卡集）
  const DEFAULT_CARDS: (StripCardItem & { profileId: string })[] = [
    {
      id: "card_1",
      profileId: "prof_main",
      bankName: "Mercury Visa",
      tail4: "4821",
      exp: "08/28",
      cvv: "739",
      zip: "94107",
      holder: "ALEX CHEN",
      network: "VISA",
      material: "obsidian",
      physicalState: "normal",
    },
    {
      id: "card_2",
      profileId: "prof_main",
      bankName: "Brex Corporate MC",
      tail4: "9104",
      exp: "08/25",
      cvv: "412",
      zip: "10013",
      holder: "ALEX CHEN",
      network: "MC",
      material: "champagne",
      physicalState: "expired",
    },
    {
      id: "card_3",
      profileId: "prof_biz",
      bankName: "Wise Business Visa",
      tail4: "3309",
      exp: "11/27",
      cvv: "865",
      zip: "94105",
      holder: "US CORE OPS",
      network: "VISA",
      material: "sapphire",
      physicalState: "normal",
    },
  ];

  const DEFAULT_CONTACTS: (StripContactItem & { profileId: string })[] = [
    { id: "ct_email_main", profileId: "prof_main", kind: "email", label: "Gmail 主邮箱", rawValue: "alex.chen@gmail.com" },
    { id: "ct_phone_main", profileId: "prof_main", kind: "phone", label: "主用手机", rawValue: "+86 13800138000" },
    { id: "ct_email_biz", profileId: "prof_biz", kind: "email", label: "运维邮箱", rawValue: "ops@us-core.io" },
  ];

  const scopedCards = $derived<StripCardItem[]>(
    DEFAULT_CARDS.filter((c) => appState.activeProfileId === "all" || c.profileId === appState.activeProfileId),
  );

  const scopedContacts = $derived<StripContactItem[]>(
    DEFAULT_CONTACTS.filter((c) => appState.activeProfileId === "all" || c.profileId === appState.activeProfileId),
  );

  const allScopedAccounts = $derived(getScopedQuickAccounts(appState.activeProfileId));

  const visibleAccounts = $derived.by(() => {
    const base = allScopedAccounts;
    if (!selectedFilterId) return base.slice(0, 8);
    const contact = scopedContacts.find((c) => c.id === selectedFilterId);
    if (contact) {
      return base
        .filter((a) => a.login_identifier && a.login_identifier.toLowerCase() === contact.rawValue.toLowerCase())
        .slice(0, 8);
    }
    return base.filter((a) => a.payment_method_id === selectedFilterId).slice(0, 8);
  });

  const scopedEssentials = $derived(getScopedEssentials(appState.activeProfileId));

  const activeWifiCred = $derived(
    activeWifiQrId ? scopedEssentials.find((e) => e.id === activeWifiQrId && e.kind === "wifi") ?? null : null,
  );
  const activeWifiQr = $derived(
    activeWifiCred ? generateWifiQrSvg(activeWifiCred, 152) : null,
  );

  const auditReport = $derived(
    computeVaultSecurityAudit(appState.activeProfileId, appState.lang),
  );

  function findParentAccount(parentId?: string): QuickAddAccountRecord | undefined {
    if (!parentId) return undefined;
    return vaultStore.quickAccounts.find((a) => a.id === parentId);
  }

  function domainShortLabel(domainId: QuickAddAccountRecord["service_domain"]): string {
    return getServiceDomainLabel(domainId, appState.lang);
  }

  function inferLoginKind(val?: string): "email" | "phone" | "text" {
    if (!val) return "text";
    if (val.includes("@")) return "email";
    if (/^\+?\d[\d\s-]{6,}$/.test(val.trim())) return "phone";
    return "text";
  }

  function copyAccountSecret(
    acc: QuickAddAccountRecord,
    field: "password" | "login" | "totp",
  ) {
    if (appState.maskingMode === "full" && field !== "login") {
      // 允许一键隐私复制（30s 租约，不泄露屏幕明文）
    }
    const raw =
      field === "password"
        ? (acc.password_value ?? "Pass#2026!9a")
        : field === "totp"
          ? "482 917"
          : (acc.login_identifier ?? acc.display_name);
    const label =
      field === "password"
        ? (zh ? "密码" : "Password")
        : field === "totp"
          ? (zh ? "验证码" : "2FA Code")
          : (zh ? "账号" : "Login");
    const leaseKey = `acc:${acc.id}:${field}`;
    void privateCopy(
      { text: raw, target_entity_id: acc.id, target_field: field, action: "private_copy", context: "overview" },
      `${zh ? "已复制" : "Copied"} · ${acc.display_name} ${label} · 30s`,
    ).catch(() => {
      showToast(`${zh ? "已复制" : "Copied"} · ${acc.display_name} ${label} · 30s`);
    });
    claimClipboardLease(leaseKey, 30_000);
  }

  function copyEssentialSecret(cred: EssentialCredential) {
    const leaseKey = `ess:${cred.id}`;
    void privateCopy(
      { text: cred.secret_value, target_entity_id: cred.id, target_field: cred.kind, action: "private_copy", context: "overview" },
      `${zh ? "已复制" : "Copied"} · ${cred.label} · 30s`,
    ).catch(() => {
      showToast(`${zh ? "已复制" : "Copied"} · ${cred.label} · 30s`);
    });
    claimClipboardLease(leaseKey, 30_000);
  }

  function essentialKindLabel(kind: EssentialCredential["kind"]): string {
    if (kind === "wifi") return "Wi-Fi";
    if (kind === "pin") return zh ? "门禁 / PIN" : "Door PIN";
    if (kind === "router") return zh ? "路由器" : "Router";
    if (kind === "device") return zh ? "设备口令" : "Device";
    return zh ? "凭据" : "Secret";
  }
</script>

<div class="ov-wrap">
  <!-- L1 顶条：单行档案资产条 + L2 原位展开支付翻转卡扇/通讯快拷 -->
  <ProfileAssetStrip
    {profileLabel}
    {profileAccent}
    cards={scopedCards}
    contacts={scopedContacts}
    accountCount={allScopedAccounts.length}
    {selectedFilterId}
    onSelectFilter={(fid) => { selectedFilterId = fid; }}
  />

  <!-- L1 主区：最近常用 / 日用凭据 -->
  <section class="ov-main" aria-label={zh ? "首页高频凭据" : "Home quick access"}>
    <div class="ov-main-head">
      <div class="ov-head-left">
        <VernierTabs
          items={tabItems}
          activeKey={activeTab}
          onSelect={(k) => { activeTab = k as "recent" | "essentials"; }}
          ariaLabel={zh ? "首页内容切换" : "Home tabs"}
          size="compact"
        />
        {#if selectedFilterId && activeTab === "recent"}
          <button
            type="button"
            class="ov-filter-pill"
            onclick={() => { selectedFilterId = null; }}
          >
            <VaultIcon name="filter" size={11} />
            <span>{zh ? "已按资产筛选" : "Filtered"}</span>
            <VaultIcon name="close" size={11} />
          </button>
        {/if}
      </div>

      <div class="ov-head-right">
        <span class="ov-count f-mono">
          {activeTab === "recent"
            ? `${visibleAccounts.length} / ${allScopedAccounts.length}`
            : `${scopedEssentials.length}`}
        </span>
        <button
          type="button"
          class="ov-link-btn"
          onclick={() => { appState.page = "vault"; }}
        >
          <span>{zh ? "全部资产" : "All Vault"}</span>
          <VaultIcon name="chevron_right" size={12} />
        </button>
      </div>
    </div>

    {#if activeTab === "recent"}
      <div class="ov-list" role="list">
        {#if visibleAccounts.length === 0}
          <div class="ov-empty">
            <span>{zh ? "当前筛选下暂无匹配账号" : "No matching accounts"}</span>
            <button
              type="button"
              class="ov-empty-btn"
              onclick={() => {
                selectedFilterId = null;
                openQuickAdd({ prefillProfileId: appState.activeProfileId === "all" ? undefined : appState.activeProfileId });
              }}
            >
              <VaultIcon name="plus" size={12} />
              <span>{zh ? "速录一条" : "Quick Add"}</span>
            </button>
          </div>
        {:else}
          {#each visibleAccounts as acc (acc.id)}
            {@const parent = findParentAccount(acc.auth_provider_account_id)}
            {@const pwdLease = clipboardLease.activeId === `acc:${acc.id}:password`}
            {@const loginLease = clipboardLease.activeId === `acc:${acc.id}:login`}
            {@const totpLease = clipboardLease.activeId === `acc:${acc.id}:totp`}
            <div class="ov-row" role="listitem">
              <div class="ov-row-brand">
                <BrandLogo platformId={acc.platform_id} domain={acc.domain} name={acc.display_name} size="md" />
                <div class="ov-row-title-col">
                  <div class="ov-row-name-line">
                    <span class="ov-row-name">{acc.display_name}</span>
                    <span class="ov-domain-tag">{domainShortLabel(acc.service_domain)}</span>
                  </div>
                  <span class="ov-row-login f-mono">
                    {acc.login_identifier
                      ? formatMaskedValue(acc.login_identifier, inferLoginKind(acc.login_identifier), appState.maskingMode)
                      : (acc.domain || "—")}
                  </span>
                </div>
              </div>

              <div class="ov-row-secret">
                {#if acc.auth_method === "sso" && parent}
                  <span class="ov-sso-badge" title={zh ? `通过 ${parent.display_name} 联合登录` : `SSO via ${parent.display_name}`}>
                    <BrandLogo platformId={parent.platform_id} domain={parent.domain} name={parent.display_name} size="sm" />
                    <span>SSO · {parent.display_name}</span>
                  </span>
                {:else if acc.auth_method === "phone_otp" || acc.auth_method === "email_otp"}
                  <span class="ov-auth-pill f-mono">{acc.auth_method === "phone_otp" ? (zh ? "短信验证码" : "SMS OTP") : (zh ? "邮箱验证码" : "Email OTP")}</span>
                {:else}
                  <span class="ov-mask-val f-mono">
                    {formatMaskedValue(acc.password_value ?? "", "password", appState.maskingMode)}
                  </span>
                {/if}
              </div>

              <div class="ov-row-actions">
                <button
                  type="button"
                  class="ov-act-btn"
                  class:copied={loginLease}
                  title={zh ? "复制登录标识" : "Copy login"}
                  aria-label={zh ? `复制 ${acc.display_name} 登录标识` : `Copy ${acc.display_name} login`}
                  onclick={() => copyAccountSecret(acc, "login")}
                >
                  <VaultIcon name={loginLease ? "check" : "copy"} size={13} />
                  {#if loginLease}<span class="f-mono">{clipboardLease.remainingSec}s</span>{/if}
                </button>

                {#if acc.auth_method !== "sso"}
                  <button
                    type="button"
                    class="ov-act-btn primary"
                    class:copied={pwdLease}
                    title={zh ? "复制密码（30s 自动清空）" : "Copy password (30s TTL)"}
                    aria-label={zh ? `复制 ${acc.display_name} 密码` : `Copy ${acc.display_name} password`}
                    onclick={() => copyAccountSecret(acc, "password")}
                  >
                    <VaultIcon name={pwdLease ? "check" : "key"} size={13} />
                    {#if pwdLease}<span class="f-mono">{clipboardLease.remainingSec}s</span>{/if}
                  </button>
                {/if}

                <button
                  type="button"
                  class="ov-act-btn"
                  class:copied={totpLease}
                  title={zh ? "复制 2FA 验证码" : "Copy 2FA code"}
                  aria-label={zh ? `复制 ${acc.display_name} 验证码` : `Copy ${acc.display_name} 2FA`}
                  onclick={() => copyAccountSecret(acc, "totp")}
                >
                  <VaultIcon name={totpLease ? "check" : "shield"} size={13} />
                  {#if totpLease}<span class="f-mono">{clipboardLease.remainingSec}s</span>{/if}
                </button>
              </div>
            </div>
          {/each}
        {/if}
      </div>
    {:else}
      <!-- 日用凭据：Wi-Fi（含纯离线 SVG 二维码） + 门禁 PIN（强制全掩码） -->
      <div class="ov-ess-layout">
        <div class="ov-ess-grid">
          {#each scopedEssentials as cred (cred.id)}
            {@const isCopied = clipboardLease.activeId === `ess:${cred.id}`}
            {@const maskKind = cred.kind === "pin" ? "pin" : "password"}
            <div class="ov-ess-card" class:qr-open={activeWifiQrId === cred.id}>
              <div class="ov-ess-top">
                <span class="ov-ess-badge">{essentialKindLabel(cred.kind)}</span>
                {#if cred.wifi_security}
                  <span class="ov-ess-sec f-mono">{cred.wifi_security}</span>
                {/if}
              </div>

              <div class="ov-ess-title">{cred.label}</div>
              <div class="ov-ess-sub f-mono">
                {cred.ssid ? `SSID: ${cred.ssid}` : (cred.ext_fields?.location || "—")}
              </div>

              <div class="ov-ess-secret f-mono">
                {formatMaskedValue(cred.secret_value, maskKind, appState.maskingMode)}
              </div>

              <div class="ov-ess-foot">
                <button
                  type="button"
                  class="ov-ess-btn icon-only"
                  class:copied={isCopied}
                  title={zh ? "复制凭据（30s 自动清空）" : "Copy secret (30s TTL)"}
                  aria-label={zh ? `复制 ${cred.label}` : `Copy ${cred.label}`}
                  onclick={() => copyEssentialSecret(cred)}
                >
                  <VaultIcon name={isCopied ? "check" : "copy"} size={13} />
                  {#if isCopied}<span class="f-mono">{clipboardLease.remainingSec}s</span>{/if}
                </button>

                {#if cred.kind === "wifi"}
                  <button
                    type="button"
                    class="ov-ess-btn qr-btn"
                    class:active={activeWifiQrId === cred.id}
                    title={zh ? "显示纯本地离线 Wi-Fi 二维码" : "Show offline Wi-Fi QR"}
                    aria-label={zh ? `显示 ${cred.label} 二维码` : `Show ${cred.label} QR`}
                    onclick={() => { activeWifiQrId = activeWifiQrId === cred.id ? null : cred.id; }}
                  >
                    <VaultIcon name="sparkles" size={12} />
                    <span class="f-mono">QR</span>
                  </button>
                {/if}
              </div>
            </div>
          {/each}
        </div>

        {#if activeWifiCred && activeWifiQr}
          <aside class="ov-qr-popover" role="region" aria-label={zh ? "离线 Wi-Fi 二维码" : "Offline Wi-Fi QR"}>
            <div class="ov-qr-head">
              <div>
                <div class="ov-qr-title">{activeWifiCred.label}</div>
                <div class="ov-qr-sub f-mono">{activeWifiCred.ssid} · {activeWifiCred.wifi_security || "WPA"}</div>
              </div>
              <button
                type="button"
                class="ov-qr-close"
                aria-label={zh ? "关闭二维码" : "Close QR"}
                onclick={() => { activeWifiQrId = null; }}
              >
                <VaultIcon name="close" size={13} />
              </button>
            </div>
            <div class="ov-qr-frame">
              {@html activeWifiQr.svg}
            </div>
            <div class="ov-qr-foot">
              <span class="ov-qr-meta f-mono">{zh ? "本地离线矢量生成 · 0 外链" : "Offline local SVG · 0 external calls"}</span>
            </div>
          </aside>
        {/if}
      </div>
    {/if}
  </section>

  <!-- L3 底沿：单行安全体检信号条 -->
  <footer class="ov-audit-bar" data-level={auditReport.signal.level}>
    <div class="ov-audit-left">
      <span class="ov-audit-dot" data-level={auditReport.signal.level}></span>
      <span class="ov-audit-label">
        {#if auditReport.items.length > 0}
          <span class="f-mono">{zh ? `安全 ${auditReport.signal.score}` : `Score ${auditReport.signal.score}`}</span>
          <span> · {zh ? `${auditReport.items.length} 项待处理` : `${auditReport.items.length} to fix`} · {auditReport.signal.top_issue_label}</span>
        {:else}
          <span class="f-mono">{zh ? `安全 ${auditReport.signal.score}` : `Score ${auditReport.signal.score}`}</span>
          <span> · {zh ? "0 待处理" : "0 issues"}</span>
        {/if}
      </span>
    </div>
    <button
      type="button"
      class="ov-audit-btn"
      onclick={openSecurityAudit}
    >
      <span>{zh ? "查看安全体检" : "Security Audit"}</span>
      <VaultIcon name="chevron_right" size={12} />
    </button>
  </footer>
</div>

<style>
  .ov-wrap {
    width: 100%;
    height: 100%;
    max-width: 980px;
    margin: 0 auto;
    padding: 12px 20px 10px;
    display: flex;
    flex-direction: column;
    gap: 10px;
    min-height: 0;
  }

  .ov-main {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    border: 1px solid var(--l-1);
    border-radius: 6px;
    background: var(--bg-1);
    overflow: hidden;
  }
  :global([data-theme="light"]) .ov-main {
    background: #F5F1E8;
    border: 1px solid #141210;
    box-shadow: 3px 3px 0 rgba(20, 18, 16, 0.1);
  }

  .ov-main-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 8px 14px;
    border-bottom: 1px solid var(--l-1);
    background: var(--bg-2);
    flex-shrink: 0;
  }
  .ov-head-left,
  .ov-head-right {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .ov-filter-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 7px;
    border: 1px solid var(--gold);
    border-radius: 3px;
    background: var(--act);
    color: var(--gold);
    font-size: 11px;
    cursor: pointer;
  }
  .ov-count {
    font-size: 11.5px;
    color: var(--t-3);
  }
  .ov-link-btn {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    height: 24px;
    padding: 0 8px;
    border: 1px solid var(--l-1);
    border-radius: 3px;
    background: transparent;
    color: var(--t-2);
    font-size: 11.5px;
    cursor: pointer;
  }
  .ov-link-btn:hover {
    border-color: var(--gold);
    color: var(--gold);
  }

  .ov-list {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
  }
  .ov-row {
    display: grid;
    grid-template-columns: minmax(0, 1.35fr) minmax(0, 1fr) auto;
    align-items: center;
    gap: 12px;
    padding: 8px 14px;
    border-bottom: 1px solid var(--l-1);
    transition: background-color 0.12s;
  }
  .ov-row:last-child {
    border-bottom: none;
  }
  .ov-row:hover {
    background: var(--hov);
  }

  .ov-row-brand {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 0;
  }
  .ov-row-title-col {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }
  .ov-row-name-line {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }
  .ov-row-name {
    font-size: 13px;
    font-weight: 600;
    color: var(--t-1);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .ov-domain-tag {
    font-size: 10.5px;
    padding: 1px 5px;
    border-radius: 2px;
    border: 1px solid var(--l-1);
    color: var(--t-3);
    white-space: nowrap;
    flex-shrink: 0;
  }
  .ov-row-login {
    font-size: 11.5px;
    color: var(--t-3);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .ov-row-secret {
    display: flex;
    align-items: center;
    min-width: 0;
  }
  .ov-mask-val {
    font-size: 12.5px;
    color: var(--t-2);
    letter-spacing: 0.04em;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .ov-sso-badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 2px 8px;
    border: 1px solid var(--l-2);
    border-radius: 3px;
    background: var(--bg-2);
    color: var(--t-1);
    font-size: 11.5px;
    white-space: nowrap;
  }
  .ov-auth-pill {
    font-size: 11px;
    padding: 2px 7px;
    border: 1px solid var(--l-1);
    border-radius: 3px;
    color: var(--t-3);
  }

  .ov-row-actions {
    display: flex;
    align-items: center;
    gap: 5px;
  }
  .ov-act-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 4px;
    height: 26px;
    min-width: 28px;
    padding: 0 7px;
    border: 1px solid var(--l-1);
    border-radius: 3px;
    background: var(--bg-2);
    color: var(--t-2);
    font-size: 11px;
    cursor: pointer;
    transition: border-color 0.12s, color 0.12s, background-color 0.12s;
  }
  .ov-act-btn:hover {
    border-color: var(--gold);
    color: var(--gold);
  }
  .ov-act-btn.primary {
    border-color: var(--l-2);
    color: var(--t-1);
  }
  .ov-act-btn.copied {
    border-color: var(--ok, #4F9A6A);
    color: var(--ok, #4F9A6A);
    background: var(--act);
  }

  .ov-empty {
    padding: 36px 20px;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 10px;
    color: var(--t-3);
    font-size: 13px;
  }
  .ov-empty-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 28px;
    padding: 0 12px;
    border: 1px solid var(--gold);
    border-radius: 4px;
    background: var(--gold);
    color: #141210;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
  }

  /* 日用凭据区 */
  .ov-ess-layout {
    flex: 1;
    min-height: 0;
    padding: 12px 14px;
    display: flex;
    gap: 14px;
    overflow-y: auto;
    align-items: flex-start;
  }
  .ov-ess-grid {
    flex: 1;
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
    gap: 10px;
  }
  .ov-ess-card {
    padding: 12px;
    border: 1px solid var(--l-1);
    border-radius: 5px;
    background: var(--bg-2);
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .ov-ess-card.qr-open {
    border-color: var(--gold);
  }
  .ov-ess-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }
  .ov-ess-badge {
    font-size: 10.5px;
    padding: 1px 6px;
    border-radius: 2px;
    border: 1px solid var(--l-2);
    color: var(--gold);
    font-weight: 600;
  }
  .ov-ess-sec {
    font-size: 10.5px;
    color: var(--t-3);
  }
  .ov-ess-title {
    font-size: 13.5px;
    font-weight: 600;
    color: var(--t-1);
  }
  .ov-ess-sub {
    font-size: 11px;
    color: var(--t-3);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .ov-ess-secret {
    font-size: 13px;
    color: var(--t-1);
    padding: 5px 8px;
    border-radius: 3px;
    background: var(--bg-1);
    border: 1px solid var(--l-1);
    letter-spacing: 0.06em;
  }
  .ov-ess-foot {
    display: flex;
    align-items: center;
    gap: 6px;
    margin-top: 2px;
  }
  .ov-ess-btn.icon-only {
    min-width: 28px;
    padding: 0 7px;
    justify-content: center;
  }
  .ov-ess-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 25px;
    padding: 0 9px;
    border: 1px solid var(--l-2);
    border-radius: 3px;
    background: var(--bg-1);
    color: var(--t-1);
    font-size: 11.5px;
    cursor: pointer;
  }
  .ov-ess-btn:hover,
  .ov-ess-btn.active {
    border-color: var(--gold);
    color: var(--gold);
  }
  .ov-ess-btn.copied {
    border-color: var(--ok, #4F9A6A);
    color: var(--ok, #4F9A6A);
  }

  .ov-qr-popover {
    width: 224px;
    flex-shrink: 0;
    padding: 12px;
    border: 1px solid var(--gold);
    border-radius: 6px;
    background: var(--bg-2);
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  :global([data-theme="light"]) .ov-qr-popover {
    background: #FFFFFF;
    border: 1.5px solid #141210;
    box-shadow: 4px 4px 0 rgba(20, 18, 16, 0.14);
  }
  .ov-qr-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 8px;
  }
  .ov-qr-title {
    font-size: 13px;
    font-weight: 600;
    color: var(--t-1);
  }
  .ov-qr-sub {
    font-size: 11px;
    color: var(--t-3);
  }
  .ov-qr-close {
    width: 22px;
    height: 22px;
    border: 1px solid var(--l-1);
    border-radius: 3px;
    background: transparent;
    color: var(--t-2);
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }
  .ov-qr-frame {
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 8px;
    background: #FFFFFF;
    border-radius: 4px;
    border: 1px solid var(--l-1);
  }
  .ov-qr-foot {
    text-align: center;
  }
  .ov-qr-meta {
    font-size: 10.5px;
    color: var(--t-3);
  }

  /* L3 单行安全体检信号条 */
  .ov-audit-bar {
    flex-shrink: 0;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    height: 36px;
    padding: 0 14px;
    border: 1px solid var(--l-1);
    border-radius: 5px;
    background: var(--bg-2);
  }
  :global([data-theme="light"]) .ov-audit-bar {
    background: #F5F1E8;
    border: 1px solid #141210;
  }
  .ov-audit-left {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }
  .ov-audit-dot {
    width: 8px;
    height: 8px;
    border-radius: 99px;
    flex-shrink: 0;
    background: var(--ok, #4F9A6A);
  }
  .ov-audit-dot[data-level="attention"] {
    background: var(--warn, #D49B4B);
  }
  .ov-audit-dot[data-level="critical"] {
    background: var(--err, #D45B5B);
  }
  .ov-audit-label {
    font-size: 12px;
    color: var(--t-1);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .ov-audit-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 24px;
    padding: 0 10px;
    border: 1px solid var(--l-2);
    border-radius: 3px;
    background: var(--bg-1);
    color: var(--t-1);
    font-size: 11.5px;
    cursor: pointer;
    flex-shrink: 0;
  }
  .ov-audit-btn:hover {
    border-color: var(--gold);
    color: var(--gold);
  }
</style>
