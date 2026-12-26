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
    showPrivacyMaskBlockedToast,
    showToast,
  } from "../stores/appState.svelte";
  import {
    claimClipboardLease,
    clipboardLease,
  } from "../stores/clipboardLease.svelte";
  import {
    createPreviewOverviewStripCards,
    hasTauriRuntime,
    computeVaultSecurityAudit,
    getScopedEssentials,
    getScopedQuickAccounts,
    privateCopy,
    revealSecret,
    vaultStore,
  } from "../stores/vaultStore.svelte";
  import { copyQuickAccessItem } from "../ipc/r5QuickBridge";
  import { formatMaskedValue } from "../vault/masking";
  import { generateQrSvg, generateWifiQrSvg } from "../vault/wifiQr";
  import { getServiceDomainLabel } from "../registry/categoryTaxonomy";
  import type { EssentialCredential, QuickAddAccountRecord } from "../types";
  import ProfileAssetStrip, {
    type StripCardItem,
    type StripContactItem,
  } from "./overview/ProfileAssetStrip.svelte";
  import StarterChecklist from "./overview/StarterChecklist.svelte";
  import EssentialCreatePopover from "./overview/EssentialCreatePopover.svelte";
  import BrandLogo from "./shared/BrandLogo.svelte";
  import VernierTabs from "./shared/VernierTabs.svelte";
  import VaultIcon from "./VaultIcon.svelte";
  import {
    auditDispositionState,
    getAuditNowMs,
    summarizeVaultDispositions,
  } from "../stores/auditDispositionStore.svelte";
  import {
    CountdownNumber,
    SecretActionPill,
    StaticNumericTransition,
  } from "../shared-ux/shared-ui";

  const zh = $derived(appState.lang === "zh");
  let totpRemainSec = $state(30 - (Math.floor(Date.now() / 1000) % 30));
  $effect(() => {
    const id = setInterval(() => {
      const nowSec = Math.floor(Date.now() / 1000);
      totpRemainSec = 30 - (nowSec % 30);
    }, 1000);
    return () => clearInterval(id);
  });

  function hasPasswordCredential(acc: QuickAddAccountRecord): boolean {
    if (
      acc.auth_method === "sso" ||
      acc.auth_method === "phone_otp" ||
      acc.auth_method === "email_otp" ||
      acc.auth_method === "passkey"
    ) {
      return false;
    }
    return Boolean(acc.password_value || acc.password_hmac);
  }

  function hasTotpCredential(acc: QuickAddAccountRecord): boolean {
    if (acc.auth_method === "phone_otp" || acc.auth_method === "email_otp") return false;
    return Boolean(acc.totp_code);
  }

  let activeTab = $state<"recent" | "essentials">("recent");
  let selectedFilterId = $state<string | null>(null);
  let activeWifiQrId = $state<string | null>(null);
  let activeWifiQr = $state<{ viewBoxSize: number; pathD: string } | null>(null);
  let wifiQrReqSeq = 0;
  let essentialPopoverOpen = $state(false);
  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");

  function clearWifiQr(): void {
    wifiQrReqSeq += 1;
    activeWifiQrId = null;
    activeWifiQr = null;
  }

  $effect(() => {
    void activeTab;
    void appState.activeProfileId;
    void appState.locked;
    void fullMaskBlocked;
    clearWifiQr();
    if (fullMaskBlocked && essentialPopoverOpen) {
      essentialPopoverOpen = false;
    }
  });

  const essentialTargetProfileId = $derived(
    appState.activeProfileId !== "all"
      ? appState.activeProfileId
      : (vaultStore.profiles.find((p) => p.is_default)?.id ?? vaultStore.profiles[0]?.id ?? "prof_main"),
  );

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

  const DEFAULT_CONTACTS: (StripContactItem & { profileId: string })[] = [
    { id: "ct_email_main", profileId: "prof_main", kind: "email", label: "Gmail 主邮箱", rawValue: "alex.chen@gmail.com" },
    { id: "ct_phone_main", profileId: "prof_main", kind: "phone", label: "主用手机", rawValue: "+86 13800138000" },
    { id: "ct_email_biz", profileId: "prof_biz", kind: "email", label: "运维邮箱", rawValue: "ops@us-core.io" },
  ];

  const scopedCards = $derived<StripCardItem[]>(
    hasTauriRuntime()
      ? vaultStore.hydratedCards
          .filter((c) => appState.activeProfileId === "all" || c.profile_id === appState.activeProfileId)
          .map((c) => ({
            id: c.id,
            bankName: c.bank_name,
            tail4: c.last4,
            exp: c.expiry,
            cvv: c.has_cvv ? "•••" : "—",
            zip: "—",
            holder: c.holder,
            network: c.network,
            material: "obsidian",
            physicalState: c.physical_state,
          }))
      : createPreviewOverviewStripCards().filter((c) => appState.activeProfileId === "all" || c.profileId === appState.activeProfileId),
  );

  const scopedContacts = $derived<StripContactItem[]>(
    hasTauriRuntime()
      ? vaultStore.hydratedContacts
          .filter((c) => appState.activeProfileId === "all" || c.profile_id === appState.activeProfileId)
          .map((c) => ({
            id: c.id,
            kind: c.kind,
            label: c.label,
            rawValue: c.raw_value,
          }))
      : DEFAULT_CONTACTS.filter((c) => appState.activeProfileId === "all" || c.profileId === appState.activeProfileId),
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

  function buildWifiQrState(
    cred: EssentialCredential,
    secretValue: string,
  ): { viewBoxSize: number; pathD: string } {
    const qr = generateQrSvg(
      generateWifiQrSvg({ ...cred, secret_value: secretValue }, 152).payload,
      152,
      cred.label,
    );
    return { viewBoxSize: qr.viewBoxSize, pathD: qr.pathD };
  }

  async function toggleWifiQr(cred: EssentialCredential): Promise<void> {
    if (fullMaskBlocked || appState.locked) return;
    if (activeWifiQrId === cred.id) {
      clearWifiQr();
      return;
    }
    wifiQrReqSeq += 1;
    const reqSeq = wifiQrReqSeq;
    activeWifiQr = null;
    activeWifiQrId = cred.id;

    if (cred.wifi_security === "nopass") {
      activeWifiQr = buildWifiQrState(cred, "");
      return;
    }
    if (!hasTauriRuntime()) {
      if (!cred.secret_value) {
        clearWifiQr();
        showToast(zh ? "该 Wi-Fi 凭据缺少密码，无法生成二维码" : "Wi-Fi password missing; QR not generated");
        return;
      }
      activeWifiQr = buildWifiQrState(cred, cred.secret_value);
      return;
    }
    const coldBlobId = cred.secret_cold_blob_id;
    if (coldBlobId) {
      try {
        const res = await revealSecret({
          cold_blob_id: coldBlobId,
          target_field: "wifi",
        });
        if (reqSeq !== wifiQrReqSeq || fullMaskBlocked || appState.locked) return;
        const plain = res?.plaintext ?? "";
        if (!plain) {
          clearWifiQr();
          showToast(zh ? "无法读取 Wi-Fi 密码，二维码未生成" : "Failed to read Wi-Fi password; QR not generated");
          return;
        }
        // 仅保留渲染所需 pathD，明文密码不落入任何 $state
        activeWifiQr = buildWifiQrState(cred, plain);
      } catch {
        if (reqSeq !== wifiQrReqSeq) return;
        clearWifiQr();
        showToast(zh ? "无法读取 Wi-Fi 密码，二维码未生成" : "Failed to read Wi-Fi password; QR not generated");
      }
      return;
    }
    if (cred.secret_value) {
      activeWifiQr = buildWifiQrState(cred, cred.secret_value);
      return;
    }
    clearWifiQr();
    showToast(
      zh ? "该 Wi-Fi 凭据缺少冷块指针，无法生成二维码" : "Wi-Fi cold blob pointer missing; QR not generated",
    );
  }

  const auditReport = $derived(
    computeVaultSecurityAudit(appState.activeProfileId, appState.lang),
  );
  const auditSummary = $derived.by(() => {
    void auditDispositionState.dispositions;
    return summarizeVaultDispositions(auditReport.items, getAuditNowMs());
  });
  const overviewAuditLevel = $derived(
    auditSummary.needsActionCount === 0 ? "healthy" : auditReport.signal.level,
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

  async function copyAccountSecret(
    acc: QuickAddAccountRecord,
    field: "password" | "login" | "totp",
  ): Promise<boolean> {
    if (fullMaskBlocked && field !== "login") {
      showPrivacyMaskBlockedToast("复制明文", "Copy plaintext");
      return false;
    }
    const label =
      field === "password"
        ? (zh ? "密码" : "Password")
        : field === "totp"
          ? (zh ? "验证码" : "2FA Code")
          : (zh ? "账号" : "Login");
    const leaseKey = `acc:${acc.id}:${field}`;
    try {
      if (hasTauriRuntime() && (field === "totp" || (field === "password" && !acc.password_value))) {
        const res = await copyQuickAccessItem(acc.id, field);
        if (!res?.ok) throw new Error("copy_failed");
        const ttlSecs = res.ttl_secs > 0 ? res.ttl_secs : 30;
        claimClipboardLease(leaseKey, ttlSecs * 1000, `${acc.display_name} ${label}`);
        showToast(`${zh ? "已复制" : "Copied"} · ${acc.display_name} ${label} · ${ttlSecs}s`);
        return true;
      }
      const raw =
        field === "password"
          ? acc.password_value
          : field === "totp"
            ? acc.totp_code
            : (acc.login_identifier ?? acc.display_name);
      if (!raw) {
        showToast(zh ? "该条目尚未配置此凭据" : "Credential not configured");
        return false;
      }
      const res = await privateCopy(
        { text: raw, target_entity_id: acc.id, target_field: field, action: "private_copy", context: "overview" },
        `${zh ? "已复制" : "Copied"} · ${acc.display_name} ${label}`,
      );
      if (!res?.copied) throw new Error("copy_failed");
      const ttlSecs = res.ttl_secs > 0 ? res.ttl_secs : 30;
      claimClipboardLease(leaseKey, ttlSecs * 1000, `${acc.display_name} ${label}`);
      return true;
    } catch {
      showToast(zh ? "复制失败，未写入剪贴板" : "Copy failed");
      return false;
    }
  }

  async function copyEssentialSecret(cred: EssentialCredential): Promise<boolean> {
    if (fullMaskBlocked) {
      showPrivacyMaskBlockedToast("复制明文", "Copy plaintext");
      return false;
    }
    const leaseKey = `ess:${cred.id}`;
    try {
      const toastLabel = `${zh ? "已复制" : "Copied"} · ${cred.label}`;
      const coldBlobId = cred.secret_cold_blob_id;
      if (hasTauriRuntime() && coldBlobId) {
        const res = await privateCopy(
          { cold_blob_id: coldBlobId, target_field: cred.kind, action: "private_copy", context: "overview" },
          toastLabel,
        );
        if (!res?.copied) throw new Error("copy_failed");
        const ttlSecs = res.ttl_secs > 0 ? res.ttl_secs : 30;
        claimClipboardLease(leaseKey, ttlSecs * 1000, cred.label);
        return true;
      }
      if (!cred.secret_value) {
        showToast(zh ? "该凭据缺少可复制的密料" : "No secret available to copy");
        return false;
      }
      const res = await privateCopy(
        { text: cred.secret_value, target_field: cred.kind, action: "private_copy", context: "overview" },
        toastLabel,
      );
      if (!res?.copied) throw new Error("copy_failed");
      const ttlSecs = res.ttl_secs > 0 ? res.ttl_secs : 30;
      claimClipboardLease(leaseKey, ttlSecs * 1000, cred.label);
      return true;
    } catch {
      showToast(zh ? "复制失败，未写入剪贴板" : "Copy failed");
      return false;
    }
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

  <StarterChecklist
    onGuideCopy={() => {
      activeTab = "recent";
      selectedFilterId = null;
      showToast(
        zh
          ? "点击下方任一凭据复制按钮，即可体验 30s 自动清空租约"
          : "Click any copy button below to try the 30s auto-clear lease",
      );
    }}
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
          <StaticNumericTransition
            value={activeTab === "recent"
              ? `${visibleAccounts.length} / ${allScopedAccounts.length}`
              : `${scopedEssentials.length}`}
          />
        </span>
        {#if activeTab === "essentials"}
          <button
            type="button"
            class="ov-link-btn ov-add-essential-btn"
            data-testid="add-essential-btn"
            aria-label={zh ? "新建日用凭据" : "Add essential credential"}
            onclick={() => { essentialPopoverOpen = true; }}
          >
            <VaultIcon name="plus" size={12} />
            <span>{zh ? "新建日用凭据" : "Add Essential"}</span>
          </button>
        {/if}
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
            {@const loginLease = clipboardLease.activeId === `acc:${acc.id}:login`}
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
                {:else if acc.auth_method === "passkey"}
                  <span class="ov-auth-pill ov-passkey-pill" data-auth-badge="passkey">
                    <VaultIcon name="key" size={11} />
                    <span>{zh ? "通行密钥" : "Passkey"}</span>
                  </span>
                {:else if acc.auth_method === "phone_otp" || acc.auth_method === "email_otp"}
                  <span class="ov-auth-pill f-mono">{acc.auth_method === "phone_otp" ? (zh ? "短信验证码" : "SMS OTP") : (zh ? "邮箱验证码" : "Email OTP")}</span>
                {:else}
                  <span class="ov-mask-val f-mono">
                    {formatMaskedValue(acc.password_value ?? "", "password", appState.maskingMode)}
                  </span>
                {/if}
              </div>

              <div class="ov-row-actions" data-row-id={acc.id}>
                <button
                  type="button"
                  class="ov-act-btn"
                  class:copied={loginLease}
                  title={zh ? "复制登录标识" : "Copy login"}
                  aria-label={zh ? `复制 ${acc.display_name} 登录标识` : `Copy ${acc.display_name} login`}
                  onclick={() => copyAccountSecret(acc, "login")}
                >
                  <VaultIcon name={loginLease ? "check" : "copy"} size={13} />
                </button>

                {#if hasPasswordCredential(acc)}
                  <span class="ov-pill-slot" data-slot="password">
                    <SecretActionPill
                      leaseId={`acc:${acc.id}:password`}
                      label={zh ? "密码" : "Password"}
                      theme={appState.theme}
                      density="compact"
                      privacyLocked={fullMaskBlocked}
                      onCopy={() => copyAccountSecret(acc, "password")}
                    />
                  </span>
                {:else}
                  <span class="ov-pill-slot ov-pill-empty" data-slot="password-empty" aria-hidden="true"></span>
                {/if}

                <span class="ov-totp-inline" data-slot="totp-code" title={hasTotpCredential(acc) ? (zh ? "稳态 2FA 动态码" : "Steady 2FA code") : (zh ? "无独立 2FA（验证码登录）" : "No standalone 2FA")}>
                  {#if hasTotpCredential(acc)}
                    <CountdownNumber
                      value={fullMaskBlocked ? "••• •••" : (acc.totp_code ?? "••• •••")}
                      remainingSec={totpRemainSec}
                      periodSec={30}
                      theme={appState.theme}
                      density="compact"
                    />
                  {:else}
                    <span class="ov-totp-na f-mono">—</span>
                  {/if}
                </span>

                {#if hasTotpCredential(acc)}
                  <span class="ov-pill-slot" data-slot="totp">
                    <SecretActionPill
                      leaseId={`acc:${acc.id}:totp`}
                      label="2FA"
                      theme={appState.theme}
                      density="compact"
                      privacyLocked={fullMaskBlocked}
                      onCopy={() => copyAccountSecret(acc, "totp")}
                    />
                  </span>
                {:else}
                  <span class="ov-pill-slot ov-pill-empty" data-slot="totp-empty" aria-hidden="true"></span>
                {/if}
              </div>
            </div>
          {/each}
        {/if}
      </div>
    {:else}
      <!-- 日用凭据：Wi-Fi（含纯离线 SVG 二维码） + 门禁 PIN（强制全掩码） -->
      <div class="ov-ess-layout">
        <div class="ov-ess-grid">
          {#if scopedEssentials.length === 0}
            <div class="ov-empty ov-ess-empty">
              <span>{zh ? "暂无日用凭据（Wi-Fi / 门禁 PIN / 路由器 / 设备口令）" : "No essentials yet (Wi-Fi / PIN / Router / Device)"}</span>
              <button
                type="button"
                class="ov-empty-btn"
                aria-label={zh ? "新建日用凭据" : "Add essential credential"}
                onclick={() => { essentialPopoverOpen = true; }}
              >
                <VaultIcon name="plus" size={12} />
                <span>{zh ? "新建日用凭据" : "Add Essential"}</span>
              </button>
            </div>
          {/if}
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
                {#if cred.secret_value}
                  {formatMaskedValue(cred.secret_value, maskKind, appState.maskingMode)}
                {:else if cred.has_secret || cred.secret_cold_blob_id}
                  {cred.kind === "pin" ? "••••••" : "••••••••"}
                {:else}
                  {formatMaskedValue("", maskKind, appState.maskingMode)}
                {/if}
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
                    disabled={fullMaskBlocked}
                    title={zh ? "显示纯本地离线 Wi-Fi 二维码" : "Show offline Wi-Fi QR"}
                    aria-label={zh ? `显示 ${cred.label} 二维码` : `Show ${cred.label} QR`}
                    onclick={() => { void toggleWifiQr(cred); }}
                  >
                    <VaultIcon name="sparkles" size={12} />
                    <span class="f-mono">QR</span>
                  </button>
                {/if}
              </div>
            </div>
          {/each}
        </div>

        {#if !fullMaskBlocked && activeWifiCred && activeWifiQr}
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
                onclick={() => { clearWifiQr(); }}
              >
                <VaultIcon name="close" size={13} />
              </button>
            </div>
            <div class="ov-qr-frame">
              <svg
                xmlns="http://www.w3.org/2000/svg"
                width="152"
                height="152"
                viewBox="0 0 {activeWifiQr.viewBoxSize} {activeWifiQr.viewBoxSize}"
                shape-rendering="crispEdges"
                role="img"
                aria-label={activeWifiCred.label}
              >
                <rect width={activeWifiQr.viewBoxSize} height={activeWifiQr.viewBoxSize} fill="#FFFFFF" />
                <path d={activeWifiQr.pathD} fill="#141210" />
              </svg>
            </div>
            <div class="ov-qr-foot">
              <span class="ov-qr-meta f-mono">{zh ? "本地离线矢量生成 · 0 外链" : "Offline local SVG · 0 external calls"}</span>
            </div>
          </aside>
        {/if}
      </div>
    {/if}
  </section>

  {#if activeTab === "essentials"}
    <EssentialCreatePopover
      open={essentialPopoverOpen}
      profileId={essentialTargetProfileId}
      onClose={() => { essentialPopoverOpen = false; }}
      onCreated={() => {
        clearWifiQr();
      }}
    />
  {/if}

  <!-- L3 底沿：单行安全体检信号条（同步五态处置摘要） -->
  <footer class="ov-audit-bar" data-level={overviewAuditLevel} data-overview-audit-bar="true" data-overview-needs-action={auditSummary.needsActionCount}>
    <div class="ov-audit-left">
      <span class="ov-audit-dot" data-level={overviewAuditLevel}></span>
      <span class="ov-audit-label">
        {#if auditSummary.needsActionCount > 0}
          <span class="f-mono">{zh ? `安全 ${auditReport.signal.score}` : `Score ${auditReport.signal.score}`}</span>
          <span> · {zh ? auditSummary.statusLabelZh : auditSummary.statusLabelEn} · {auditReport.signal.top_issue_label}</span>
        {:else}
          <span class="f-mono">{zh ? "安全 100" : "Score 100"}</span>
          <span> · {zh ? auditSummary.statusLabelZh : auditSummary.statusLabelEn}</span>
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
    max-width: 1000px;
    margin: 0 auto;
    padding: 16px 24px 12px;
    display: flex;
    flex-direction: column;
    gap: 12px;
    min-height: 0;
  }

  .ov-main {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    border: 1px solid var(--l-1);
    border-radius: var(--r-hero, 14px);
    background: var(--bg-2);
    box-shadow: var(--dark-ridge);
    overflow: hidden;
  }
  :global([data-theme="light"]) .ov-main {
    background: #FAF7F0;
    border: 1px solid rgba(26, 25, 23, 0.08);
    box-shadow: 0 2px 12px rgba(26, 25, 23, 0.035);
  }

  .ov-main-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 10px 16px;
    border-bottom: 1px solid var(--l-1);
    background: transparent;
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
    height: 24px;
    padding: 0 8px;
    border: none;
    border-radius: var(--r-micro, 5px);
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
    height: 26px;
    padding: 0 9px;
    border: 1px solid transparent;
    border-radius: var(--r-control, 7px);
    background: transparent;
    color: var(--t-2);
    font-size: 11.5px;
    cursor: pointer;
    transition: background-color 140ms ease, color 140ms ease;
  }
  .ov-link-btn:hover {
    background: var(--hov);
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
    gap: 14px;
    padding: 10px 16px;
    border-bottom: 1px solid var(--l-1);
    transition: background-color 140ms ease;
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
    font-size: 11px;
    padding: 0;
    border: none;
    border-radius: 0;
    color: var(--t-3);
    white-space: nowrap;
    flex-shrink: 0;
  }
  .ov-domain-tag::before {
    content: "·";
    margin-right: 6px;
    opacity: 0.55;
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
    padding: 3px 8px;
    border: none;
    border-radius: var(--r-micro, 5px);
    background: var(--bg-3);
    color: var(--t-1);
    font-size: 11.5px;
    white-space: nowrap;
  }
  .ov-auth-pill {
    font-size: 11.5px;
    padding: 0;
    border: none;
    border-radius: 0;
    color: var(--t-3);
  }
  .ov-passkey-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 3px 8px;
    border: none;
    border-radius: var(--r-micro, 5px);
    color: var(--gold);
    background: var(--act);
    font-weight: 500;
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
    height: 28px;
    min-width: 28px;
    padding: 0 8px;
    border: 1px solid transparent;
    border-radius: var(--r-control, 7px);
    background: var(--bg-3);
    color: var(--t-2);
    font-size: 11px;
    cursor: pointer;
    transition: border-color 140ms ease, color 140ms ease, background-color 140ms ease;
  }
  .ov-act-btn:hover {
    border-color: var(--gold);
    color: var(--gold);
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
  .ov-add-essential-btn {
    border-color: var(--gold);
    color: var(--gold);
    background: var(--act);
  }
  .ov-ess-empty {
    grid-column: 1 / -1;
  }
  .ov-empty-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 28px;
    padding: 0 12px;
    border: 1px solid var(--gold);
    border-radius: 5px;
    background: var(--gold);
    color: var(--gold-ink);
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
    padding: 14px;
    border: 1px solid var(--l-1);
    border-radius: var(--r-surface, 10px);
    background: var(--bg-3);
    display: flex;
    flex-direction: column;
    gap: 7px;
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
    font-size: 11px;
    padding: 2px 7px;
    border-radius: var(--r-micro, 5px);
    border: none;
    background: var(--act);
    color: var(--gold);
    font-weight: 600;
  }
  .ov-ess-sec {
    font-size: 11px;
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
    height: 26px;
    padding: 0 10px;
    border: 1px solid transparent;
    border-radius: var(--r-control, 7px);
    background: var(--bg-2);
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
    background: #FBF8F1;
    border: 1px solid rgba(26, 25, 23, 0.16);
    box-shadow: 0 4px 16px rgba(26, 25, 23, 0.08);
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
    font-size: 11px;
    color: var(--t-3);
  }

  /* L3 单行安全体检信号条 */
  .ov-audit-bar {
    flex-shrink: 0;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    height: 40px;
    padding: 0 16px;
    border: 1px solid var(--l-1);
    border-radius: var(--r-surface, 10px);
    background: var(--bg-2);
  }
  :global([data-theme="light"]) .ov-audit-bar {
    background: #FAF7F0;
    border: 1px solid rgba(26, 25, 23, 0.08);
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
    height: 26px;
    padding: 0 11px;
    border: 1px solid transparent;
    border-radius: var(--r-control, 7px);
    background: var(--bg-3);
    color: var(--t-1);
    font-size: 11.5px;
    cursor: pointer;
    flex-shrink: 0;
    transition: background-color 140ms ease, color 140ms ease, border-color 140ms ease;
  }
  .ov-audit-btn:hover {
    border-color: var(--l-g);
    color: var(--gold);
  }

  .ov-totp-inline {
    display: inline-flex;
    align-items: center;
    padding: 0 6px;
    font-size: 12px;
  }
  .ov-row-actions {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-shrink: 0;
  }
  .ov-pill-slot {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 118px;
    min-width: 118px;
    max-width: 118px;
    flex-shrink: 0;
  }
  .ov-pill-slot.ov-pill-empty {
    height: 30px;
    pointer-events: none;
  }
  :global(.ov-pill-slot > .av-secret-pill) {
    width: 100%;
    min-width: 100%;
    max-width: 100%;
    justify-content: center;
    padding-left: 8px;
    padding-right: 8px;
    white-space: nowrap;
    overflow: hidden;
  }
  .ov-totp-inline {
    display: inline-flex;
    align-items: center;
    justify-content: flex-end;
    width: 138px;
    min-width: 138px;
    max-width: 138px;
    flex-shrink: 0;
    white-space: nowrap;
  }
  .ov-totp-na {
    font-size: 12px;
    color: var(--t-4);
    padding-right: 6px;
  }
</style>
