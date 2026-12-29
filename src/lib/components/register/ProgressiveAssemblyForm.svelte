<!-- Anchor Vault v0.8 R6.5b · 2026 政策驱动渐进式装配表单（防窥联动 + 浮层扩展 + 去文字噪音） -->
<script lang="ts">
  import { onMount } from "svelte";
  import { appState, showToast } from "../../stores/appState.svelte";
  import { registerDirtyGuard } from "../../lifecycle/lifecycleGuard";
  import {
    createPreviewCardOptions,
    createPreviewIdentityOptions,
    hasTauriRuntime,
    vaultStore,
    type RegistrationCollisionItem,
    type RegistrationDraftInput,
  } from "../../stores/vaultStore.svelte";
  import {
    generatePasswordForPlatform,
    isPasswordOptionalForPlatform,
    validatePasswordForPlatform,
  } from "../../register/password";
  import { resolvePlatformPolicyDefaults } from "../../registry/platformPolicies";
  import { formatMaskedValue } from "../../vault/masking";
  import { formatMajorInput, getCurrencyMinorDigits, majorToMinor, SUPPORTED_CURRENCIES } from "../../vault/billingLedger";
  import type { CurrencyCode, DomainExtraFieldKey, PlatformSpec } from "../../types";
  import BrandLogo from "../shared/BrandLogo.svelte";
  import PaymentCardInput from "../shared/PaymentCardInput.svelte";
  import AnchoredPopover from "../shared/AnchoredPopover.svelte";
  import AnchoredSelect from "../shared/AnchoredSelect.svelte";
  import VaultIcon from "../VaultIcon.svelte";
  import CollisionGateBar from "./CollisionGateBar.svelte";

  interface Props {
    platform: PlatformSpec | null;
    draft: RegistrationDraftInput;
    collisions: RegistrationCollisionItem[];
    collisionBypassed: boolean;
    focusPulse: boolean;
    onUpdateDraft: (patch: Partial<RegistrationDraftInput>) => void;
    onBypassConfirmed: () => void;
    onSaveTemplate: (name: string) => void;
    onCommit: () => void;
    onHoldProgress?: (progress: number) => void;
  }

  let {
    platform,
    draft,
    collisions,
    collisionBypassed,
    focusPulse,
    onUpdateDraft,
    onBypassConfirmed,
    onSaveTemplate,
    onCommit,
    onHoldProgress,
  }: Props = $props();

  const zh = $derived(appState.lang === "zh");
  const isFullMask = $derived(appState.maskingMode === "full" || appState.mask);
  const billingCurrencyOptions = SUPPORTED_CURRENCIES.map((c) => ({ value: c, label: c }));
  const billingAmountStep = $derived(
    getCurrencyMinorDigits(draft.billingCurrency ?? "USD") === 0 ? "1" : "0.01",
  );

  const policy = $derived.by(() => {
    if (!platform) return null;
    const def = resolvePlatformPolicyDefaults(platform);
    return {
      paradigm: platform.primary_auth_paradigm ?? def.primary_auth_paradigm,
      mfa: platform.mfa_policy ?? def.mfa_policy,
      recovery: platform.recovery_artifact ?? def.recovery_artifact,
      constraints: platform.verification_constraints ?? def.verification_constraints,
      domainExtras: (platform.domain_extra_fields ?? def.domain_extra_fields) as DomainExtraFieldKey[],
      redline: platform.policy_redline || def.policy_redline || "",
    };
  });

  type ExtraKey =
    | "phone"
    | "card"
    | "billing"
    | "kyc_identity_id"
    | "account_region"
    | "platform_uid"
    | "org_workspace_id"
    | "payment_pin"
    | "billing_address"
    | "proxy"
    | "backup_codes"
    | "original_login"
    | "note";

  const cardOptions = $derived(
    hasTauriRuntime()
      ? vaultStore.hydratedCards.map((c) => ({
          id: c.id,
          label: `${c.bank_name} •••• ${c.last4}${c.expired ? (zh ? "（已过期）" : " (Expired)") : ""}`,
          profileId: c.profile_id,
          expired: c.expired,
        }))
      : createPreviewCardOptions().map((c) => ({
          ...c,
          label: c.expired ? `${c.label}${zh ? "（已过期）" : " (Expired)"}` : c.label,
        })),
  );

  const identityOptions = $derived(
    hasTauriRuntime()
      ? vaultStore.hydratedIdentities.map((id) => ({
          id: id.id,
          labelZh: `${id.display_name} · ${id.doc_type}`,
          labelEn: `${id.english_name || id.display_name} · ${id.doc_type}`,
        }))
      : createPreviewIdentityOptions(),
  );

  const REGION_PRESETS = ["US", "JP", "CN", "HK", "SG", "UK"];
  const PASSKEY_PRESETS = ["MacBook Touch ID", "iCloud Keychain", "YubiKey 5C"];

  let extraOpen = $state(false);
  let manualExtras = $state<ExtraKey[]>([]);
  let linkedOpen = $state(false);
  let redlineOpen = $state(false);
  let tplSaveOpen = $state(false);
  let tplName = $state("");
  let showPwdPlain = $state(true);
  let lastPlatformId = $state("");
  let cardEntryMode = $state<"existing" | "new">("existing");
  let paySummaryLast4 = $state("");
  let paySummaryBrand = $state("");
  let paySummaryValid = $state(false);

  onMount(() =>
    registerDirtyGuard(
      "register-form",
      zh ? "注册草稿" : "Registration draft",
      () =>
        Boolean(
          draft.loginIdentifier.trim() ||
            draft.passwordValue.trim() ||
            draft.note?.trim() ||
            draft.backupCodesRaw?.trim() ||
            tplName.trim() ||
            manualExtras.length > 0,
        ),
    ),
  );

  // 切换平台时重置按需扩展菜单，确保严格按目标平台 2026 政策渐进呈现
  $effect(() => {
    const pid = platform?.id ?? draft.platformId;
    if (pid !== lastPlatformId) {
      lastPlatformId = pid;
      manualExtras = [];
      extraOpen = false;
      redlineOpen = false;
      cardEntryMode = "existing";
      paySummaryLast4 = "";
      paySummaryBrand = "";
      paySummaryValid = false;
    }
  });

  const defaultFieldSet = $derived(new Set<string>(platform?.default_fields ?? ["email", "password"]));
  const domainExtraSet = $derived(new Set<DomainExtraFieldKey>(policy?.domainExtras ?? []));

  const extraOptions = $derived.by(() => {
    const list: { key: ExtraKey; zh: string; en: string }[] = [
      { key: "phone", zh: "绑定手机号", en: "Phone Number" },
      { key: "card", zh: "支付方式", en: "Payment Card" },
      { key: "billing", zh: "订阅记账", en: "Subscription" },
      { key: "kyc_identity_id", zh: "实名身份档案", en: "KYC Identity" },
      { key: "account_region", zh: "账号地区 / 锁区", en: "Account Region" },
      { key: "platform_uid", zh: "平台 Account ID", en: "Platform Account ID" },
      { key: "org_workspace_id", zh: "Org / Workspace ID", en: "Org / Workspace ID" },
      { key: "billing_address", zh: "账单地址", en: "Billing Address" },
      { key: "proxy", zh: "代理节点", en: "Proxy Node" },
      { key: "backup_codes", zh: "2FA 恢复码", en: "2FA Backup Codes" },
      { key: "original_login", zh: "原始登录名", en: "Original Login ID" },
      { key: "note", zh: "备注", en: "Notes" },
    ];
    if (policy?.constraints?.separate_payment_pin || domainExtraSet.has("payment_pin")) {
      list.splice(4, 0, { key: "payment_pin", zh: "6 位支付 PIN", en: "6-Digit Payment PIN" });
    }
    return list;
  });

  const showPhoneField = $derived(
    Boolean(policy?.constraints?.non_voip_phone) ||
      draft.authMethod === "phone_otp" ||
      manualExtras.includes("phone") ||
      Boolean(draft.phoneEntityId),
  );

  const showRegionField = $derived(
    (domainExtraSet.has("account_region") && ["apple", "steam", "nintendo", "playstation"].includes(draft.platformId)) ||
      manualExtras.includes("account_region") ||
      Boolean(draft.accountRegion),
  );

  const showPlatformUidField = $derived(
    (domainExtraSet.has("platform_uid") && draft.platformId === "aws") ||
      manualExtras.includes("platform_uid") ||
      Boolean(draft.platformUid),
  );

  const showOrgIdField = $derived(
    manualExtras.includes("org_workspace_id") || Boolean(draft.orgWorkspaceId),
  );

  const showKycField = $derived(
    (Boolean(policy?.constraints?.real_name_kyc) && draft.serviceDomain === "finance") ||
      manualExtras.includes("kyc_identity_id") ||
      Boolean(draft.kycIdentityId),
  );

  const showPaymentPinField = $derived(
    manualExtras.includes("payment_pin") || Boolean(draft.paymentPin),
  );

  const showPasskeyField = $derived(
    draft.authMethod === "passkey" || Boolean(draft.passkeyDevice),
  );

  const showCardField = $derived(
    defaultFieldSet.has("card") ||
      defaultFieldSet.has("payment_card") ||
      manualExtras.includes("card") ||
      Boolean(draft.paymentMethodId),
  );

  const showBillingField = $derived(
    defaultFieldSet.has("billing") ||
      defaultFieldSet.has("subscription") ||
      manualExtras.includes("billing") ||
      Boolean(draft.billingAmountMinor && draft.billingAmountMinor > 0),
  );

  const showAddressField = $derived(
    defaultFieldSet.has("billing_address") ||
      manualExtras.includes("billing_address") ||
      Boolean(draft.billingAddress),
  );

  const showProxyField = $derived(
    defaultFieldSet.has("proxy") ||
      manualExtras.includes("proxy") ||
      Boolean(draft.proxyNodeLabel),
  );

  const showBackupField = $derived(
    defaultFieldSet.has("backup_codes") ||
      manualExtras.includes("backup_codes") ||
      Boolean(draft.backupCodesRaw),
  );

  const showOriginalLoginField = $derived(
    draft.platformId === "steam" ||
      manualExtras.includes("original_login") ||
      Boolean(draft.originalLoginId),
  );

  const showNoteField = $derived(
    manualExtras.includes("note") || Boolean(draft.note),
  );

  const visibleFieldCount = $derived.by(() => {
    let n = 1;
    if (draft.authMethod === "password") n += 1;
    if (draft.authMethod === "sso") n += 1;
    if (showPhoneField) n += 1;
    if (showRegionField) n += 1;
    if (showPlatformUidField) n += 1;
    if (showOrgIdField) n += 1;
    if (showKycField) n += 1;
    if (showPaymentPinField) n += 1;
    if (showPasskeyField) n += 1;
    if (showCardField) n += 1;
    if (showBillingField) n += 1;
    if (showAddressField) n += 1;
    if (showProxyField) n += 1;
    if (showBackupField) n += 1;
    if (showOriginalLoginField) n += 1;
    if (showNoteField) n += 1;
    return n;
  });

  const ssoParents = $derived(
    vaultStore.quickAccounts.filter(
      (a) =>
        a.lifecycle_status === "active" &&
        ["google", "apple", "github", "microsoft365", "microsoft"].includes((a.platform_id || "").toLowerCase()),
    ),
  );

  const profileLinkedAccounts = $derived(
    vaultStore.quickAccounts.filter(
      (a) => a.profile_id === draft.profileId && a.lifecycle_status === "active",
    ),
  );

  const pwdOptional = $derived(isPasswordOptionalForPlatform(draft.platformId));
  const pwdValidation = $derived(
    draft.authMethod === "password" && (draft.passwordValue || pwdOptional)
      ? validatePasswordForPlatform(draft.passwordValue, draft.platformId, appState.lang)
      : null,
  );

  const hasBlockingCollision = $derived(collisions.some((c) => c.level === "block"));
  const hasLoginReady = $derived(
    Boolean(draft.loginIdentifier.trim()) ||
      (draft.authMethod === "phone_otp" && Boolean(draft.phoneEntityId)),
  );
  const canCommit = $derived(hasLoginReady && (!hasBlockingCollision || collisionBypassed));

  function isExtraEnabled(key: ExtraKey): boolean {
    switch (key) {
      case "phone": return showPhoneField;
      case "card": return showCardField;
      case "billing": return showBillingField;
      case "kyc_identity_id": return showKycField;
      case "account_region": return showRegionField;
      case "platform_uid": return showPlatformUidField;
      case "org_workspace_id": return showOrgIdField;
      case "payment_pin": return showPaymentPinField;
      case "billing_address": return showAddressField;
      case "proxy": return showProxyField;
      case "backup_codes": return showBackupField;
      case "original_login": return showOriginalLoginField;
      case "note": return showNoteField;
    }
  }

  function toggleExtra(key: ExtraKey): void {
    if (manualExtras.includes(key)) {
      manualExtras = manualExtras.filter((k) => k !== key);
    } else {
      manualExtras = [...manualExtras, key];
    }
  }

  function handleGeneratePwd(): void {
    const pwd = generatePasswordForPlatform(draft.platformId);
    onUpdateDraft({ passwordValue: pwd });
  }

  async function handleCopyPwd(): Promise<void> {
    if (isFullMask || !draft.passwordValue) return;
    try {
      const res = await vaultStore.privateCopy(
        { text: draft.passwordValue, context: "vault" },
        zh ? "密码已复制" : "Copied",
        { id: "register:draft:password", durationMs: 30_000, label: "password" },
      );
      if (res?.copied !== true) {
        showToast(zh ? "复制失败" : "Copy failed");
      }
    } catch {
      showToast(zh ? "复制失败" : "Copy failed");
    }
  }

  function handlePhoneChange(phoneId: string): void {
    const ph = vaultStore.seedPhones.find((p) => p.id === phoneId);
    onUpdateDraft({
      phoneEntityId: phoneId || undefined,
      phoneLineType: ph?.phone_line_type,
      loginIdentifier:
        draft.authMethod === "phone_otp" && ph && !draft.loginIdentifier
          ? ph.number_masked
          : draft.loginIdentifier,
    });
  }

  function handleSaveTplSubmit(): void {
    const clean = tplName.trim();
    if (!clean) return;
    onSaveTemplate(clean);
    tplName = "";
    tplSaveOpen = false;
  }

  function phoneLineBadge(t: "physical_sim" | "esim" | "voip"): string {
    if (t === "physical_sim") return zh ? "实体 SIM" : "SIM";
    if (t === "esim") return "eSIM";
    return "VoIP";
  }

  const loginLabel = $derived.by(() => {
    if (draft.authMethod === "phone_otp") return zh ? "注册手机号" : "Phone";
    if (draft.authMethod === "email_otp") return zh ? "登录邮箱（验证码）" : "Email (Code)";
    return zh ? "登录邮箱 / 标识" : "Email / Login ID";
  });

  const activeProfileName = $derived(
    vaultStore.profiles.find((p) => p.id === draft.profileId)?.name ?? (zh ? "主档案" : "Primary"),
  );

  const authOptions = $derived([
    { id: "email_otp", zh: "邮箱验证码", en: "Email Code" },
    { id: "password", zh: "账密", en: "Password" },
    { id: "sso", zh: "SSO 授权", en: "SSO" },
    { id: "phone_otp", zh: "手机验证码", en: "Phone SMS" },
    { id: "passkey", zh: "Passkey", en: "Passkey" },
  ] as const);
</script>

<section
  class="asm-card"
  class:pulse={focusPulse}
  data-reg-form
  data-reg-platform-id={draft.platformId}
  data-reg-auth-method={draft.authMethod}
  data-reg-visible-fields={visibleFieldCount}
>
  <!-- 顶部：平台 BrandLogo + 政策红线微图标 + 档案锁 + 联 N 浮层 -->
  <header class="asm-head">
    <div class="asm-brand">
      <BrandLogo platformId={draft.platformId} domain={draft.domain} name={draft.platformName} size="md" />
      <div class="asm-titles">
        <div class="asm-name-row">
          <span class="asm-name">{draft.platformName}</span>
          {#if policy?.mfa === "mandatory"}
            <span class="asm-mfa-pill">{zh ? "强制 MFA" : "MFA Req"}</span>
          {/if}
          {#if policy?.redline}
            <AnchoredPopover
              open={redlineOpen}
              onClose={() => { redlineOpen = false; }}
              placement="bottom-start"
              width="300px"
              ariaLabel={zh ? "2026 平台红线" : "2026 Policy Redline"}
            >
              {#snippet trigger()}
                <button
                  type="button"
                  class="asm-info-btn"
                  onclick={() => { redlineOpen = !redlineOpen; }}
                  title={policy.redline}
                  aria-label={zh ? "查看 2026 平台防坑红线" : "View policy redline"}
                  data-reg-redline-btn
                >
                  <VaultIcon name="warn" size={11} />
                </button>
              {/snippet}
              {#snippet content()}
                <div class="redline-pop">{policy.redline}</div>
              {/snippet}
            </AnchoredPopover>
          {/if}
        </div>
        <div class="asm-domain f-mono">{draft.domain}</div>
      </div>
    </div>

    <div class="asm-meta-acts">
      <label class="asm-prof-wrap">
        <VaultIcon name="identity" size={12} />
        <AnchoredSelect
          class="asm-select"
          size="sm"
          value={draft.profileId}
          onchange={(v) => onUpdateDraft({ profileId: v })}
          options={vaultStore.profiles.map((prof) => ({ value: prof.id, label: prof.name }))}
          ariaLabel={zh ? "归属档案" : "Profile"}
          data-reg-profile-select=""
        />
      </label>

      <AnchoredPopover
        open={linkedOpen}
        onClose={() => { linkedOpen = false; }}
        placement="bottom-end"
        width="264px"
        ariaLabel={zh ? "同档案关联资产" : "Linked Profile Assets"}
      >
        {#snippet trigger()}
          <button
            type="button"
            class="asm-link-pill"
            onclick={() => { linkedOpen = !linkedOpen; }}
            data-reg-linked-btn
          >
            <span>{zh ? "联" : "Linked"}</span>
            <span class="f-mono">{profileLinkedAccounts.length}</span>
          </button>
        {/snippet}
        {#snippet content()}
          <div class="linked-pop">
            <div class="lp-pop-title">{activeProfileName} · {zh ? "同档案资产" : "Profile Assets"}</div>
            {#each profileLinkedAccounts.slice(0, 6) as acc (acc.id)}
              <div class="lp-pop-row">
                <BrandLogo platformId={acc.platform_id} domain={acc.domain} name={acc.display_name} size="xs" />
                <span class="lp-pop-name">{acc.display_name}</span>
                <span class="lp-pop-id f-mono">{formatMaskedValue(acc.login_identifier, "email", appState.maskingMode)}</span>
              </div>
            {/each}
          </div>
        {/snippet}
      </AnchoredPopover>
    </div>
  </header>

  <!-- 2026 认证范式快切行 -->
  <div class="asm-auth-row" role="radiogroup" aria-label={zh ? "登录方式" : "Auth Method"}>
    {#each authOptions as opt (opt.id)}
      {@const isRec =
        (opt.id === "passkey" && policy?.paradigm === "passkey_default") ||
        (opt.id === "email_otp" && policy?.paradigm === "passwordless_code") ||
        (opt.id === "phone_otp" && policy?.paradigm === "phone_sms_first")}
      <button
        type="button"
        class="auth-pill"
        class:active={draft.authMethod === opt.id}
        class:rec={isRec && draft.authMethod !== opt.id}
        onclick={() => onUpdateDraft({ authMethod: opt.id })}
        data-reg-auth={opt.id}
      >
        <span>{zh ? opt.zh : opt.en}</span>
        {#if isRec}
          <span class="rec-dot" aria-hidden="true"></span>
        {/if}
      </button>
    {/each}
  </div>

  <!-- 政策驱动渐进表单网格 -->
  <div class="asm-grid">
    <!-- 1. 登录标识 -->
    <div class="f-col">
      <div class="f-lbl-row">
        <label class="f-lbl" for="reg-login-input">{loginLabel}</label>
      </div>
      <input
        id="reg-login-input"
        type="text"
        class="f-in f-mono"
        value={draft.loginIdentifier}
        oninput={(e) => onUpdateDraft({ loginIdentifier: (e.currentTarget as HTMLInputElement).value })}
        placeholder={draft.authMethod === "phone_otp" ? "+86 138 0013 8000" : "ops@us-core.io"}
        data-reg-login-input
      />
    </div>

    <!-- 2a. 账密：精简无噪密码框 + 防窥 ⌘. 强联动 -->
    {#if draft.authMethod === "password"}
      <div class="f-col" data-reg-password-field>
        <div class="f-lbl-row">
          <label class="f-lbl" for="reg-pwd-input">{zh ? "密码" : "Password"}</label>
          <div class="f-lbl-acts">
            <button type="button" class="f-mini-btn" onclick={handleGeneratePwd} data-reg-gen-pwd>
              {zh ? "生成" : "Generate"}
            </button>
            <button
              type="button"
              class="f-ico-btn"
              disabled={isFullMask}
              onclick={() => { if (!isFullMask) showPwdPlain = !showPwdPlain; }}
              aria-label={zh ? "切换密码显隐" : "Toggle visibility"}
              data-reg-pwd-reveal
            >
              <VaultIcon name={isFullMask || !showPwdPlain ? "eye" : "eye_off"} size={11} />
            </button>
            <button
              type="button"
              class="f-ico-btn"
              disabled={isFullMask || !draft.passwordValue}
              onclick={() => void handleCopyPwd()}
              aria-label={zh ? "复制密码" : "Copy password"}
              data-reg-pwd-copy
            >
              <VaultIcon name="copy" size={11} />
            </button>
          </div>
        </div>
        <input
          id="reg-pwd-input"
          type={isFullMask || !showPwdPlain ? "password" : "text"}
          class="f-in f-mono"
          value={draft.passwordValue}
          oninput={(e) => onUpdateDraft({ passwordValue: (e.currentTarget as HTMLInputElement).value })}
          placeholder={zh ? "输入或自动生成" : "Enter or generate"}
          data-reg-pwd-input
        />
        {#if pwdValidation}
          <div class="pwd-check" class:ok={pwdValidation.valid}>
            <VaultIcon name={pwdValidation.valid ? "check" : "warn"} size={11} />
            <span>
              {#if pwdValidation.optional}
                {zh ? "可选" : "Optional"}
              {:else if pwdValidation.valid}
                {zh ? "合规" : "Valid"}
              {:else}
                {pwdValidation.missing.join(" · ")}
              {/if}
            </span>
          </div>
        {/if}
      </div>
    {:else if draft.authMethod === "sso"}
      <div class="f-col">
        <span class="f-lbl">{zh ? "绑定 SSO 父账号" : "Parent SSO"}</span>
        <div class="sso-chips">
          {#each ssoParents as parent (parent.id)}
            <button
              type="button"
              class="sso-chip"
              class:active={draft.authProviderAccountId === parent.id}
              onclick={() => onUpdateDraft({ authProviderAccountId: parent.id, loginIdentifier: draft.loginIdentifier || parent.login_identifier })}
              data-reg-sso-parent={parent.id}
            >
              <BrandLogo platformId={parent.platform_id} domain={parent.domain} name={parent.display_name} size="xs" />
              <span>{parent.display_name}</span>
            </button>
          {/each}
        </div>
      </div>
    {/if}

    <!-- 2b. 手机号选择槽（non_voip_phone / phone_sms_first 自动浮现） -->
    {#if showPhoneField}
      <div class="f-col" data-reg-field="phone">
        <label class="f-lbl" for="reg-phone-select">
          {policy?.constraints?.non_voip_phone
            ? (zh ? "验证手机号（须实体 SIM）" : "Phone (Physical SIM)")
            : (zh ? "绑定手机号" : "Phone")}
        </label>
        <AnchoredSelect
          id="reg-phone-select"
          class="f-in"
          value={draft.phoneEntityId ?? ""}
          onchange={(v) => handlePhoneChange(v)}
          options={[
            { value: "", label: zh ? "选择手机号…" : "Pick phone…" },
            ...vaultStore.seedPhones.map((ph) => ({ value: ph.id, label: `${ph.label} [${phoneLineBadge(ph.phone_line_type)}]` })),
          ]}
          ariaLabel={policy?.constraints?.non_voip_phone ? (zh ? "验证手机号（须实体 SIM）" : "Phone (Physical SIM)") : (zh ? "绑定手机号" : "Phone")}
          data-reg-phone-select=""
        />
      </div>
    {/if}

    <!-- 2c. Passkey 存放设备（passkey 态自动浮现） -->
    {#if showPasskeyField}
      <div class="f-col" data-reg-field="passkey_device">
        <label class="f-lbl" for="reg-pk-in">{zh ? "Passkey 存放设备" : "Passkey Device"}</label>
        <div class="quick-pill-row">
          {#each PASSKEY_PRESETS as dev (dev)}
            <button
              type="button"
              class="q-chip"
              class:active={draft.passkeyDevice === dev}
              onclick={() => onUpdateDraft({ passkeyDevice: dev })}
            >{dev}</button>
          {/each}
        </div>
      </div>
    {/if}

    <!-- 2d. 锁区 / 账号地区（Apple / Steam / Nintendo 自动浮现） -->
    {#if showRegionField}
      <div class="f-col" data-reg-field="account_region">
        <span class="f-lbl">{zh ? "账号地区 / 锁区" : "Account Region"}</span>
        <div class="quick-pill-row">
          {#each REGION_PRESETS as rg (rg)}
            <button
              type="button"
              class="q-chip f-mono"
              class:active={draft.accountRegion === rg}
              onclick={() => onUpdateDraft({ accountRegion: rg })}
            >{rg}</button>
          {/each}
        </div>
      </div>
    {/if}

    <!-- 2e. 平台 Account ID（AWS 12 位 ID） -->
    {#if showPlatformUidField}
      <div class="f-col" data-reg-field="platform_uid">
        <label class="f-lbl" for="reg-uid-in">{draft.platformId === "aws" ? "AWS 12 位 Account ID" : (zh ? "平台 UID" : "Platform UID")}</label>
        <input
          id="reg-uid-in"
          type="text"
          class="f-in f-mono"
          value={draft.platformUid ?? ""}
          oninput={(e) => onUpdateDraft({ platformUid: (e.currentTarget as HTMLInputElement).value })}
          placeholder="123456789012"
        />
      </div>
    {/if}

    <!-- 2f. 实名身份档案（金融支付域自动浮现） -->
    {#if showKycField}
      <div class="f-col" data-reg-field="kyc_identity_id">
        <label class="f-lbl" for="reg-kyc-select">{zh ? "实名身份档案" : "KYC Identity"}</label>
        <AnchoredSelect
          id="reg-kyc-select"
          class="f-in"
          value={draft.kycIdentityId ?? ""}
          onchange={(v) => onUpdateDraft({ kycIdentityId: v || undefined })}
          options={[
            { value: "", label: zh ? "暂未关联" : "Not linked" },
            ...identityOptions.map((idOpt) => ({ value: idOpt.id, label: zh ? idOpt.labelZh : idOpt.labelEn })),
          ]}
          ariaLabel={zh ? "实名身份档案" : "KYC Identity"}
          data-reg-kyc-select=""
        />
      </div>
    {/if}

    <!-- 2g. Org / Workspace ID -->
    {#if showOrgIdField}
      <div class="f-col" data-reg-field="org_workspace_id">
        <label class="f-lbl" for="reg-org-in">Org / Workspace ID</label>
        <input
          id="reg-org-in"
          type="text"
          class="f-in f-mono"
          value={draft.orgWorkspaceId ?? ""}
          oninput={(e) => onUpdateDraft({ orgWorkspaceId: (e.currentTarget as HTMLInputElement).value })}
          placeholder="org-xxxxxxxx"
        />
      </div>
    {/if}

    <!-- 2h. 6 位支付 PIN（强制全掩码） -->
    {#if showPaymentPinField}
      <div class="f-col" data-reg-field="payment_pin">
        <label class="f-lbl" for="reg-pin-in">{zh ? "6 位支付 PIN" : "6-Digit Payment PIN"}</label>
        <input
          id="reg-pin-in"
          type="password"
          inputmode="numeric"
          maxlength="6"
          class="f-in f-mono"
          value={draft.paymentPin ?? ""}
          oninput={(e) => onUpdateDraft({ paymentPin: (e.currentTarget as HTMLInputElement).value.replace(/\D/g, "").slice(0, 6) })}
          placeholder="••••••"
          data-reg-pin-input
        />
      </div>
    {/if}

    <!-- 3. 支付卡 -->
    {#if showCardField}
      <div class="f-col" data-reg-field="card">
        <label class="f-lbl" for="reg-card-select">{zh ? "绑定扣款卡" : "Payment Card"}</label>
        <AnchoredSelect
          id="reg-card-select"
          class="f-in"
          value={draft.paymentMethodId ?? ""}
          onchange={(v) => onUpdateDraft({ paymentMethodId: v || undefined })}
          options={[
            { value: "", label: zh ? "暂不绑定" : "None" },
            ...cardOptions.map((c) => ({ value: c.id, label: c.label })),
          ]}
          ariaLabel={zh ? "绑定扣款卡" : "Payment Card"}
          data-reg-card-select=""
        />
        <div class="quick-pill-row" role="group" aria-label={zh ? "支付卡录入方式" : "Payment card entry"}>
          <button
            type="button"
            class="q-chip"
            class:active={cardEntryMode === "existing"}
            onclick={() => { cardEntryMode = "existing"; paySummaryLast4 = ""; paySummaryValid = false; }}
          >{zh ? "选择已有卡" : "Existing card"}</button>
          <button
            type="button"
            class="q-chip"
            class:active={cardEntryMode === "new"}
            onclick={() => { cardEntryMode = "new"; }}
          >{zh ? "新增/校对卡面" : "New / verify card"}</button>
        </div>
        {#if cardEntryMode === "new"}
          <PaymentCardInput
            idPrefix="reg-pay"
            enableCvv={true}
            onChange={(p) => {
              paySummaryLast4 = p.last4;
              paySummaryBrand = p.issuer || p.brand;
              paySummaryValid = p.valid;
            }}
          />
          {#if paySummaryValid && paySummaryLast4}
            <span class="pay-ok f-mono" role="status">
              {paySummaryBrand} {formatMaskedValue(paySummaryLast4, "card", appState.maskingMode)} · {zh ? "本地校验通过" : "Local check passed"}
            </span>
          {/if}
        {/if}
      </div>
    {/if}

    <!-- 4. 订阅记账 -->
    {#if showBillingField}
      <div class="f-col" data-reg-field="billing">
        <span class="f-lbl">{zh ? "订阅记账" : "Subscription"}</span>
        <div class="bill-inline">
          <AnchoredSelect
            class="f-in"
            value={draft.billingCycle ?? "monthly"}
            onchange={(v) => onUpdateDraft({ billingCycle: v as RegistrationDraftInput["billingCycle"] })}
            options={[
              { value: "monthly", label: zh ? "月付" : "Monthly" },
              { value: "quarterly", label: zh ? "季付" : "Quarterly" },
              { value: "yearly", label: zh ? "年付" : "Yearly" },
              { value: "one_time", label: zh ? "买断" : "One-time" },
            ]}
            ariaLabel={zh ? "计费周期" : "Billing cycle"}
          />
          <AnchoredSelect
            class="f-in"
            value={draft.billingCurrency ?? "USD"}
            onchange={(v) => onUpdateDraft({ billingCurrency: v as CurrencyCode })}
            options={billingCurrencyOptions}
            ariaLabel={zh ? "计费币种" : "Billing currency"}
          />
          <input
            type="number"
            min="0"
            step={billingAmountStep}
            class="f-in f-mono"
            value={draft.billingAmountMinor ? formatMajorInput(draft.billingAmountMinor, draft.billingCurrency ?? "USD") : ""}
            oninput={(e) => {
              const v = parseFloat((e.currentTarget as HTMLInputElement).value);
              onUpdateDraft({ billingAmountMinor: Number.isFinite(v) && v > 0 ? majorToMinor(v, draft.billingCurrency ?? "USD") : undefined });
            }}
            placeholder="20.00"
          />
        </div>
      </div>
    {/if}

    <!-- 5. 其余按需扩展项 -->
    {#if showAddressField}
      <div class="f-col" data-reg-field="billing_address">
        <label class="f-lbl" for="reg-addr-in">{zh ? "账单地址" : "Billing Address"}</label>
        <input
          id="reg-addr-in"
          type="text"
          class="f-in"
          value={draft.billingAddress ?? ""}
          oninput={(e) => onUpdateDraft({ billingAddress: (e.currentTarget as HTMLInputElement).value })}
          placeholder="131 Continental Dr, Newark, DE"
        />
      </div>
    {/if}

    {#if showProxyField}
      <div class="f-col" data-reg-field="proxy">
        <label class="f-lbl" for="reg-proxy-in">{zh ? "代理节点" : "Proxy Node"}</label>
        <input
          id="reg-proxy-in"
          type="text"
          class="f-in f-mono"
          value={draft.proxyNodeLabel ?? ""}
          oninput={(e) => onUpdateDraft({ proxyNodeLabel: (e.currentTarget as HTMLInputElement).value })}
          placeholder="US-LA-Residential-01"
        />
      </div>
    {/if}

    {#if showOriginalLoginField}
      <div class="f-col" data-reg-field="original_login">
        <label class="f-lbl" for="reg-orig-in">
          {draft.platformId === "steam"
            ? (zh ? "不可改 Account Name" : "Immutable Account Name")
            : (zh ? "原始登录名" : "Original Login ID")}
        </label>
        <input
          id="reg-orig-in"
          type="text"
          class="f-in f-mono"
          value={draft.originalLoginId ?? ""}
          oninput={(e) => onUpdateDraft({ originalLoginId: (e.currentTarget as HTMLInputElement).value })}
          placeholder={zh ? "找回用原始名" : "Original handle"}
        />
      </div>
    {/if}

    {#if showBackupField}
      <div class="f-col f-span-2" data-reg-field="backup_codes">
        <label class="f-lbl" for="reg-backup-in">{zh ? "2FA 恢复码" : "2FA Backup Codes"}</label>
        <textarea
          id="reg-backup-in"
          rows="2"
          class="f-area f-mono"
          value={draft.backupCodesRaw ?? ""}
          oninput={(e) => onUpdateDraft({ backupCodesRaw: (e.currentTarget as HTMLTextAreaElement).value })}
          placeholder="A1B2-C3D4"
        ></textarea>
      </div>
    {/if}

    {#if showNoteField}
      <div class="f-col f-span-2" data-reg-field="note">
        <label class="f-lbl" for="reg-note-in">{zh ? "备注" : "Notes"}</label>
        <input
          id="reg-note-in"
          type="text"
          class="f-in"
          value={draft.note ?? ""}
          oninput={(e) => onUpdateDraft({ note: (e.currentTarget as HTMLInputElement).value })}
          placeholder={zh ? "记录环境、申诉线索" : "Optional note"}
        />
      </div>
    {/if}
  </div>

  <!-- + 扩展配置收口为轻量 AnchoredPopover 勾选清单（消灭常驻灰框墙） -->
  <div class="asm-extras-bar">
    <AnchoredPopover
      open={extraOpen}
      onClose={() => { extraOpen = false; }}
      placement="bottom-start"
      width="230px"
      ariaLabel={zh ? "按需扩展配置" : "Optional Fields"}
    >
      {#snippet trigger()}
        <button
          type="button"
          class="extra-trigger"
          onclick={() => { extraOpen = !extraOpen; }}
          data-reg-extra-trigger
        >
          <span>{zh ? "+ 扩展配置" : "+ Add Field"}</span>
          <VaultIcon name={extraOpen ? "chevron_down" : "chevron_right"} size={11} />
        </button>
      {/snippet}
      {#snippet content()}
        <div class="extra-pop" data-reg-extra-menu>
          {#each extraOptions as ex (ex.key)}
            {@const checked = isExtraEnabled(ex.key)}
            <label class="extra-row" data-extra-toggle={ex.key}>
              <input
                type="checkbox"
                {checked}
                onchange={() => toggleExtra(ex.key)}
              />
              <span>{zh ? ex.zh : ex.en}</span>
            </label>
          {/each}
        </div>
      {/snippet}
    </AnchoredPopover>
  </div>

  <!-- 防撞车与 2026 政策风控阻断条 -->
  <CollisionGateBar
    issues={collisions}
    bypassed={collisionBypassed}
    policyRedline={policy?.redline}
    {onBypassConfirmed}
    {onHoldProgress}
    onRegeneratePassword={handleGeneratePwd}
    onLinkKyc={() => {
      if (!manualExtras.includes("kyc_identity_id")) {
        manualExtras = [...manualExtras, "kyc_identity_id"];
      }
      if (!draft.kycIdentityId && identityOptions[0]) {
        onUpdateDraft({ kycIdentityId: identityOptions[0].id });
      }
    }}
  />

  <!-- 底部操作栏（已清除重复回声文案） -->
  <footer class="asm-foot">
    <div class="asm-foot-left">
      {#if tplSaveOpen}
        <div class="tpl-save-inline">
          <input
            type="text"
            class="f-in"
            bind:value={tplName}
            placeholder={zh ? "模板名称" : "Template name"}
            data-reg-tpl-name-input
          />
          <button type="button" class="f-mini-btn gold" onclick={handleSaveTplSubmit} data-reg-tpl-save-confirm>
            {zh ? "保存" : "Save"}
          </button>
          <button type="button" class="f-mini-btn" onclick={() => { tplSaveOpen = false; }}>
            {zh ? "取消" : "Cancel"}
          </button>
        </div>
      {:else}
        <button type="button" class="f-mini-btn" onclick={() => { tplSaveOpen = true; }} data-reg-save-tpl-btn>
          {zh ? "存为模板" : "Save Template"}
        </button>
      {/if}
    </div>

    <button
      type="button"
      class="commit-btn"
      disabled={!canCommit}
      onclick={onCommit}
      data-reg-commit-btn
    >
      <VaultIcon name="check" size={13} />
      <span>{zh ? "确认注册并入库" : "Commit to Vault"}</span>
    </button>
  </footer>
</section>

<style>
  .asm-card {
    display: flex;
    flex-direction: column;
    gap: 14px;
    padding: 18px 20px;
    border-radius: 14px;
    border: none;
    background: var(--bg-1);
    box-shadow: var(--dark-ridge);
    transition: opacity 180ms ease;
  }
  :global([data-theme="light"]) .asm-card {
    box-shadow: 0 1px 3px rgba(26, 25, 23, 0.045);
  }
  .asm-card.pulse {
    box-shadow: inset 0 0 0 1.5px var(--gold);
  }
  .asm-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }
  .asm-brand {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .asm-titles {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .asm-name-row {
    display: inline-flex;
    align-items: center;
    gap: 7px;
  }
  .asm-name {
    font-size: 14.5px;
    font-weight: 600;
    color: var(--t-1);
  }
  .asm-mfa-pill {
    font-size: 11px;
    font-weight: 600;
    padding: 1px 6px;
    border-radius: 5px;
    border: none;
    background: var(--act);
    color: var(--gold);
  }
  .asm-info-btn {
    width: 22px;
    height: 22px;
    border-radius: 6px;
    border: 1px solid transparent;
    background: transparent;
    color: var(--t-3);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    padding: 0;
  }
  .asm-info-btn:hover {
    background: var(--hov);
    color: var(--gold);
  }
  .redline-pop {
    padding: 8px 10px;
    font-size: 11.5px;
    color: var(--t-1);
    line-height: 1.45;
  }
  .asm-domain {
    font-size: 11px;
    color: var(--t-3);
  }
  .asm-meta-acts {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .asm-prof-wrap {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 0 9px;
    height: 28px;
    border-radius: 7px;
    border: 1px solid transparent;
    background-color: #0D0C0A;
    color: var(--t-2);
    transition: border-color 140ms ease;
  }
  :global([data-theme="light"]) .asm-prof-wrap {
    background-color: #EAE4D8;
  }
  .asm-prof-wrap:focus-within {
    border-color: var(--gold);
  }
  .asm-prof-wrap :global(.as-root) {
    width: auto;
  }
  .asm-prof-wrap :global(.as-trigger) {
    height: 24px;
    padding: 0 2px;
    border-color: transparent;
    background: transparent;
  }
  .asm-link-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 28px;
    padding: 0 10px;
    border-radius: 7px;
    border: 1px solid transparent;
    background-color: transparent;
    color: var(--t-2);
    font-size: 11px;
    cursor: pointer;
    transition: background-color 140ms ease, color 140ms ease;
  }
  .asm-link-pill:hover {
    background: var(--hov);
    color: var(--gold);
  }
  .linked-pop {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 8px 10px;
  }
  .lp-pop-title {
    font-size: 11px;
    font-weight: 600;
    color: var(--t-2);
    padding-bottom: 4px;
    border-bottom: 1px solid var(--l-1);
  }
  .lp-pop-row {
    display: flex;
    align-items: center;
    gap: 7px;
    font-size: 11px;
  }
  .lp-pop-name {
    color: var(--t-1);
    font-weight: 500;
    white-space: nowrap;
  }
  .lp-pop-id {
    color: var(--t-3);
    margin-left: auto;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  /* 2026 Segmented Track (9px recessed trough + 6px active thumb) */
  .asm-auth-row {
    display: inline-flex;
    align-items: center;
    gap: 2px;
    padding: 3px;
    border-radius: 9px;
    background: #0D0C0A;
    flex-wrap: wrap;
    align-self: flex-start;
  }
  :global([data-theme="light"]) .asm-auth-row {
    background: #EAE4D8;
  }
  .auth-pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 26px;
    padding: 0 11px;
    border-radius: 6px;
    border: 1px solid transparent;
    background-color: transparent;
    color: var(--t-2);
    font-size: 11.5px;
    cursor: pointer;
    transition: background-color 140ms ease, color 140ms ease;
  }
  .auth-pill:hover {
    color: var(--t-1);
  }
  .auth-pill.active {
    background: var(--bg-3);
    color: var(--t-1);
    font-weight: 600;
    box-shadow: var(--dark-ridge), 0 1px 2px rgba(0, 0, 0, 0.22);
  }
  :global([data-theme="light"]) .auth-pill.active {
    background: var(--bg-3);
    color: var(--gold);
    box-shadow: 0 1px 2px rgba(26, 25, 23, 0.08);
  }
  .auth-pill.rec {
    border-color: transparent;
  }
  .rec-dot {
    width: 5px;
    height: 5px;
    border-radius: 50%;
    background: var(--gold);
  }
  .asm-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 12px 14px;
  }
  .f-col {
    display: flex;
    flex-direction: column;
    gap: 5px;
    min-width: 0;
  }
  .f-span-2 {
    grid-column: span 2;
  }
  .f-lbl-row {
    height: 26px;
    min-height: 26px;
    display: flex;
    align-items: center;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .f-lbl-acts {
    display: inline-flex;
    align-items: center;
    gap: 3px;
  }
  .f-lbl {
    font-size: 11px;
    font-weight: 500;
    color: var(--t-3);
  }
  /* 2026 Recessed Well */
  .f-in,
  .f-area {
    width: 100%;
    border-radius: 7px;
    border: 1px solid transparent;
    background-color: #0D0C0A;
    color: var(--t-1);
    font-size: 12px;
    padding: 6px 10px;
    outline: none;
    box-sizing: border-box;
    transition: border-color 140ms ease;
  }
  :global([data-theme="light"]) .f-in,
  :global([data-theme="light"]) .f-area {
    background-color: #EAE4D8;
  }
  .f-in {
    height: 32px;
  }
  .f-in:focus,
  .f-area:focus {
    border-color: var(--gold);
  }
  .f-ico-btn {
    width: 24px;
    height: 22px;
    border-radius: 5px;
    border: none;
    background-color: transparent;
    color: var(--t-3);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    padding: 0;
    transition: background-color 140ms ease, color 140ms ease;
  }
  .f-ico-btn:hover:not(:disabled) {
    background: var(--hov);
    color: var(--gold);
  }
  .f-ico-btn:disabled {
    opacity: 0.35;
    cursor: not-allowed;
  }
  .quick-pill-row {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
    min-height: 30px;
  }
  .q-chip {
    height: 26px;
    padding: 0 9px;
    border-radius: 7px;
    border: 1px solid transparent;
    background-color: #0D0C0A;
    color: var(--t-2);
    font-size: 11px;
    cursor: pointer;
    transition: background-color 140ms ease, color 140ms ease;
  }
  :global([data-theme="light"]) .q-chip {
    background-color: #EAE4D8;
  }
  .q-chip:hover {
    color: var(--t-1);
  }
  .q-chip.active {
    background: var(--act);
    color: var(--gold);
    font-weight: 600;
  }
  .pay-ok {
    font-size: 11px;
    color: var(--ok);
    font-variant-numeric: tabular-nums;
  }
  .bill-inline {
    display: grid;
    grid-template-columns: 1fr 78px 1fr;
    gap: 6px;
  }
  .pwd-check {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 11px;
    color: var(--warn);
  }
  .pwd-check.ok {
    color: var(--ok);
  }
  .sso-chips {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .sso-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 30px;
    padding: 0 10px;
    border-radius: 7px;
    border: 1px solid transparent;
    background-color: #0D0C0A;
    color: var(--t-1);
    font-size: 11.5px;
    cursor: pointer;
  }
  :global([data-theme="light"]) .sso-chip {
    background-color: #EAE4D8;
  }
  .sso-chip.active {
    border-color: var(--l-g);
    background: var(--act);
    color: var(--gold);
  }
  .asm-extras-bar {
    display: flex;
    align-items: center;
    padding-top: 2px;
  }
  .extra-trigger {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 26px;
    padding: 0 10px;
    border-radius: 7px;
    border: 1px solid transparent;
    background-color: transparent;
    color: var(--t-2);
    font-size: 11px;
    cursor: pointer;
  }
  .extra-trigger:hover {
    background: var(--hov);
    color: var(--gold);
  }
  .extra-pop {
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding: 6px 8px;
    max-height: 240px;
    overflow-y: auto;
  }
  .extra-row {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 5px 7px;
    border-radius: 6px;
    font-size: 11.5px;
    color: var(--t-1);
    cursor: pointer;
  }
  .extra-row:hover {
    background: var(--hov);
  }
  .asm-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding-top: 12px;
    border-top: 1px solid var(--l-1);
  }
  .asm-foot-left {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }
  .tpl-save-inline {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .tpl-save-inline .f-in {
    width: 170px;
    height: 28px;
  }
  .f-mini-btn {
    height: 26px;
    padding: 0 9px;
    border-radius: 7px;
    border: 1px solid transparent;
    background-color: transparent;
    color: var(--t-2);
    font-size: 11px;
    cursor: pointer;
    white-space: nowrap;
  }
  .f-mini-btn:hover {
    background: var(--hov);
    color: var(--gold);
  }
  .f-mini-btn.gold {
    background: var(--act);
    color: var(--gold);
    font-weight: 500;
  }
  .commit-btn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 34px;
    padding: 0 18px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: var(--gold);
    color: var(--gold-ink);
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
  }
  .commit-btn:disabled {
    opacity: 0.42;
    cursor: not-allowed;
  }
</style>
