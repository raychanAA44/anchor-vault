<!-- Anchor Vault v0.8 · R6.2 全局 3 步无键盘极速录入面板（QuickAddModal）
     100% 动态驱动：实时读取 platformRegistry.ts 与 categoryTaxonomy.ts，支持自定义平台与子类自动出现。
     Step 1 选平台（热度 BrandLogo 网格 + 6 大域微胶囊 + 检索 + 手动新建）
     Step 2 凭据与默认档案自动咬合（账密 / SSO 父账号 / 手机验证码 / Passkey + 折叠扩展）
     Step 3 一键落盘闭环 + 跳转辅助注册台
-->
<script lang="ts">
  import { onMount } from "svelte";
  import { appState, closeQuickAdd, showToast } from "../stores/appState.svelte";
  import { sharedOverlayCoordinator } from "../shared-ux/shared-ui";
  import { registerEscHandler } from "../stores/navigationStore.svelte";
  import { registerDirtyGuard } from "../lifecycle/lifecycleGuard";
  import {
    createPreviewCardOptions,
    hasTauriRuntime, quickAddAccountAsync, vaultStore } from "../stores/vaultStore.svelte";
  import {
    SERVICE_DOMAINS,
    getServiceDomainLabel,
    getSubcategoriesForDomain,
    getSubcategoryLabel,
  } from "../registry/categoryTaxonomy";
  import { getPlatformSpec, rankPlatformsByActivity } from "../registry/platformRegistry";
  import { resolvePlatformPolicyDefaults } from "../registry/platformPolicies";
  import { generatePasswordForPlatform, validatePasswordForPlatform } from "../register/password";
  import { formatMaskedValue } from "../vault/masking";
  import { formatMajorInput, getCurrencyMinorDigits, majorToMinor, SUPPORTED_CURRENCIES } from "../vault/billingLedger";
  import BrandLogo from "./shared/BrandLogo.svelte";
  import AnchoredSelect from "./shared/AnchoredSelect.svelte";
  import PaymentCardInput from "./shared/PaymentCardInput.svelte";
  import VaultIcon from "./VaultIcon.svelte";
  import type {
    AccountAuthMethod,
    BillingCycle,
    CurrencyCode,
    PlatformSpec,
    ServiceDomain,
    ServiceSubcategory,
  } from "../types";

  const zh = $derived(appState.lang === "zh");
  const isOpen = $derived(appState.quickAddContext.open);
  const isFullMask = $derived(appState.mask || appState.maskingMode === "full");
  let dialogEl = $state<HTMLElement | null>(null);

  $effect(() => {
    if (isFullMask && showPwdPlain) showPwdPlain = false;
    if (isFullMask && showTotpSeedPlain) showTotpSeedPlain = false;
  });

  $effect(() => {
    if (isOpen) {
      const tok = sharedOverlayCoordinator.pushOverlay({
        id: "quick-add-modal",
        containerEl: dialogEl,
        triggersStageRetreat: true,
        onRequestClose: closeQuickAdd,
      });
      return () => {
        sharedOverlayCoordinator.popOverlay("quick-add-modal", tok);
      };
    }
  });

  let step = $state<1 | 2>(1);
  let domainFilter = $state<"all" | ServiceDomain>("all");
  let query = $state("");
  let showAllPlatforms = $state(false);
  let saving = $state(false);
  let saveError = $state<string | null>(null);

  // Step 2 form state
  let selectedSpec = $state<PlatformSpec | null>(null);
  let customName = $state("");
  let customDomain = $state<ServiceDomain>("workspace");
  let customSub = $state<ServiceSubcategory>("productivity");
  let targetProfileId = $state("");
  let authMethod = $state<AccountAuthMethod>("password");
  let loginIdentifier = $state("");
  let passwordValue = $state("");
  let showPwdPlain = $state(false);
  let totpSeedInput = $state("");
  let showTotpSeedPlain = $state(false);
  let ssoParentId = $state("");
  let extraExpanded = $state(false);
  let paymentMethodId = $state("");
  let payEntryMode = $state<"existing" | "new">("existing");
  let paySummaryLast4 = $state("");
  let paySummaryBrand = $state("");
  let paySummaryValid = $state(false);
  let billingEnabled = $state(false);
  let billingCycle = $state<BillingCycle>("monthly");
  let billingAmountMajor = $state("20");
  let billingCurrency = $state<CurrencyCode>("USD");
  let originalLoginId = $state("");
  const billingCurrencyOptions = SUPPORTED_CURRENCIES.map((c) => ({ value: c, label: c }));
  const billingAmountStep = $derived(getCurrencyMinorDigits(billingCurrency) === 0 ? "1" : "0.01");

  function onBillingCurrencyChange(next: string) {
    const nextCurrency = next as CurrencyCode;
    const parsed = Number.parseFloat(billingAmountMajor);
    billingCurrency = nextCurrency;
    if (Number.isFinite(parsed)) {
      billingAmountMajor = formatMajorInput(majorToMinor(parsed, nextCurrency), nextCurrency);
    }
  }

  const defaultProfile = $derived(
    vaultStore.profiles.find((p) => p.is_default) ?? vaultStore.profiles[0],
  );

  const localCounts = $derived.by(() => {
    const map: Record<string, number> = {};
    for (const acc of vaultStore.quickAccounts) {
      map[acc.platform_id] = (map[acc.platform_id] ?? 0) + 1;
    }
    return map;
  });

  const allRankedPlatforms = $derived(
    rankPlatformsByActivity({
      domain: domainFilter === "all" ? undefined : domainFilter,
      query,
      localAccountCounts: localCounts,
      usageEvents: vaultStore.quickAccounts.map((a) => ({
        platform_id: a.platform_id,
        occurred_at: a.last_used_at,
        weight: Math.max(1, Math.min(5, Math.round(a.use_count / 10))),
      })),
    }),
  );
  const rankedPlatforms = $derived(
    showAllPlatforms || query.trim().length > 0
      ? allRankedPlatforms
      : allRankedPlatforms.slice(0, 12),
  );

  const ssoCandidates = $derived(
    vaultStore.quickAccounts.filter(
      (a) => a.auth_method !== "sso" && a.lifecycle_status === "active",
    ),
  );

  const profileContacts = $derived.by(() => {
    const prof = vaultStore.profiles.find((p) => p.id === targetProfileId);
    const list: string[] = [];
    const primary = prof?.ext_fields?.["primary_contact"];
    if (typeof primary === "string" && primary) list.push(primary);
    for (const e of vaultStore.entities) {
      if (e.entity_type === "email" && e.display_name && !list.includes(e.display_name)) {
        list.push(e.display_name);
      }
    }
    if (list.length === 0 && !hasTauriRuntime()) {
      list.push("ops@us-core.io", "+86 13800138000");
    }
    return list.slice(0, 4);
  });

  const pwdValidation = $derived(
    authMethod === "password" && passwordValue
      ? validatePasswordForPlatform(passwordValue, selectedSpec?.id ?? "custom", appState.lang)
      : null,
  );

  const activeSubOptions = $derived(getSubcategoriesForDomain(customDomain));

  const samePlatformCount = $derived.by(() => {
    const pid = selectedSpec?.id?.trim().toLowerCase() ?? "";
    const domains = (selectedSpec?.domains ?? []).map((d) => d.trim().toLowerCase()).filter(Boolean);
    const nameKey = (selectedSpec?.display_name ?? customName).trim().toLowerCase();
    if (!pid && !nameKey) return 0;
    const seen = new Set<string>();
    for (const acc of vaultStore.quickAccounts) {
      const aPid = (acc.platform_id ?? "").trim().toLowerCase();
      const aName = (acc.display_name ?? "").trim().toLowerCase();
      if ((pid && aPid === pid) || (nameKey && aName === nameKey)) {
        seen.add(`qa:${acc.id}`);
      }
    }
    for (const ent of vaultStore.entities) {
      if (ent.entity_type !== "platform_account" && ent.entity_type !== "cloud_account") continue;
      if (seen.has(`qa:${ent.id}`)) continue;
      const eName = (ent.display_name ?? "").trim().toLowerCase();
      const hitDomain = domains.some((d) => eName.includes(d));
      const hitName = Boolean(nameKey && (eName === nameKey || eName.startsWith(`${nameKey} `)));
      if (hitDomain || hitName) {
        seen.add(`ent:${ent.id}`);
      }
    }
    return seen.size;
  });

  function resetAndInit() {
    const ctx = appState.quickAddContext;
    targetProfileId =
      ctx.prefillProfileId ||
      (appState.activeProfileId !== "all" ? appState.activeProfileId : defaultProfile?.id ?? vaultStore.profiles[0]?.id ?? (hasTauriRuntime() ? "" : "prof_main"));
    domainFilter = "all";
    query = "";
    extraExpanded = false;
    billingEnabled = false;
    originalLoginId = "";
    paymentMethodId = "";
    payEntryMode = "existing";
    paySummaryLast4 = "";
    paySummaryBrand = "";
    paySummaryValid = false;
    passwordValue = "";
    showPwdPlain = false;
    totpSeedInput = "";
    showTotpSeedPlain = false;
    ssoParentId = ssoCandidates[0]?.id ?? "";

    if (ctx.prefillPlatformId) {
      const hit = getPlatformSpec(ctx.prefillPlatformId);
      if (hit) {
        pickPlatform(hit);
        return;
      }
    }
    selectedSpec = null;
    customName = "";
    showAllPlatforms = false;
    saving = false;
    saveError = null;
    step = 1;
  }

  $effect(() => {
    if (isOpen) {
      resetAndInit();
    }
  });

  function pickPlatform(spec: PlatformSpec) {
    selectedSpec = spec;
    customName = spec.display_name;
    customDomain = spec.domain;
    customSub = spec.subcategory;
    const def = resolvePlatformPolicyDefaults(spec);
    const paradigm = spec.primary_auth_paradigm ?? def.primary_auth_paradigm;
    if (paradigm === "passwordless_code") {
      authMethod = "email_otp";
    } else if (paradigm === "phone_sms_first") {
      authMethod = "phone_otp";
    } else if (paradigm === "sso_preferred") {
      authMethod = "sso";
    } else if (paradigm === "passkey_default") {
      authMethod = "passkey";
    } else {
      authMethod = "password";
    }
    loginIdentifier =
      authMethod === "phone_otp"
        ? (vaultStore.seedPhones[0]?.number_masked ?? (hasTauriRuntime() ? "" : "+86 13800138000"))
        : (profileContacts[0] ?? "");
    passwordValue = authMethod === "password" ? generatePasswordForPlatform(spec.id) : "";
    step = 2;
  }

  function startManualPlatform() {
    const clean = query.trim();
    if (!clean) return;
    selectedSpec = null;
    customName = clean;
    customDomain = domainFilter === "all" ? "workspace" : domainFilter;
    const subs = getSubcategoriesForDomain(customDomain);
    customSub = subs[0]?.id ?? "productivity";
    authMethod = "password";
    loginIdentifier = profileContacts[0] ?? "";
    passwordValue = generatePasswordForPlatform("custom");
    step = 2;
  }

  function handleGeneratePwd() {
    passwordValue = generatePasswordForPlatform(selectedSpec?.id ?? "custom");
  }

  // Tauri IpcError 是普通对象 { code, message, detail }，String(err) 只会得到 [object Object]。
  function formatIpcError(err: unknown): string {
    if (err instanceof Error && err.message) return err.message;
    if (typeof err === "string" && err.trim()) return err;
    if (err && typeof err === "object") {
      const e = err as { message?: unknown; code?: unknown; detail?: unknown };
      const parts = [e.message, e.code, e.detail].filter(
        (v): v is string => typeof v === "string" && v.trim().length > 0,
      );
      if (parts.length) return parts.join(" · ");
    }
    return "";
  }

  async function handleSave(): Promise<void> {
    if (saving) return;
    const name = (selectedSpec?.display_name ?? customName).trim();
    if (!name) return;
    if (authMethod === "sso" && !ssoParentId) {
      saveError = zh ? "SSO 授权模式必须选择已存在的父账号" : "Select a parent account for SSO auth";
      return;
    }
    saving = true;
    saveError = null;
    const amt = majorToMinor(parseFloat(billingAmountMajor) || 0, billingCurrency);
    try {
      await quickAddAccountAsync({
        profile_id: targetProfileId,
        platform_id: selectedSpec?.id ?? name.toLowerCase().replace(/[^a-z0-9]+/g, "-"),
        display_name: name,
        domain: selectedSpec?.domains[0] ?? "",
        service_domain: selectedSpec?.domain ?? customDomain,
        service_subcategory: selectedSpec?.subcategory ?? customSub,
        auth_method: authMethod,
        auth_provider_account_id: authMethod === "sso" ? ssoParentId : undefined,
        login_identifier: loginIdentifier,
        password_value: authMethod === "password" ? passwordValue : undefined,
        totp_seed_input: totpSeedInput.trim() || undefined,
        original_login_id: originalLoginId || undefined,
        payment_method_id: paymentMethodId || undefined,
        billing:
          billingEnabled && amt > 0
            ? {
                cycle: billingCycle,
                amount_minor: amt,
                currency: billingCurrency,
                auto_renew: true,
              }
            : undefined,
      });
      const profName = vaultStore.profiles.find((p) => p.id === targetProfileId)?.name ?? "";
      showToast(zh ? `已保存 ${name} 至 ${profName}` : `Saved ${name} to ${profName}`);
      totpSeedInput = "";
      showTotpSeedPlain = false;
      closeQuickAdd();
    } catch (err) {
      const msg = formatIpcError(err);
      saveError = zh
        ? `保存失败：${msg || "请检查金库解锁状态后重试"}`
        : "Save failed; verify vault is unlocked and retry";
    } finally {
      saving = false;
    }
  }

  function jumpToRegister() {
    closeQuickAdd();
    appState.page = "register";
  }

  onMount(() => {
    const unregEsc = registerEscHandler("quick-add-modal", () => {
      if (!appState.quickAddContext.open) return false;
      closeQuickAdd();
      return true;
    });
    const unregDirty = registerDirtyGuard(
      "quick-add-modal",
      "速录表单",
      () =>
        appState.quickAddContext.open &&
        Boolean(
          query.trim() ||
          loginIdentifier.trim() ||
          passwordValue.trim() ||
          customName.trim() ||
          step === 2,
        ),
    );
    return () => {
      unregEsc();
      unregDirty();
    };
  });
</script>

{#if isOpen}
  <div class="qa-backdrop" role="presentation" onclick={(e) => { if (e.target === e.currentTarget) closeQuickAdd(); }}>
    <div
      class="qa-modal"
      bind:this={dialogEl}
      role="dialog"
      aria-modal="true"
      tabindex="-1"
      aria-label={zh ? "2 步极速录入账号" : "2-Step Quick Add Account"}
    >
      <header class="qa-head">
        <div class="qa-head-l">
          <span class="qa-step-pill f-mono">{step === 1 ? "1 / 2" : "2 / 2"}</span>
          <h3>{step === 1 ? (zh ? "选平台 · 热度优先" : "Pick Platform") : (zh ? "凭据与档案咬合" : "Credentials & Profile")}</h3>
        </div>
        <button type="button" class="qa-close" onclick={closeQuickAdd} aria-label={zh ? "关闭" : "Close"}>
          <VaultIcon name="close" size={14} />
        </button>
      </header>

      {#if step === 1}
        <div class="qa-body" data-qa-step="1">
          <div class="qa-search-row">
            <VaultIcon name="search" size={14} />
            <input
              type="text"
              class="qa-search-input"
              bind:value={query}
              placeholder={zh ? "搜索平台或域名" : "Search platform or domain"}
            />
            {#if query}
              <button type="button" class="qa-clear-q" onclick={() => { query = ""; }}>
                <VaultIcon name="close" size={12} />
              </button>
            {/if}
          </div>

          <!-- 6 大一级聚合域微胶囊（100% 动态读取 SERVICE_DOMAINS） -->
          <div class="qa-domain-row" role="tablist" aria-label={zh ? "一级服务域" : "Service domains"}>
            <button
              type="button"
              class="qa-dom-pill"
              class:is-active={domainFilter === "all"}
              onclick={() => { domainFilter = "all"; }}
            >{zh ? "全部" : "All"}</button>
            {#each SERVICE_DOMAINS as dom (dom.id)}
              <button
                type="button"
                class="qa-dom-pill"
                class:is-active={domainFilter === dom.id}
                onclick={() => { domainFilter = dom.id; }}
              >{zh ? dom.label_zh : dom.label_en}</button>
            {/each}
          </div>

          <!-- Top 12 活跃度优先 BrandLogo 网格 -->
          {#if rankedPlatforms.length > 0}
            <div class="qa-plat-grid">
              {#each rankedPlatforms as item (item.spec.id)}
                <button
                  type="button"
                  class="qa-plat-tile"
                  data-platform={item.spec.id}
                  onclick={() => pickPlatform(item.spec)}
                >
                  <BrandLogo spec={item.spec} size="md" />
                  <div class="qa-plat-meta">
                    <span class="qa-plat-name">{item.spec.display_name}</span>
                    <span class="qa-plat-sub">{getSubcategoryLabel(item.spec.subcategory, appState.lang, item.spec.domain)}</span>
                  </div>
                </button>
              {/each}
            </div>
            {#if !query.trim() && allRankedPlatforms.length > 12}
              <div style="display:flex;justify-content:center;padding-top:6px;">
                <button
                  type="button"
                  class="qa-ghost-btn"
                  data-qa-toggle-all-platforms
                  onclick={() => { showAllPlatforms = !showAllPlatforms; }}
                >
                  {showAllPlatforms
                    ? (zh ? "收起至热门 Top 12" : "Show Top 12")
                    : (zh ? `展开全部 ${allRankedPlatforms.length} 个平台` : `Show all ${allRankedPlatforms.length} platforms`)}
                </button>
              </div>
            {/if}
          {:else if query.trim()}
            <div class="qa-manual-box">
              <BrandLogo name={query.trim()} domain={query.trim()} size="md" />
              <div class="qa-manual-info">
                <div class="qa-manual-t">{zh ? `未在内置目录命中「${query.trim()}」` : `No built-in match for "${query.trim()}"`}</div>
                <div class="qa-manual-s">{zh ? "将自动生成确定性色相微标并记入当前档案" : "Generates deterministic monogram icon automatically"}</div>
              </div>
              <button type="button" class="qa-primary-btn" onclick={startManualPlatform}>
                <VaultIcon name="plus" size={12} />
                <span>{zh ? `手动新建 "${query.trim()}"` : `Create "${query.trim()}"`}</span>
              </button>
            </div>
          {/if}
        </div>
      {:else}
        <div class="qa-body" data-qa-step="2">
          <!-- 已选平台条（单击可返 Step 1 换平台） -->
          <div class="qa-picked-bar">
            <button type="button" class="qa-picked-left" onclick={() => { step = 1; }}>
              <BrandLogo
                spec={selectedSpec ?? undefined}
                name={customName}
                domain={selectedSpec?.domains[0] ?? customName}
                size="md"
              />
              <div class="qa-picked-meta">
                <span class="qa-picked-name">{selectedSpec?.display_name ?? customName}</span>
                <span class="qa-picked-tax">
                  {getServiceDomainLabel(selectedSpec?.domain ?? customDomain, appState.lang)} · {getSubcategoryLabel(selectedSpec?.subcategory ?? customSub, appState.lang, selectedSpec?.domain ?? customDomain)}
                </span>
              </div>
            </button>

            <!-- 默认档案咬合下拉胶囊（单档案且无同平台重复时静默隐藏） -->
            {#if vaultStore.profiles.length > 1 || samePlatformCount >= 1}
              <label class="qa-prof-bind">
                <span class="qa-prof-k">{zh ? "档案" : "Profile"}</span>
                <AnchoredSelect
                  class="qa-select"
                  size="sm"
                  value={targetProfileId}
                  onchange={(v) => { targetProfileId = v; }}
                  options={vaultStore.profiles.map((prof) => ({ value: prof.id, label: prof.name }))}
                  ariaLabel={zh ? "归属档案" : "Target profile"}
                />
              </label>
            {/if}
          </div>

          {#if samePlatformCount >= 1}
            <div class="qa-iso-hint" data-qa-isolation-hint="true" role="status">
              <VaultIcon name="shield" size={13} />
              <span>
                {zh
                  ? "该平台已有存量账号，可按需启用分组隔离以防关联"
                  : "Existing account found on this platform; consider group isolation"}
              </span>
            </div>
          {/if}

          {#if !selectedSpec}
            <div class="qa-row-2">
              <label class="qa-field">
                <span>{zh ? "一级域" : "Domain"}</span>
                <AnchoredSelect
                  class="qa-input"
                  value={customDomain}
                  onchange={(v) => { customDomain = v as ServiceDomain; }}
                  options={SERVICE_DOMAINS.map((d) => ({ value: d.id, label: zh ? d.label_zh : d.label_en }))}
                  ariaLabel={zh ? "一级域" : "Domain"}
                />
              </label>
              <label class="qa-field">
                <span>{zh ? "二级子类" : "Subcategory"}</span>
                <AnchoredSelect
                  class="qa-input"
                  value={customSub}
                  onchange={(v) => { customSub = v as ServiceSubcategory; }}
                  options={activeSubOptions.map((s) => ({ value: s.id, label: zh ? s.label_zh : s.label_en }))}
                  ariaLabel={zh ? "二级子类" : "Subcategory"}
                />
              </label>
            </div>
          {/if}

          <!-- 认证方式快切芯片 -->
          <div class="qa-auth-chips" role="radiogroup" aria-label={zh ? "认证方式" : "Auth method"}>
            {#each [
              { id: "email_otp", zh: "邮箱验证码", en: "Email Code" },
              { id: "password", zh: "账密", en: "Password" },
              { id: "sso", zh: "SSO 授权", en: "SSO" },
              { id: "phone_otp", zh: "手机验证码", en: "Phone SMS" },
              { id: "passkey", zh: "Passkey", en: "Passkey" },
            ] as opt (opt.id)}
              <button
                type="button"
                class="qa-chip"
                class:is-active={authMethod === opt.id}
                data-auth-opt={opt.id}
                onclick={() => {
                  authMethod = opt.id as AccountAuthMethod;
                  if (authMethod === "password" && !passwordValue) handleGeneratePwd();
                }}
              >{zh ? opt.zh : opt.en}</button>
            {/each}
          </div>

          {#if authMethod === "sso"}
            <!-- SSO 父账号选择区（自动隐藏独立密码框） -->
            <div class="qa-sso-box" data-sso-picker="true">
              <div class="qa-sso-label">{zh ? "选择已入库的父账号建立 SSO 关联" : "Link parent account for SSO"}</div>
              <div class="qa-sso-grid">
                {#each ssoCandidates as parent (parent.id)}
                  <button
                    type="button"
                    class="qa-sso-item"
                    class:is-active={ssoParentId === parent.id}
                    onclick={() => { ssoParentId = parent.id; }}
                  >
                    <BrandLogo platformId={parent.platform_id} size="sm" />
                    <div class="qa-sso-meta">
                      <span class="qa-sso-name">{parent.display_name}</span>
                      <span class="qa-sso-id f-mono">{formatMaskedValue(parent.login_identifier, parent.login_identifier?.includes("@") ? "email" : "phone", appState.maskingMode)}</span>
                    </div>
                  </button>
                {/each}
              </div>
            </div>
          {:else}
            <!-- 登录账号 + 档案常用邮箱/手机点选快填 -->
            <div class="qa-field">
              <div class="qa-field-hd">
                <span>{zh ? "登录邮箱 / 手机号 / 用户名" : "Login Identifier"}</span>
                <div class="qa-quick-chips">
                  {#each profileContacts as c (c)}
                    <button type="button" class="qa-mini-chip f-mono" onclick={() => { loginIdentifier = c; }}>
                      {formatMaskedValue(c, c.includes("@") ? "email" : "phone", appState.maskingMode)}
                    </button>
                  {/each}
                </div>
              </div>
              <input class="qa-input f-mono" type="text" bind:value={loginIdentifier} placeholder="name@example.com" />
            </div>

            {#if authMethod === "password"}
              <div class="qa-field">
                <div class="qa-field-hd">
                  <span>{zh ? "密码" : "Password"}</span>
                  <div class="qa-quick-chips">
                    <button type="button" class="qa-mini-chip is-gold" onclick={handleGeneratePwd}>
                      <VaultIcon name="sparkles" size={11} />
                      <span>{zh ? "1 键生成合规密码" : "Generate"}</span>
                    </button>
                    <button type="button" class="qa-mini-chip" disabled={isFullMask} onclick={() => { if (!isFullMask) showPwdPlain = !showPwdPlain; }}>
                      <VaultIcon name={showPwdPlain ? "eye_off" : "eye"} size={11} />
                    </button>
                  </div>
                </div>
                <div class="qa-pwd-preview-wrap">
                  {#if appState.maskingMode === "full" || appState.mask}
                    <input class="qa-input f-mono" type="password" value={passwordValue} readonly data-qa-pwd-input />
                  {:else}
                    <input class="qa-input f-mono" type={showPwdPlain ? "text" : "password"} bind:value={passwordValue} data-qa-pwd-input />
                  {/if}
                </div>
                {#if pwdValidation}
                  <div class="qa-policy-row f-mono" class:is-ok={pwdValidation.valid}>
                    <span class="qa-policy-dot"></span>
                    <span>
                      {pwdValidation.valid
                        ? (zh ? "符合平台密码策略" : "Meets platform password policy")
                        : pwdValidation.missing.join(" · ")}
                    </span>
                  </div>
                {/if}
              </div>
            {/if}

            <div class="qa-field">
              <div class="qa-field-hd">
                <span>{zh ? "动态验证码种子（TOTP · 可选）" : "TOTP Seed (Optional)"}</span>
                <div class="qa-quick-chips">
                  <button
                    type="button"
                    class="qa-mini-chip"
                    disabled={isFullMask || appState.mask}
                    aria-label={zh ? "显隐 TOTP 种子" : "Toggle TOTP seed visibility"}
                    onclick={() => { if (!isFullMask && !appState.mask) showTotpSeedPlain = !showTotpSeedPlain; }}
                  >
                    <VaultIcon name={showTotpSeedPlain && !isFullMask && !appState.mask ? "eye_off" : "eye"} size={11} />
                  </button>
                </div>
              </div>
              <input
                class="qa-input f-mono"
                type={showTotpSeedPlain && !isFullMask && !appState.mask ? "text" : "password"}
                bind:value={totpSeedInput}
                disabled={isFullMask || appState.mask}
                placeholder={zh ? "Base32 密钥（可选，例 JBSWY3DPEHPK3PXP）" : "Base32 secret (optional, e.g. JBSWY3DPEHPK3PXP)"}
                data-qa-totp-seed-input
              />
            </div>
          {/if}

          <!-- 可选扩展默认折叠（防平铺） -->
          <div class="qa-ext-wrap">
            <button
              type="button"
              class="qa-ext-toggle"
              onclick={() => { extraExpanded = !extraExpanded; }}
              aria-expanded={extraExpanded}
            >
              <VaultIcon name={extraExpanded ? "chevron_down" : "chevron_right"} size={12} />
              <span>{zh ? "+ 关联支付 / 订阅记账 / 找回凭证" : "+ Payment / Billing / Recovery"}</span>
            </button>

            {#if extraExpanded}
              <div class="qa-ext-body">
                <div class="qa-row-2">
                  <label class="qa-field">
                    <span>{zh ? "绑定支付卡" : "Payment Card"}</span>
                    <AnchoredSelect
                      class="qa-input"
                      value={paymentMethodId}
                      onchange={(v) => { paymentMethodId = v; }}
                      options={[
                        { value: "", label: zh ? "暂不绑定" : "None" },
                        ...(hasTauriRuntime() ? vaultStore.hydratedCards.map((c) => ({ id: c.id, label: `${c.bank_name} •••• ${c.last4}` })) : createPreviewCardOptions().slice(0, 2)).map((cardOpt) => ({ value: cardOpt.id, label: cardOpt.label })),
                      ]}
                      ariaLabel={zh ? "绑定支付卡" : "Payment Card"}
                    />
                  </label>
                  <label class="qa-field">
                    <span>{zh ? "原始登录名（找回用）" : "Original Login ID"}</span>
                    <input class="qa-input f-mono" type="text" bind:value={originalLoginId} placeholder="steam_id / handle" />
                  </label>
                </div>

                <div class="qa-pay-entry" data-qa-pay-entry="true">
                  <div class="qa-pay-tabs" role="group" aria-label={zh ? "支付卡录入方式" : "Payment card entry"}>
                    <button
                      type="button"
                      class="qa-mini-chip"
                      class:is-gold={payEntryMode === "existing"}
                      onclick={() => { payEntryMode = "existing"; paySummaryLast4 = ""; paySummaryValid = false; }}
                    >{zh ? "选择已有卡" : "Existing card"}</button>
                    <button
                      type="button"
                      class="qa-mini-chip"
                      class:is-gold={payEntryMode === "new"}
                      onclick={() => { payEntryMode = "new"; }}
                    >{zh ? "录入新卡校验" : "Verify a new card"}</button>
                  </div>
                  {#if payEntryMode === "new"}
                    <PaymentCardInput
                      idPrefix="qa-pay"
                      enableCvv={false}
                      compact
                      onChange={(p) => {
                        paySummaryLast4 = p.last4;
                        paySummaryBrand = p.issuer || p.brand;
                        paySummaryValid = p.valid;
                      }}
                    />
                    {#if paySummaryValid && paySummaryLast4}
                      <div class="qa-pay-ok f-mono" role="status">
                        {paySummaryBrand} {formatMaskedValue(paySummaryLast4, "card", appState.maskingMode)} · {zh ? "本地校验通过" : "Local check passed"}
                      </div>
                    {/if}
                  {/if}
                </div>

                <div class="qa-bill-row">
                  <label class="qa-check">
                    <input type="checkbox" bind:checked={billingEnabled} />
                    <span>{zh ? "记入周期订阅账单" : "Track recurring billing"}</span>
                  </label>
                  {#if billingEnabled}
                    <div class="qa-bill-inputs">
                      <AnchoredSelect
                        class="qa-input-sm"
                        size="sm"
                        value={billingCycle}
                        onchange={(v) => { billingCycle = v as BillingCycle; }}
                        options={[
                          { value: "monthly", label: zh ? "月付" : "Monthly" },
                          { value: "yearly", label: zh ? "年付" : "Yearly" },
                          { value: "quarterly", label: zh ? "季付" : "Quarterly" },
                        ]}
                        ariaLabel={zh ? "计费周期" : "Billing cycle"}
                      />
                      <AnchoredSelect
                        class="qa-input-sm f-mono"
                        size="sm"
                        value={billingCurrency}
                        onchange={onBillingCurrencyChange}
                        options={billingCurrencyOptions}
                        ariaLabel={zh ? "计费币种" : "Billing currency"}
                      />
                      <input class="qa-input-sm f-mono" type="number" min="0" step={billingAmountStep} bind:value={billingAmountMajor} />
                    </div>
                  {/if}
                </div>
              </div>
            {/if}
          </div>
        </div>
      {/if}

      <footer class="qa-foot">
        <button type="button" class="qa-link-btn" onclick={jumpToRegister}>
          <span>{zh ? "还没注册？去辅助开号 →" : "Not registered yet? Open Register →"}</span>
        </button>

        <div class="qa-foot-r">
          {#if step === 2}
            <button type="button" class="qa-ghost-btn" onclick={() => { step = 1; }}>
              {zh ? "上一步" : "Back"}
            </button>
            {#if saveError}
              <span class="f-mono" style="font-size:11px;color:var(--err,#c45d5d);" role="alert">{saveError}</span>
            {/if}
            <button
              type="button"
              class="qa-primary-btn"
              disabled={saving || (authMethod === "sso" && !ssoParentId)}
              onclick={() => void handleSave()}
            >
              <VaultIcon name="check" size={13} />
              <span>{saving ? (zh ? "保存中…" : "Saving…") : (zh ? "保存到档案" : "Save to Profile")}</span>
            </button>
          {/if}
        </div>
      </footer>
    </div>
  </div>
{/if}

<style>
  .qa-backdrop {
    position: fixed;
    inset: 0;
    z-index: 180;
    background: rgba(10, 9, 8, 0.56);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 20px;
  }
  :global([data-theme="light"]) .qa-backdrop {
    background: rgba(26, 25, 23, 0.32);
  }

  .qa-modal {
    width: 640px;
    max-width: 96vw;
    max-height: 86vh;
    background: #1B1814;
    border: none;
    border-radius: 14px;
    box-shadow: var(--dark-ridge), 0 18px 48px rgba(0, 0, 0, 0.44);
    display: flex;
    flex-direction: column;
    overflow: hidden;
    color: var(--t-1);
  }
  :global([data-theme="light"]) .qa-modal {
    background: #FAF7F0;
    border: 1px solid rgba(26, 25, 23, 0.10);
    box-shadow: 0 12px 36px rgba(26, 25, 23, 0.12);
  }

  .qa-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 13px 18px;
    border-bottom: 1px solid var(--l-1);
  }
  .qa-iso-hint {
    display: flex;
    align-items: center;
    gap: 7px;
    padding: 7px 10px;
    border-radius: 7px;
    border: 1px solid var(--l-g);
    background: var(--act);
    color: var(--gold);
    font-size: 11.5px;
    line-height: 1.45;
  }
  .qa-head-l {
    display: flex;
    align-items: center;
    gap: 9px;
  }
  .qa-step-pill {
    font-size: 0.72rem;
    padding: 2px 7px;
    border-radius: 5px;
    border: none;
    background: var(--act);
    color: var(--gold);
    font-weight: 600;
  }
  .qa-head h3 {
    margin: 0;
    font-size: 0.96rem;
    font-weight: 700;
  }
  .qa-close {
    width: 28px;
    height: 28px;
    border: none;
    background: transparent;
    color: var(--t-3);
    border-radius: 7px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
  }
  .qa-close:hover {
    background: var(--hov);
    color: var(--t-1);
  }

  .qa-body {
    padding: 16px 18px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .qa-search-row {
    display: flex;
    align-items: center;
    gap: 8px;
    border: 1px solid transparent;
    background: var(--bg-in);
    border-radius: 7px;
    padding: 0 11px;
    height: 36px;
    color: var(--t-3);
  }
  .qa-search-row:focus-within {
    border-color: var(--gold);
  }
  .qa-search-input {
    flex: 1;
    border: none;
    background: transparent;
    color: var(--t-1);
    font-size: 0.86rem;
    outline: none;
  }
  .qa-clear-q {
    background: transparent;
    border: none;
    color: var(--t-3);
    cursor: pointer;
    padding: 2px;
  }

  .qa-domain-row {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
  }
  .qa-dom-pill {
    height: 26px;
    padding: 0 10px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: transparent;
    color: var(--t-2);
    font-size: 0.77rem;
    cursor: pointer;
  }
  .qa-dom-pill:hover {
    background: var(--hov);
    color: var(--t-1);
  }
  .qa-dom-pill.is-active {
    color: var(--gold);
    background: var(--act);
    font-weight: 600;
  }

  .qa-plat-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 8px;
  }
  .qa-plat-tile {
    display: flex;
    align-items: center;
    gap: 9px;
    padding: 9px 10px;
    border-radius: 10px;
    border: 1px solid transparent;
    background: #141210;
    box-shadow: var(--dark-ridge);
    color: var(--t-1);
    text-align: left;
    cursor: pointer;
    transition: transform 0.12s ease, background-color 0.12s ease;
  }
  .qa-plat-tile:hover {
    background: var(--hov);
    transform: translateY(-1px);
  }
  :global([data-theme="light"]) .qa-plat-tile {
    background: #F2EDE2;
    box-shadow: none;
  }
  .qa-plat-meta {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }
  .qa-plat-name {
    font-size: 0.84rem;
    font-weight: 600;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .qa-plat-sub {
    font-size: 0.72rem;
    color: var(--t-3);
  }

  .qa-manual-box {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 14px;
    border: 1px solid var(--l-g);
    border-radius: 10px;
    background: var(--bg-in);
  }
  .qa-manual-info { flex: 1; }
  .qa-manual-t { font-size: 0.86rem; font-weight: 600; }
  .qa-manual-s { font-size: 0.75rem; color: var(--t-3); margin-top: 2px; }

  .qa-picked-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 10px 12px;
    border: none;
    border-radius: 10px;
    background: var(--bg-in);
  }
  .qa-picked-left {
    display: flex;
    align-items: center;
    gap: 10px;
    background: transparent;
    border: none;
    color: var(--t-1);
    cursor: pointer;
    text-align: left;
    padding: 0;
  }
  .qa-picked-meta { display: flex; flex-direction: column; }
  .qa-picked-name { font-size: 0.9rem; font-weight: 700; }
  .qa-picked-tax { font-size: 0.74rem; color: var(--t-3); }

  .qa-prof-bind {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 0.78rem;
    color: var(--t-3);
  }
  .qa-prof-bind :global(.as-root) {
    width: auto;
  }
  .qa-auth-chips {
    display: inline-flex;
    gap: 2px;
    padding: 3px;
    border-radius: 9px;
    background: var(--bg-in);
    flex-wrap: wrap;
    align-self: flex-start;
  }
  .qa-chip {
    height: 26px;
    padding: 0 11px;
    border-radius: 6px;
    border: none;
    background: transparent;
    color: var(--t-2);
    font-size: 0.79rem;
    cursor: pointer;
  }
  .qa-chip.is-active {
    color: var(--t-1);
    background: var(--bg-3);
    font-weight: 600;
    box-shadow: var(--dark-ridge);
  }
  :global([data-theme="light"]) .qa-chip.is-active {
    color: var(--gold);
    background: #FAF7F0;
    box-shadow: 0 1px 2px rgba(26, 25, 23, 0.08);
  }

  .qa-sso-box {
    border: none;
    border-radius: 10px;
    padding: 11px 12px;
    background: var(--bg-in);
  }
  .qa-sso-label {
    font-size: 0.78rem;
    color: var(--t-3);
    margin-bottom: 8px;
  }
  .qa-sso-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }
  .qa-sso-item {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 8px 10px;
    border-radius: 8px;
    border: 1px solid transparent;
    background: var(--bg-1);
    color: var(--t-1);
    cursor: pointer;
    text-align: left;
  }
  .qa-sso-item.is-active {
    border-color: var(--l-g);
    background: var(--act);
  }
  .qa-sso-meta { display: flex; flex-direction: column; min-width: 0; }
  .qa-sso-name { font-size: 0.82rem; font-weight: 600; }
  .qa-sso-id { font-size: 0.72rem; color: var(--t-3); }

  .qa-field {
    display: flex;
    flex-direction: column;
    gap: 5px;
    font-size: 0.78rem;
    color: var(--t-3);
  }
  .qa-field-hd {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .qa-quick-chips {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
  }
  .qa-mini-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 24px;
    padding: 0 8px;
    border-radius: 6px;
    border: none;
    background: var(--bg-in);
    color: var(--t-2);
    font-size: 0.72rem;
    cursor: pointer;
  }
  .qa-mini-chip.is-gold {
    background: var(--act);
    color: var(--gold);
  }
  .qa-input {
    height: 34px;
    padding: 0 10px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: var(--bg-in);
    color: var(--t-1);
    font-size: 0.84rem;
    width: 100%;
    box-sizing: border-box;
    outline: none;
  }
  .qa-input:focus {
    border-color: var(--gold);
  }
  .qa-policy-row {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 0.72rem;
    color: var(--warn);
  }
  .qa-policy-row.is-ok { color: var(--ok); }
  .qa-policy-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: currentColor;
  }

  .qa-row-2 {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
  }

  .qa-ext-wrap {
    border-top: 1px solid var(--l-1);
    padding-top: 8px;
  }
  .qa-ext-toggle {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    background: transparent;
    border: none;
    color: var(--t-3);
    font-size: 0.79rem;
    cursor: pointer;
    padding: 2px 0;
  }
  .qa-ext-toggle:hover { color: var(--t-1); }
  .qa-ext-body {
    margin-top: 10px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .qa-pay-entry {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .qa-pay-tabs {
    display: flex;
    gap: 5px;
    flex-wrap: wrap;
  }
  .qa-pay-ok {
    font-size: 0.74rem;
    color: var(--ok);
    font-variant-numeric: tabular-nums;
  }
  .qa-bill-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }
  .qa-check {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 0.8rem;
    color: var(--t-2);
  }
  .qa-bill-inputs {
    display: flex;
    gap: 6px;
  }
  .qa-bill-inputs :global(.as-root) {
    width: 82px;
    flex: 0 0 82px;
  }
  .qa-input-sm {
    height: 28px;
    padding: 0 7px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: var(--bg-in);
    color: var(--t-1);
    font-size: 0.78rem;
    width: 82px;
    outline: none;
  }

  .qa-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 11px 18px;
    border-top: 1px solid var(--l-1);
    background: transparent;
  }
  .qa-link-btn {
    background: transparent;
    border: none;
    color: var(--gold);
    font-size: 0.8rem;
    cursor: pointer;
    padding: 0;
  }
  .qa-foot-r {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .qa-ghost-btn {
    height: 30px;
    padding: 0 13px;
    border-radius: 7px;
    border: none;
    background: var(--bg-in);
    color: var(--t-2);
    font-size: 0.82rem;
    cursor: pointer;
  }
  .qa-primary-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 30px;
    padding: 0 15px;
    border-radius: 7px;
    border: none;
    background: var(--gold);
    color: var(--gold-ink);
    font-size: 0.82rem;
    font-weight: 600;
    cursor: pointer;
  }
</style>
