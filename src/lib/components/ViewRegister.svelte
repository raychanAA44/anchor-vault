<!-- Anchor Vault v0.8 R6.5b · 注册中心模块化总控（L1 自动收折 + 2026 政策范式初始化）
     100% 保留底沿 36px 零挤压被动 OTP 捕获条（单租约 30s 复制）+ 650ms 防撞豁免 + 旧号复用 + 模板
-->
<script lang="ts">
  import { onDestroy, onMount, untrack } from "svelte";
  import { listen, type UnlistenFn } from "@tauri-apps/api/event";
  import { appState, showToast } from "../stores/appState.svelte";
  import {
    vaultStore,
    hasTauriRuntime,
    checkRegistrationCollisions,
    deriveDraftFromAccount,
    saveRegistrationTemplate,
    deleteRegistrationTemplate,
    commitQuickRegistration,
    getActiveMailOtp,
    setActiveMailOtp,
    privateCopy,
    type RegistrationDraftInput,
  } from "../stores/vaultStore.svelte";
  import {
    clipboardLease,
    claimClipboardLease,
    clearClipboardLease,
  } from "../stores/clipboardLease.svelte";
  import {
    getPlatformSpec,
    listAllPlatforms,
    registerCustomPlatform,
  } from "../registry/platformRegistry";
  import { resolvePlatformPolicyDefaults } from "../registry/platformPolicies";
  import type {
    MailOtpBannerDto,
    PlatformSpec,
    RegistrationTemplate,
    ServiceDomain,
  } from "../types";
  import PlatformLaunchpad from "./register/PlatformLaunchpad.svelte";
  import ProgressiveAssemblyForm from "./register/ProgressiveAssemblyForm.svelte";
  import BrandLogo from "./shared/BrandLogo.svelte";
  import VaultIcon from "./VaultIcon.svelte";

  const zh = $derived(appState.lang === "zh");

  function defaultSpec(): PlatformSpec {
    return getPlatformSpec("openai") ?? listAllPlatforms()[0];
  }

  function resolveInitialAuth(spec: PlatformSpec): RegistrationDraftInput["authMethod"] {
    const def = resolvePlatformPolicyDefaults(spec);
    const paradigm = spec.primary_auth_paradigm ?? def.primary_auth_paradigm;
    if (paradigm === "passwordless_code") return "email_otp";
    if (paradigm === "phone_sms_first") return "phone_otp";
    if (paradigm === "sso_preferred") return "sso";
    if (paradigm === "passkey_default") return "password";
    return "password";
  }

  function buildInitialDraft(spec: PlatformSpec): RegistrationDraftInput {
    const activeProf =
      appState.activeProfileId !== "all"
        ? appState.activeProfileId
        : (vaultStore.profiles.find((p) => p.is_default)?.id ?? "prof_main");
    const def = resolvePlatformPolicyDefaults(spec);
    const constraints = spec.verification_constraints ?? def.verification_constraints;
    const authMethod = resolveInitialAuth(spec);
    const needPhone = Boolean(constraints?.non_voip_phone) || authMethod === "phone_otp";
    const defaultPhone = needPhone ? vaultStore.seedPhones.find((p) => p.phone_line_type === "physical_sim") : undefined;

    return {
      platformId: spec.id,
      platformName: spec.display_name,
      domain: spec.domains[0] || `${spec.id}.com`,
      serviceDomain: spec.domain,
      serviceSubcategory: spec.subcategory,
      profileId: activeProf,
      authMethod,
      loginIdentifier: authMethod === "phone_otp" && defaultPhone ? defaultPhone.number_masked : "",
      passwordValue: "",
      phoneEntityId: defaultPhone?.id,
      phoneLineType: defaultPhone?.phone_line_type,
      accountRegion: ["apple", "steam", "nintendo"].includes(spec.id) ? "US" : undefined,
      billingCycle: "monthly",
      billingCurrency: "USD",
    };
  }

  let selectedSpec = $state<PlatformSpec>(defaultSpec());
  let draft = $state<RegistrationDraftInput>(buildInitialDraft(defaultSpec()));
  let launchpadCollapsed = $state(false);
  let hasPickedPlatform = $state(false);
  let collisionBypassed = $state(false);
  let lastCollisionSig = $state("");
  let focusPulse = $state(false);
  let focusPulseTimer: ReturnType<typeof setTimeout> | null = null;
  let lastHandledPulseSeq = $state(0);
  let unlistenOtp: UnlistenFn | null = null;
  let nowMs = $state(Date.now());
  let recentCreated = $state<{ id: string; name: string; domain: string; login: string }[]>([]);

  const collisions = $derived(checkRegistrationCollisions(draft));
  const collisionSig = $derived(collisions.map((c) => c.id).join("|"));

  $effect(() => {
    const sig = collisionSig;
    if (sig !== lastCollisionSig) {
      untrack(() => {
        lastCollisionSig = sig;
        collisionBypassed = false;
      });
    }
  });

  // 响应外部（如邮箱中枢 / 速录弹窗）跳入注册台的预填上下文 + 自动收折 L1
  $effect(() => {
    const ctx = appState.registerContext;
    if (ctx.focusPulseSeq > 0 && ctx.focusPulseSeq !== lastHandledPulseSeq) {
      untrack(() => {
        lastHandledPulseSeq = ctx.focusPulseSeq;
        if (ctx.prefillPlatformId) {
          const hit = getPlatformSpec(ctx.prefillPlatformId);
          if (hit) {
            selectedSpec = hit;
            draft = {
              ...buildInitialDraft(hit),
              profileId: ctx.prefillProfileId || draft.profileId,
              loginIdentifier: ctx.prefillEmail || "",
            };
            hasPickedPlatform = true;
            launchpadCollapsed = true;
          }
        } else if (ctx.prefillEmail || ctx.prefillProfileId) {
          draft = {
            ...draft,
            profileId: ctx.prefillProfileId || draft.profileId,
            loginIdentifier: ctx.prefillEmail || draft.loginIdentifier,
          };
        }
        focusPulse = true;
        if (focusPulseTimer) clearTimeout(focusPulseTimer);
        focusPulseTimer = setTimeout(() => {
          focusPulse = false;
        }, 1200);
      });
    }
  });

  function handleSelectPlatform(spec: PlatformSpec): void {
    selectedSpec = spec;
    const base = buildInitialDraft(spec);
    draft = {
      ...base,
      profileId: draft.profileId,
      loginIdentifier: base.loginIdentifier || draft.loginIdentifier,
    };
    hasPickedPlatform = true;
    launchpadCollapsed = true;
  }

  function handleManualCustom(name: string, domain: string, serviceDomain: ServiceDomain): void {
    const customId = `custom_${domain.replace(/[^a-z0-9]/gi, "_").toLowerCase()}`;
    const customSpec: PlatformSpec = {
      id: customId,
      display_name: name,
      aliases: [name.toLowerCase(), domain.toLowerCase()],
      domain: serviceDomain,
      subcategory: "other",
      brand_color: "#D4B476",
      logo_svg_path: "",
      popularity_rank: 50,
      domains: [domain],
      signup_url: `https://${domain}`,
      auth_methods: ["password", "passkey"],
      identifier_type: "email",
      password_policy: { min_length: 8, require_upper: true, require_lower: true, require_digit: true, require_symbol: false },
      default_fields: ["email", "password"],
      optional_fields: ["card", "billing", "proxy", "totp", "notes"],
      custom: true,
    };
    registerCustomPlatform(customSpec);
    handleSelectPlatform(customSpec);
    showToast(zh ? `已选定自定义平台：${name}` : `Selected custom platform: ${name}`);
  }

  function handleUpdateDraft(patch: Partial<RegistrationDraftInput>): void {
    draft = { ...draft, ...patch };
  }

  function handleReuseAccount(accountId: string): void {
    const derived = deriveDraftFromAccount(accountId);
    if (!derived) return;
    draft = { ...draft, ...derived };
    showToast(zh ? "已复用历史账号底座" : "Reused account base");
  }

  function handleApplyTemplate(tpl: RegistrationTemplate): void {
    const presetCard = tpl.preset_bindings?.card_id;
    const presetProxy = tpl.preset_bindings?.proxy_id;
    draft = {
      ...draft,
      profileId: tpl.profile_id || draft.profileId,
      paymentMethodId: presetCard || draft.paymentMethodId,
      proxyNodeLabel: presetProxy || draft.proxyNodeLabel,
    };
    showToast(zh ? `已套用模板：${tpl.name}` : `Applied template: ${tpl.name}`);
  }

  function handleSaveTemplate(name: string): void {
    const saved = saveRegistrationTemplate({
      name,
      profile_id: draft.profileId,
      card_id: draft.paymentMethodId,
      proxy_id: draft.proxyNodeLabel,
    });
    showToast(zh ? `已保存模板：${saved.name}` : `Saved template: ${saved.name}`);
  }

  function handleDeleteTemplate(tplId: string): void {
    if (deleteRegistrationTemplate(tplId)) {
      showToast(zh ? "已删除自定义模板" : "Template deleted");
    }
  }

  function handleCommit(): void {
    const record = commitQuickRegistration(draft);
    recentCreated = [
      { id: record.id, name: record.display_name, domain: record.domain ?? "", login: record.login_identifier ?? "" },
      ...recentCreated.slice(0, 4),
    ];
    showToast(zh ? `已入库：${record.display_name}` : `Committed: ${record.display_name}`);
    draft = {
      ...buildInitialDraft(selectedSpec),
      profileId: draft.profileId,
    };
    collisionBypassed = false;
  }

  const passiveOtp = $derived.by(() => {
    const live = vaultStore.activeMailOtp;
    if (live && (!live.expires_at || live.expires_at > nowMs)) {
      return {
        id: live.message_id || "otp_live",
        sender: (live.from_address.split("@")[1] || live.from_address || "mail"),
        hint: live.masked_code || "••••••",
        blobId: live.cold_blob_id || "",
        previewCode: "",
        ttlSec: live.expires_at ? Math.max(0, Math.ceil((live.expires_at - nowMs) / 1000)) : 180,
      };
    }
    if (!hasTauriRuntime()) {
      return {
        id: "mail_figma_otp",
        sender: "figma.com",
        hint: "64••18",
        blobId: "",
        previewCode: "649218",
        ttlSec: 240,
      };
    }
    return null;
  });

  const otpLeaseId = $derived(passiveOtp ? `reg:otp:${passiveOtp.id}` : "");
  const otpCopied = $derived(
    Boolean(otpLeaseId) && clipboardLease.activeId === otpLeaseId && clipboardLease.remainingSec > 0,
  );

  async function copyPassiveOtp(): Promise<void> {
    if (!passiveOtp) return;
    if (appState.mask) {
      showToast(zh ? "公共防窥态已拦截明文复制" : "Blocked in privacy mask mode");
      return;
    }
    try {
      if (hasTauriRuntime() && passiveOtp.blobId) {
        await privateCopy({ cold_blob_id: passiveOtp.blobId, ttl_secs: 30 });
      } else if (passiveOtp.previewCode && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(passiveOtp.previewCode).catch(() => {});
      }
      claimClipboardLease(otpLeaseId, 30_000);
      appState.copyPulseSeq += 1;
      appState.copyPulseTtlSecs = 30;
      showToast(zh ? "验证码已隐私复制（30s 自动清空）" : "OTP copied (30s lease)");
    } catch {
      claimClipboardLease(otpLeaseId, 30_000);
      showToast(zh ? "验证码已进入 30s 隐私租约" : "OTP lease active (30s)");
    }
  }

  onMount(() => {
    const clock = setInterval(() => {
      nowMs = Date.now();
    }, 1000);
    if (hasTauriRuntime()) {
      void getActiveMailOtp().catch(() => {});
      void listen<MailOtpBannerDto>("vault://mail-otp", (ev) => {
        if (ev.payload && !appState.locked) setActiveMailOtp(ev.payload);
      })
        .then((fn) => { unlistenOtp = fn; })
        .catch(() => {});
    }
    return () => {
      clearInterval(clock);
      unlistenOtp?.();
      unlistenOtp = null;
      if (focusPulseTimer) clearTimeout(focusPulseTimer);
    };
  });

  onDestroy(() => {
    if (focusPulseTimer) clearTimeout(focusPulseTimer);
    clearClipboardLease();
  });
</script>

<div class="reg-shell" aria-label={zh ? "注册中心" : "Register Center"} data-view-register>
  <PlatformLaunchpad
    selectedPlatformId={selectedSpec.id}
    {selectedSpec}
    collapsed={launchpadCollapsed}
    {hasPickedPlatform}
    onToggleExpand={(expanded) => { launchpadCollapsed = !expanded; }}
    onSelectPlatform={handleSelectPlatform}
    onReuseAccount={handleReuseAccount}
    onApplyTemplate={handleApplyTemplate}
    onDeleteTemplate={handleDeleteTemplate}
    onManualCustom={handleManualCustom}
  />

  <div class="reg-scroll">
    <div class="reg-body">
      <div class="reg-main-col">
        <ProgressiveAssemblyForm
          platform={selectedSpec}
          {draft}
          {collisions}
          {collisionBypassed}
          {focusPulse}
          onUpdateDraft={handleUpdateDraft}
          onBypassConfirmed={() => { collisionBypassed = true; }}
          onSaveTemplate={handleSaveTemplate}
          onCommit={handleCommit}
        />
      </div>

      {#if recentCreated.length > 0}
        <aside class="reg-recent" aria-label={zh ? "本会话新入库" : "Recently Committed"}>
          <div class="rr-head">{zh ? "本会话新入库" : "Just Committed"}</div>
          <div class="rr-list">
            {#each recentCreated as item (item.id)}
              <button
                type="button"
                class="rr-row"
                onclick={() => {
                  appState.focusVaultId = item.id;
                  appState.page = "vault";
                }}
              >
                <BrandLogo domain={item.domain} name={item.name} size="xs" />
                <span class="rr-name">{item.name}</span>
                <span class="rr-login f-mono">{item.login}</span>
              </button>
            {/each}
          </div>
        </aside>
      {/if}
    </div>
  </div>

  <!-- 底沿 36px 零挤压被动 OTP 捕获条（单租约复制） -->
  {#if passiveOtp}
    <div class="reg-otp-dock" role="status" data-reg-passive-otp>
      <div class="otp-dock-left">
        <span class="otp-dot" aria-hidden="true"></span>
        <span class="otp-dock-tag">{zh ? "被动 OTP 捕获" : "Passive OTP"}</span>
        <BrandLogo domain={passiveOtp.sender} name={passiveOtp.sender} size="xs" />
        <span class="otp-sender f-mono">{passiveOtp.sender}</span>
        <span class="otp-hint f-mono">{appState.mask ? "••••••" : passiveOtp.hint}</span>
        <span class="otp-ttl f-mono">{passiveOtp.ttlSec}s</span>
      </div>
      <button
        type="button"
        class="otp-copy-btn"
        class:copied={otpCopied}
        onclick={() => void copyPassiveOtp()}
        data-reg-otp-copy
      >
        {#if otpCopied}
          <span class="f-mono">✓ {clipboardLease.remainingSec}s</span>
        {:else}
          <VaultIcon name="copy" size={12} />
          <span>{zh ? "隐私复制" : "Copy OTP"}</span>
        {/if}
      </button>
    </div>
  {/if}
</div>

<style>
  .reg-shell {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
    background: var(--bg-0);
  }
  .reg-scroll {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
  }
  .reg-body {
    padding: 16px 18px 20px;
    display: flex;
    flex-direction: column;
    gap: 14px;
    max-width: 980px;
    width: 100%;
    margin: 0 auto;
    box-sizing: border-box;
  }
  .reg-main-col {
    width: 100%;
  }
  .reg-recent {
    padding: 10px 14px;
    border-radius: 8px;
    border: 1px solid var(--l-1);
    background: var(--bg-1);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .rr-head {
    font-size: 11px;
    font-weight: 600;
    color: var(--t-2);
  }
  .rr-list {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }
  .rr-row {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    padding: 5px 10px;
    border-radius: 6px;
    border: 1px solid var(--l-1);
    background: var(--bg-0);
    color: var(--t-1);
    font-size: 11.5px;
    cursor: pointer;
  }
  .rr-row:hover {
    border-color: var(--gold);
  }
  .rr-login {
    font-size: 10.5px;
    color: var(--t-3);
  }
  .reg-otp-dock {
    flex-shrink: 0;
    height: 36px;
    padding: 0 16px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    background: var(--bg-1);
    border-top: 1px solid var(--l-1);
  }
  .otp-dock-left {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }
  .otp-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--ok);
    flex-shrink: 0;
  }
  .otp-dock-tag {
    font-size: 11px;
    font-weight: 600;
    color: var(--gold);
    white-space: nowrap;
  }
  .otp-sender {
    font-size: 11.5px;
    color: var(--t-1);
  }
  .otp-hint {
    font-size: 12px;
    color: var(--t-1);
    letter-spacing: 0.06em;
  }
  .otp-ttl {
    font-size: 11px;
    color: var(--t-3);
  }
  .otp-copy-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 24px;
    padding: 0 10px;
    border-radius: 5px;
    border: 1px solid var(--gold);
    background: var(--gold-dim);
    color: var(--gold);
    font-size: 11px;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
  }
  .otp-copy-btn.copied {
    border-color: var(--ok);
    color: var(--ok);
    background: color-mix(in srgb, var(--ok) 12%, var(--bg-0));
  }
</style>