<!-- Anchor Vault v0.8 R6.5b · 注册中心模块化总控（L1 自动收折 + 2026 政策范式初始化）
     100% 保留底沿 36px 零挤压被动 OTP 捕获条（单租约 30s 复制）+ 650ms 防撞豁免 + 旧号复用 + 模板
-->
<script lang="ts">
  import { onDestroy, onMount, untrack } from "svelte";
  import { listen, type UnlistenFn } from "@tauri-apps/api/event";
  import { appState, showPrivacyMaskBlockedToast, showToast } from "../stores/appState.svelte";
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
    importEml,
    upsertEntity,
    setVaultSubView,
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
  import RegisterCartridgePreview from "./register/RegisterCartridgePreview.svelte";
  import { dispatchBehavior } from "../shared-ux/shared-ui";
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
  let recentCreated = $state<{ id: string; name: string; domain: string; login: string; isPaid?: boolean }[]>([]);
  let holdProgress = $state(0);
  let commitPulseSeq = $state(0);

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

  const PAID_SUBCATEGORIES = new Set([
    "ai",
    "productivity",
    "video",
    "music",
    "cloud_host",
    "network_domain",
    "tools",
    "code",
  ]);
  let noMailTipDismissed = $state(false);
  let emlImporting = $state(false);
  let emlInputEl = $state<HTMLInputElement | null>(null);

  async function handleLoadLocalEml(ev: Event): Promise<void> {
    const input = ev.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    input.value = "";
    if (!file) return;
    emlImporting = true;
    try {
      const rawText = await file.text();
      if (!rawText.trim()) {
        showToast(zh ? "所选邮件文件为空" : "Selected email file is empty");
        return;
      }
      if (!hasTauriRuntime()) {
        showToast(
          zh
            ? "预览态已读取本地邮件，连接桌面端即可自动提取验证码"
            : "Local mail loaded; connect desktop to extract code",
        );
        return;
      }
      let mailboxId = vaultStore.entities.find((e) => e.entity_type === "email")?.id ?? "";
      if (!mailboxId) {
        const candidate = draft.loginIdentifier.trim();
        const addr = candidate.includes("@") ? candidate : "local-inbox@offline.local";
        const created = await upsertEntity({
          display_name: addr,
          attributes: { kind: "email", address: addr, provider: "local_offline" },
        });
        mailboxId = created.id;
      }
      const res = await importEml({
        mailbox_entity_id: mailboxId,
        filename: file.name,
        raw_eml_text: rawText,
      });
      if (!res) {
        showToast(zh ? "本地邮件导入失败，请确认文件格式" : "Failed to import local email");
        return;
      }
      await getActiveMailOtp().catch(() => {});
      showToast(zh ? "已解析本地验证邮件，可在底沿一键复制验证码" : "Verification email parsed");
    } catch {
      showToast(zh ? "本地邮件解析失败" : "Failed to parse local email");
    } finally {
      emlImporting = false;
    }
  }

  function handleCommit(): void {
    const record = commitQuickRegistration(draft);
    commitPulseSeq += 1;
    dispatchBehavior("settle", { gestureId: `register:commit:${commitPulseSeq}`, target: record.id });
    const isPaid = PAID_SUBCATEGORIES.has(selectedSpec.subcategory);
    recentCreated = [
      { id: record.id, name: record.display_name, domain: record.domain ?? "", login: record.login_identifier ?? "", isPaid },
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

  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");
  const otpLeaseId = $derived(passiveOtp ? `reg:otp:${passiveOtp.id}` : "");
  const otpCopied = $derived(
    Boolean(otpLeaseId) && clipboardLease.activeId === otpLeaseId && clipboardLease.remainingSec > 0,
  );

  async function copyPassiveOtp(): Promise<void> {
    if (!passiveOtp) return;
    if (fullMaskBlocked) {
      showPrivacyMaskBlockedToast("复制验证码", "copying verification code");
      return;
    }
    try {
      let copied = false;
      if (hasTauriRuntime()) {
        if (passiveOtp.blobId) {
          const res = await privateCopy({ cold_blob_id: passiveOtp.blobId, ttl_secs: 30 });
          copied = Boolean(res);
        } else if (passiveOtp.previewCode) {
          const res = await privateCopy({
            text: passiveOtp.previewCode,
            target_field: "mail_otp",
            action: "private_copy",
            context: "registration",
            ttl_secs: 30,
          });
          copied = Boolean(res);
        }
      } else if (passiveOtp.previewCode) {
        const res = await privateCopy({
          text: passiveOtp.previewCode,
          target_field: "mail_otp",
          action: "private_copy",
          context: "registration",
          ttl_secs: 30,
        });
        copied = Boolean(res);
      }
      if (!copied) {
        showToast(zh ? "验证码复制失败" : "Failed to copy OTP");
        return;
      }
      claimClipboardLease(otpLeaseId, 30_000);
      appState.copyPulseSeq += 1;
      appState.copyPulseTtlSecs = 30;
      showToast(zh ? "验证码已隐私复制（30s 自动清空）" : "OTP copied (30s lease)");
    } catch {
      showToast(zh ? "验证码复制失败" : "Failed to copy OTP");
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

  {#if vaultStore.mailChannels.length === 0 && !noMailTipDismissed && !passiveOtp}
    <div class="reg-nomail-lane" data-reg-no-mail-lane="true" role="status">
      <span class="reg-nomail-text">
        {zh
          ? "未配置邮箱也能直接排雷建档；收码时可随时拖入本地验证邮件"
          : "Pre-check & save works without email; drop a local verification email anytime"}
      </span>
      <input
        bind:this={emlInputEl}
        type="file"
        accept=".eml,message/rfc822"
        class="reg-nomail-file"
        onchange={(ev) => void handleLoadLocalEml(ev)}
      />
      <div class="reg-nomail-acts">
        <button
          type="button"
          class="btn btn-xs btn-gold"
          disabled={emlImporting}
          onclick={() => emlInputEl?.click()}
        >
          {emlImporting ? (zh ? "解析中" : "Loading") : (zh ? "导入邮件" : "Load Mail")}
        </button>
        <button
          type="button"
          class="btn btn-xs"
          onclick={() => { noMailTipDismissed = true; }}
        >
          {zh ? "稍后绑定" : "Later"}
        </button>
      </div>
    </div>
  {/if}

  <div class="reg-scroll">
    <div class="reg-body">
      <div class="reg-l2-split">
        <div class="reg-main-col">
          <ProgressiveAssemblyForm
            platform={selectedSpec}
            {draft}
            {collisions}
            {collisionBypassed}
            {focusPulse}
            onUpdateDraft={handleUpdateDraft}
            onBypassConfirmed={() => { collisionBypassed = true; holdProgress = 0; }}
            onHoldProgress={(p) => { holdProgress = p; }}
            onSaveTemplate={handleSaveTemplate}
            onCommit={handleCommit}
          />
        </div>
        <div class="reg-preview-col">
          <RegisterCartridgePreview
            platform={selectedSpec}
            {draft}
            {collisions}
            {collisionBypassed}
            {holdProgress}
            {commitPulseSeq}
          />
        </div>
      </div>

      {#if recentCreated.length > 0}
        <aside class="reg-recent" aria-label={zh ? "本会话新入库" : "Recently Committed"}>
          <div class="rr-head">{zh ? "本会话新入库" : "Just Committed"}</div>
          <div class="rr-list">
            {#each recentCreated as item (item.id)}
              <div class="rr-item-wrap">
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
                {#if item.isPaid}
                  <button
                    type="button"
                    class="btn btn-xs rr-bill-btn"
                    title={zh ? "前往订阅账本记录费用" : "Record billing in ledger"}
                    onclick={() => {
                      appState.focusVaultId = item.id;
                      setVaultSubView("ledger");
                      appState.page = "vault";
                    }}
                  >
                    {zh ? "记账" : "Billing"}
                  </button>
                {/if}
              </div>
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
    padding: 16px 20px 22px;
    display: flex;
    flex-direction: column;
    gap: 14px;
    max-width: 1120px;
    width: 100%;
    margin: 0 auto;
    box-sizing: border-box;
  }
  .reg-l2-split {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 316px;
    gap: 18px;
    align-items: start;
  }
  .reg-main-col,
  .reg-preview-col {
    width: 100%;
    min-width: 0;
  }
  @media (max-width: 1040px) {
    .reg-l2-split {
      grid-template-columns: minmax(0, 1fr);
    }
  }
  .reg-recent {
    padding: 12px 16px;
    border-radius: 10px;
    border: none;
    background: var(--bg-1);
    box-shadow: var(--dark-ridge);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  :global([data-theme="light"]) .reg-recent {
    box-shadow: 0 1px 2px rgba(26, 25, 23, 0.04);
  }
  .rr-head {
    font-size: 11px;
    font-weight: 600;
    color: var(--t-3);
  }
  .rr-list {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
  .rr-row {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    padding: 5px 10px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: var(--bg-in);
    color: var(--t-1);
    font-size: 11.5px;
    cursor: pointer;
    transition: background-color 140ms ease, border-color 140ms ease;
  }
  .rr-row:hover {
    background: var(--hov);
    border-color: var(--l-1);
  }
  .rr-login {
    font-size: 10.5px;
    color: var(--t-3);
  }
  .reg-otp-dock {
    flex-shrink: 0;
    height: 36px;
    padding: 0 18px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    background: var(--bg-0);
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
    color: var(--t-2);
  }
  .otp-hint {
    font-size: 12px;
    color: var(--t-1);
    letter-spacing: 0.06em;
  }
  .otp-ttl {
    font-size: 11px;
    color: var(--t-3);
    font-variant-numeric: tabular-nums;
  }
  .otp-copy-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 24px;
    padding: 0 10px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: var(--act);
    color: var(--gold);
    font-size: 11px;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
  }
  .otp-copy-btn.copied {
    color: var(--ok);
    background: color-mix(in srgb, var(--ok) 12%, transparent);
  }
  .reg-nomail-lane {
    margin-bottom: 14px;
    padding: 12px 14px;
    border: 1px solid var(--l-1);
    border-radius: 10px;
    background: var(--bg-2);
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }
  .reg-nomail-text {
    font-size: 12px;
    line-height: 1.45;
    color: var(--t-2);
    flex: 1 1 240px;
  }
  .reg-nomail-acts {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }
  .reg-nomail-file {
    display: none;
  }
  .rr-item-wrap {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .rr-bill-btn {
    border: 1px solid var(--l-g);
    background: var(--act);
    color: var(--gold);
    border-radius: 5px;
    padding: 3px 8px;
    font-size: 11px;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
  }
  .rr-bill-btn:hover {
    background: color-mix(in srgb, var(--gold) 16%, transparent);
  }
</style>
