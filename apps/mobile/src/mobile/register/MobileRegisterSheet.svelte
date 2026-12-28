<script lang="ts">
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import TrayMorphViewport from "@mobile/primitives/TrayMorphViewport.svelte";
  import RegisterStepIdentity from "@mobile/register/RegisterStepIdentity.svelte";
  import RegisterStepAuth from "@mobile/register/RegisterStepAuth.svelte";
  import RegisterStepWaiver from "@mobile/register/RegisterStepWaiver.svelte";
  import MobileBrandBadge from "@mobile/primitives/MobileBrandBadge.svelte";
  import { onDestroy } from "svelte";
  import { SecretActionPill } from "@anchor/shared-ui";
  import {
    vaultStore,
    checkRegistrationCollisions,
    commitQuickRegistration,
    deriveDraftFromAccount,
    saveRegistrationTemplate,
    searchMailMessages,
  } from "@shared/stores/vaultStore.svelte";
  import { getPlatformSpec } from "@shared/registry/platformRegistry";
  import {
    AUTH_PARADIGM_META,
    resolvePlatformPolicyDefaults,
  } from "@shared/registry/platformPolicies";
  import { generateHabitPassword } from "@shared/register/password";
  import { mobileAssetsStore } from "@mobile/stores/mobileAssetsStore.svelte";
  import {
    mobileState,
    closeTopSheet,
    showMobileToast,
  } from "@mobile/stores/mobileState.svelte";
  import { copySensitiveToClipboard, triggerHaptic } from "@mobile/native/androidBridge";
  import type {
    PhoneLineType,
    PlatformSpec,
    RegistrationTemplate,
    ServiceDomain,
  } from "@shared/types";

  const isOpen = $derived(mobileState.sheetStack.at(-1) === "register_sheet");
  const isFullShield = $derived(mobileState.maskMode === "full");

  let step = $state<1 | 2 | 3>(1);
  let stepDir = $state<"forward" | "back">("forward");
  let selectedPlatformId = $state<string | null>(null);
  let profileId = $state("prof_main");
  let loginIdentifier = $state("ops@us-core.io");
  let passwordValue = $state("");
  let showPwd = $state(false);
  let showOptionalPhonePwd = $state(false);
  let selectedPhoneId = $state<string>("ct_cn_sim");
  let paymentMethodId = $state<string>("");
  let accountRegion = $state("US");
  let platformUid = $state("");
  let kycIdentityId = $state("");
  let note = $state("");
  let waiverConfirmed = $state(false);

  const selectedSpec = $derived<PlatformSpec | null>(
    selectedPlatformId ? getPlatformSpec(selectedPlatformId) ?? null : null,
  );
  const policy = $derived(selectedSpec ? resolvePlatformPolicyDefaults(selectedSpec) : null);
  const paradigm = $derived(policy?.primary_auth_paradigm ?? "password_first");
  const isPasswordless = $derived(paradigm === "passwordless_code");
  const isPhoneSmsFirst = $derived(paradigm === "phone_sms_first");
  const showPasswordInput = $derived(!isPasswordless && (!isPhoneSmsFirst || showOptionalPhonePwd));
  const emailContacts = $derived(mobileAssetsStore.contacts.filter((c) => c.kind === "email"));
  const phoneContacts = $derived(mobileAssetsStore.contacts.filter((c) => c.kind === "phone"));
  const selectedPhone = $derived(phoneContacts.find((p) => p.id === selectedPhoneId) ?? null);

  const resolvedAuthMethod = $derived<"password" | "sso" | "phone_otp" | "email_otp" | "passkey">(
    isPasswordless ? "email_otp" : isPhoneSmsFirst ? "phone_otp" : paradigm === "passkey_default" ? "passkey" : paradigm === "sso_preferred" ? "sso" : "password",
  );

  $effect(() => {
    if (isOpen) {
      if (vaultStore.mailMessages.length === 0) void searchMailMessages({});
      const pre = mobileState.registerPrefill;
      if (pre?.platformId && selectedPlatformId !== pre.platformId) selectPlatform(pre.platformId);
      if (pre?.email) loginIdentifier = pre.email;
    } else {
      mobileState.registerOtpDockActive = false;
    }
  });

  const draftPayload = $derived({
    platformId: selectedSpec?.id ?? "",
    platformName: selectedSpec?.display_name ?? "",
    domain: selectedSpec?.domains[0] ?? "",
    serviceDomain: (selectedSpec?.domain ?? "workspace") as ServiceDomain,
    serviceSubcategory: selectedSpec?.subcategory ?? "productivity",
    profileId,
    authMethod: resolvedAuthMethod,
    loginIdentifier,
    passwordValue: showPasswordInput ? passwordValue : "",
    paymentMethodId: paymentMethodId || undefined,
    phoneEntityId: selectedPhone?.id,
    phoneLineType: (selectedPhone?.lineType ?? "physical_sim") as PhoneLineType,
    accountRegion: accountRegion || undefined,
    platformUid: platformUid || undefined,
    kycIdentityId: kycIdentityId || undefined,
    note: note || undefined,
  });

  const collisions = $derived(selectedSpec ? checkRegistrationCollisions(draftPayload) : []);
  const blockingCollisions = $derived(collisions.filter((c) => c.level === "block"));
  const warnCollisions = $derived(collisions.filter((c) => c.level === "warn"));
  const blockSignature = $derived(blockingCollisions.map((c) => c.id).join("|"));
  $effect(() => {
    void blockSignature;
    waiverConfirmed = false;
  });

  const matchedActiveOtp = $derived.by(() => {
    if (!isOpen || !selectedSpec) return null;
    const target = loginIdentifier.trim().toLowerCase();
    if (!target || !target.includes("@")) return null;
    return vaultStore.mailMessages.find((m) => m.otp_active && Boolean(m.otp_masked_hint) && (m.message.to_addresses ?? []).some((addr) => addr.toLowerCase() === target)) ?? null;
  });

  $effect(() => {
    mobileState.registerOtpDockActive = Boolean(isOpen && matchedActiveOtp);
  });

  const previewProps = $derived.by(() => {
    const card = mobileAssetsStore.cards.find((c) => c.id === paymentMethodId);
    return {
      platformId: selectedSpec?.id ?? "custom",
      platformName: selectedSpec?.display_name ?? "",
      domain: selectedSpec?.domains[0] ?? "",
      authLabel: AUTH_PARADIGM_META[paradigm].zh,
      profileName: vaultStore.profiles.find((p) => p.id === profileId)?.name ?? "主档案",
      loginIdentifier,
      phoneLabel: selectedPhone?.value ?? "",
      isVoipPhone: selectedPhone?.lineType === "voip",
      cardLabel: card ? `${card.bankName} ${card.tail4}` : "",
      hasBlockingCollision: blockingCollisions.length > 0 && !waiverConfirmed,
      blockingReason: blockingCollisions[0]
        ? formatBlockTitle(blockingCollisions[0].kind, blockingCollisions[0].title_zh)
        : "",
      holdProgress: waiverConfirmed ? 1 : 0,
      maskMode: mobileState.maskMode,
      theme: mobileState.theme,
      onSwitchPlatform: () => {
        selectedPlatformId = null;
        stepDir = "back";
        step = 1;
      },
    };
  });

  function goStep(next: 1 | 2 | 3, dir: "forward" | "back"): void {
    stepDir = dir;
    step = next;
    triggerHaptic("tick");
  }

  function selectPlatform(pid: string): void {
    selectedPlatformId = pid;
    const spec = getPlatformSpec(pid);
    if (spec) {
      const pol = resolvePlatformPolicyDefaults(spec);
      if (pol.primary_auth_paradigm === "phone_sms_first") {
        loginIdentifier = phoneContacts[0]?.value ?? "+86 13800138000";
        passwordValue = "";
      } else if (pol.primary_auth_paradigm === "passwordless_code") {
        loginIdentifier = mobileState.registerPrefill?.email || "ops@us-core.io";
        passwordValue = "";
      } else {
        loginIdentifier = mobileState.registerPrefill?.email || "ops@us-core.io";
        passwordValue = generateHabitPassword(spec.display_name);
      }
      showOptionalPhonePwd = false;
      waiverConfirmed = false;
    }
    stepDir = "forward";
    step = 2;
    triggerHaptic("tick");
  }

  function applyClonedAccount(accId: string): void {
    const derived = deriveDraftFromAccount(accId);
    if (!derived) return;
    if (derived.profileId) profileId = derived.profileId;
    if (derived.loginIdentifier) loginIdentifier = derived.loginIdentifier;
    if (derived.paymentMethodId) paymentMethodId = derived.paymentMethodId;
    triggerHaptic("click");
    showMobileToast("已复用旧号档案与登录标识", "success", 2000);
  }

  function handleApplyTemplate(tpl: RegistrationTemplate): void {
    profileId = tpl.profile_id ?? "prof_main";
    if (tpl.preset_bindings.card_id) paymentMethodId = tpl.preset_bindings.card_id;
    showMobileToast(`已套用模板：${tpl.name}`, "success", 1800);
  }

  function handleSaveTemplate(): void {
    if (!selectedSpec) return;
    saveRegistrationTemplate({
      name: `${selectedSpec.display_name} 开号模板`,
      profile_id: profileId,
      card_id: paymentMethodId || undefined,
    });
    triggerHaptic("click");
    showMobileToast(`已沉淀模板：${selectedSpec.display_name} 开号模板`, "success", 2200);
  }

  async function handleCopyPwd(): Promise<void> {
    if (!passwordValue) return;
    const ok = await copySensitiveToClipboard("reg_pwd", passwordValue, 30_000);
    if (ok) showMobileToast("已复制生成的强口令（30s 清空）", "success", 2000);
  }

  async function handleCopyPassiveOtp(): Promise<boolean> {
    if (!matchedActiveOtp?.otp_masked_hint) return false;
    const raw = matchedActiveOtp.otp_masked_hint.replace(/\s+/g, "");
    const ok = await copySensitiveToClipboard(
      `reg_otp:${matchedActiveOtp.message.id}`,
      raw,
      30_000,
      { skipLeaseClaim: true },
    );
    if (ok) showMobileToast(`已复制验证码 ${matchedActiveOtp.otp_masked_hint}（30s 清空）`, "success", 2400);
    return ok;
  }

  function regeneratePassword(): void {
    if (!selectedSpec) return;
    passwordValue = generateHabitPassword(selectedSpec.display_name);
    triggerHaptic("tick");
  }

  function handleCommit(): void {
    if (!selectedSpec) return;
    if (blockingCollisions.length > 0 && !waiverConfirmed) {
      triggerHaptic("error");
      showMobileToast("存在风控阻断，请先完成滑轨豁免确认", "warn", 2400);
      return;
    }
    const created = commitQuickRegistration(draftPayload);
    mobileState.registerPrefill = null;
    mobileState.registerOtpDockActive = false;
    selectedPlatformId = null;
    step = 1;
    stepDir = "back";
    closeTopSheet();
    triggerHaptic("click");
    showMobileToast(`已按 2026 政策入库：${created.display_name}`, "success", 2600);
  }

  function formatBlockTitle(kind: string, fallback: string): string {
    if (kind === "voip_phone_blocked") return "禁止虚拟号 · 需实体 SIM";
    return fallback.length > 18 ? fallback.slice(0, 18) : fallback;
  }

  onDestroy(() => { passwordValue = ""; showPwd = false; });
  $effect(() => { if (!isOpen || mobileState.locked) { passwordValue = ""; showPwd = false; } });
  $effect(() => {
    const onVisibility = () => { if (document.hidden) { passwordValue = ""; showPwd = false; } };
    document.addEventListener("visibilitychange", onVisibility);
    return () => document.removeEventListener("visibilitychange", onVisibility);
  });
</script>
<DetentSheet
open={isOpen}
title="辅助开新号 · 2026 政策工作台"
subtitle={`步骤 ${step} / 3 · 48 平台认证自适应 · 防冲突与实体卡风控`}
mode="tray"
onClose={() => {
mobileState.registerOtpDockActive = false;
closeTopSheet();
}}
onRequestBack={() => { if (step > 1) { stepDir = "back"; step = (step - 1) as 1 | 2 | 3; return true; } return false; }}
testId="register-sheet"
>
<div class="space-y-3 pb-4" data-register-workbench data-register-step={step}>
<div class="grid grid-cols-3 gap-1.5">
{#each [1, 2, 3] as s}
<div class="h-1 rounded-full" style="background-color: {step >= s ? 'var(--accent)' : 'var(--hairline)'};"></div>
{/each}
</div>
<TrayMorphViewport viewKey={step} direction={stepDir} testId="register-step-morph">
{#if step === 1}
<RegisterStepIdentity
{selectedSpec}
{previewProps}
onSelectPlatform={selectPlatform}
onApplyClone={applyClonedAccount}
onApplyTemplate={handleApplyTemplate}
onNext={() => goStep(2, "forward")}
/>
{:else if step === 2 && selectedSpec && policy}
<RegisterStepAuth
bind:profileId
bind:loginIdentifier
bind:passwordValue
bind:showOptionalPhonePwd
bind:selectedPhoneId
bind:accountRegion
bind:platformUid
{isPasswordless}
{isPhoneSmsFirst}
{showPasswordInput}
{showPwd}
{isFullShield}
paradigmLabel={AUTH_PARADIGM_META[paradigm].zh}
redline={policy.policy_redline}
extraFields={policy.domain_extra_fields}
{emailContacts}
{phoneContacts}
onGeneratePassword={regeneratePassword}
onCopyPwd={handleCopyPwd}
onBack={() => goStep(1, "back")}
onNext={() => goStep(3, "forward")}
/>
{:else if step === 3}
<RegisterStepWaiver
bind:paymentMethodId
bind:note
{blockingCollisions}
{warnCollisions}
{waiverConfirmed}
onWaiverConfirm={() => {
waiverConfirmed = true;
showMobileToast("已完成滑轨豁免，主提交按钮已解锁", "warn", 2200);
}}
onSaveTemplate={handleSaveTemplate}
onCommit={handleCommit}
onBack={() => goStep(2, "back")}
formatBlockTitle={formatBlockTitle}
/>
{/if}
</TrayMorphViewport>
</div>
</DetentSheet>
{#if isOpen && selectedSpec && matchedActiveOtp && matchedActiveOtp.otp_masked_hint}
<div
class="fixed left-4 right-4 z-[62] rounded-2xl border px-3 py-1.5 min-h-[48px] flex items-center justify-between gap-2 specular-card"
style="bottom: calc(16px + var(--safe-bottom)); background-color: var(--surface-elevated); border-color: var(--accent); box-shadow: var(--dock-shadow);"
data-reg-passive-otp-bar
>
<div class="flex items-center gap-2 min-w-0">
<MobileBrandBadge platformId={selectedSpec.id} size="sm" />
<div class="min-w-0 leading-tight">
<div class="text-[12px] truncate" style="color: var(--ink-muted);">隔离邮箱实时 OTP · {loginIdentifier}</div>
<div class="text-[14px] mono font-bold tracking-wider">
{isFullShield ? "••• •••" : matchedActiveOtp.otp_masked_hint}
</div>
</div>
</div>
<div class="min-w-[96px] max-w-[116px] shrink-0 flex justify-end" data-reg-passive-otp-copy>
<SecretActionPill
leaseId={`reg_otp:${matchedActiveOtp.message.id}`}
label="复制码"
maskedText="复制码"
durationMs={30_000}
density="touch"
theme={mobileState.theme}
privacyLocked={isFullShield}
onCopy={handleCopyPassiveOtp}
class="w-full justify-center"
/>
</div>
</div>
{/if}
