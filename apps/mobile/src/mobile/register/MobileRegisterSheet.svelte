<script lang="ts">
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import DetentSlideConfirm from "@mobile/primitives/DetentSlideConfirm.svelte";
  import { onDestroy } from "svelte";
  import MobileBrandBadge from "@mobile/primitives/MobileBrandBadge.svelte";
  import MobileCartridgePreview from "@mobile/register/MobileCartridgePreview.svelte";
  import { PHYSICS_TIMING_MS } from "@anchor/shared-tokens";
  import {
    vaultStore,
    checkRegistrationCollisions,
    commitQuickRegistration,
    deriveDraftFromAccount,
    saveRegistrationTemplate,
    deleteRegistrationTemplate,
    searchMailMessages,
  } from "@shared/stores/vaultStore.svelte";
  import {
    listAllPlatforms,
    getPlatformSpec,
  } from "@shared/registry/platformRegistry";
  import {
    AUTH_PARADIGM_META,
    resolvePlatformPolicyDefaults,
  } from "@shared/registry/platformPolicies";
  import { SERVICE_DOMAINS } from "@shared/registry/categoryTaxonomy";
  import { generateHabitPassword } from "@shared/register/password";
  import { sharedClipboardLeaseState as clipboardLease } from "@anchor/shared-ui";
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
    ServiceDomain,
  } from "@shared/types";

  const isOpen = $derived(mobileState.sheetStack.at(-1) === "register_sheet");
  const isFullShield = $derived(mobileState.maskMode === "full");

  let searchQuery = $state("");
  let filterDomain = $state<ServiceDomain | "all">("all");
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
  let advancedOpen = $state(false);
  let showClonePicker = $state(false);
  let waiverConfirmed = $state(false);
  let holdProgress = $state(0);
  let holdingWaiver = $state(false);
  let holdRaf = 0;
  let holdStartMs = 0;
  const HOLD_WAIVER_MS = PHYSICS_TIMING_MS.holdMobile;

  function abortWaiverHold(): void {
    if (holdRaf) {
      cancelAnimationFrame(holdRaf);
      holdRaf = 0;
    }
    holdingWaiver = false;
    holdProgress = 0;
  }

  function startWaiverHold(e: PointerEvent): void {
    e.preventDefault();
    if (waiverConfirmed || blockingCollisions.length === 0) return;
    abortWaiverHold();
    holdingWaiver = true;
    holdStartMs = performance.now();
    triggerHaptic("tick");
    const step = (now: number) => {
      if (!holdingWaiver) return;
      const pct = Math.min(1, (now - holdStartMs) / HOLD_WAIVER_MS);
      holdProgress = pct;
      if (pct >= 1) {
        holdRaf = 0;
        holdingWaiver = false;
        holdProgress = 1;
        waiverConfirmed = true;
        triggerHaptic("heavy");
        showMobileToast("已完成 700ms 长按豁免，主提交按钮已解锁", "warn", 2200);
        return;
      }
      holdRaf = requestAnimationFrame(step);
    };
    holdRaf = requestAnimationFrame(step);
  }

  $effect(() => {
    if (!holdingWaiver) return;
    const onAbort = () => abortWaiverHold();
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        ev.stopImmediatePropagation();
        abortWaiverHold();
      }
    };
    window.addEventListener("blur", onAbort);
    window.addEventListener("touchcancel", onAbort);
    window.addEventListener("keydown", onKey, true);
    return () => {
      window.removeEventListener("blur", onAbort);
      window.removeEventListener("touchcancel", onAbort);
      window.removeEventListener("keydown", onKey, true);
    };
  });

  onDestroy(() => {
    abortWaiverHold();
  });

  const allPlatforms = [...listAllPlatforms()].sort((a, b) => b.popularity_rank - a.popularity_rank);

  const filteredPlatforms = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    return allPlatforms
      .filter((p) => {
        if (filterDomain !== "all" && p.domain !== filterDomain) return false;
        if (!q) return true;
        return (
          p.display_name.toLowerCase().includes(q) ||
          p.id.toLowerCase().includes(q) ||
          p.domains.some((d) => d.toLowerCase().includes(q))
        );
      })
      .slice(0, 12);
  });

  const selectedSpec = $derived<PlatformSpec | null>(
    selectedPlatformId ? getPlatformSpec(selectedPlatformId) ?? null : null,
  );

  const policy = $derived(
    selectedSpec ? resolvePlatformPolicyDefaults(selectedSpec) : null,
  );

  const paradigm = $derived(policy?.primary_auth_paradigm ?? "password_first");
  const isPasswordless = $derived(paradigm === "passwordless_code");
  const isPhoneSmsFirst = $derived(paradigm === "phone_sms_first");
  const showPasswordInput = $derived(
    !isPasswordless && (!isPhoneSmsFirst || showOptionalPhonePwd),
  );

  const emailContacts = $derived(
    mobileAssetsStore.contacts.filter((c) => c.kind === "email"),
  );
  const phoneContacts = $derived(
    mobileAssetsStore.contacts.filter((c) => c.kind === "phone"),
  );

  const selectedPhone = $derived(
    phoneContacts.find((p) => p.id === selectedPhoneId) ?? null,
  );

  const resolvedAuthMethod = $derived<
    "password" | "sso" | "phone_otp" | "email_otp" | "passkey"
  >(
    isPasswordless
      ? "email_otp"
      : isPhoneSmsFirst
        ? "phone_otp"
        : paradigm === "passkey_default"
          ? "passkey"
          : paradigm === "sso_preferred"
            ? "sso"
            : "password",
  );

  // 初始化预填上下文 + 载入邮箱缓存供底沿被动 OTP 捕获
  $effect(() => {
    if (isOpen) {
      if (vaultStore.mailMessages.length === 0) {
        void searchMailMessages({});
      }
      const pre = mobileState.registerPrefill;
      if (pre?.platformId) {
        selectPlatform(pre.platformId);
      }
      if (pre?.email) {
        loginIdentifier = pre.email;
      }
    } else {
      mobileState.registerOtpDockActive = false;
      searchQuery = "";
      filterDomain = "all";
    }
  });

  // 实时构建草稿并跑桌面共享 checkRegistrationCollisions()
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

  const collisions = $derived(
    selectedSpec ? checkRegistrationCollisions(draftPayload) : [],
  );
  const blockingCollisions = $derived(
    collisions.filter((c) => c.level === "block"),
  );
  const warnCollisions = $derived(
    collisions.filter((c) => c.level === "warn"),
  );

  // 每次阻断集合变化时重置滑轨豁免状态
  const blockSignature = $derived(blockingCollisions.map((c) => c.id).join("|"));
  $effect(() => {
    void blockSignature;
    waiverConfirmed = false;
    abortWaiverHold();
  });

  // 底沿被动 OTP 捕获条：当选用邮箱与隔离邮箱活跃验证码命中时浮现
  const matchedActiveOtp = $derived.by(() => {
    if (!isOpen || !selectedSpec) return null;
    const target = loginIdentifier.trim().toLowerCase();
    if (!target || !target.includes("@")) return null;
    return (
      vaultStore.mailMessages.find(
        (m) =>
          m.otp_active &&
          Boolean(m.otp_masked_hint) &&
          (m.message.to_addresses ?? []).some((addr) => addr.toLowerCase() === target),
      ) ?? null
    );
  });

  $effect(() => {
    mobileState.registerOtpDockActive = Boolean(isOpen && matchedActiveOtp);
  });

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
    triggerHaptic("tick");
  }

  function applyClonedAccount(accId: string): void {
    const derived = deriveDraftFromAccount(accId);
    if (!derived) return;
    if (derived.profileId) profileId = derived.profileId;
    if (derived.loginIdentifier) loginIdentifier = derived.loginIdentifier;
    if (derived.paymentMethodId) paymentMethodId = derived.paymentMethodId;
    showClonePicker = false;
    triggerHaptic("click");
    showMobileToast("已复用旧号档案与登录标识", "success", 2000);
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

  async function handleCopyPassiveOtp(): Promise<void> {
    if (!matchedActiveOtp?.otp_masked_hint) return;
    const raw = matchedActiveOtp.otp_masked_hint.replace(/\s+/g, "");
    const ok = await copySensitiveToClipboard(
      `reg_otp:${matchedActiveOtp.message.id}`,
      raw,
      30_000,
    );
    if (ok) {
      showMobileToast(
        `已复制验证码 ${matchedActiveOtp.otp_masked_hint}（30s 清空）`,
        "success",
        2400,
      );
    }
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
    closeTopSheet();
    triggerHaptic("click");
    showMobileToast(`已按 2026 政策入库：${created.display_name}`, "success", 2600);
  }

  function formatBlockTitle(kind: string, fallback: string): string {
    if (kind === "voip_phone_blocked") return "禁止虚拟号 · 需实体 SIM";
    return fallback.length > 18 ? fallback.slice(0, 18) : fallback;
  }
</script>

<DetentSheet
  open={isOpen}
  title="辅助开新号 · 2026 政策工作台"
  subtitle="48 平台认证自适应 · 防冲突与实体卡风控"
  initialDetent={92}
  onClose={() => {
    mobileState.registerOtpDockActive = false;
    closeTopSheet();
  }}
  testId="register-sheet"
>
  <div class="space-y-3.5 pb-36" data-register-workbench>
    {#if !selectedSpec}
      <!-- L1 未选平台：48 平台热度墙 + 复用旧号 / 模板 -->
      <div class="space-y-3" data-reg-platform-wall>
        <input
          type="search"
          bind:value={searchQuery}
          placeholder="搜索 48 平台（Claude / GitHub / 美团 / AWS…）"
          class="w-full h-12 rounded-[var(--mr-control,12px)] px-4 text-[13.5px] reg-well-input"
          style="background-color: var(--surface-well, var(--bg)); color: var(--ink);"
          data-reg-search-input
        />

        <!-- 6 大域微胶囊 -->
        <div class="flex items-center gap-1.5 overflow-x-auto no-scrollbar">
          <button
            type="button"
            class="touch-target px-3 rounded-full border text-[12px] font-semibold shrink-0 m3-press"
            style="
              background-color: {filterDomain === 'all' ? 'var(--accent)' : 'var(--surface-elevated)'};
              border-color: {filterDomain === 'all' ? 'var(--accent)' : 'var(--hairline)'};
              color: {filterDomain === 'all' ? 'var(--accent-ink)' : 'var(--ink-secondary)'};
            "
            onclick={() => (filterDomain = "all")}
          >
            热门 Top 12
          </button>
          {#each SERVICE_DOMAINS as dom (dom.id)}
            <button
              type="button"
              class="touch-target px-3 rounded-full border text-[12px] font-semibold shrink-0 m3-press"
              style="
                background-color: {filterDomain === dom.id ? 'var(--accent)' : 'var(--surface-elevated)'};
                border-color: {filterDomain === dom.id ? 'var(--accent)' : 'var(--hairline)'};
                color: {filterDomain === dom.id ? 'var(--accent-ink)' : 'var(--ink-secondary)'};
              "
              onclick={() => (filterDomain = dom.id)}
            >
              {dom.label_zh}
            </button>
          {/each}
        </div>

        <!-- 复用旧号 / 模板快启条 -->
        <div class="flex items-center gap-2 flex-wrap">
          <button
            type="button"
            class="touch-target px-3 rounded-xl border text-[12px] font-semibold m3-press"
            style="background-color: var(--surface-elevated); border-color: var(--hairline-strong); color: var(--accent);"
            onclick={() => (showClonePicker = !showClonePicker)}
            data-reg-clone-toggle
          >
            复用旧号底座
          </button>
          {#each vaultStore.registrationTemplates as tpl (tpl.id)}
            <div
              class="min-h-[48px] pl-1 pr-1 rounded-[var(--mr-control,12px)] flex items-center gap-0.5"
              style="background-color: var(--surface-elevated);"
            >
              <button
                type="button"
                class="min-h-[48px] inline-flex items-center px-3 text-[12px] font-semibold"
                onclick={() => {
                  profileId = tpl.profile_id ?? "prof_main";
                  if (tpl.preset_bindings.card_id) paymentMethodId = tpl.preset_bindings.card_id;
                  showMobileToast(`已套用模板：${tpl.name}`, "success", 1800);
                }}
              >
                {tpl.name}
              </button>
              <button
                type="button"
                class="min-h-[48px] min-w-[48px] inline-flex items-center justify-center text-[14px]"
                style="color: var(--ink-muted);"
                aria-label="删除模板"
                onclick={() => deleteRegistrationTemplate(tpl.id)}
              >
                ×
              </button>
            </div>
          {/each}
        </div>

        {#if showClonePicker}
          <div
            class="rounded-2xl border p-2.5 space-y-1.5"
            style="background-color: var(--surface-elevated); border-color: var(--hairline);"
          >
            <div class="text-[12px] font-semibold px-1" style="color: var(--ink-muted);">选择要复用档案与邮箱的已有账号</div>
            {#each vaultStore.quickAccounts.slice(0, 4) as acc (acc.id)}
              <button
                type="button"
                class="w-full touch-target justify-between px-3 rounded-xl border text-left text-[12.5px] m3-press"
                style="background-color: var(--surface); border-color: var(--hairline);"
                onclick={() => applyClonedAccount(acc.id)}
              >
                <span class="font-semibold truncate">{acc.display_name}</span>
                <span class="text-[12px] mono" style="color: var(--ink-muted);">{acc.login_identifier}</span>
              </button>
            {/each}
          </div>
        {/if}

        <!-- 热度 Top 12 网格 -->
        <div class="grid grid-cols-3 gap-2">
          {#each filteredPlatforms as p (p.id)}
            <button
              type="button"
              class="rounded-2xl border p-2.5 min-h-[76px] flex flex-col items-center justify-center gap-1.5 text-center m3-press"
              style="background-color: var(--surface-elevated); border-color: var(--hairline);"
              onclick={() => selectPlatform(p.id)}
              data-reg-platform-btn={p.id}
            >
              <MobileBrandBadge platformId={p.id} size="md" />
              <span class="text-[12px] font-semibold truncate w-full">{p.display_name}</span>
            </button>
          {/each}
        </div>
      </div>
    {:else if policy}
      <!-- M4-B 顶部实时紧凑卡匣预览（已合并平台切换按钮至卡匣右上角） -->
      <MobileCartridgePreview
        platformId={selectedSpec.id}
        platformName={selectedSpec.display_name}
        domain={selectedSpec.domains[0] ?? ""}
        authLabel={AUTH_PARADIGM_META[paradigm].zh}
        profileName={vaultStore.profiles.find((p) => p.id === profileId)?.name ?? "主档案"}
        {loginIdentifier}
        phoneLabel={selectedPhone?.value ?? ""}
        isVoipPhone={selectedPhone?.lineType === "voip"}
        cardLabel={mobileAssetsStore.cards.find((c) => c.id === paymentMethodId) ? `${mobileAssetsStore.cards.find((c) => c.id === paymentMethodId)?.bankName} ${mobileAssetsStore.cards.find((c) => c.id === paymentMethodId)?.tail4}` : ""}
        hasBlockingCollision={blockingCollisions.length > 0 && !waiverConfirmed}
        blockingReason={blockingCollisions[0] ? formatBlockTitle(blockingCollisions[0].kind, blockingCollisions[0].title_zh) : ""}
        {holdProgress}
        maskMode={mobileState.maskMode}
        theme={mobileState.theme}
        onSwitchPlatform={() => (selectedPlatformId = null)}
      />

      <!-- 2026 防坑红线短提示 -->
      {#if policy.policy_redline}
        <div
          class="rounded-xl border px-3 py-2 text-[12px] leading-snug"
          style="background-color: var(--warn-soft); border-color: var(--warn); color: var(--warn);"
        >
          2026 政策提示：{policy.policy_redline}
        </div>
      {/if}

      <!-- L2 动态认证表单 -->
      <div class="space-y-3" data-reg-dynamic-form>
        <!-- 归属档案 -->
        <div class="space-y-1.5">
          <div class="text-[12px] font-semibold" style="color: var(--ink-muted);">归属档案</div>
          <div class="grid grid-cols-2 gap-2">
            {#each vaultStore.profiles as prof (prof.id)}
              <button
                type="button"
                class="touch-target rounded-xl border text-[12.5px] font-semibold m3-press"
                style="
                  background-color: {profileId === prof.id ? 'var(--accent-soft)' : 'var(--surface-elevated)'};
                  border-color: {profileId === prof.id ? 'var(--accent)' : 'var(--hairline)'};
                  color: {profileId === prof.id ? 'var(--accent)' : 'var(--ink)'};
                "
                onclick={() => (profileId = prof.id)}
                data-reg-profile={prof.id}
              >
                {prof.name}
              </button>
            {/each}
          </div>
        </div>

        <!-- 登录标识（邮箱 / 手机号） -->
        <div class="space-y-1.5">
          <div class="flex items-center justify-between">
            <span class="text-[12px] font-semibold" style="color: var(--ink-muted);">
              {isPhoneSmsFirst ? "主登录手机号" : "隔离登录邮箱"}
            </span>
            {#if isPasswordless}
              <span
                class="rounded-md px-2 py-0.5 text-[12px] font-semibold"
                style="background-color: var(--ok-soft); color: var(--ok);"
                data-reg-passwordless-badge
              >
                无密码验证码登录
              </span>
            {/if}
          </div>

          <input
            type="text"
            bind:value={loginIdentifier}
            class="w-full h-12 rounded-[var(--mr-control,12px)] px-3.5 text-[13.5px] mono reg-well-input"
            style="background-color: var(--surface-well, var(--bg)); color: var(--ink);"
            data-reg-login-input
          />

          {#if !isPhoneSmsFirst && emailContacts.length > 0}
            <div class="flex items-center gap-1.5 overflow-x-auto no-scrollbar">
              {#each emailContacts as ct (ct.id)}
                <button
                  type="button"
                  class="min-h-[48px] px-3 rounded-[var(--mr-control,12px)] text-[12px] mono shrink-0 m3-press"
                  style="
                    background-color: {loginIdentifier === ct.value ? 'var(--accent-soft)' : 'var(--surface)'};
                    border-color: {loginIdentifier === ct.value ? 'var(--accent)' : 'var(--hairline)'};
                    color: {loginIdentifier === ct.value ? 'var(--accent)' : 'var(--ink-secondary)'};
                  "
                  onclick={() => (loginIdentifier = ct.value)}
                  data-reg-email-chip={ct.id}
                >
                  {ct.value}
                </button>
              {/each}
            </div>
          {/if}
        </div>

        <!-- 验证手机号选择（实体 SIM vs VoIP 线路标识） -->
        <div class="space-y-1.5">
          <div class="text-[12px] font-semibold" style="color: var(--ink-muted);">
            核验手机号（带线路类型防风控）
          </div>
          <div class="grid grid-cols-2 gap-2">
            {#each phoneContacts as ct (ct.id)}
              {@const isVoip = ct.lineType === "voip"}
              {@const selected = selectedPhoneId === ct.id}
              <button
                type="button"
                class="rounded-xl border px-2.5 py-2 min-h-[52px] text-left m3-press"
                style="
                  background-color: {selected ? (isVoip ? 'var(--err-soft)' : 'var(--accent-soft)') : 'var(--surface-elevated)'};
                  border-color: {selected ? (isVoip ? 'var(--err)' : 'var(--accent)') : 'var(--hairline)'};
                "
                onclick={() => {
                  selectedPhoneId = ct.id;
                  if (isPhoneSmsFirst) loginIdentifier = ct.value;
                  triggerHaptic("tick");
                }}
                data-reg-phone-chip={ct.id}
              >
                <div class="text-[12px] mono font-semibold truncate">{ct.value}</div>
                <div
                  class="text-[12px] font-semibold mt-0.5"
                  style="color: {isVoip ? 'var(--err)' : 'var(--ok)'};"
                >
                  {isVoip ? "VoIP 虚拟号" : "实体 SIM"}
                </div>
              </button>
            {/each}
          </div>
        </div>

        <!-- 密码行：仅非 passwordless 平台渲染；手机短信优先平台收折为可选开关 -->
        {#if isPhoneSmsFirst}
          <button
            type="button"
            class="touch-target px-3 rounded-xl border text-[12px] font-semibold"
            style="border-color: var(--hairline-strong); color: var(--ink-secondary);"
            onclick={() => (showOptionalPhonePwd = !showOptionalPhonePwd)}
          >
            {showOptionalPhonePwd ? "收起备用密码" : "+ 设置备用密码（可选）"}
          </button>
        {/if}

        {#if showPasswordInput}
          <div class="space-y-1.5" data-reg-password-section>
            <div class="flex items-center justify-between">
              <span class="text-[12px] font-semibold" style="color: var(--ink-muted);">密码</span>
              <span class="text-[12px] font-semibold" style="color: var(--ok);">
                {passwordValue.length >= 12 ? "✓ 合规" : "建议 ≥ 12 位"}
              </span>
            </div>
            <div class="flex items-center gap-1.5">
              <input
                type={isFullShield || !showPwd ? "password" : "text"}
                bind:value={passwordValue}
                class="flex-1 min-w-0 h-12 rounded-[var(--mr-control,12px)] px-3 text-[13px] mono reg-well-input"
                style="background-color: var(--surface-well, var(--bg)); color: var(--ink);"
                data-reg-password-input
              />
              <button
                type="button"
                class="touch-target px-3 rounded-xl border text-[12px] font-semibold shrink-0 m3-press"
                style="background-color: var(--surface-elevated); border-color: var(--hairline-strong); color: var(--accent);"
                onclick={() => {
                  passwordValue = generateHabitPassword(selectedSpec.display_name);
                  triggerHaptic("tick");
                }}
                data-reg-gen-pwd
              >
                生成
              </button>
              <button
                type="button"
                disabled={isFullShield}
                class="touch-target px-3 rounded-xl border text-[12px] font-semibold shrink-0 m3-press"
                style="
                  background-color: var(--surface-elevated);
                  border-color: var(--hairline);
                  color: var(--ink);
                  opacity: {isFullShield ? 0.45 : 1};
                "
                onclick={handleCopyPwd}
                data-reg-copy-pwd
              >
                复制密码
              </button>
            </div>
          </div>
        {/if}

        <!-- 专属领域字段（AWS 12位 ID / 商店区服 / 扣款卡） -->
        {#if policy.domain_extra_fields.includes("platform_uid")}
          <div class="space-y-1">
            <div class="text-[12px] font-semibold" style="color: var(--ink-muted);">AWS 12 位 Account ID</div>
            <input
              type="text"
              bind:value={platformUid}
              placeholder="例如 123456789012"
              class="w-full h-12 rounded-[var(--mr-control,12px)] px-3 text-[13px] mono reg-well-input"
              style="background-color: var(--surface-well, var(--bg)); color: var(--ink);"
            />
          </div>
        {/if}

        {#if policy.domain_extra_fields.includes("account_region")}
          <div class="space-y-1">
            <div class="text-[12px] font-semibold" style="color: var(--ink-muted);">商店区服</div>
            <div class="flex items-center gap-1.5">
              {#each ["US", "JP", "HK", "CN"] as reg}
                <button
                  type="button"
                  class="touch-target px-3 rounded-xl border text-[12px] mono font-semibold"
                  style="
                    background-color: {accountRegion === reg ? 'var(--accent-soft)' : 'var(--surface-elevated)'};
                    border-color: {accountRegion === reg ? 'var(--accent)' : 'var(--hairline)'};
                    color: {accountRegion === reg ? 'var(--accent)' : 'var(--ink)'};
                  "
                  onclick={() => (accountRegion = reg)}
                >
                  {reg}
                </button>
              {/each}
            </div>
          </div>
        {/if}

        <!-- 扩展配置（折叠） -->
        <div class="rounded-[var(--mr-card,20px)] overflow-hidden" style="background-color: var(--surface-elevated);">
          <button
            type="button"
            class="w-full touch-target justify-between px-3.5 text-[12.5px] font-semibold"
            style="background-color: var(--surface-elevated);"
            onclick={() => (advancedOpen = !advancedOpen)}
          >
            <span>+ 扩展配置（扣款卡 / 备注 / 存为模板）</span>
            <span class="text-[12px]" style="color: var(--ink-muted);">{advancedOpen ? "收起" : "展开"}</span>
          </button>
          {#if advancedOpen}
            <div class="p-3 space-y-2.5 border-t" style="border-color: var(--hairline);">
              <div class="space-y-1">
                <div class="text-[12px]" style="color: var(--ink-muted);">绑定扣款卡</div>
                <div class="flex flex-wrap gap-1.5">
                  <button
                    type="button"
                    class="min-h-[48px] px-3 rounded-[var(--mr-control,12px)] text-[12px] m3-press"
                    style="border-color: {!paymentMethodId ? 'var(--accent)' : 'var(--hairline)'}; color: {!paymentMethodId ? 'var(--accent)' : 'var(--ink-secondary)'};"
                    onclick={() => (paymentMethodId = "")}
                  >
                    暂不绑定
                  </button>
                  {#each mobileAssetsStore.cards as c (c.id)}
                    <button
                      type="button"
                      class="min-h-[48px] px-3 rounded-[var(--mr-control,12px)] text-[12px] mono m3-press"
                      style="
                        border-color: {paymentMethodId === c.id ? 'var(--accent)' : 'var(--hairline)'};
                        color: {paymentMethodId === c.id ? 'var(--accent)' : 'var(--ink-secondary)'};
                      "
                      onclick={() => (paymentMethodId = c.id)}
                    >
                      {c.bankName} {c.tail4}
                    </button>
                  {/each}
                </div>
              </div>

              <div class="space-y-1">
                <div class="text-[12px]" style="color: var(--ink-muted);">备注</div>
                <textarea
                  bind:value={note}
                  rows="2"
                  placeholder="可选记录用途或注意事项"
                  class="w-full rounded-[var(--mr-control,12px)] p-3 text-[12.5px] reg-well-input"
                  style="background-color: var(--surface-well, var(--bg)); color: var(--ink);"
                ></textarea>
              </div>

              <button
                type="button"
                class="touch-target px-3.5 rounded-xl border text-[12px] font-semibold"
                style="border-color: var(--hairline-strong); color: var(--accent);"
                onclick={handleSaveTemplate}
              >
                存为模板
              </button>
            </div>
          {/if}
        </div>

        <!-- 阻断级防撞 / VoIP 虚拟号朱砂红阻断条 -->
        {#if blockingCollisions.length > 0}
          <div class="space-y-2" data-reg-collisions-block>
            {#each blockingCollisions as col (col.id)}
              <div
                class="rounded-xl border px-3 py-2 text-[12.5px] font-semibold flex items-center justify-between gap-2"
                style="background-color: var(--err-soft); border-color: var(--err); color: var(--err);"
                data-reg-block-banner={col.kind}
              >
                <span class="truncate">{formatBlockTitle(col.kind, col.title_zh)}</span>
                <span class="text-[12px] shrink-0">阻断</span>
              </div>
            {/each}

            {#if !waiverConfirmed}
              <div class="space-y-2" data-reg-slide-waiver data-waiver-confirmed="false">
                <button
                  type="button"
                  class="relative w-full min-h-[48px] rounded-2xl border px-4 text-[13px] font-semibold overflow-hidden select-none"
                  style="
                    background-color: var(--err-soft);
                    border-color: var(--err);
                    color: var(--err);
                    touch-action: none;
                  "
                  onpointerdown={startWaiverHold}
                  onpointerup={abortWaiverHold}
                  onpointerleave={abortWaiverHold}
                  onpointercancel={abortWaiverHold}
                  ontouchcancel={abortWaiverHold}
                  data-mobile-hold-waiver-btn
                  data-hold-ms={String(HOLD_WAIVER_MS)}
                  data-hold-progress={holdProgress.toFixed(2)}
                >
                  <span
                    class="pointer-events-none absolute inset-y-0 left-0"
                    style="
                      width: 100%;
                      background-color: var(--err);
                      opacity: 0.22;
                      transform-origin: left center;
                      transform: scaleX({holdProgress});
                    "
                  ></span>
                  <span class="relative z-10">
                    {holdingWaiver ? `长按充能豁免中 · ${Math.round(holdProgress * 100)}%` : "长按 700ms 强行豁免风险"}
                  </span>
                </button>
              </div>
            {/if}
          </div>
        {/if}

        {#if warnCollisions.length > 0}
          <div class="space-y-1">
            {#each warnCollisions as w (w.id)}
              <div
                class="rounded-xl border px-3 py-1.5 text-[12px]"
                style="background-color: var(--warn-soft); border-color: var(--warn); color: var(--warn);"
              >
                {w.title_zh}
              </div>
            {/each}
          </div>
        {/if}

        <!-- 主提交按钮 -->
        <button
          type="button"
          disabled={blockingCollisions.length > 0 && !waiverConfirmed}
          class="touch-target w-full rounded-2xl text-[14px] font-semibold m3-press"
          style="
            background-color: var(--accent);
            color: var(--accent-ink);
            opacity: {blockingCollisions.length > 0 && !waiverConfirmed ? 0.42 : 1};
          "
          onclick={handleCommit}
          data-reg-submit-btn
        >
          确认按 2026 政策入库
        </button>
      </div>
    {/if}
  </div>
</DetentSheet>

<!-- 底沿被动 OTP 捕获条（仅在邮箱命中活跃验证码时渲染；MobileToast 自动抬升避让 >= 12px） -->
{#if isOpen && matchedActiveOtp && matchedActiveOtp.otp_masked_hint}
  {@const isCopied = clipboardLease.activeId === `reg_otp:${matchedActiveOtp.message.id}`}
  <div
    class="fixed left-4 right-4 z-[62] rounded-2xl border px-3 py-1.5 min-h-[48px] flex items-center justify-between gap-2 specular-card"
    style="
      bottom: calc(16px + var(--safe-bottom));
      background-color: var(--surface-elevated);
      border-color: var(--accent);
      box-shadow: var(--dock-shadow);
    "
    data-reg-passive-otp-bar
  >
    <div class="flex items-center gap-2 min-w-0">
      <MobileBrandBadge platformId="figma" size="sm" />
      <div class="min-w-0 leading-tight">
        <div class="text-[12px] truncate" style="color: var(--ink-muted);">
          隔离邮箱实时 OTP · {loginIdentifier}
        </div>
        <div class="text-[14px] mono font-bold tracking-wider">
          {isFullShield ? "••• •••" : matchedActiveOtp.otp_masked_hint}
        </div>
      </div>
    </div>
    <button
      type="button"
      disabled={isFullShield}
      class="touch-target px-3.5 rounded-xl text-[12px] font-semibold shrink-0 m3-press"
      style="
        background-color: {isCopied ? 'var(--ok-soft)' : 'var(--accent)'};
        color: {isCopied ? 'var(--ok)' : 'var(--accent-ink)'};
        opacity: {isFullShield ? 0.45 : 1};
      "
      onclick={handleCopyPassiveOtp}
      data-reg-passive-otp-copy
    >
      {isCopied ? `${clipboardLease.remainingSec}s` : "复制码"}
    </button>
  </div>
{/if}

<style>
  .no-scrollbar {
    scrollbar-width: none;
    -ms-overflow-style: none;
  }
  .no-scrollbar::-webkit-scrollbar {
    display: none;
  }
  .reg-well-input {
    border: 1px solid transparent;
    transition: border-color 165ms cubic-bezier(0.22, 1, 0.36, 1);
  }
  .reg-well-input:focus {
    outline: none;
    border-color: var(--accent);
  }
</style>
