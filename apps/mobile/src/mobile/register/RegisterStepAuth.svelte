<script lang="ts">
  import { vaultStore } from "@shared/stores/vaultStore.svelte";
  import type { MobileContactMethod } from "@mobile/stores/mobileAssetsStore.svelte";
  import { triggerHaptic } from "@mobile/native/androidBridge";
  import type { DomainExtraFieldKey } from "@shared/types";

  let {
    profileId = $bindable("prof_main"),
    loginIdentifier = $bindable(""),
    passwordValue = $bindable(""),
    showOptionalPhonePwd = $bindable(false),
    selectedPhoneId = $bindable(""),
    accountRegion = $bindable("US"),
    platformUid = $bindable(""),
    isPasswordless,
    isPhoneSmsFirst,
    showPasswordInput,
    showPwd,
    isFullShield,
    paradigmLabel,
    redline,
    extraFields,
    emailContacts,
    phoneContacts,
    onGeneratePassword,
    onCopyPwd,
    onBack,
    onNext,
  }: {
    profileId: string;
    loginIdentifier: string;
    passwordValue: string;
    showOptionalPhonePwd: boolean;
    selectedPhoneId: string;
    accountRegion: string;
    platformUid: string;
    isPasswordless: boolean;
    isPhoneSmsFirst: boolean;
    showPasswordInput: boolean;
    showPwd: boolean;
    isFullShield: boolean;
    paradigmLabel: string;
    redline: string;
    extraFields: DomainExtraFieldKey[];
    emailContacts: MobileContactMethod[];
    phoneContacts: MobileContactMethod[];
    onGeneratePassword: () => void;
    onCopyPwd: () => void | Promise<void>;
    onBack: () => void;
    onNext: () => void;
  } = $props();

  const wellStyle = "background-color: var(--surface-well, var(--bg)); color: var(--ink);";
  const chipStyle = (active: boolean, bgIdle: string, inkIdle: string) =>
    `background-color: ${active ? "var(--accent-soft)" : bgIdle}; border-color: ${active ? "var(--accent)" : "var(--hairline)"}; color: ${active ? "var(--accent)" : inkIdle};`;
</script>

<div class="space-y-3" data-reg-step="auth" data-reg-dynamic-form data-reg-paradigm={paradigmLabel}>
  {#if redline}
    <div class="rounded-xl border px-3 py-2 text-[12px] leading-snug" style="background-color: var(--warn-soft); border-color: var(--warn); color: var(--warn);">
      2026 政策提示：{redline}
    </div>
  {/if}
  <div class="space-y-1.5">
    <div class="reg-label">归属档案</div>
    <div class="grid grid-cols-2 gap-2">
      {#each vaultStore.profiles as prof (prof.id)}
        <button
          type="button"
          class="touch-target rounded-xl border text-[12.5px] font-semibold m3-press"
          style={chipStyle(profileId === prof.id, "var(--surface-elevated)", "var(--ink)")}
          onclick={() => {
            profileId = prof.id;
            triggerHaptic("tick");
          }}
          data-reg-profile={prof.id}
        >
          {prof.name}
        </button>
      {/each}
    </div>
  </div>
  <div class="space-y-1.5">
    <div class="flex items-center justify-between">
      <span class="reg-label">{isPhoneSmsFirst ? "主登录手机号" : "隔离登录邮箱"}</span>
      {#if isPasswordless}
        <span class="rounded-md px-2 py-0.5 text-[12px] font-semibold" style="background-color: var(--ok-soft); color: var(--ok);" data-reg-passwordless-badge>
          无密码验证码登录
        </span>
      {/if}
    </div>
    <input
      type="text"
      bind:value={loginIdentifier}
      class="w-full h-12 rounded-[var(--mr-control,12px)] px-3.5 text-[13.5px] mono reg-well-input"
      style={wellStyle}
      data-reg-login-input
    />
    {#if !isPhoneSmsFirst && emailContacts.length > 0}
      <div class="flex items-center gap-1.5 overflow-x-auto no-scrollbar">
        {#each emailContacts as ct (ct.id)}
          <button
            type="button"
            class="min-h-[48px] px-3 rounded-[var(--mr-control,12px)] text-[12px] mono shrink-0 m3-press"
            style={chipStyle(loginIdentifier === ct.value, "var(--surface)", "var(--ink-secondary)")}
            onclick={() => {
              loginIdentifier = ct.value;
              triggerHaptic("tick");
            }}
            data-reg-email-chip={ct.id}
          >
            {ct.value}
          </button>
        {/each}
      </div>
    {/if}
  </div>
  <div class="space-y-1.5">
    <div class="reg-label">核验手机号（带线路类型防风控）</div>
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
          <div class="text-[12px] font-semibold mt-0.5" style="color: {isVoip ? 'var(--err)' : 'var(--ok)'};">
            {isVoip ? "VoIP 虚拟号" : "实体 SIM"}
          </div>
        </button>
      {/each}
    </div>
  </div>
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
        <span class="reg-label">密码</span>
        <span class="text-[12px] font-semibold inline-flex items-center gap-1" style="color: var(--ok);">
          {#if passwordValue.length >= 12}
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true">
              <path d="m5 12 4.5 4.5L19 7" />
            </svg>
            合规
          {:else}
            建议 ≥ 12 位
          {/if}
        </span>
      </div>
      <div class="flex items-center gap-1.5">
        <input
          type={isFullShield || !showPwd ? "password" : "text"}
          bind:value={passwordValue}
          class="flex-1 min-w-0 h-12 rounded-[var(--mr-control,12px)] px-3 text-[13px] mono reg-well-input"
          style={wellStyle}
          data-reg-password-input
        />
        <button
          type="button"
          class="touch-target px-3 rounded-xl border text-[12px] font-semibold shrink-0 m3-press"
          style="background-color: var(--surface-elevated); border-color: var(--hairline-strong); color: var(--accent);"
          onclick={onGeneratePassword}
          data-reg-gen-pwd
        >
          生成
        </button>
        <button
          type="button"
          disabled={isFullShield}
          class="touch-target px-3 rounded-xl border text-[12px] font-semibold shrink-0 m3-press"
          style="background-color: var(--surface-elevated); border-color: var(--hairline); color: var(--ink); opacity: {isFullShield ? 0.45 : 1};"
          onclick={onCopyPwd}
          data-reg-copy-pwd
        >
          复制密码
        </button>
      </div>
    </div>
  {/if}
  {#if extraFields.includes("platform_uid")}
    <div class="space-y-1">
      <div class="reg-label">AWS 12 位 Account ID</div>
      <input
        type="text"
        bind:value={platformUid}
        placeholder="例如 123456789012"
        class="w-full h-12 rounded-[var(--mr-control,12px)] px-3 text-[13px] mono reg-well-input"
        style={wellStyle}
      />
    </div>
  {/if}
  {#if extraFields.includes("account_region")}
    <div class="space-y-1">
      <div class="reg-label">商店区服</div>
      <div class="flex items-center gap-1.5">
        {#each ["US", "JP", "HK", "CN"] as reg}
          <button
            type="button"
            class="touch-target px-3 rounded-xl border text-[12px] mono font-semibold"
            style={chipStyle(accountRegion === reg, "var(--surface-elevated)", "var(--ink)")}
            onclick={() => {
              accountRegion = reg;
              triggerHaptic("tick");
            }}
          >
            {reg}
          </button>
        {/each}
      </div>
    </div>
  {/if}
  <div class="grid grid-cols-2 gap-2">
    <button
      type="button"
      class="touch-target rounded-2xl border text-[13.5px] font-medium"
      style="border-color: var(--hairline); color: var(--ink-secondary);"
      onclick={onBack}
      data-reg-step-back
    >
      上一步
    </button>
    <button
      type="button"
      class="touch-target rounded-2xl text-[14px] font-semibold m3-press"
      style="background-color: var(--accent); color: var(--accent-ink);"
      onclick={onNext}
      data-reg-step-next
    >
      下一步：风控与入库
    </button>
  </div>
</div>

<style>
  .no-scrollbar { scrollbar-width: none; -ms-overflow-style: none; }
  .no-scrollbar::-webkit-scrollbar { display: none; }
  .reg-well-input { border: 1px solid transparent; transition: border-color 165ms cubic-bezier(0.22, 1, 0.36, 1); }
  .reg-well-input:focus { outline: none; border-color: var(--accent); }
  .reg-label { font-size: 12px; font-weight: 600; color: var(--ink-muted); }
</style>
