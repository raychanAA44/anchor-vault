<script lang="ts">
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import TrayMorphViewport from "@mobile/primitives/TrayMorphViewport.svelte";
  import MobileBrandBadge from "@mobile/primitives/MobileBrandBadge.svelte";
  import QrResultChip from "@mobile/primitives/QrResultChip.svelte";
  import { listAllPlatforms, getPlatformSpec } from "@shared/registry/platformRegistry";
  import { AUTH_PARADIGM_META, resolvePlatformPolicyDefaults } from "@shared/registry/platformPolicies";
  import { vaultStore, quickAddAccount, upsertEssential } from "@shared/stores/vaultStore.svelte";
  import type { AccountAuthMethod, WifiSecurityType } from "@shared/types";
  import { mobileAssetsStore } from "@mobile/stores/mobileAssetsStore.svelte";
  import {
    mobileState,
    closeTopSheet,
    clearPendingQrScan,
    showMobileToast,
  } from "@mobile/stores/mobileState.svelte";
  import { triggerHaptic } from "@mobile/native/androidBridge";

  type Step = 1 | 2 | 3;

  const HOT_IDS = ["claude", "github", "openai", "meituan", "cloudflare", "apple", "steam", "notion"];

  let step = $state<Step>(1);
  let stepDir = $state<"forward" | "back">("forward");
  let searchQuery = $state("");
  let selectedPlatformId = $state("claude");
  let loginIdentifier = $state("ops@us-core.io");
  let passwordValue = $state("");
  let showOptionalSmsPwd = $state(false);
  let chosenProfileId = $state("");

  const isOpen = $derived(mobileState.sheetStack.at(-1) === "quick_add");
  const isFullShield = $derived(mobileState.maskMode === "full");

  function genStrongPassword(len = 16): string {
    const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*";
    const buf = new Uint32Array(len);
    crypto.getRandomValues(buf);
    return Array.from(buf, (n) => chars[n % chars.length]).join("");
  }

  $effect(() => {
    if (isOpen) {
      step = 1;
      stepDir = "back";
      searchQuery = "";
      chosenProfileId = mobileState.activeProfileId || vaultStore.profiles[0]?.id || "prof_main";
      loginIdentifier = mobileAssetsStore.contacts[0]?.value || "ops@us-core.io";
      passwordValue = "";
      showOptionalSmsPwd = false;
    }
  });

  const allPlatforms = $derived(listAllPlatforms());
  const visiblePlatforms = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) {
      return HOT_IDS.map((id) => getPlatformSpec(id)).filter(
        (x): x is NonNullable<typeof x> => Boolean(x),
      );
    }
    return allPlatforms
      .filter(
        (p) =>
          p.display_name.toLowerCase().includes(q) ||
          p.id.toLowerCase().includes(q) ||
          p.domains.some((d) => d.toLowerCase().includes(q)),
      )
      .slice(0, 12);
  });

  const currentSpec = $derived(getPlatformSpec(selectedPlatformId) ?? allPlatforms[0]);
  const policyDefaults = $derived(resolvePlatformPolicyDefaults(currentSpec));
  const paradigm = $derived(policyDefaults.primary_auth_paradigm);
  const paradigmMeta = $derived(AUTH_PARADIGM_META[paradigm]);
  const isSmsFirst = $derived(paradigm === "phone_sms_first");
  const hidePasswordField = $derived(
    paradigm === "passwordless_code" ||
      paradigm === "sso_preferred" ||
      (isSmsFirst && !showOptionalSmsPwd),
  );

  const quickIdentifiers = $derived(
    mobileAssetsStore.contacts.length > 0
      ? mobileAssetsStore.contacts.map((c) => c.value)
      : ["ops@us-core.io", "alex@personal.dev", "+86 13800138000"],
  );

  function pickPlatform(id: string): void {
    selectedPlatformId = id;
    const spec = getPlatformSpec(id);
    showOptionalSmsPwd = false;
    if (spec) {
      const pol = resolvePlatformPolicyDefaults(spec);
      if (pol.primary_auth_paradigm === "phone_sms_first") {
        const phoneContact = mobileAssetsStore.contacts.find((c) => c.kind === "phone");
        loginIdentifier = phoneContact?.value || "+86 13800138000";
        passwordValue = "";
      } else {
        const mailContact = mobileAssetsStore.contacts.find((c) => c.kind === "email");
        loginIdentifier = mailContact?.value || "ops@us-core.io";
        const needsPwd =
          pol.primary_auth_paradigm !== "passwordless_code" &&
          pol.primary_auth_paradigm !== "sso_preferred";
        passwordValue = needsPwd ? genStrongPassword(16) : "";
      }
    }
    stepDir = "forward";
    step = 2;
    triggerHaptic("tick");
  }

  function applyQrScan(): void {
    const scan = mobileState.pendingQrScan;
    if (!scan) return;
    if (scan.kind === "totp") {
      if (scan.platformId && getPlatformSpec(scan.platformId)) {
        selectedPlatformId = scan.platformId;
      }
      if (scan.accountLabel) {
        loginIdentifier = scan.accountLabel;
      }
      stepDir = "forward";
      step = 2;
      triggerHaptic("click");
      showMobileToast("已回填扫码平台与账号", "success");
    } else {
      const ssid = (scan.wifiSsid || scan.issuer || "Wi-Fi").trim();
      const rawSec = (scan.wifiSecurity || "WPA").toUpperCase();
      const sec: WifiSecurityType =
        rawSec === "WEP"
          ? "WEP"
          : rawSec === "NOPASS" || rawSec === "OPEN" || rawSec === "NONE"
            ? "nopass"
            : "WPA";
      const targetProfileId =
        chosenProfileId ||
        mobileState.activeProfileId ||
        vaultStore.profiles.find((p) => p.is_default)?.id ||
        vaultStore.profiles[0]?.id ||
        "prof_main";
      // 严守同档案作用域：仅匹配当前 targetProfileId 下已有 Wi-Fi，避免跨档案定位空命中
      const existing = vaultStore.essentials.find(
        (e) =>
          e.kind === "wifi" &&
          e.profile_id === targetProfileId &&
          (e.ssid === ssid || e.label === ssid),
      );
      const saved =
        existing ??
        upsertEssential({
          id: `ess_wifi_qr_${Date.now()}`,
          profile_id: targetProfileId,
          kind: "wifi",
          label: ssid,
          ssid,
          wifi_security: sec,
          // 严守零明文滞留红线：扫码摘要不含原始密码，空串占位由用户在日用凭据区安全补录
          secret_value: "",
          pinned_home: false,
          updated_at: new Date().toISOString(),
          ext_fields: { note: "扫码导入 Wi-Fi 摘要（安全红线：密码未随摘要滞留，请于本机安全补录）" },
        });
      clearPendingQrScan();
      closeTopSheet();
      mobileState.activeTab = "vault";
      mobileState.vaultSubTab = "directory";
      mobileState.vaultBaseSection = "essentials";
      mobileState.selectedWifiId = saved.id;
      triggerHaptic("click");
      showMobileToast(
        existing
          ? `已定位当前档案 Wi-Fi「${ssid}」于日用凭据`
          : `已在当前会话登记 Wi-Fi「${ssid}」并直达日用凭据（密码请安全补录）`,
        "success",
      );
      return;
    }
    clearPendingQrScan();
  }

  function dismissQrScan(): void {
    clearPendingQrScan();
    triggerHaptic("tick");
  }

  $effect(() => {
    if (mobileState.locked || mobileState.maskMode === "full") {
      clearPendingQrScan();
    }
  });

  function handlePasswordCopy(e: ClipboardEvent): void {
    if (isFullShield) {
      e.preventDefault();
      triggerHaptic("error");
      showMobileToast("防窥盾激活期间禁止复制明文口令", "warn");
    }
  }

  function submitQuickAdd(): void {
    if (!currentSpec) return;
    const authMethod: AccountAuthMethod =
      paradigm === "passwordless_code"
        ? "email_otp"
        : paradigm === "phone_sms_first"
          ? "phone_otp"
          : paradigm === "passkey_default"
            ? "passkey"
            : paradigm === "sso_preferred"
              ? "sso"
              : "password";

    quickAddAccount({
      profile_id: chosenProfileId || vaultStore.profiles[0]?.id || "prof_main",
      platform_id: currentSpec.id,
      display_name: currentSpec.display_name,
      domain: currentSpec.domains[0] || `${currentSpec.id}.com`,
      service_domain: currentSpec.domain,
      service_subcategory: currentSpec.subcategory,
      auth_method: authMethod,
      login_identifier: loginIdentifier.trim() || "ops@us-core.io",
      password_value: hidePasswordField ? undefined : passwordValue || genStrongPassword(16),
    });

    clearPendingQrScan();
    triggerHaptic("heavy");
    closeTopSheet();
    showMobileToast(`已速录 ${currentSpec.display_name}（${paradigmMeta.zh}）`, "success");
  }
</script>

<DetentSheet
  open={isOpen}
  title="3 步无键盘速录"
  subtitle={`步骤 ${step} / 3 · 48 平台 2026 认证范式自动适配`}
  mode="tray"
  onClose={() => {
    clearPendingQrScan();
    closeTopSheet();
  }}
  onRequestBack={() => { if (step > 1) { stepDir = "back"; step = (step - 1) as Step; return true; } return false; }}
  testId="quick-add-sheet"
>
  <div class="space-y-4 pb-4" data-quickadd-step={step} data-quickadd-platform={currentSpec?.id}>
    {#if mobileState.pendingQrScan && !mobileState.locked && mobileState.maskMode !== "full"}
      <QrResultChip scan={mobileState.pendingQrScan} onApply={applyQrScan} onDismiss={dismissQrScan} />
    {/if}
    <div class="grid grid-cols-3 gap-1.5">
      {#each [1, 2, 3] as s}
        <div class="h-1 rounded-full" style="background-color: {step >= s ? 'var(--accent)' : 'var(--hairline)'};"></div>
      {/each}
    </div>

    <TrayMorphViewport viewKey={step} direction={stepDir} testId="quickadd-step-morph">
    {#if step === 1}
      <div class="space-y-3">
        <input
          type="search"
          bind:value={searchQuery}
          placeholder="检索 48 平台（如 Claude、GitHub、Apple、Steam）"
          class="w-full h-12 rounded-[var(--mr-control,12px)] px-4 text-[14px] qa-well-input"
          style="background-color: var(--surface-well, var(--bg)); color: var(--ink);"
          data-qa-search
        />
        <div class="grid grid-cols-2 gap-2">
          {#each visiblePlatforms as plat (plat.id)}
            <button
              type="button"
              class="rounded-[16px] p-3 min-h-[56px] flex items-center gap-2.5 text-left m3-press specular-card"
              style="background-color: var(--surface-elevated);"
              onclick={() => pickPlatform(plat.id)}
              data-qa-platform-btn={plat.id}
            >
              <MobileBrandBadge platformId={plat.id} size="md" />
              <div class="min-w-0">
                <div class="text-[13.5px] font-semibold truncate">{plat.display_name}</div>
                <div class="text-[12px] truncate" style="color: var(--ink-muted);">{plat.domains[0] || plat.id}</div>
              </div>
            </button>
          {/each}
        </div>
      </div>

    {:else if step === 2 && currentSpec}
      <div class="space-y-3.5">
        <div
          class="rounded-[16px] px-3.5 py-2.5 flex items-center justify-between gap-2 specular-card"
          style="background-color: var(--surface-elevated);"
        >
          <div class="flex items-center gap-2.5 min-w-0">
            <MobileBrandBadge platformId={currentSpec.id} size="md" />
            <div class="min-w-0">
              <div class="text-[14px] font-semibold truncate">{currentSpec.display_name}</div>
              <div class="text-[12px]" style="color: var(--accent);" data-qa-paradigm-badge>
                2026 政策：{paradigmMeta.zh}
              </div>
            </div>
          </div>
          <button
            type="button"
            class="touch-target px-3 rounded-xl text-[12px]"
            style="color: var(--ink-secondary);"
            onclick={() => { stepDir = "back"; step = 1; }}
            data-qa-change-platform
          >
            更换
          </button>
        </div>

        <div class="space-y-2">
          <div class="text-[12px] font-medium" style="color: var(--ink-secondary);">登录邮箱 / 手机号（点选复用）</div>
          <div class="flex flex-wrap gap-1.5">
            {#each quickIdentifiers as ident}
              <button
                type="button"
                class="min-h-[48px] px-3 rounded-xl border text-[12px] mono m3-press"
                style="
                  background-color: {loginIdentifier === ident ? 'var(--accent-soft)' : 'var(--surface-elevated)'};
                  border-color: {loginIdentifier === ident ? 'var(--accent)' : 'var(--hairline)'};
                  color: {loginIdentifier === ident ? 'var(--accent)' : 'var(--ink)'};
                "
                onclick={() => {
                  loginIdentifier = ident;
                  triggerHaptic("tick");
                }}
              >
                {ident}
              </button>
            {/each}
          </div>
          <input
            type="text"
            bind:value={loginIdentifier}
            placeholder="登录账号"
            class="w-full h-12 rounded-[var(--mr-control,12px)] px-4 text-[13.5px] mono qa-well-input"
            style="background-color: var(--surface-well, var(--bg)); color: var(--ink);"
            data-qa-identifier-input
          />
        </div>

        {#if hidePasswordField}
          <div
            class="rounded-2xl border px-3.5 py-3 text-[12.5px] space-y-2"
            style="background-color: var(--sso-soft); border-color: var(--sso); color: var(--sso);"
            data-qa-passwordless-notice
          >
            <div>
              {currentSpec.display_name} 默认采用「{paradigmMeta.zh}」，已按 2026 政策{isSmsFirst ? "默认跳过密码并优先绑定手机号" : "自动隐藏密码输入框"}。
            </div>
            {#if isSmsFirst}
              <button
                type="button"
                class="touch-target px-3 rounded-xl border text-[12px] font-semibold"
                style="border-color: var(--sso); color: var(--sso);"
                onclick={() => {
                  showOptionalSmsPwd = true;
                  passwordValue = genStrongPassword(16);
                }}
                data-qa-expand-sms-pwd
              >
                + 添加备用密码（可选）
              </button>
            {/if}
          </div>
        {:else}
          <div class="space-y-1.5" data-qa-password-section>
            <div class="flex items-center justify-between">
              <label class="text-[12px] font-medium" style="color: var(--ink-secondary);" for="qa-pwd">
                {isFullShield ? "登录密码（防窥盾已锁定密文与复制）" : "登录密码（已自动生成 16 位高熵口令）"}
              </label>
              <button
                type="button"
                class="min-h-[48px] min-w-[48px] inline-flex items-center justify-center px-3 rounded-[var(--mr-control,12px)] text-[12px] font-semibold m3-press"
                style="color: var(--accent);"
                onclick={() => {
                  passwordValue = genStrongPassword(16);
                  triggerHaptic("tick");
                }}
              >
                换一组
              </button>
            </div>
            <input
              id="qa-pwd"
              type={isFullShield ? "password" : "text"}
              bind:value={passwordValue}
              oncopy={handlePasswordCopy}
              class="w-full h-12 rounded-[var(--mr-control,12px)] px-4 text-[13.5px] mono qa-well-input"
              style="background-color: var(--surface-well, var(--bg)); color: var(--ink);"
              data-qa-password-input
            />
          </div>
        {/if}

        <button
          type="button"
          class="touch-target w-full rounded-2xl font-semibold text-[14px] m3-press"
          style="background-color: var(--accent); color: var(--accent-ink);"
          onclick={() => { stepDir = "forward"; step = 3; }}
          data-qa-next-step3
        >
          下一步：归属档案
        </button>
      </div>

    {:else if step === 3 && currentSpec}
      <div class="space-y-4">
        <div class="space-y-2">
          <div class="text-[12px] font-medium" style="color: var(--ink-secondary);">归属档案</div>
          <div class="grid grid-cols-2 gap-2">
            {#each vaultStore.profiles as prof (prof.id)}
              <button
                type="button"
                class="touch-target rounded-2xl border px-3 text-[13px] font-semibold m3-press"
                style="
                  background-color: {chosenProfileId === prof.id ? 'var(--accent-soft)' : 'var(--surface-elevated)'};
                  border-color: {chosenProfileId === prof.id ? 'var(--accent)' : 'var(--hairline)'};
                  color: {chosenProfileId === prof.id ? 'var(--accent)' : 'var(--ink)'};
                "
                onclick={() => {
                  chosenProfileId = prof.id;
                  triggerHaptic("tick");
                }}
              >
                {prof.name}
              </button>
            {/each}
          </div>
        </div>

        <div class="rounded-[16px] p-3.5 space-y-1.5 text-[12.5px] specular-card" style="background-color: var(--surface-elevated);">
          <div class="flex justify-between"><span style="color: var(--ink-muted);">平台</span><span class="font-semibold">{currentSpec.display_name}</span></div>
          <div class="flex justify-between"><span style="color: var(--ink-muted);">认证范式</span><span>{paradigmMeta.zh}</span></div>
          <div class="flex justify-between"><span style="color: var(--ink-muted);">账号标识</span><span class="mono">{loginIdentifier}</span></div>
        </div>

        <div class="grid grid-cols-2 gap-2">
          <button
            type="button"
            class="touch-target rounded-2xl border text-[13.5px] font-medium"
            style="border-color: var(--hairline); color: var(--ink-secondary);"
            onclick={() => { stepDir = "back"; step = 2; }}
          >
            上一步
          </button>
          <button
            type="button"
            class="touch-target rounded-2xl text-[14px] font-semibold m3-press"
            style="background-color: var(--accent); color: var(--accent-ink);"
            onclick={submitQuickAdd}
            data-qa-submit
          >
            确认入库
          </button>
        </div>
      </div>
    {/if}
    </TrayMorphViewport>
  </div>
</DetentSheet>

<style>
  .qa-well-input {
    border: 1px solid transparent;
    transition: border-color 165ms cubic-bezier(0.22, 1, 0.36, 1);
  }
  .qa-well-input:focus {
    outline: none;
    border-color: var(--accent);
  }
</style>
