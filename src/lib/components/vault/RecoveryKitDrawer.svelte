<!-- Anchor Vault v0.8 · R6.5b 差异化「找回与支持包」抽屉
     - 顶部 2026 平台防坑红线微条
     - 按 recovery_artifact 五态分流：backup_codes_16 / backup_codes_8 / recovery_key_28 / steam_r_code / kyc_appeal
     - 100% 保留：不可改原始登录名、绑定联系方式、历史旧密时间轴、申诉冷却期与 Esc 关闭
-->
<script lang="ts">
  import { appState, showToast } from "../../stores/appState.svelte";
  import { sharedOverlayCoordinator } from "../../shared-ux/shared-ui";
  import { registerDirtyGuard } from "../../lifecycle/lifecycleGuard";
  import {
    claimClipboardLease,
    clipboardLease,
  } from "../../stores/clipboardLease.svelte";
  import {
    createPreviewIdentityOptions,
    hasTauriRuntime,
    addBackupCodes,
    getAccountFieldHistory,
    privateCopy,
    setLifecycleStatus,
    toggleBackupCodeUsed,
    updateRecoveryKeySingle,
    updateRecoveryNote,
    vaultStore,
  } from "../../stores/vaultStore.svelte";
  import { getPlatformSpec } from "../../registry/platformRegistry";
  import { resolvePlatformPolicyDefaults } from "../../registry/platformPolicies";
  import { formatMaskedValue } from "../../vault/masking";
  import type { QuickAddAccountRecord, RecoveryArtifactType } from "../../types";
  import BrandLogo from "../shared/BrandLogo.svelte";
  import VaultIcon from "../VaultIcon.svelte";
  import VernierTabs from "../shared/VernierTabs.svelte";
  import SovereignResilienceTab from "./SovereignResilienceTab.svelte";

  let {
    open = false,
    account = null,
    initialTab = "account",
    onClose,
    onSelectAccount,
  }: {
    open?: boolean;
    account?: QuickAddAccountRecord | null;
    initialTab?: "account" | "sovereign";
    onClose: () => void;
    onSelectAccount?: (accountId: string) => void;
  } = $props();

  const zh = $derived(appState.lang === "zh");
  const isFullMask = $derived(appState.maskingMode === "full" || appState.mask);

  const liveAccount = $derived(
    account ? vaultStore.quickAccounts.find((a) => a.id === account.id) ?? account : null,
  );
  const platformSpec = $derived(
    liveAccount ? getPlatformSpec(liveAccount.platform_id) ?? null : null,
  );
  const policyInfo = $derived.by(() => {
    if (!platformSpec) {
      return {
        artifact: "backup_codes_8" as RecoveryArtifactType,
        redline: "",
      };
    }
    const def = resolvePlatformPolicyDefaults(platformSpec);
    return {
      artifact: (platformSpec.recovery_artifact ?? def.recovery_artifact) as RecoveryArtifactType,
      redline: platformSpec.policy_redline || def.policy_redline || "",
    };
  });

  const ssoParent = $derived(
    liveAccount?.auth_provider_account_id
      ? vaultStore.quickAccounts.find((a) => a.id === liveAccount.auth_provider_account_id) ?? null
      : null,
  );
  const historyList = $derived(liveAccount ? getAccountFieldHistory(liveAccount.id) : []);
  const passwordHistory = $derived(historyList.filter((h) => h.kind === "password"));
  const backupCodes = $derived(liveAccount?.backup_codes ?? []);
  const remainingCodes = $derived(backupCodes.filter((c) => !c.used).length);

  let drawerEl = $state<HTMLElement | null>(null);
  let historyExpanded = $state(true);
  let recoveryTab = $state<"account" | "sovereign">("account");
  const recoveryTabs = $derived([
    { key: "account", label: zh ? "账号 5 态应急" : "Account 5-state" },
    { key: "sovereign", label: zh ? "主权分片与家庭共享" : "Sovereign shards & share" },
  ]);

  $effect(() => {
    if (!open || appState.locked || appState.privacyCurtainActive) {
      recoveryTab = "account";
      return;
    }
    recoveryTab = initialTab;
  });

  $effect(() => {
    if (open && liveAccount && !appState.locked && !appState.privacyCurtainActive) {
      const tok = sharedOverlayCoordinator.pushOverlay({
        id: "recovery-kit-drawer",
        containerEl: drawerEl,
        triggersStageRetreat: true,
        onRequestClose: onClose,
      });
      return () => {
        sharedOverlayCoordinator.popOverlay("recovery-kit-drawer", tok);
      };
    }
  });
  let addingCodes = $state(false);
  let rawCodesInput = $state("");
  let noteDraft = $state("");
  let cooldownDate = $state("2026-12-23");
  let editingSingleKey = $state(false);
  let singleKeyDraft = $state("");

  $effect(() => {
    if (liveAccount) {
      noteDraft = vaultStore.recoveryNotes[liveAccount.id] ?? "";
      cooldownDate = liveAccount.appeal_cooldown_until?.slice(0, 10) || "2026-12-23";
      singleKeyDraft = liveAccount.recovery_key_single ?? "";
      editingSingleKey = false;
    }
  });

  $effect(() => {
    if (isFullMask) {
      editingSingleKey = false;
      singleKeyDraft = "";
      addingCodes = false;
      rawCodesInput = "";
    }
  });

  $effect(() => {
    if (!open) return;
    return registerDirtyGuard("recovery-kit-drawer", zh ? "找回与支持包编辑" : "Recovery kit editor", () => {
      if (!open || !liveAccount || appState.locked || appState.privacyCurtainActive) return false;
      return (
        editingSingleKey ||
        addingCodes ||
        rawCodesInput.trim().length > 0 ||
        noteDraft.trim() !== (vaultStore.recoveryNotes[liveAccount.id] ?? "").trim()
      );
    });
  });

  async function copyItem(leaseKey: string, value: string, label: string): Promise<void> {
    if (isFullMask) {
      showToast(zh ? "公共防窥态已拦截明文复制" : "Blocked in privacy mask mode");
      return;
    }
    try {
      const res = await privateCopy(
        { text: value, target_entity_id: liveAccount?.id, target_field: leaseKey, action: "private_copy", context: "vault" },
        `${zh ? "已复制" : "Copied"} · ${label} · 30s`,
      );
      if (!res) throw new Error("copy_failed");
      claimClipboardLease(leaseKey, 30_000, label);
    } catch {
      showToast(zh ? "复制失败，未写入剪贴板" : "Copy failed");
    }
  }

  function formatKey28(raw: string): string {
    const clean = raw.replace(/[^a-zA-Z0-9]/g, "").toUpperCase();
    if (!clean) return "";
    const groups = clean.match(/.{1,4}/g) ?? [clean];
    const joined = groups.join("-");
    if (isFullMask) return "•".repeat(28);
    if (appState.maskingMode === "head_tail" && clean.length >= 12) {
      return `${clean.slice(0, 4)}-••••-••••-••••-••••-••••-${clean.slice(-4)}`;
    }
    return joined;
  }

  function formatSteamRCode(raw: string): string {
    const clean = raw.trim().toUpperCase();
    if (!clean) return "";
    if (isFullMask) return "•".repeat(8);
    if (appState.maskingMode === "head_tail" && clean.length >= 4) {
      return `${clean.slice(0, 2)}•••${clean.slice(-1)}`;
    }
    return clean;
  }

  function handleSaveSingleKey() {
    if (!liveAccount || isFullMask) return;
    const clean = singleKeyDraft.trim().toUpperCase();
    if (!clean) return;
    updateRecoveryKeySingle(liveAccount.id, clean);
    editingSingleKey = false;
    showToast(zh ? "恢复密钥已保存并记入变更历史" : "Recovery key saved to history");
  }

  function handleToggleCode(idx: number) {
    if (!liveAccount || isFullMask) return;
    const res = toggleBackupCodeUsed(liveAccount.id, idx);
    if (res) {
      showToast(
        zh
          ? `恢复码状态已更新 · 剩余 ${res.remaining} / ${res.total}`
          : `Recovery code updated · ${res.remaining} / ${res.total} left`,
      );
    }
  }

  function handleAddCodes() {
    if (!liveAccount || isFullMask) return;
    const added = addBackupCodes(liveAccount.id, rawCodesInput);
    if (added > 0) {
      rawCodesInput = "";
      addingCodes = false;
      showToast(zh ? `已补充 ${added} 枚 2FA 恢复码` : `Added ${added} recovery codes`);
    }
  }

  function handleFillSlots(targetTotal: number) {
    if (!liveAccount) return;
    const need = Math.max(0, targetTotal - backupCodes.length);
    if (need === 0) return;
    const generated: string[] = [];
    for (let i = 0; i < need; i++) {
      const partA = Math.random().toString(36).slice(2, 6).toUpperCase().padEnd(4, "X");
      const partB = Math.random().toString(36).slice(2, 6).toUpperCase().padEnd(4, "9");
      generated.push(`${partA}-${partB}`);
    }
    const added = addBackupCodes(liveAccount.id, generated.join("\n"));
    if (added > 0) {
      showToast(zh ? `已补齐至 ${backupCodes.length} 槽恢复码` : `Filled ${added} recovery slots`);
    }
  }

  function handleSaveNote() {
    if (!liveAccount || isFullMask) return;
    updateRecoveryNote(liveAccount.id, noteDraft.trim());
    showToast(zh ? "已保存权属核验备注" : "Ownership note saved");
  }

  function handleToggleAppeal() {
    if (!liveAccount) return;
    if (liveAccount.lifecycle_status === "appealing") {
      setLifecycleStatus(liveAccount.id, "active");
      showToast(zh ? "已解除申诉冷却态" : "Appeal status cleared");
    } else {
      setLifecycleStatus(liveAccount.id, "appealing", `${cooldownDate}T00:00:00Z`);
      showToast(zh ? `已标记申诉中 · 冷却期至 ${cooldownDate}` : `Marked appealing until ${cooldownDate}`);
    }
  }

  function authLabel(m: QuickAddAccountRecord["auth_method"]): string {
    if (m === "sso") return zh ? "第三方联合登录 (SSO)" : "SSO";
    if (m === "phone_otp") return zh ? "手机验证码" : "Phone OTP";
    if (m === "email_otp") return zh ? "邮箱验证码" : "Email Code";
    if (m === "passkey") return "Passkey";
    return zh ? "账号密码" : "Password";
  }

  const kycLabel = $derived.by(() => {
    if (isFullMask) return "•".repeat(14);
    const id = liveAccount?.kyc_identity_id;
    if (!id) return zh ? "未关联实名档案" : "Not linked";
    const real = vaultStore.hydratedIdentities.find((x) => x.id === id);
    if (real) {
      return zh
        ? `${real.display_name} · ${real.doc_type}`
        : `${real.english_name || real.display_name} · ${real.doc_type}`;
    }
    if (!hasTauriRuntime()) {
      const preview = createPreviewIdentityOptions().find((x) => x.id === id);
      if (preview) return zh ? preview.labelZh : preview.labelEn;
    }
    return id;
  });

  const steamRValid = $derived(
    !singleKeyDraft.trim() || /^R[A-Z0-9]{4,10}$/i.test(singleKeyDraft.trim()),
  );
</script>

{#if open && liveAccount && !appState.locked && !appState.privacyCurtainActive}
  <div
    class="rk-backdrop"
    role="presentation"
    onclick={(e) => { if (e.target === e.currentTarget) onClose(); }}
  >
    <div
      bind:this={drawerEl}
      class="rk-drawer"
      role="dialog"
      aria-modal="true"
      tabindex="-1"
      aria-label={zh ? "找回与支持包" : "Recovery & Support Kit"}
      data-rk-drawer
      data-rk-platform={liveAccount.platform_id}
      data-rk-artifact={policyInfo.artifact}
    >
      <header class="rk-head">
        <div class="rk-head-l">
          <BrandLogo platformId={liveAccount.platform_id} domain={liveAccount.domain} name={liveAccount.display_name} size="md" />
          <div>
            <h3>{liveAccount.display_name} · {zh ? "找回与支持包" : "Recovery Kit"}</h3>
            <div class="rk-sub">{authLabel(liveAccount.auth_method)}</div>
          </div>
        </div>
        <button type="button" class="rk-close" onclick={onClose} aria-label={zh ? "关闭抽屉" : "Close"}>
          <VaultIcon name="close" size={14} />
        </button>
      </header>

      <div class="rk-tabs">
        <VernierTabs
          items={recoveryTabs}
          activeKey={recoveryTab}
          onSelect={(k) => { recoveryTab = k === "sovereign" ? "sovereign" : "account"; }}
          ariaLabel={zh ? "找回与支持包模式" : "Recovery kit modes"}
          size="compact"
        />
      </div>

      <div class="rk-body">
        {#if recoveryTab === "sovereign"}
          <SovereignResilienceTab active={open && recoveryTab === "sovereign" && !appState.locked} />
        {:else}
        <!-- 顶部 2026 平台防坑红线微条 -->
        {#if policyInfo.redline}
          <div class="rk-redline-bar" data-rk-policy-redline>
            <VaultIcon name="warn" size={12} />
            <span>{policyInfo.redline}</span>
          </div>
        {/if}

        <!-- 1. 差异化找回核心模块（按 recovery_artifact 五态精准分流） -->
        {#if policyInfo.artifact === "recovery_key_28"}
          <!-- Apple 等：28 位单串恢复密钥卡 -->
          <section class="rk-card" data-rk-mode="recovery_key_28">
            <div class="rk-sec-row">
              <span class="rk-sec-title">{zh ? "28 位单串恢复密钥" : "28-Char Recovery Key"}</span>
              <span class="rk-irrev-badge">{zh ? "不可逆 · 关闭标准找回" : "Irreversible"}</span>
            </div>

            {#if editingSingleKey}
              <div class="rk-key-edit">
                <input
                  type={isFullMask ? "password" : "text"}
                  class="rk-key-inp f-mono"
                  disabled={isFullMask}
                  bind:value={singleKeyDraft}
                  placeholder="ABCD-EFGH-IJKL-MNOP-QRST-UVWX-1234"
                  data-rk-key28-input
                />
                <div class="rk-note-actions">
                  <button type="button" class="rk-mini-btn" onclick={() => { editingSingleKey = false; }}>
                    {zh ? "取消" : "Cancel"}
                  </button>
                  <button type="button" class="rk-mini-btn gold" disabled={isFullMask} onclick={handleSaveSingleKey} data-rk-key28-save>
                    {zh ? "保存密钥" : "Save Key"}
                  </button>
                </div>
              </div>
            {:else}
              <div class="rk-key-box">
                <span class="rk-key-val f-mono" data-rk-key28-display>
                  {liveAccount.recovery_key_single
                    ? formatKey28(liveAccount.recovery_key_single)
                    : (zh ? "尚未录入 28 位恢复密钥" : "No 28-char key stored")}
                </span>
                <div class="rk-sec-right">
                  {#if liveAccount.recovery_key_single}
                    <button
                      type="button"
                      class="rk-ico-btn"
                      disabled={isFullMask}
                      class:copied={clipboardLease.activeId === `rk:key28:${liveAccount.id}`}
                      onclick={() => copyItem(`rk:key28:${liveAccount.id}`, liveAccount.recovery_key_single!, zh ? "28 位恢复密钥" : "Recovery Key")}
                      aria-label={zh ? "复制 28 位恢复密钥" : "Copy 28-char key"}
                    >
                      <VaultIcon name={clipboardLease.activeId === `rk:key28:${liveAccount.id}` ? "check" : "copy"} size={12} />
                    </button>
                  {/if}
                  <button
                    type="button"
                    class="rk-mini-btn"
                    disabled={isFullMask}
                    onclick={() => { singleKeyDraft = liveAccount.recovery_key_single ?? ""; editingSingleKey = true; }}
                    data-rk-key28-edit
                  >
                    {liveAccount.recovery_key_single ? (zh ? "编辑" : "Edit") : (zh ? "录入" : "Set Key")}
                  </button>
                </div>
              </div>
            {/if}
          </section>
        {:else if policyInfo.artifact === "steam_r_code"}
          <!-- Steam：Steam Guard R 恢复码单槽 + 置顶不可改 Account Name 与商店区服 -->
          <section class="rk-card" data-rk-mode="steam_r_code">
            <div class="rk-sec-row">
              <span class="rk-sec-title">{zh ? "Steam Guard R 恢复码" : "Steam Guard R-Code"}</span>
              {#if liveAccount.account_region}
                <span class="rk-region-pill f-mono">{zh ? `区服 ${liveAccount.account_region}` : `Region ${liveAccount.account_region}`}</span>
              {/if}
            </div>

            <div class="rk-steam-pin">
              <span class="rk-k">{zh ? "不可改 Account Name（客服首验）" : "Immutable Account Name"}</span>
              <span class="rk-v f-mono">
                {isFullMask ? "•".repeat(12) : (liveAccount.original_login_id || liveAccount.login_identifier || "—")}
              </span>
            </div>

            {#if editingSingleKey}
              <div class="rk-key-edit">
                <input
                  type={isFullMask ? "password" : "text"}
                  class="rk-key-inp f-mono"
                  disabled={isFullMask}
                  bind:value={singleKeyDraft}
                  placeholder="R12345"
                  data-rk-steam-input
                />
                {#if !steamRValid}
                  <span class="rk-warn-hint">{zh ? "须以 R 开头（如 R12345）" : "Must start with R (e.g. R12345)"}</span>
                {/if}
                <div class="rk-note-actions">
                  <button type="button" class="rk-mini-btn" onclick={() => { editingSingleKey = false; }}>
                    {zh ? "取消" : "Cancel"}
                  </button>
                  <button type="button" class="rk-mini-btn gold" disabled={!steamRValid || isFullMask} onclick={handleSaveSingleKey} data-rk-steam-save>
                    {zh ? "保存 R 码" : "Save R-Code"}
                  </button>
                </div>
              </div>
            {:else}
              <div class="rk-key-box">
                <span class="rk-key-val f-mono" data-rk-steam-display>
                  {liveAccount.recovery_key_single
                    ? formatSteamRCode(liveAccount.recovery_key_single)
                    : (zh ? "尚未录入 R 开头恢复码" : "No Steam R-code stored")}
                </span>
                <div class="rk-sec-right">
                  {#if liveAccount.recovery_key_single}
                    <button
                      type="button"
                      class="rk-ico-btn"
                      disabled={isFullMask}
                      onclick={() => copyItem(`rk:steam:${liveAccount.id}`, liveAccount.recovery_key_single!, "Steam R-Code")}
                      aria-label={zh ? "复制 Steam R 码" : "Copy Steam R-code"}
                    >
                      <VaultIcon name={clipboardLease.activeId === `rk:steam:${liveAccount.id}` ? "check" : "copy"} size={12} />
                    </button>
                  {/if}
                  <button
                    type="button"
                    class="rk-mini-btn"
                    disabled={isFullMask}
                    onclick={() => { singleKeyDraft = liveAccount.recovery_key_single ?? ""; editingSingleKey = true; }}
                    data-rk-steam-edit
                  >
                    {liveAccount.recovery_key_single ? (zh ? "编辑" : "Edit") : (zh ? "录入 R 码" : "Set R-Code")}
                  </button>
                </div>
              </div>
            {/if}
          </section>
        {:else if policyInfo.artifact === "recovery_contact"}
          <!-- 绑定联系方式 / 官方客服申诉找回卡（独立于 KYC 实名卡 · AUD-V26-48） -->
          <section class="rk-card" data-rk-mode="recovery_contact">
            <div class="rk-sec-row">
              <span class="rk-sec-title">{zh ? "绑定联系方式与官方找回" : "Recovery Contact & Support"}</span>
              <span class="rk-region-pill">{zh ? "邮箱 / 手机 / 客服" : "Contact / Support"}</span>
            </div>
            <div class="rk-kv-grid">
              <div class="rk-kv">
                <span class="rk-k">{zh ? "登录 / 恢复联系标识" : "Login / Recovery Contact"}</span>
                <span class="rk-v f-mono">{isFullMask ? "••••••••••••" : (liveAccount.login_identifier || (zh ? "未登记" : "Not set"))}</span>
              </div>
              <div class="rk-kv">
                <span class="rk-k">{zh ? "账号归属地区" : "Account Region"}</span>
                <span class="rk-v f-mono">{liveAccount.account_region || (zh ? "未标注" : "Unspecified")}</span>
              </div>
            </div>
          </section>
        {:else if policyInfo.artifact === "kyc_appeal"}
          <!-- 金融 / 实名应用：实名权属核验卡（不再强行堆叠空 2FA 网格） -->
          <section class="rk-card" data-rk-mode="kyc_appeal">
            <div class="rk-sec-row">
              <span class="rk-sec-title">{zh ? "实名权属核验卡" : "KYC Ownership Card"}</span>
              <span class="rk-region-pill">{zh ? "证件 / 工单找回" : "KYC / Appeal"}</span>
            </div>
            <div class="rk-kv-grid">
              <div class="rk-kv">
                <span class="rk-k">{zh ? "绑定实名身份主体" : "KYC Identity"}</span>
                <span class="rk-v">{kycLabel}</span>
              </div>
              <div class="rk-kv">
                <span class="rk-k">{zh ? "开户 / 税务地区" : "Account Region"}</span>
                <span class="rk-v f-mono">{liveAccount.account_region || "CN / US"}</span>
              </div>
            </div>
          </section>
        {:else}
          <!-- backup_codes_16（GitHub 16 槽）或 backup_codes_8（标准 8 槽） -->
          {@const is16 = policyInfo.artifact === "backup_codes_16"}
          {@const slotTarget = is16 ? 16 : 8}
          {@const warnThreshold = is16 ? 3 : 2}
          <section class="rk-card" data-rk-mode={is16 ? "backup_codes_16" : "backup_codes_8"}>
            <div class="rk-sec-row">
              <span class="rk-sec-title">
                {is16
                  ? (zh ? "2FA 一次性恢复码（16 槽）" : "2FA Recovery Codes (16 Slots)")
                  : (zh ? "2FA 一次性恢复码（8 槽）" : "2FA Recovery Codes (8 Slots)")}
              </span>
              <div class="rk-sec-right">
                <span class="rk-rem-pill f-mono" class:warn={backupCodes.length > 0 && remainingCodes <= warnThreshold}>
                  {zh ? `剩余 ${remainingCodes} / ${Math.max(backupCodes.length, slotTarget)}` : `${remainingCodes} / ${Math.max(backupCodes.length, slotTarget)} left`}
                </span>
                {#if backupCodes.length < slotTarget}
                  <button type="button" class="rk-mini-btn" disabled={isFullMask} onclick={() => handleFillSlots(slotTarget)} data-rk-fill-slots>
                    {zh ? `补齐 ${slotTarget} 槽` : `Fill ${slotTarget}`}
                  </button>
                {/if}
                <button type="button" class="rk-mini-btn" disabled={isFullMask} onclick={() => { addingCodes = !addingCodes; }}>
                  <VaultIcon name="plus" size={11} />
                  <span>{zh ? "补充" : "Add"}</span>
                </button>
              </div>
            </div>

            {#if addingCodes}
              <div class="rk-add-codes">
                <textarea
                  class="rk-textarea f-mono"
                  rows="2"
                  bind:value={rawCodesInput}
                  placeholder={zh ? "每行或逗号分隔粘贴恢复码" : "Paste codes separated by newline or comma"}
                ></textarea>
                <button type="button" class="rk-mini-btn gold" onclick={handleAddCodes}>
                  {zh ? "写入恢复码" : "Save Codes"}
                </button>
              </div>
            {/if}

            <div class="rk-codes-grid" class:grid-16={is16} data-rk-codes-grid>
              {#each backupCodes as item, idx (item.code)}
                {@const codeLease = clipboardLease.activeId === `rk:code:${liveAccount.id}:${idx}`}
                <div class="rk-code-tile" class:used={item.used}>
                  <label class="rk-code-check">
                    <input
                      type="checkbox"
                      checked={item.used}
                      disabled={isFullMask}
                      onchange={() => handleToggleCode(idx)}
                      aria-label={isFullMask
                        ? (zh ? "核销恢复码" : "Mark recovery code used")
                        : (zh ? `核销恢复码 ${item.code}` : `Mark ${item.code} used`)}
                    />
                    <span class="rk-code-val f-mono">
                      {isFullMask ? "••••••••" : item.code}
                    </span>
                  </label>
                  <button
                    type="button"
                    class="rk-ico-btn"
                    disabled={isFullMask}
                    class:copied={codeLease}
                    onclick={() => copyItem(`rk:code:${liveAccount.id}:${idx}`, item.code, zh ? "恢复码" : "Recovery code")}
                    aria-label={isFullMask
                      ? (zh ? "复制恢复码" : "Copy recovery code")
                      : (zh ? `复制恢复码 ${item.code}` : `Copy ${item.code}`)}
                  >
                    <VaultIcon name={codeLease ? "check" : "copy"} size={11} />
                  </button>
                </div>
              {/each}
              {#if backupCodes.length < slotTarget}
                {#each Array.from({ length: slotTarget - backupCodes.length }, (_, i) => i) as emptyIdx (emptyIdx)}
                  <div class="rk-code-tile empty" data-rk-empty-slot>
                    <span class="rk-code-empty f-mono">#{backupCodes.length + emptyIdx + 1} · {zh ? "待录入" : "Empty"}</span>
                  </div>
                {/each}
              {/if}
            </div>
          </section>
        {/if}

        <!-- 2. 登录入口与权属核心核验卡 -->
        <section class="rk-card">
          <div class="rk-sec-title">{zh ? "登录入口与权属核心" : "Login & Ownership Core"}</div>

          {#if ssoParent}
            <button
              type="button"
              class="rk-sso-link"
              onclick={() => { onSelectAccount?.(ssoParent.id); onClose(); }}
            >
              <BrandLogo platformId={ssoParent.platform_id} domain={ssoParent.domain} name={ssoParent.display_name} size="sm" />
              <span>{zh ? `由 ${ssoParent.display_name} 联合登录` : `SSO via ${ssoParent.display_name}`}</span>
              <VaultIcon name="arrow_right" size={12} />
            </button>
          {/if}

          <div class="rk-kv-grid">
            <div class="rk-kv">
              <span class="rk-k">{zh ? "原始登录名（不可改）" : "Original Login ID"}</span>
              <div class="rk-v-row">
                <span class="rk-v f-mono">{isFullMask ? "•".repeat(12) : (liveAccount.original_login_id || "—")}</span>
                {#if liveAccount.original_login_id}
                  <button
                    type="button"
                    class="rk-ico-btn"
                    disabled={isFullMask}
                    class:copied={clipboardLease.activeId === `rk:orig:${liveAccount.id}`}
                    onclick={() => copyItem(`rk:orig:${liveAccount.id}`, liveAccount.original_login_id!, zh ? "原始登录名" : "Original ID")}
                    aria-label={zh ? "复制原始登录名" : "Copy original ID"}
                  >
                    <VaultIcon name={clipboardLease.activeId === `rk:orig:${liveAccount.id}` ? "check" : "copy"} size={12} />
                  </button>
                {/if}
              </div>
            </div>

            <div class="rk-kv">
              <span class="rk-k">{zh ? "绑定邮箱 / 手机" : "Bound Contact"}</span>
              <div class="rk-v-row">
                <span class="rk-v f-mono">
                  {liveAccount.login_identifier
                    ? formatMaskedValue(liveAccount.login_identifier, liveAccount.login_identifier.includes("@") ? "email" : "phone", appState.maskingMode)
                    : "—"}
                </span>
                {#if liveAccount.login_identifier}
                  <button
                    type="button"
                    class="rk-ico-btn"
                    disabled={isFullMask}
                    class:copied={clipboardLease.activeId === `rk:ct:${liveAccount.id}`}
                    onclick={() => copyItem(`rk:ct:${liveAccount.id}`, liveAccount.login_identifier!, zh ? "绑定联系方式" : "Bound contact")}
                    aria-label={zh ? "复制联系方式" : "Copy contact"}
                  >
                    <VaultIcon name={clipboardLease.activeId === `rk:ct:${liveAccount.id}` ? "check" : "copy"} size={12} />
                  </button>
                {/if}
              </div>
            </div>
          </div>

          <div class="rk-note-box">
            <label class="rk-k" for="rk-note-ta">{zh ? "订单 / 扣款卡尾号 / 客服工单备注" : "Order & Support Notes"}</label>
            {#if isFullMask}
              <div class="rk-textarea f-mono" aria-label={zh ? "核验备注（全防窥已屏蔽）" : "Support notes (masked)"}>{"•".repeat(16)}</div>
            {:else}
              <textarea id="rk-note-ta" class="rk-textarea" rows="2" bind:value={noteDraft} placeholder={zh ? "记录首单日期、扣款卡末四位或工单号" : "Record first order date, card last4, or ticket"}></textarea>
            {/if}
            <div class="rk-note-actions">
              <button type="button" class="rk-mini-btn" disabled={isFullMask} onclick={handleSaveNote}>
                <VaultIcon name="check" size={11} />
                <span>{zh ? "保存备注" : "Save"}</span>
              </button>
              {#if noteDraft.trim()}
                <button
                  type="button"
                  class="rk-mini-btn"
                  disabled={isFullMask}
                  onclick={() => copyItem(`rk:note:${liveAccount.id}`, noteDraft.trim(), zh ? "核验备注" : "Support note")}
                >
                  <VaultIcon name="copy" size={11} />
                  <span>{zh ? "复制核验包" : "Copy Kit"}</span>
                </button>
              {/if}
            </div>
          </div>
        </section>

        <!-- 3. 历史旧密时间轴（折叠） -->
        <section class="rk-card">
          <button type="button" class="rk-fold-hd" onclick={() => { historyExpanded = !historyExpanded; }}>
            <span class="rk-sec-title">{zh ? `曾用旧密码时间轴 (${passwordHistory.length})` : `Password History (${passwordHistory.length})`}</span>
            <VaultIcon name={historyExpanded ? "chevron_down" : "chevron_right"} size={12} />
          </button>

          {#if historyExpanded}
            {#if passwordHistory.length === 0}
              <div class="rk-empty-sm">{zh ? "暂无旧密码变更记录" : "No prior passwords recorded"}</div>
            {:else}
              <div class="rk-hist-list">
                {#each passwordHistory as h (h.id)}
                  {@const hLease = clipboardLease.activeId === `rk:hist:${h.id}`}
                  <div class="rk-hist-row">
                    <span class="rk-hist-date f-mono">{h.changed_at.slice(0, 10)}</span>
                    <span class="rk-hist-val f-mono">{formatMaskedValue(h.old_value, "password", appState.maskingMode)}</span>
                    <button
                      type="button"
                      class="rk-ico-btn"
                      disabled={isFullMask}
                      class:copied={hLease}
                      onclick={() => copyItem(`rk:hist:${h.id}`, h.old_value, zh ? "历史旧密" : "Old password")}
                      aria-label={zh ? "复制历史旧密" : "Copy old password"}
                    >
                      <VaultIcon name={hLease ? "check" : "copy"} size={11} />
                    </button>
                  </div>
                {/each}
              </div>
            {/if}
          {/if}
        </section>

        <!-- 4. 申诉冷却期 -->
        <section class="rk-card">
          <div class="rk-sec-row">
            <span class="rk-sec-title">{zh ? "申诉冷却期追踪" : "Appeal Cooldown"}</span>
            {#if liveAccount.lifecycle_status === "appealing"}
              <span class="rk-appeal-pill">{zh ? "申诉中" : "Appealing"}</span>
            {/if}
          </div>

          <div class="rk-appeal-bar">
            <input class="rk-date-inp f-mono" type="date" bind:value={cooldownDate} aria-label={zh ? "冷却截止日" : "Cooldown date"} />
            <button type="button" class="rk-mini-btn" class:gold={liveAccount.lifecycle_status !== "appealing"} onclick={handleToggleAppeal}>
              {liveAccount.lifecycle_status === "appealing"
                ? (zh ? "结束申诉态" : "Clear Appeal")
                : (zh ? "标记申诉冷却期" : "Start Appeal Cooldown")}
            </button>
          </div>
        </section>
        {/if}
      </div>
    </div>
  </div>
{/if}

<style>
  .rk-backdrop {
    position: fixed;
    top: 44px;
    left: 0;
    right: 0;
    bottom: 28px;
    z-index: 160;
    background: rgba(10, 9, 8, 0.52);
    display: flex;
    justify-content: flex-end;
  }
  :global([data-theme="light"]) .rk-backdrop {
    background: rgba(26, 25, 23, 0.28);
  }
  .rk-drawer {
    width: 476px;
    max-width: 92vw;
    height: 100%;
    background: #1B1814;
    border-left: 1px solid var(--l-1);
    display: flex;
    flex-direction: column;
    box-shadow: -12px 0 32px rgba(0, 0, 0, 0.42);
  }
  :global([data-theme="light"]) .rk-drawer {
    background: #FAF7F0;
    border-left: 1px solid rgba(26, 25, 23, 0.10);
    box-shadow: -8px 0 24px rgba(26, 25, 23, 0.06);
  }
  .rk-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 13px 18px;
    border-bottom: 1px solid var(--l-1);
    background: transparent;
  }
  .rk-head-l {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .rk-head h3 {
    margin: 0;
    font-size: 14px;
    font-weight: 600;
    color: var(--t-1);
  }
  .rk-sub {
    font-size: 11px;
    color: var(--t-3);
  }
  .rk-close {
    width: 28px;
    height: 28px;
    border: none;
    border-radius: 7px;
    background: transparent;
    color: var(--t-3);
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }
  .rk-close:hover {
    background: var(--hov);
    color: var(--t-1);
  }
  .rk-body {
    flex: 1;
    overflow-y: auto;
    padding: 14px 18px 20px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .rk-tabs {
    display: flex;
    align-items: center;
    padding: 2px 18px 0;
    border-bottom: 1px solid var(--l-1);
    flex: none;
    min-width: 0;
  }
  .rk-redline-bar {
    display: flex;
    align-items: center;
    gap: 7px;
    padding: 8px 11px;
    border-radius: 10px;
    border: none;
    background: color-mix(in srgb, var(--warn) 11%, var(--bg-1));
    color: var(--t-1);
    font-size: 11.5px;
    line-height: 1.42;
  }
  .rk-card {
    border: none;
    border-radius: 10px;
    background: #141210;
    box-shadow: var(--dark-ridge);
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 9px;
  }
  :global([data-theme="light"]) .rk-card {
    background: #F2EDE2;
    box-shadow: none;
  }
  .rk-sec-row,
  .rk-fold-hd {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    width: 100%;
    border: none;
    background: transparent;
    padding: 0;
    color: var(--t-1);
  }
  .rk-fold-hd { cursor: pointer; }
  .rk-sec-title {
    font-size: 12px;
    font-weight: 600;
    color: var(--t-1);
  }
  .rk-sec-right {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .rk-irrev-badge {
    font-size: 10.5px;
    font-weight: 600;
    padding: 2px 6px;
    border-radius: 5px;
    border: none;
    color: var(--err);
    background: color-mix(in srgb, var(--err) 12%, transparent);
  }
  .rk-region-pill {
    font-size: 10.5px;
    padding: 2px 6px;
    border-radius: 5px;
    border: none;
    color: var(--gold);
    background: var(--act);
  }
  .rk-key-box {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 8px 10px;
    border-radius: 7px;
    border: none;
    background: var(--bg-in);
  }
  .rk-key-val {
    font-size: 12px;
    letter-spacing: 0.04em;
    color: var(--t-1);
    word-break: break-all;
  }
  .rk-key-edit {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .rk-key-inp {
    width: 100%;
    height: 30px;
    padding: 0 9px;
    border: 1px solid var(--gold);
    border-radius: 7px;
    background: var(--bg-in);
    color: var(--t-1);
    font-size: 12px;
    box-sizing: border-box;
    outline: none;
  }
  .rk-warn-hint {
    font-size: 11px;
    color: var(--err);
  }
  .rk-steam-pin {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 7px 9px;
    border-radius: 7px;
    background: var(--bg-in);
    border: none;
  }
  .rk-sso-link {
    display: flex;
    align-items: center;
    gap: 7px;
    padding: 7px 10px;
    border: none;
    border-radius: 7px;
    background: var(--act);
    color: var(--t-1);
    font-size: 12px;
    cursor: pointer;
    text-align: left;
  }
  .rk-kv-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }
  .rk-kv {
    display: flex;
    flex-direction: column;
    gap: 3px;
    padding: 7px 9px;
    border: none;
    border-radius: 7px;
    background: var(--bg-in);
  }
  .rk-k { font-size: 10.5px; color: var(--t-3); }
  .rk-v-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }
  .rk-v {
    font-size: 12px;
    color: var(--t-1);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .rk-note-box {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }
  .rk-textarea {
    width: 100%;
    padding: 7px 9px;
    border: 1px solid transparent;
    border-radius: 7px;
    background: var(--bg-in);
    color: var(--t-1);
    font-size: 12px;
    resize: vertical;
    box-sizing: border-box;
    outline: none;
  }
  .rk-textarea:focus {
    border-color: var(--gold);
  }
  .rk-note-actions {
    display: flex;
    gap: 6px;
    justify-content: flex-end;
  }
  .rk-rem-pill {
    font-size: 11px;
    padding: 0;
    border: none;
    color: var(--ok);
    font-variant-numeric: tabular-nums;
  }
  .rk-rem-pill.warn {
    color: var(--err);
    font-weight: 700;
  }
  .rk-add-codes {
    display: flex;
    flex-direction: column;
    gap: 6px;
    align-items: flex-end;
  }
  .rk-codes-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 6px;
  }
  .rk-code-tile {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    padding: 5px 8px;
    border: none;
    border-radius: 6px;
    background: var(--bg-in);
  }
  .rk-code-tile.used {
    opacity: 0.52;
  }
  .rk-code-tile.used .rk-code-val {
    text-decoration: line-through;
  }
  .rk-code-tile.empty {
    opacity: 0.55;
    justify-content: center;
  }
  .rk-code-empty {
    font-size: 10.5px;
    color: var(--t-3);
  }
  .rk-code-check {
    display: flex;
    align-items: center;
    gap: 6px;
    cursor: pointer;
    min-width: 0;
  }
  .rk-code-check input[type="checkbox"] {
    appearance: none;
    -webkit-appearance: none;
    width: 14px;
    height: 14px;
    border-radius: 4px;
    border: 1px solid var(--l-2);
    background: var(--bg-0);
    cursor: pointer;
    flex-shrink: 0;
    position: relative;
  }
  .rk-code-check input[type="checkbox"]:checked {
    background: var(--gold);
    border-color: var(--gold);
  }
  .rk-code-val {
    font-size: 11.5px;
    color: var(--t-1);
  }
  .rk-hist-list {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }
  .rk-hist-row {
    display: grid;
    grid-template-columns: auto minmax(0, 1fr) auto;
    align-items: center;
    gap: 10px;
    padding: 6px 9px;
    border: none;
    border-radius: 7px;
    background: var(--bg-in);
    font-size: 11.5px;
  }
  .rk-hist-date { color: var(--t-3); }
  .rk-hist-val { color: var(--t-1); }
  .rk-appeal-pill {
    font-size: 10.5px;
    padding: 2px 7px;
    border-radius: 5px;
    background: color-mix(in srgb, var(--err) 15%, transparent);
    color: var(--err);
    font-weight: 600;
  }
  .rk-appeal-bar {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .rk-date-inp {
    height: 28px;
    padding: 0 9px;
    border: 1px solid transparent;
    border-radius: 7px;
    background: var(--bg-in);
    color: var(--t-1);
    font-size: 11.5px;
    color-scheme: dark;
    outline: none;
  }
  .rk-date-inp:focus {
    border-color: var(--gold);
  }
  :global([data-theme="light"]) .rk-date-inp {
    color-scheme: light;
  }
  .rk-mini-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 26px;
    padding: 0 9px;
    border: 1px solid transparent;
    border-radius: 7px;
    background: rgba(242, 238, 229, 0.06);
    color: var(--t-1);
    font-size: 11px;
    cursor: pointer;
    white-space: nowrap;
  }
  :global([data-theme="light"]) .rk-mini-btn {
    background: rgba(26, 25, 23, 0.06);
  }
  .rk-mini-btn:hover:not(:disabled) {
    background: var(--act);
    color: var(--gold);
  }
  .rk-mini-btn:disabled {
    opacity: 0.4;
    cursor: not-allowed;
  }
  .rk-mini-btn.gold {
    background: var(--gold);
    color: var(--gold-ink);
    font-weight: 600;
  }
  .rk-ico-btn {
    width: 24px;
    height: 24px;
    border: none;
    border-radius: 6px;
    background: transparent;
    color: var(--t-3);
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }
  .rk-ico-btn:hover:not(:disabled) {
    background: var(--hov);
    color: var(--gold);
  }
  .rk-ico-btn:disabled {
    opacity: 0.35;
    cursor: not-allowed;
  }
  .rk-ico-btn.copied {
    color: var(--ok);
  }
  .rk-empty-sm {
    font-size: 11.5px;
    color: var(--t-3);
    padding: 6px 2px;
  }
</style>
