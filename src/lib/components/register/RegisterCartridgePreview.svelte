<!-- Anchor Vault v0.8 · R7-B 注册台 L2 实时卡匣预览台（RegisterCartridgePreview）
     - 基于 shared-ux/shared-ui ArtifactSurface 原语渲染 ServicePassCard 风格悬浮预览卡
     - 归属档案 / 实体 SIM / 支付卡 / SSO 父账号 / 地区实时吸附入槽（T2 = 165ms 纯 transform + opacity）
     - 与 CollisionGateBar 硬阻断联动：命中 VoIP / 撞车 / 过期卡时亮起朱砂红护栏互锁，并实时映射 650ms 长按充能条
     - 响应全局 ⌘. 隐私防窥遮罩，敏感字段实时切换掩码态
-->
<script lang="ts">
  import { ArtifactSurface } from "../../shared-ux/shared-ui";
  import { appState } from "../../stores/appState.svelte";
  import {
    createPreviewCardOptions,
    hasTauriRuntime,
    vaultStore,
    type RegistrationCollisionItem,
    type RegistrationDraftInput,
  } from "../../stores/vaultStore.svelte";
  import { formatDisambiguatedCurrency } from "../../vault/currencyDisplay";
  import { formatMaskedValue } from "../../vault/masking";
  import type { PlatformSpec } from "../../types";
  import BrandLogo from "../shared/BrandLogo.svelte";
  import VaultIcon from "../VaultIcon.svelte";

  interface Props {
    platform: PlatformSpec;
    draft: RegistrationDraftInput;
    collisions: RegistrationCollisionItem[];
    collisionBypassed: boolean;
    holdProgress?: number;
    commitPulseSeq?: number;
  }

  let {
    platform,
    draft,
    collisions,
    collisionBypassed,
    holdProgress = 0,
    commitPulseSeq = 0,
  }: Props = $props();

  const zh = $derived(appState.lang === "zh");
  const isFullMask = $derived(appState.maskingMode === "full" || appState.mask);

  const cardLookup = $derived.by(() => {
    const map: Record<string, { label: string; expired?: boolean }> = {};
    if (hasTauriRuntime()) {
      for (const c of vaultStore.hydratedCards) {
        map[c.id] = { label: `${c.bank_name} •••• ${c.last4}`, expired: c.expired };
      }
    } else {
      for (const c of createPreviewCardOptions()) {
        map[c.id] = { label: c.label, expired: c.expired };
      }
    }
    return map;
  });

  const activeProfile = $derived(
    vaultStore.profiles.find((p) => p.id === draft.profileId) ?? null,
  );
  const selectedPhone = $derived(
    draft.phoneEntityId
      ? vaultStore.seedPhones.find((p) => p.id === draft.phoneEntityId) ?? null
      : null,
  );
  const ssoParent = $derived(
    draft.authProviderAccountId
      ? vaultStore.quickAccounts.find((a) => a.id === draft.authProviderAccountId) ?? null
      : null,
  );
  const selectedCard = $derived(
    draft.paymentMethodId ? cardLookup[draft.paymentMethodId] ?? { label: draft.paymentMethodId } : null,
  );

  const blockingIssues = $derived(collisions.filter((c) => c.level === "block"));
  const isHardBlocked = $derived(blockingIssues.length > 0 && !collisionBypassed);
  const isVoipBlocked = $derived(
    blockingIssues.some((b) => b.kind === "voip_phone_blocked") && !collisionBypassed,
  );

  const authLabel = $derived.by(() => {
    if (draft.authMethod === "passkey") return zh ? "通行密钥" : "Passkey";
    if (draft.authMethod === "email_otp") return zh ? "邮箱验证码" : "Email Code";
    if (draft.authMethod === "phone_otp") return zh ? "手机验证码" : "Phone SMS";
    if (draft.authMethod === "sso") return "SSO";
    return zh ? "账密登录" : "Password";
  });

  const maskedLogin = $derived.by(() => {
    const raw = (draft.loginIdentifier || "").trim();
    if (!raw) return zh ? "待填入登录标识" : "Pending login ID";
    if (isFullMask) return "••••••••••••";
    const kind = raw.includes("@") ? "email" : /^\+?\d/.test(raw) ? "phone" : "email";
    return formatMaskedValue(raw, kind, appState.maskingMode);
  });

  const billingSummary = $derived.by(() => {
    if (!draft.billingAmountMinor || draft.billingAmountMinor <= 0) return null;
    const formatted = formatDisambiguatedCurrency(
      draft.billingAmountMinor,
      draft.billingCurrency ?? "CNY",
    );
    const cyc =
      draft.billingCycle === "yearly"
        ? (zh ? "/年" : "/yr")
        : draft.billingCycle === "quarterly"
          ? (zh ? "/季" : "/qtr")
          : draft.billingCycle === "one_time"
            ? (zh ? " 买断" : " once")
            : (zh ? "/月" : "/mo");
    return `${formatted}${cyc}`;
  });

  const phoneLineLabel = $derived.by(() => {
    if (!selectedPhone) return null;
    if (selectedPhone.phone_line_type === "physical_sim") return zh ? "实体 SIM" : "Physical SIM";
    if (selectedPhone.phone_line_type === "esim") return "eSIM";
    return "VoIP";
  });

  let settleActive = $state(false);
  let lastPulse = 0;
  $effect(() => {
    if (commitPulseSeq > 0 && commitPulseSeq !== lastPulse) {
      lastPulse = commitPulseSeq;
      settleActive = true;
      const timer = setTimeout(() => {
        settleActive = false;
      }, 220);
      return () => clearTimeout(timer);
    }
  });
</script>

<aside
  class="rcp-shell"
  class:is-blocked={isHardBlocked}
  class:is-bypassed={blockingIssues.length > 0 && collisionBypassed}
  class:is-settling={settleActive}
  data-register-cartridge="true"
  data-cartridge-blocked={isHardBlocked ? "true" : "false"}
  data-cartridge-voip-blocked={isVoipBlocked ? "true" : "false"}
  data-cartridge-mask={isFullMask ? "full" : appState.maskingMode}
  aria-label={zh ? "实时卡匣预览台" : "Live Cartridge Preview"}
>
  <ArtifactSurface
    theme={appState.theme}
    brandColor={isHardBlocked ? "#E05252" : platform.brand_color}
    elevated={true}
    padding="14px"
    radius="14px"
    class="rcp-surface"
  >
    <div class="rcp-top">
      <div class="rcp-brand">
        <BrandLogo
          platformId={platform.id}
          domain={draft.domain}
          name={draft.platformName}
          size="md"
        />
        <div class="rcp-titles">
          <div class="rcp-name">{draft.platformName}</div>
          <div class="rcp-dom f-mono">{draft.domain}</div>
        </div>
      </div>
      <span class="rcp-auth-chip f-mono" data-cartridge-auth={draft.authMethod}>
        {authLabel}
      </span>
    </div>

    <div class="rcp-id-box">
      <span class="rcp-k">{zh ? "登录凭据标识" : "Login Identifier"}</span>
      <span class="rcp-v f-mono" data-cartridge-login>{maskedLogin}</span>
    </div>

    <!-- 模块化装配槽位（吸附入槽 T2 = 165ms） -->
    <div class="rcp-slots" aria-label={zh ? "卡匣装配槽位" : "Cartridge Slots"}>
      <div class="rcp-slot is-filled" data-cartridge-slot="profile">
        <VaultIcon name="identity" size={12} />
        <span class="rcp-slot-k">{zh ? "归属档案" : "Profile"}</span>
        <span class="rcp-slot-v">{activeProfile?.name ?? (zh ? "主档案" : "Primary")}</span>
      </div>

      {#if selectedPhone}
        <div
          class="rcp-slot is-filled"
          class:is-danger={isVoipBlocked || selectedPhone.phone_line_type === "voip"}
          data-cartridge-slot="phone"
          data-cartridge-phone-type={selectedPhone.phone_line_type}
        >
          <VaultIcon name="phone" size={12} />
          <span class="rcp-slot-k">{phoneLineLabel}</span>
          <span class="rcp-slot-v f-mono">
            {isFullMask ? "••• •••• ••••" : selectedPhone.number_masked}
          </span>
        </div>
      {/if}

      {#if ssoParent}
        <div class="rcp-slot is-filled" data-cartridge-slot="sso">
          <VaultIcon name="external_link" size={12} />
          <span class="rcp-slot-k">SSO</span>
          <span class="rcp-slot-v">{ssoParent.display_name}</span>
        </div>
      {/if}

      {#if selectedCard}
        <div
          class="rcp-slot is-filled"
          class:is-danger={Boolean(selectedCard.expired)}
          data-cartridge-slot="card"
        >
          <VaultIcon name="card" size={12} />
          <span class="rcp-slot-k">{zh ? "扣款卡" : "Card"}</span>
          <span class="rcp-slot-v f-mono">{selectedCard.label}</span>
        </div>
      {/if}

      {#if draft.accountRegion}
        <div class="rcp-slot is-filled" data-cartridge-slot="region">
          <VaultIcon name="globe" size={12} />
          <span class="rcp-slot-k">{zh ? "锁区" : "Region"}</span>
          <span class="rcp-slot-v f-mono">{draft.accountRegion}</span>
        </div>
      {/if}

      {#if draft.passkeyDevice}
        <div class="rcp-slot is-filled" data-cartridge-slot="passkey">
          <VaultIcon name="key" size={12} />
          <span class="rcp-slot-k">Passkey</span>
          <span class="rcp-slot-v">{draft.passkeyDevice}</span>
        </div>
      {/if}

      {#if billingSummary}
        <div class="rcp-slot is-filled" data-cartridge-slot="billing">
          <VaultIcon name="card" size={12} />
          <span class="rcp-slot-k">{zh ? "订阅" : "Billing"}</span>
          <span class="rcp-slot-v f-mono">{billingSummary}</span>
        </div>
      {/if}
    </div>

    <!-- 底部风控护栏与 650ms 充能联动条 -->
    <div class="rcp-foot">
      {#if isHardBlocked}
        <div class="rcp-status is-danger" data-cartridge-status="blocked">
          <VaultIcon name="shield" size={12} />
          <span>{zh ? blockingIssues[0].title_zh : blockingIssues[0].title_en}</span>
        </div>
      {:else if blockingIssues.length > 0 && collisionBypassed}
        <div class="rcp-status is-ok" data-cartridge-status="bypassed">
          <VaultIcon name="check" size={12} />
          <span>{zh ? "风控豁免已就绪 · 可入库" : "Bypass active · Ready"}</span>
        </div>
      {:else}
        <div class="rcp-status" data-cartridge-status="ready">
          <VaultIcon name="check" size={12} />
          <span>{zh ? "零冲突 · 卡匣装配就绪" : "Zero conflict · Ready"}</span>
        </div>
      {/if}

      {#if isFullMask}
        <span class="rcp-shield-pill f-mono" data-cartridge-shield="on">
          <VaultIcon name="eye_off" size={11} />
          <span>{zh ? "防窥" : "MASK"}</span>
        </span>
      {/if}
    </div>

    <!-- 650ms 长按物理摩擦联动进度条（纯合成层 scaleX） -->
    <div
      class="rcp-charge-track"
      class:visible={isHardBlocked && holdProgress > 0}
      data-cartridge-hold-progress={holdProgress.toFixed(2)}
      aria-hidden="true"
    >
      <span class="rcp-charge-fill" style={`transform: scaleX(${holdProgress});`}></span>
    </div>
  </ArtifactSurface>
</aside>

<style>
  .rcp-shell {
    width: 100%;
    position: sticky;
    top: 14px;
    border-radius: 14px;
    border: 1.5px solid transparent;
    transition:
      border-color var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      transform var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
  }
  .rcp-shell :global(.rcp-surface) {
    background: #1D1A16 !important;
    border-color: transparent !important;
    box-shadow: inset 0 1px 0 rgba(242, 238, 229, 0.10), 0 8px 24px rgba(0, 0, 0, 0.28) !important;
  }
  :global([data-theme="light"]) .rcp-shell :global(.rcp-surface) {
    background: #FAF7F0 !important;
    border-color: rgba(26, 25, 23, 0.12) !important;
    box-shadow: 0 6px 18px rgba(26, 25, 23, 0.045) !important;
  }
  .rcp-shell.is-blocked {
    border-color: color-mix(in srgb, var(--err) 75%, transparent);
  }
  .rcp-shell.is-bypassed {
    border-color: color-mix(in srgb, var(--ok) 65%, transparent);
  }
  .rcp-shell.is-settling {
    transform: scale(0.986);
  }

  .rcp-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding-bottom: 10px;
    border-bottom: 1px solid var(--l-1);
  }
  .rcp-brand {
    display: flex;
    align-items: center;
    gap: 9px;
    min-width: 0;
  }
  .rcp-titles {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
  }
  .rcp-name {
    font-size: 13.5px;
    font-weight: 700;
    color: var(--t-1);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .rcp-dom {
    font-size: 11px;
    color: var(--t-3);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .rcp-auth-chip {
    flex-shrink: 0;
    font-size: 11px;
    font-weight: 600;
    padding: 2px 7px;
    border-radius: 5px;
    border: none;
    color: var(--gold);
    background: var(--act);
  }

  .rcp-id-box {
    margin-top: 11px;
    padding: 9px 11px;
    border-radius: 8px;
    border: none;
    background: #141210;
    display: flex;
    flex-direction: column;
    gap: 3px;
  }
  :global([data-theme="light"]) .rcp-id-box {
    background: #EFEAE0;
  }
  .rcp-k {
    font-size: 10.5px;
    color: var(--t-3);
  }
  .rcp-v {
    font-size: 12px;
    font-weight: 600;
    color: var(--t-1);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .rcp-slots {
    margin-top: 10px;
    display: flex;
    flex-direction: column;
    gap: 5px;
  }
  .rcp-slot {
    display: grid;
    grid-template-columns: auto auto minmax(0, 1fr);
    align-items: center;
    gap: 6px;
    padding: 6px 8px;
    border-radius: 7px;
    border: none;
    background: rgba(242, 238, 229, 0.035);
    color: var(--t-2);
    font-size: 11px;
    animation: rcp-slot-snap var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)) 1 both;
  }
  :global([data-theme="light"]) .rcp-slot {
    background: rgba(26, 25, 23, 0.04);
  }
  .rcp-slot.is-danger {
    color: var(--err);
    background: color-mix(in srgb, var(--err) 10%, transparent);
  }
  .rcp-slot-k {
    color: var(--t-3);
    white-space: nowrap;
  }
  .rcp-slot.is-danger .rcp-slot-k {
    color: var(--err);
    font-weight: 600;
  }
  .rcp-slot-v {
    text-align: right;
    color: var(--t-1);
    font-weight: 500;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  @keyframes rcp-slot-snap {
    0% {
      opacity: 0;
      transform: translateY(-4px);
    }
    100% {
      opacity: 1;
      transform: translateY(0);
    }
  }

  .rcp-foot {
    margin-top: 12px;
    padding-top: 10px;
    border-top: 1px solid var(--l-1);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .rcp-status {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 11px;
    font-weight: 500;
    color: var(--t-2);
    min-width: 0;
  }
  .rcp-status span {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .rcp-status.is-danger {
    color: var(--err);
    font-weight: 600;
  }
  .rcp-status.is-ok {
    color: var(--ok);
    font-weight: 600;
  }

  .rcp-shield-pill {
    flex-shrink: 0;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 11px;
    padding: 2px 7px;
    border-radius: 5px;
    border: none;
    background: var(--act);
    color: var(--gold);
  }

  .rcp-charge-track {
    position: absolute;
    left: 0;
    right: 0;
    bottom: 0;
    height: 3px;
    background: color-mix(in srgb, var(--err) 18%, transparent);
    opacity: 0;
    transition: opacity 100ms ease;
    pointer-events: none;
  }
  .rcp-charge-track.visible {
    opacity: 1;
  }
  .rcp-charge-fill {
    display: block;
    width: 100%;
    height: 100%;
    background: var(--err, #E05252);
    transform-origin: left center;
  }

  @media (prefers-reduced-motion: reduce) {
    .rcp-shell,
    .rcp-slot,
    .rcp-charge-track {
      transition: none;
      animation: none;
    }
  }
</style>
