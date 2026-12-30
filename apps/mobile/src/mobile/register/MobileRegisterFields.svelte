<script lang="ts" module>
  import { AUTH_PARADIGM_META } from "@shared/registry/platformPolicies";
  import type { AuthParadigm, MaskingMode, PlatformSpec } from "@shared/types";

  export function formatBlockTitle(kind: string, fallback: string): string {
    if (kind === "voip_phone_blocked") return "禁止虚拟号 · 需实体 SIM";
    return fallback.length > 18 ? fallback.slice(0, 18) : fallback;
  }

  export function buildRegisterPreviewProps(opts: {
    selectedSpec: PlatformSpec | null;
    paradigm: AuthParadigm;
    profileName: string;
    loginIdentifier: string;
    phoneLabel: string;
    isVoipPhone: boolean;
    cardLabel: string;
    blockingFirst: { kind: string; title_zh: string } | null;
    waiverConfirmed: boolean;
    maskMode: MaskingMode;
    theme: "dark" | "light";
    onSwitchPlatform: () => void;
  }) {
    return {
      platformId: opts.selectedSpec?.id ?? "custom",
      platformName: opts.selectedSpec?.display_name ?? "",
      domain: opts.selectedSpec?.domains[0] ?? "",
      authLabel: AUTH_PARADIGM_META[opts.paradigm].zh,
      profileName: opts.profileName,
      loginIdentifier: opts.loginIdentifier,
      phoneLabel: opts.phoneLabel,
      isVoipPhone: opts.isVoipPhone,
      cardLabel: opts.cardLabel,
      hasBlockingCollision: Boolean(opts.blockingFirst) && !opts.waiverConfirmed,
      blockingReason: opts.blockingFirst
        ? formatBlockTitle(opts.blockingFirst.kind, opts.blockingFirst.title_zh)
        : "",
      holdProgress: opts.waiverConfirmed ? 1 : 0,
      maskMode: opts.maskMode,
      theme: opts.theme,
      onSwitchPlatform: opts.onSwitchPlatform,
    };
  }
</script>

<script lang="ts">
  import MobileBrandBadge from "@mobile/primitives/MobileBrandBadge.svelte";
  import { SecretActionPill } from "@anchor/shared-ui";
  import { mobileState } from "@mobile/stores/mobileState.svelte";

  interface Props {
    platformId: string;
    loginIdentifier: string;
    messageId: string;
    maskedHint: string;
    isFullShield: boolean;
    onCopy: () => Promise<boolean>;
  }

  let { platformId, loginIdentifier, messageId, maskedHint, isFullShield, onCopy }: Props = $props();
</script>

<div
  class="fixed left-4 right-4 z-[62] rounded-2xl border px-3 py-1.5 min-h-[48px] flex items-center justify-between gap-2 specular-card"
  style="bottom: calc(16px + var(--safe-bottom)); background-color: var(--surface-elevated); border-color: var(--accent); box-shadow: var(--dock-shadow);"
  data-reg-passive-otp-bar
>
  <div class="flex items-center gap-2 min-w-0">
    <MobileBrandBadge {platformId} size="sm" />
    <div class="min-w-0 leading-tight">
      <div class="text-[12px] truncate" style="color: var(--ink-muted);">隔离邮箱实时 OTP · {loginIdentifier}</div>
      <div class="text-[14px] mono font-bold tracking-wider">
        {isFullShield ? "••• •••" : maskedHint}
      </div>
    </div>
  </div>
  <div class="min-w-[96px] max-w-[116px] shrink-0 flex justify-end" data-reg-passive-otp-copy>
    <SecretActionPill
      leaseId={`reg_otp:${messageId}`}
      label="复制码"
      maskedText="复制码"
      durationMs={30_000}
      density="touch"
      theme={mobileState.theme}
      privacyLocked={isFullShield}
      {onCopy}
      class="w-full justify-center"
    />
  </div>
</div>
