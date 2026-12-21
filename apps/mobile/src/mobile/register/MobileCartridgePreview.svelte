<script lang="ts">
  /**
   * Anchor Vault Mobile · M4-B Compact Top Cartridge Preview
   *
   * Built on @anchor/shared-ui ArtifactSurface + MobileBrandBadge:
   * - Compact portrait ServicePassCard preview pinned above MobileRegisterSheet form
   * - Integrated top-right 48dp "切换" trigger (eliminating duplicate collapsed bar)
   * - T2 (165ms) slot snap on platform / auth / profile / phone / card changes
   * - Crimson interlock border + 700ms hold charge bar when VoIP/collision blocked
   * - Full privacy shield sync (solid dots, zero plaintext leak)
   */
  import { ArtifactSurface } from "@anchor/shared-ui";
  import MobileBrandBadge from "@mobile/primitives/MobileBrandBadge.svelte";
  import { maskLoginIdentifier } from "@mobile/stores/mobileAssetsStore.svelte";
  import type { MaskingMode } from "@shared/types";

  let {
    platformId = "custom",
    platformName = "",
    domain = "",
    authLabel = "账密",
    profileName = "主档案",
    loginIdentifier = "",
    phoneLabel = "",
    isVoipPhone = false,
    cardLabel = "",
    hasBlockingCollision = false,
    blockingReason = "",
    holdProgress = 0,
    maskMode = "head_tail",
    theme = "dark",
    onSwitchPlatform,
  }: {
    platformId: string;
    platformName: string;
    domain: string;
    authLabel: string;
    profileName: string;
    loginIdentifier: string;
    phoneLabel?: string;
    isVoipPhone?: boolean;
    cardLabel?: string;
    hasBlockingCollision?: boolean;
    blockingReason?: string;
    holdProgress?: number;
    maskMode?: MaskingMode;
    theme?: "dark" | "light";
    onSwitchPlatform?: () => void;
  } = $props();

  const isFullShield = $derived(maskMode === "full");
  const displayLogin = $derived(
    isFullShield
      ? "••••••••••••"
      : loginIdentifier.trim()
        ? maskLoginIdentifier(loginIdentifier.trim(), maskMode)
        : "待填写登录标识",
  );
  const clampedHold = $derived(Math.max(0, Math.min(1, holdProgress)));
</script>

<div
  class="mcp-shell"
  data-mobile-cartridge-preview="true"
  data-mobile-cartridge-blocked={hasBlockingCollision ? "true" : "false"}
  data-mobile-cartridge-voip={isVoipPhone ? "true" : "false"}
  data-mobile-cartridge-shield={isFullShield ? "on" : "off"}
  data-cartridge-hold-progress={clampedHold.toFixed(2)}
>
  <ArtifactSurface
    {theme}
    elevated={true}
    padding="0px"
    radius="20px"
    class="overflow-hidden"
  >
    <div
      class="p-3.5 space-y-2.5 rounded-[var(--mr-card,20px)] relative overflow-hidden mcp-inner"
      style="
        background-color: var(--surface-elevated);
        box-shadow: {hasBlockingCollision ? 'inset 0 0 0 1px var(--err), var(--card-shadow)' : 'inset 0 1px 0 var(--specular-lip), var(--card-shadow)'};
      "
    >
      <!-- 顶部卡匣身份行（集成右上角 48dp 切换按钮） -->
      <div class="flex items-center justify-between gap-2">
        <div class="flex items-center gap-2.5 min-w-0">
          <MobileBrandBadge {platformId} size="md" />
          <div class="min-w-0">
            <div class="text-[13.5px] font-bold truncate" style="color: var(--ink);">
              {platformName || "未选定平台"}
            </div>
            <div class="text-[12px] mono truncate" style="color: var(--ink-muted);">
              {domain || "local.vault"}
            </div>
          </div>
        </div>
        <div class="flex items-center gap-1 shrink-0">
          <span
            class="rounded-[6px] px-2 py-0.5 text-[12px] font-semibold shrink-0 mcp-slot"
            style="background-color: var(--accent-soft); color: var(--accent);"
            data-cartridge-auth-slot
          >
            {authLabel}
          </span>
          {#if onSwitchPlatform}
            <button
              type="button"
              class="touch-target min-h-[48px] min-w-[48px] px-2.5 rounded-[var(--mr-control,12px)] text-[12.5px] font-semibold whitespace-nowrap shrink-0 m3-press"
              style="color: var(--accent); background-color: transparent;"
              onclick={onSwitchPlatform}
              data-reg-switch-platform
            >
              切换
            </button>
          {/if}
        </div>
      </div>

      <!-- 实时装配元数据槽 -->
      <div
        class="rounded-[var(--mr-control,12px)] px-3 py-2 flex items-center justify-between gap-2"
        style="background-color: var(--surface-well, var(--bg));"
      >
        <span class="text-[12px] shrink-0" style="color: var(--ink-muted);">
          {isFullShield ? "防窥遮蔽" : "登录凭据"}
        </span>
        <span
          class="text-[12.5px] mono font-semibold truncate"
          style="color: var(--ink);"
          data-cartridge-login
        >
          {displayLogin}
        </span>
      </div>

      <div class="flex items-center gap-1.5 flex-wrap">
        <span
          class="rounded-[6px] px-2 py-0.5 text-[12px] font-semibold mcp-slot"
          style="background-color: var(--surface-well, var(--bg)); color: var(--ink-secondary);"
        >
          {profileName}
        </span>
        {#if phoneLabel}
          <span
            class="rounded-[6px] px-2 py-0.5 text-[12px] font-semibold mono mcp-slot"
            style="
              background-color: {isVoipPhone ? 'var(--err-soft)' : 'var(--surface-well, var(--bg))'};
              color: {isVoipPhone ? 'var(--err)' : 'var(--ok)'};
            "
            data-cartridge-phone-slot
          >
            {isVoipPhone ? "VoIP · " : "SIM · "}{isFullShield ? "••••" : phoneLabel}
          </span>
        {/if}
        {#if cardLabel}
          <span
            class="rounded-[6px] px-2 py-0.5 text-[12px] font-semibold mono mcp-slot"
            style="background-color: var(--surface-well, var(--bg)); color: var(--ink-secondary);"
          >
            {cardLabel}
          </span>
        {/if}
      </div>

      {#if hasBlockingCollision}
        <div
          class="text-[12px] font-semibold flex items-center justify-between gap-2 pt-0.5"
          style="color: var(--err);"
          data-cartridge-interlock-msg
        >
          <span class="truncate">{blockingReason || "风控红线联锁 · 需 700ms 长按豁免"}</span>
          <span class="mono shrink-0">{Math.round(clampedHold * 100)}%</span>
        </div>
      {/if}

      <!-- 700ms 物理摩擦长按充能条 -->
      {#if hasBlockingCollision}
        <div
          class="absolute left-0 right-0 bottom-0 h-[3px]"
          style="background-color: var(--err-soft);"
        >
          <div
            class="h-full"
            style="
              width: 100%;
              background-color: var(--err);
              transform-origin: left center;
              transform: scaleX({clampedHold});
            "
          ></div>
        </div>
      {/if}
    </div>
  </ArtifactSurface>
</div>

<style>
  .mcp-inner {
    transition: border-color 165ms cubic-bezier(0.22, 1, 0.36, 1);
  }
  .mcp-slot {
    transition: transform 165ms cubic-bezier(0.22, 1, 0.36, 1), opacity 165ms ease-out;
  }
  @media (prefers-reduced-motion: reduce) {
    .mcp-inner,
    .mcp-slot {
      transition: none;
    }
  }
</style>
