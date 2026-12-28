<script lang="ts">
  import MobileCartridgePreview from "@mobile/register/MobileCartridgePreview.svelte";
  import MobileRegisterPlatformPicker from "@mobile/register/MobileRegisterPlatformPicker.svelte";
  import type { MaskingMode, PlatformSpec, RegistrationTemplate } from "@shared/types";

  interface PreviewProps {
    platformId: string;
    platformName: string;
    domain: string;
    authLabel: string;
    profileName: string;
    loginIdentifier: string;
    phoneLabel: string;
    isVoipPhone: boolean;
    cardLabel: string;
    hasBlockingCollision: boolean;
    blockingReason: string;
    holdProgress: number;
    maskMode: MaskingMode;
    theme: "dark" | "light";
    onSwitchPlatform: () => void;
  }

  let {
    selectedSpec,
    previewProps,
    onSelectPlatform,
    onApplyClone,
    onApplyTemplate,
    onNext,
  }: {
    selectedSpec: PlatformSpec | null;
    previewProps: PreviewProps;
    onSelectPlatform: (platformId: string) => void;
    onApplyClone: (accountId: string) => void;
    onApplyTemplate: (template: RegistrationTemplate) => void;
    onNext: () => void;
  } = $props();
</script>

<div class="space-y-3" data-reg-step="identity">
  {#if selectedSpec}
    <MobileCartridgePreview {...previewProps} />
    <button
      type="button"
      class="touch-target w-full rounded-2xl text-[14px] font-semibold m3-press"
      style="background-color: var(--accent); color: var(--accent-ink);"
      onclick={onNext}
      data-reg-step-next
    >
      下一步：认证与防风控
    </button>
  {:else}
    <MobileRegisterPlatformPicker {onSelectPlatform} {onApplyClone} {onApplyTemplate} />
  {/if}
</div>
