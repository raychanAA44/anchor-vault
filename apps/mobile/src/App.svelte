<script lang="ts">
  import { onMount, onDestroy } from "svelte";
  import { applyPhysicsCssVars } from "@anchor/shared-tokens";
  import {
    sharedOverlayCoordinator,
    overlayStackState,
    sharedClipboardLeaseState,
  } from "@anchor/shared-ui";
  import CollapsingHeader from "@mobile/shell/CollapsingHeader.svelte";
  import LiquidDock from "@mobile/shell/LiquidDock.svelte";
  import MobileOverlays from "@mobile/shell/MobileOverlays.svelte";
  import MobileToast from "@mobile/primitives/MobileToast.svelte";
  import PrivacyCurtain from "@mobile/primitives/PrivacyCurtain.svelte";
  import MobileLockScreen from "@mobile/auth/MobileLockScreen.svelte";
  import MobileColdStart from "@mobile/auth/MobileColdStart.svelte";
  import NowHomeView from "@mobile/now/NowHomeView.svelte";
  import VaultHubView from "@mobile/vault/VaultHubView.svelte";
  import MailHubView from "@mobile/mail/MailHubView.svelte";
  import MailReaderSheet from "@mobile/mail/MailReaderSheet.svelte";
  import MobileRegisterSheet from "@mobile/register/MobileRegisterSheet.svelte";
  import StagingDiffSheet from "@mobile/staging/StagingDiffSheet.svelte";
  import MobileRebindSheet from "@mobile/vault/MobileRebindSheet.svelte";
  import MobileRecoveryKitSheet from "@mobile/vault/MobileRecoveryKitSheet.svelte";
  import ProfileAssetsSheet from "@mobile/overview/ProfileAssetsSheet.svelte";
  import WifiQrSheet from "@mobile/overview/WifiQrSheet.svelte";
  import SecuritySignalSheet from "@mobile/overview/SecuritySignalSheet.svelte";
  import AccountDetailSheet from "@mobile/overview/AccountDetailSheet.svelte";
  import QuickAddSheet from "@mobile/quickadd/QuickAddSheet.svelte";
  import {
    vaultStore,
    restorePreviewSeedsIfNeeded,
  } from "@shared/stores/vaultStore.svelte";
  import { mobileAssetsStore } from "@mobile/stores/mobileAssetsStore.svelte";
  import {
    mobileState,
    initMobileEnvironment,
    closeTopSheet,
    openSheet,
    triggerPrivacyCurtain,
  } from "@mobile/stores/mobileState.svelte";
  import {
    recordPredictiveBackIntercept,
    syncAutofillLightweightIndex,
  } from "@mobile/native/androidBridge";

  let lockScreenRef = $state<{ handleBackKey: () => void } | null>(null);
  let stageEl = $state<HTMLDivElement | null>(null);
  const isBrowserPreview = $derived(
    typeof window === "undefined" || !("__TAURI_INTERNALS__" in window),
  );
  let backSentinelActive = false;
  let pendingSyntheticBack = 0;

  function hasBackLayer(): boolean {
    return (
      mobileState.locked ||
      overlayStackState.depth > 0 ||
      mobileState.sheetStack.length > 0 ||
      mobileState.actionFanOpen
    );
  }

  function ensureBackSentinel(): void {
    if (backSentinelActive) return;
    if (typeof history === "undefined" || typeof history.pushState !== "function") return;
    history.pushState({ avMobileBackSentinel: true }, "");
    backSentinelActive = true;
  }

  function dropBackSentinel(): void {
    if (!backSentinelActive) return;
    backSentinelActive = false;
    pendingSyntheticBack += 1;
    history.back();
  }

  // 系统返回手势逐层退栈：锁屏态严格保持锁定，绝不绕过
  function onPopState(): void {
    if (pendingSyntheticBack > 0) {
      pendingSyntheticBack -= 1;
      return;
    }
    backSentinelActive = false;
    if (mobileState.locked) {
      lockScreenRef?.handleBackKey();
      ensureBackSentinel();
      return;
    }
    if (sharedOverlayCoordinator.popTopOverlay(true)) {
      recordPredictiveBackIntercept("close_top_sheet");
    } else if (closeTopSheet()) {
      recordPredictiveBackIntercept("close_top_sheet");
    }
    if (hasBackLayer()) ensureBackSentinel();
  }

  const isStageReceded = $derived(
    overlayStackState.stageRetreatActive ||
      mobileState.sheetStack.length > 0 ||
      mobileState.actionFanOpen,
  );
  const stagingCount = $derived(mobileAssetsStore.stagingItems.length);
  const liveAnnouncementText = $derived(
    mobileState.liveAnnouncement || sharedClipboardLeaseState.liveAnnouncement || "",
  );

  $effect(() => {
    sharedOverlayCoordinator.attachBackgroundStage(stageEl);
  });

  $effect(() => {
    const active =
      mobileState.locked ||
      overlayStackState.depth > 0 ||
      mobileState.sheetStack.length > 0 ||
      mobileState.actionFanOpen;
    if (active) ensureBackSentinel();
    else dropBackSentinel();
  });

  function onBlur(): void {
    triggerPrivacyCurtain();
  }

  function onFocus(): void {
    if (document.visibilityState === "visible") {
      mobileState.privacyCurtainActive = false;
    }
  }

  function onVisibilityChange(): void {
    if (mobileState.locked || !mobileState.backgroundCurtainEnabled) return;
    if (document.hidden) {
      triggerPrivacyCurtain();
    } else if (document.visibilityState === "visible") {
      mobileState.privacyCurtainActive = false;
    }
  }

  function onKeyDown(e: KeyboardEvent): void {
    if (e.key === "Escape") {
      e.preventDefault();
      if (mobileState.locked) {
        lockScreenRef?.handleBackKey();
        return;
      }
      if (sharedOverlayCoordinator.popTopOverlay(true)) {
        recordPredictiveBackIntercept("close_top_sheet");
        return;
      }
      if (closeTopSheet()) {
        recordPredictiveBackIntercept("close_top_sheet");
      }
    }
  }

  onMount(() => {
    applyPhysicsCssVars(document.documentElement, "mobile");
    initMobileEnvironment();
    restorePreviewSeedsIfNeeded();
    syncAutofillLightweightIndex(
      vaultStore.quickAccounts.slice(0, 12).map((a) => ({
        itemId: a.id,
        domain: a.domain,
        displayName: a.display_name,
        maskedHint: a.login_identifier || a.domain,
      })),
    );
    window.addEventListener("blur", onBlur);
    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onVisibilityChange);
    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("popstate", onPopState);
  });

  onDestroy(() => {
    sharedOverlayCoordinator.attachBackgroundStage(null);
    window.removeEventListener("blur", onBlur);
    window.removeEventListener("focus", onFocus);
    document.removeEventListener("visibilitychange", onVisibilityChange);
    window.removeEventListener("keydown", onKeyDown);
    window.removeEventListener("popstate", onPopState);
  });
</script>

<div
  class="min-h-dvh w-full max-w-[100vw] overflow-x-clip relative"
  style="background-color: var(--bg); color: var(--ink);"
>
  <div class="sr-only" aria-live="polite" data-physics-live-region>
    {liveAnnouncementText}
  </div>

  {#if isBrowserPreview}
    <div
      class="mx-4 mt-2 rounded-xl border px-3 py-2 text-[12px] font-semibold"
      style="background-color: var(--accent-soft); border-color: var(--accent); color: var(--accent);"
      data-mobile-preview-banner="true"
      role="status"
    >
      预览 · LOCAL ONLY · 演示样本
    </div>
  {/if}

  {#if !mobileState.locked && !mobileState.coldStartActive}
    <div
      bind:this={stageEl}
      class="viewport-stage min-h-dvh w-full flex flex-col {isStageReceded ? 'is-receded' : ''}"
      data-viewport-stage
      data-receded={isStageReceded ? "true" : "false"}
      data-overlay-depth={overlayStackState.depth}
    >
      <CollapsingHeader />

      <main class="flex-1 w-full">
        {#if mobileState.activeTab === "now"}
          {#if stagingCount > 0}
            <div class="px-4 pt-2">
              <button
                type="button"
                class="w-full touch-target justify-between px-3.5 rounded-2xl border text-[12.5px] font-semibold m3-press"
                style="background-color: var(--accent-soft); border-color: var(--accent); color: var(--accent);"
                onclick={() => openSheet("staging_diff")}
                data-now-staging-banner
              >
                <span>待审变更 ({stagingCount}) · 桌面同步与批量导入提案</span>
                <span class="shrink-0">核准 ›</span>
              </button>
            </div>
          {/if}
          <NowHomeView />
        {:else if mobileState.activeTab === "vault"}
          <VaultHubView />
        {:else}
          <MailHubView />
        {/if}
      </main>
    </div>

    <div inert={mobileState.sheetStack.length > 0} aria-hidden={mobileState.sheetStack.length > 0 ? "true" : undefined}>
      <LiquidDock />
    </div>
    <MobileToast otpDockActive={mobileState.registerOtpDockActive} />

    {#if mobileState.privacyRippleSeq > 0}
      {#key mobileState.privacyRippleSeq}
        <div
          class="privacy-ripple-sweep fixed inset-x-0 top-0 h-24 z-50 pointer-events-none"
          style="background: linear-gradient(180deg, transparent 0%, var(--privacy-sweep-beam) 50%, transparent 100%);"
          data-privacy-ripple
        ></div>
      {/key}
    {/if}

    <!-- 所有 L2 磁吸抽屉 -->
    <ProfileAssetsSheet />
    <WifiQrSheet />
    <SecuritySignalSheet />
    <AccountDetailSheet />
    <MobileRebindSheet />
    <MobileRecoveryKitSheet />
    <MailReaderSheet />
    <MobileRegisterSheet />
    <StagingDiffSheet />
    <QuickAddSheet />
    <MobileOverlays />
  {/if}

  <PrivacyCurtain />

  {#if mobileState.locked}
    <MobileLockScreen bind:this={lockScreenRef} />
  {/if}

  {#if mobileState.coldStartActive}
    <MobileColdStart />
  {/if}
</div>
