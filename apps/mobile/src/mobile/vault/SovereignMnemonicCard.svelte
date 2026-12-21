<script lang="ts">
  import { onDestroy } from "svelte";
  import { PHYSICS_TIMING_MS } from "@anchor/shared-tokens";
  import { sharedOverlayCoordinator } from "@anchor/shared-ui";
  import { mobileState, showMobileToast } from "@mobile/stores/mobileState.svelte";
  import { requestBiometricUnlock, triggerHaptic } from "@mobile/native/androidBridge";

  interface Props {
    sheetId: string;
    sheetOpen: boolean;
    sessionToken: number | null;
  }

  let { sheetId, sheetOpen, sessionToken }: Props = $props();

  const DEMO_24_WORDS = [
    "anchor", "harbor", "velvet", "compass", "quartz", "timber",
    "lantern", "cipher", "meadow", "cobalt", "summit", "beacon",
    "saffron", "marble", "glacier", "falcon", "cedar", "prism",
    "copper", "voyage", "horizon", "ledger", "bastion", "zenith",
  ] as const;

  const isFullShield = $derived(mobileState.maskMode === "full");

  let reauthPassphrase = $state("");
  let revealedMnemonic = $state<string[]>([]);
  let reclaimRemainingSec = $state(0);
  let reclaimTicker: ReturnType<typeof setInterval> | null = null;
  let cancelSessionReclaim: (() => void) | null = null;

  export function wipeRevealedMnemonic(silent = false): void {
    if (reclaimTicker) {
      clearInterval(reclaimTicker);
      reclaimTicker = null;
    }
    if (cancelSessionReclaim) {
      cancelSessionReclaim();
      cancelSessionReclaim = null;
    }
    if (revealedMnemonic.length > 0) {
      revealedMnemonic.splice(0, revealedMnemonic.length);
      revealedMnemonic = [];
      reclaimRemainingSec = 0;
      if (!silent) {
        showMobileToast("24 词恢复短语已自动封缄隐藏", "default", 2200);
      }
    } else {
      reclaimRemainingSec = 0;
    }
    reauthPassphrase = "";
  }

  function startReclaimCountdown(): void {
    if (reclaimTicker) clearInterval(reclaimTicker);
    if (cancelSessionReclaim) {
      cancelSessionReclaim();
      cancelSessionReclaim = null;
    }
    const ttlMs = PHYSICS_TIMING_MS.recoveryReclaimDefault;
    reclaimRemainingSec = Math.ceil(ttlMs / 1000);
    reclaimTicker = setInterval(() => {
      if (reclaimRemainingSec > 1) {
        reclaimRemainingSec -= 1;
      } else {
        reclaimRemainingSec = 0;
        if (reclaimTicker) {
          clearInterval(reclaimTicker);
          reclaimTicker = null;
        }
      }
    }, 1000);

    if (sessionToken !== null) {
      cancelSessionReclaim = sharedOverlayCoordinator.scheduleSessionTimeout(
        sheetId,
        sessionToken,
        ttlMs,
        () => {
          wipeRevealedMnemonic(false);
        },
      );
    }
  }

  async function handleBiometricReauthReveal(): Promise<void> {
    if (isFullShield) {
      triggerHaptic("error");
      showMobileToast("全防窥盾激活中，禁止解封 24 词恢复短语", "warn");
      return;
    }
    const res = await requestBiometricUnlock();
    if (!res.ok) {
      triggerHaptic("error");
      showMobileToast("二次生物鉴权未通过", "error");
      return;
    }
    revealedMnemonic = [...DEMO_24_WORDS];
    triggerHaptic("heavy");
    startReclaimCountdown();
    showMobileToast("二次鉴权通过：24 词已临时解封（10s 后自动封缄）", "warn", 2600);
  }

  function handlePassphraseReauthReveal(): void {
    if (isFullShield) {
      triggerHaptic("error");
      showMobileToast("全防窥盾激活中，禁止解封 24 词恢复短语", "warn");
      return;
    }
    if (reauthPassphrase.trim().length < 4) {
      triggerHaptic("error");
      showMobileToast("请输入主口令完成二次鉴权（至少 4 位）", "warn");
      return;
    }
    revealedMnemonic = [...DEMO_24_WORDS];
    reauthPassphrase = "";
    triggerHaptic("heavy");
    startReclaimCountdown();
    showMobileToast("口令复核通过：24 词已临时解封（10s 后自动封缄）", "warn", 2600);
  }

  $effect(() => {
    if (!sheetOpen) {
      wipeRevealedMnemonic(true);
    }
  });

  $effect(() => {
    if (isFullShield || mobileState.privacyCurtainActive) {
      wipeRevealedMnemonic(true);
    }
  });

  onDestroy(() => {
    wipeRevealedMnemonic(true);
  });
</script>

<div
  class="rounded-[var(--mr-card,20px)] p-4 space-y-3"
  style="background-color: var(--surface-elevated);"
  data-recovery-mnemonic-gate
  data-sovereign-mnemonic-card
  data-mnemonic-count={revealedMnemonic.length}
>
  <div class="flex items-center justify-between gap-2">
    <div class="min-w-0">
      <div class="text-[13.5px] font-semibold">主权 24 词恢复短语（重鉴权解封）</div>
      <div class="text-[12px]" style="color: var(--ink-muted);">
        未鉴权前零明文留存 · 解封后 10s 自动封缄
      </div>
    </div>
    {#if revealedMnemonic.length > 0}
      <span
        class="rounded-[6px] px-2.5 py-0.5 text-[12px] font-bold mono shrink-0"
        style="background-color: var(--err-soft); color: var(--err);"
        data-mnemonic-countdown
      >
        {reclaimRemainingSec}s
      </span>
    {/if}
  </div>

  {#if revealedMnemonic.length === 0}
    <div class="space-y-2.5" data-mnemonic-locked-panel>
      <div class="flex gap-2">
        <input
          type="password"
          bind:value={reauthPassphrase}
          placeholder="输入主口令复核（本地预览任意 ≥4 位）"
          class="flex-1 h-12 rounded-[var(--mr-control,12px)] px-3 text-[13px]"
          style="background-color: var(--surface-well, var(--bg)); color: var(--ink);"
          data-mnemonic-passphrase-input
        />
        <button
          type="button"
          disabled={isFullShield}
          class="touch-target px-3.5 rounded-[var(--mr-control,12px)] text-[12px] font-semibold shrink-0 m3-press"
          style="background-color: var(--surface-pill); color: var(--ink); opacity: {isFullShield ? 0.45 : 1};"
          onclick={handlePassphraseReauthReveal}
          data-mnemonic-passphrase-btn
        >
          口令解封
        </button>
      </div>
      <button
        type="button"
        disabled={isFullShield}
        class="touch-target w-full rounded-[var(--mr-control,12px)] text-[13px] font-semibold m3-press"
        style="background-color: var(--accent); color: var(--accent-ink); opacity: {isFullShield ? 0.45 : 1};"
        onclick={handleBiometricReauthReveal}
        data-mnemonic-biometric-btn
      >
        生物识别二次鉴权并解封 24 词（10s）
      </button>
    </div>
  {:else}
    <div class="grid grid-cols-3 gap-1.5" data-mnemonic-word-grid>
      {#each revealedMnemonic as word, idx (idx)}
        <div
          class="rounded-[var(--mr-control,12px)] px-2.5 py-2 text-[12px] mono flex items-center gap-1"
          style="background-color: var(--surface-well, var(--bg));"
          data-mnemonic-word={idx + 1}
        >
          <span style="color: var(--ink-muted);">{idx + 1}.</span>
          <span class="font-semibold truncate">{word}</span>
        </div>
      {/each}
    </div>
    <button
      type="button"
      class="touch-target w-full rounded-[var(--mr-control,12px)] text-[12.5px] font-semibold m3-press"
      style="background-color: var(--err-soft); color: var(--err);"
      onclick={() => wipeRevealedMnemonic(false)}
      data-mnemonic-wipe-now
    >
      立即封缄隐藏
    </button>
  {/if}
</div>
