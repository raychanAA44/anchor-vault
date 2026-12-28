<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import {
    CountdownNumber,
    SecretActionPill,
    sharedClipboardLeaseState,
  } from "@anchor/shared-ui";
  import MobileBrandBadge from "@mobile/primitives/MobileBrandBadge.svelte";
  import { mobileState, showMobileToast } from "@mobile/stores/mobileState.svelte";
  import { copySensitiveToClipboard } from "@mobile/native/androidBridge";

  const PERIOD_MS = 30_000;
  let remainingSec = $state(24);
  let otpCode = $state("649218");
  let anchorMs = Date.now() - 6_000;
  let periodIndex = 0;
  let timer: ReturnType<typeof setInterval> | null = null;
  let docVisible = true;

  function nextOtp(): string {
    return String(100000 + Math.floor(Math.random() * 899999));
  }

  function syncClock(): void {
    const elapsed = Math.max(0, Date.now() - anchorMs);
    const idx = Math.floor(elapsed / PERIOD_MS);
    if (idx > periodIndex) {
      periodIndex = idx;
      otpCode = nextOtp();
    }
    remainingSec = Math.max(1, 30 - Math.floor((elapsed % PERIOD_MS) / 1000));
  }

  function stopTimer(): void {
    if (timer !== null) {
      clearInterval(timer);
      timer = null;
    }
  }

  function startTimer(): void {
    if (timer !== null) return;
    syncClock();
    timer = setInterval(syncClock, 1000);
  }

  function updateTimerForVisibility(): void {
    if (typeof document === "undefined") return;
    docVisible = !document.hidden && document.visibilityState !== "hidden";
    if (docVisible && !mobileState.privacyCurtainActive && !mobileState.locked) {
      startTimer();
    } else {
      stopTimer();
    }
  }

  onMount(() => {
    document.addEventListener("visibilitychange", updateTimerForVisibility);
    updateTimerForVisibility();
    return () => {
      document.removeEventListener("visibilitychange", updateTimerForVisibility);
      stopTimer();
    };
  });

  $effect(() => {
    void mobileState.privacyCurtainActive;
    void mobileState.locked;
    updateTimerForVisibility();
  });

  onDestroy(stopTimer);

  const leaseId = "now:live-otp:figma";
  const isCopied = $derived(
    sharedClipboardLeaseState.activeId === leaseId && sharedClipboardLeaseState.remainingSec > 0,
  );
  const isFullShield = $derived(mobileState.maskMode === "full");
  const formattedOtp = $derived(
    isFullShield ? "••• •••" : `${otpCode.slice(0, 3)} ${otpCode.slice(3, 6)}`,
  );

  async function copyLiveOtp(): Promise<boolean> {
    const ok = await copySensitiveToClipboard(leaseId, otpCode, 30_000, { skipLeaseClaim: true });
    if (ok) {
      showMobileToast("已隐私复制 Figma 验证码（30s 自动清空）", "success");
    }
    return ok;
  }
</script>

{#if !mobileState.liveOtpDismissed}
  <div
    class="rounded-[var(--mr-card,20px)] px-3 py-2.5 flex items-center justify-between gap-2 specular-card relative overflow-hidden"
    style="
      background-color: var(--surface-elevated);
      box-shadow: {isCopied ? 'inset 0 0 0 1px var(--accent), var(--card-shadow)' : 'inset 0 1px 0 var(--specular-lip), var(--card-shadow)'};
    "
    data-testid="live-event-capsule"
  >
    <div class="flex items-center gap-2 min-w-0 flex-1">
      <MobileBrandBadge platformId="figma" size="md" />
      <div class="min-w-0 flex-1">
        <div class="text-[12px] font-medium flex items-center gap-1.5" style="color: var(--ink-muted);">
          <span class="h-1.5 w-1.5 rounded-full shrink-0" style="background-color: var(--ok);"></span>
          <span class="truncate">刚捕获 · Figma</span>
        </div>
        <div class="mt-0.5 flex items-center whitespace-nowrap shrink-0" data-otp-code-display>
          <CountdownNumber
            value={formattedOtp}
            {remainingSec}
            periodSec={30}
            ringSize={18}
            density="touch"
            theme={mobileState.theme}
            class="text-[15px] sm:text-[17px] mono whitespace-nowrap"
          />
        </div>
      </div>
    </div>

    <!-- 固定最小宽槽，锁定五态切换时同行 OTP 数字水平坐标偏移 === 0px -->
    <div class="w-[110px] sm:w-[132px] shrink-0 flex justify-end whitespace-nowrap" data-live-otp-copy>
      <SecretActionPill
        {leaseId}
        label="复制"
        maskedText="复制"
        durationMs={30_000}
        density="touch"
        theme={mobileState.theme}
        privacyLocked={isFullShield}
        onCopy={copyLiveOtp}
        class="w-full justify-center whitespace-nowrap"
      />
    </div>
  </div>
{/if}
