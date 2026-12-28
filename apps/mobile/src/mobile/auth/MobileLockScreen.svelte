<script lang="ts">
  import { onDestroy } from "svelte";
  import { mobileState, unlockMobileVault, persistSecurityLockState } from "@mobile/stores/mobileState.svelte";
  import {
    recordPredictiveBackIntercept,
    requestBiometricUnlock,
    triggerHaptic,
  } from "@mobile/native/androidBridge";

  const VALID_DEMO_PWD = "anchor2026";
  const MAX_ATTEMPTS = 5;
  const BACKOFF_SEC = 30;

  let password = $state("");
  let errorMsg = $state("");
  let nowMs = $state(Date.now());
  let dialAngle = $state(0);
  let manualFormRequested = $state(false);

  const tickId = setInterval(() => {
    nowMs = Date.now();
  }, 500);

  onDestroy(() => {
    clearInterval(tickId);
  });

  const remainingLockSec = $derived(
    mobileState.lockoutUntilMs > nowMs
      ? Math.min(BACKOFF_SEC, Math.ceil((mobileState.lockoutUntilMs - nowMs) / 1000))
      : 0,
  );
  const isLockedOut = $derived(remainingLockSec > 0);
  const passwordFormOpen = $derived(manualFormRequested || isLockedOut);

  $effect(() => {
    if (isLockedOut) manualFormRequested = true;
  });

  function submitPassword(): void {
    if (isLockedOut) {
      triggerHaptic("error");
      return;
    }
    if (!password.trim()) {
      errorMsg = "请输入主口令";
      triggerHaptic("error");
      return;
    }
    if (password === VALID_DEMO_PWD) {
      password = "";
      errorMsg = "";
      manualFormRequested = false;
      dialAngle += 90;
      unlockMobileVault();
      return;
    }

    mobileState.failedAttempts += 1;
    manualFormRequested = true;
    dialAngle -= 18;
    password = "";
    triggerHaptic("error");

    if (mobileState.failedAttempts >= MAX_ATTEMPTS) {
      mobileState.lockoutUntilMs = Date.now() + BACKOFF_SEC * 1000;
      nowMs = Date.now();
      errorMsg = `连续 ${MAX_ATTEMPTS} 次验证失败，已触发 ${BACKOFF_SEC} 秒安全退避`;
    } else {
      errorMsg = `主口令不匹配（已失败 ${mobileState.failedAttempts}/${MAX_ATTEMPTS} 次）`;
    }
    persistSecurityLockState();
  }

  async function onBiometric(): Promise<void> {
    if (isLockedOut) {
      triggerHaptic("error");
      return;
    }
    const res = await requestBiometricUnlock();
    if (res.ok) {
      password = "";
      errorMsg = "";
      manualFormRequested = false;
      dialAngle += 90;
      unlockMobileVault();
      return;
    }
    manualFormRequested = true;
    errorMsg =
      res.reason === "plugin_unavailable"
        ? "当前设备生物识别不可用，请改用主口令解锁"
        : "指纹 / 面容未通过，请改用主口令解锁";
    triggerHaptic("error");
  }

  export function handleBackKey(): void {
    if (password.length > 0) {
      password = "";
      errorMsg = "";
      recordPredictiveBackIntercept("lock_clear_pwd");
    } else {
      // 严禁绕锁：无密码时仅记录退后台意图并保持锁定态
      recordPredictiveBackIntercept("lock_stay_locked");
    }
  }
</script>

<section
  class="fixed inset-0 z-[80] flex flex-col justify-between px-6 py-8"
  style="
    background-color: var(--bg);
    color: var(--ink);
    padding-top: calc(28px + var(--safe-top));
    padding-bottom: calc(24px + var(--safe-bottom));
  "
  data-testid="mobile-lock-screen"
  data-locked="true"
  data-lockout-sec={remainingLockSec}
>
  <div class="flex items-center justify-between">
    <div class="text-[12px] font-medium tracking-wider uppercase" style="color: var(--ink-muted);">
      Anchor Vault Mobile
    </div>
    <span
      class="rounded-full px-2.5 py-1 text-[12px] font-medium border"
      style="background-color: var(--surface); border-color: var(--hairline); color: var(--ink-secondary);"
    >
      已擦除内存与剪贴板
    </span>
  </div>

  <!-- 机械锁芯居中主视觉 + 唯一主焦生物识别大按钮 -->
  <div class="flex flex-col items-center gap-6 my-auto w-full">
    <div
      class="h-28 w-28 rounded-full border-2 flex items-center justify-center relative"
      style="background-color: var(--surface); border-color: var(--hairline-strong);"
    >
      <svg
        width="76"
        height="76"
        viewBox="0 0 80 80"
        fill="none"
        class="m3-spatial"
        style="transform: rotate({dialAngle}deg);"
        shape-rendering="geometricPrecision"
      >
        <circle cx="40" cy="40" r="34" stroke="var(--hairline-strong)" stroke-width="1.5" stroke-dasharray="4 6" />
        <circle cx="40" cy="40" r="22" stroke="var(--accent)" stroke-width="2" />
        <line x1="40" y1="8" x2="40" y2="18" stroke="var(--accent)" stroke-width="2.2" stroke-linecap="round" />
        <rect x="34" y="36" width="12" height="10" rx="2" stroke="var(--ink)" stroke-width="1.8" />
        <path d="M36 36v-3a4 4 0 0 1 8 0v3" stroke="var(--ink)" stroke-width="1.8" />
      </svg>
    </div>

    <div class="text-center space-y-1">
      <h1 class="text-[20px] font-semibold tracking-tight">密码库已锁定</h1>
      <p class="text-[12.5px]" style="color: var(--ink-secondary);">
        使用指纹 / 面容快速解锁
      </p>
    </div>

    <div class="w-full max-w-[340px] space-y-3">
      <!-- 唯一主焦：居中实心大按钮（56px 高） -->
      <button
        type="button"
        disabled={isLockedOut}
        class="touch-target w-full min-h-[56px] h-14 rounded-2xl flex items-center justify-center gap-2 text-[15px] font-semibold m3-press"
        style="
          background-color: var(--accent);
          color: var(--accent-ink);
          opacity: {isLockedOut ? 0.45 : 1};
        "
        onclick={onBiometric}
        data-lock-biometric
      >
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true">
          <path d="M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4" />
          <path d="M14 13.12c0 2.38 0 6.38-1 8.88" />
          <path d="M17.29 21.02c.12-.6.43-2.3.5-3.02" />
          <path d="M2 12a10 10 0 0 1 18-6" />
          <path d="M2 16h.01" />
          <path d="M21.8 16c.2-2 .13-5.35 0-6" />
          <path d="M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2" />
          <path d="M8.65 22c.21-.66.45-1.32.57-2" />
          <path d="M9 6.8a6 6 0 0 1 9 5.2v2" />
        </svg>
        <span>指纹 / 面容解锁</span>
      </button>

      {#if !passwordFormOpen}
        <button
          type="button"
          class="touch-target w-full rounded-2xl border text-[13px] font-semibold m3-press"
          style="
            background-color: var(--surface);
            border-color: var(--hairline-strong);
            color: var(--ink-secondary);
          "
          onclick={() => {
            manualFormRequested = true;
            triggerHaptic("tick");
          }}
          data-lock-password-toggle
        >
          改用主口令解锁
        </button>
      {:else}
        <!-- 次级入口：主口令输入表（默认收折，失败/退避自动展开） -->
        <form
          class="w-full space-y-3"
          onsubmit={(e) => {
            e.preventDefault();
            submitPassword();
          }}
        >
          <div class="flex items-center gap-2">
            <input
              type="password"
              bind:value={password}
              disabled={isLockedOut}
              placeholder={isLockedOut ? `安全退避中（${remainingLockSec}s）` : "输入主口令"}
              autocomplete="current-password"
              class="flex-1 min-h-[48px] h-12 rounded-2xl border px-4 text-[14px] outline-none"
              style="background-color: var(--surface); border-color: {errorMsg ? 'var(--err)' : 'var(--hairline-strong)'}; color: var(--ink);"
              data-lock-pwd-input
            />
            <button
              type="submit"
              disabled={isLockedOut}
              class="touch-target px-5 rounded-2xl font-semibold text-[14px] m3-press"
              style="background-color: var(--accent); color: var(--accent-ink); opacity: {isLockedOut ? 0.45 : 1};"
              data-lock-submit
            >
              解锁
            </button>
          </div>
          <p class="text-[12px] text-center" style="color: var(--ink-muted);">
            演示口令：<span class="mono">anchor2026</span>
          </p>
        </form>
      {/if}

      {#if errorMsg}
        <p class="text-[12px] text-center font-medium" style="color: var(--err);" data-lock-error>
          {errorMsg}
        </p>
      {/if}
    </div>
  </div>

  <div class="text-center text-[12px]" style="color: var(--ink-muted);">
    本地离线加密 · 硬件密钥隔离
  </div>
</section>
