<!-- Anchor Vault v4.4 · 手动锁定覆盖层（S6）
     规格书 CH-14 的视觉入口；Phase 1B 接真实 Rust 信封解锁（vault_unlock）。
-->
<script lang="ts">
  import { onDestroy, tick } from "svelte";
  import { appState, showToast } from "../stores/appState.svelte";
  import { t } from "../i18n";
  import {
    bootstrap,
    hasTauriRuntime,
    unlockVault,
    vaultStore,
  } from "../stores/vaultStore.svelte";

  let password = $state("");
  let inputEl = $state<HTMLInputElement | null>(null);
  let unlocking = $state(false);
  let errorMsg = $state<string | null>(null);
  let failedAttempts = $state(0);
  let cooldownSecs = $state(0);
  let cooldownTimer: ReturnType<typeof setInterval> | null = null;

  function clearCooldown(): void {
    if (cooldownTimer) {
      clearInterval(cooldownTimer);
      cooldownTimer = null;
    }
  }

  function startCooldown(secs: number): void {
    clearCooldown();
    cooldownSecs = secs > 0 ? secs : 0;
    if (cooldownSecs <= 0) return;
    cooldownTimer = setInterval(() => {
      cooldownSecs -= 1;
      if (cooldownSecs <= 0) {
        cooldownSecs = 0;
        clearCooldown();
      }
    }, 1000);
  }

  function parseDetail(raw: unknown): Record<string, unknown> | null {
    try {
      if (typeof raw === "string" && raw.trim().startsWith("{")) return JSON.parse(raw);
    } catch {
      /* 非 JSON detail 时忽略 */
    }
    return null;
  }

  // 锁屏进入即擦除残留明文，并从探测态恢复失败计数/冷却。
  $effect(() => {
    if (appState.locked) {
      password = "";
      errorMsg = null;
      failedAttempts = vaultStore.probeStatus?.failed_attempts ?? 0;
      const retry = vaultStore.probeStatus?.retry_after_secs ?? 0;
      if (retry > 0 && hasTauriRuntime()) startCooldown(retry);
      else {
        cooldownSecs = 0;
        clearCooldown();
      }
      tick().then(() => inputEl?.focus());
    } else {
      clearCooldown();
      cooldownSecs = 0;
    }
  });

  onDestroy(clearCooldown);

  async function unlock() {
    const attempt = password;
    // 明文绝不停留：同步清空 DOM/响应式态后再发起异步校验。
    password = "";
    if (inputEl) inputEl.value = "";
    if (!attempt.trim()) {
      inputEl?.focus();
      return;
    }
    if (!hasTauriRuntime()) {
      appState.locked = false;
      errorMsg = null;
      failedAttempts = 0;
      showToast(t("lock_unlocked_toast"));
      return;
    }
    if (unlocking || cooldownSecs > 0) return;
    unlocking = true;
    errorMsg = null;
    try {
      const res = await unlockVault({ passphrase: attempt });
      if (!res.unlocked) {
        errorMsg = res.message ?? (appState.lang === "zh" ? "解锁失败" : "Unlock failed");
        return;
      }
      failedAttempts = 0;
      clearCooldown();
      cooldownSecs = 0;
      errorMsg = null;
      await bootstrap();
      appState.locked = false;
      showToast(t("lock_unlocked_toast"));
    } catch (raw) {
      const err = raw as { code?: string; message?: string; detail?: unknown };
      if (err.code === "rate_limited") {
        const info = parseDetail(err.detail);
        const retry = Number(info?.["retry_after_secs"] ?? 0);
        failedAttempts = Number(info?.["failed_attempts"] ?? failedAttempts);
        if (retry > 0) startCooldown(retry);
        errorMsg = err.message ?? (appState.lang === "zh" ? "尝试过于频繁，请稍后重试" : "Too many attempts, try again later");
      } else if (err.code === "crypto_locked") {
        const info = parseDetail(err.detail);
        const n = Number(info?.["failed_attempts"]);
        if (Number.isFinite(n)) failedAttempts = n;
        errorMsg = err.message ?? (appState.lang === "zh" ? "主密码错误" : "Wrong passphrase");
      } else {
        errorMsg = err.message ?? (appState.lang === "zh" ? "解锁失败" : "Unlock failed");
      }
    } finally {
      unlocking = false;
    }
  }
</script>

{#if appState.locked}
  <div class="lock-screen" role="dialog" aria-modal="true" aria-label={t("lock_title")}>
    <div class="lock-plate">
      <div class="lock-brand">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" aria-hidden="true">
          <path d="M4 3H17L20 6V21H4V3Z" stroke="var(--gold)" stroke-width="1.5"/>
          <circle cx="12" cy="12" r="2.6" stroke="var(--t-1)" stroke-width="1.3"/>
        </svg>
        <span>Anchor Vault</span>
      </div>

      <div class="lock-icon" aria-hidden="true">
        <svg width="30" height="34" viewBox="0 0 30 34" fill="none">
          <rect x="3" y="14" width="24" height="17" rx="1.5" stroke="var(--gold)" stroke-width="1.4"/>
          <path d="M8 14V10a7 7 0 0 1 14 0v4" stroke="var(--gold)" stroke-width="1.4"/>
          <circle cx="15" cy="22" r="2" stroke="var(--t-2)" stroke-width="1.2"/>
          <path d="M15 24v3" stroke="var(--t-2)" stroke-width="1.2"/>
        </svg>
      </div>

      <h1>{t("lock_title")}</h1>
      <p class="lock-desc f-mono">{t("lock_desc")}</p>

      {#if failedAttempts > 0}
        <p class="lock-attempts f-mono">
          {appState.lang === "zh" ? `已失败 ${failedAttempts} 次` : `Failed attempts: ${failedAttempts}`}
        </p>
      {/if}
      {#if cooldownSecs > 0}
        <div class="lock-cooldown f-mono" role="status">
          <span class="lock-cool-dot" aria-hidden="true"></span>
          {appState.lang === "zh" ? `频繁重试已限流，请 ${cooldownSecs}s 后再试` : `Rate limited · retry in ${cooldownSecs}s`}
        </div>
      {/if}

      <div class="lock-input-wrap">
        <input
          bind:this={inputEl}
          class="lock-input f-mono"
          type="password"
          bind:value={password}
          placeholder={t("lock_placeholder")}
          autocomplete="current-password"
          onkeydown={(e) => { if (e.key === "Enter") void unlock(); }}
        />
        <button class="lock-btn" onclick={() => void unlock()} disabled={unlocking || cooldownSecs > 0}>
          {unlocking ? (appState.lang === "zh" ? "解锁中" : "Unlocking") : t("lock_unlock")}
        </button>
      </div>

      {#if errorMsg}
        <p class="lock-error f-mono" role="alert">{errorMsg}</p>
      {/if}
      <div class="lock-note f-mono">{t("lock_note")}</div>
    </div>
  </div>
{/if}

<style>
  .lock-screen {
    position: fixed; inset: 0; z-index: 240;
    display: flex; align-items: center; justify-content: center;
    background: var(--bg-0);
  }
  .lock-plate {
    width: 380px; display: flex; flex-direction: column; align-items: center;
    padding: 34px 30px 28px;
    border: 1px solid var(--l-g); background: var(--bg-1);
  }
  .lock-brand {
    align-self: flex-start; display: flex; align-items: center; gap: 7px;
    font-size: 11.5px; color: var(--t-2); letter-spacing: 0.04em; line-height: 1.45;
    margin-bottom: 26px;
  }
  .lock-icon { margin-bottom: 12px; }
  .lock-plate h1 { font-size: 20px; font-weight: 600; color: var(--t-1); letter-spacing: 0.04em; }
  .lock-desc { font-size: 11.5px; color: var(--t-4); text-align: center; line-height: 1.45; margin-top: 5px; }
  .lock-attempts { font-size: 11.5px; color: var(--warn); text-align: center; line-height: 1.45; margin-top: 8px; }
  .lock-cooldown {
    display: flex; align-items: center; gap: 7px;
    margin-top: 10px; padding: 6px 10px;
    border: 1px solid var(--l-g); background: var(--bg-in);
    font-size: 11.5px; color: var(--warn); line-height: 1.45;
  }
  .lock-cool-dot { width: 7px; height: 7px; border-radius: 50%; background: var(--warn); flex-shrink: 0; }
  .lock-input-wrap { display: flex; width: 100%; margin-top: 24px; border: 1px solid var(--l-2); background: var(--bg-in); }
  .lock-input-wrap:focus-within { border-color: var(--gold); }
  .lock-input {
    flex: 1; border: none; background: transparent; color: var(--t-1);
    font-size: 12px; padding: 8px 10px; outline: none;
  }
  .lock-input::placeholder { color: var(--t-4); }
  .lock-btn {
    border: none; border-left: 1px solid var(--l-g); background: var(--act);
    color: var(--gold); font-family: var(--font-serif); font-size: 11.5px;
    padding: 0 14px; cursor: pointer;
  }
  .lock-btn:hover { background: var(--hov); }
  .lock-btn:disabled { opacity: 0.55; cursor: default; }
  .lock-error { font-size: 11.5px; color: var(--err); text-align: center; line-height: 1.45; margin-top: 10px; }
  .lock-note { font-size: 11px; color: var(--t-4); text-align: center; line-height: 1.5; margin-top: 12px; }
</style>
