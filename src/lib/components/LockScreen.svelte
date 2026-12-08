<!-- Anchor Vault v4.4 · 手动锁定覆盖层（S6）
     规格书 CH-14 的视觉入口；Phase 1B 接真实 Rust 信封解锁（vault_unlock）。
-->
<script lang="ts">
  import { onDestroy, tick } from "svelte";
  import { fly } from "svelte/transition";
  import { appState, showToast } from "../stores/appState.svelte";
  import { t } from "../i18n";
  import {
    bootstrap,
    getEnvelopeInfo,
    hasTauriRuntime,
    pickFile,
    probeEnvelope,
    restoreAvBackup,
    unlockVault,
    unlockWithRecovery,
    vaultStore,
  } from "../stores/vaultStore.svelte";

  let password = $state("");
  let passFocused = $state(false);
  const streamActive = $derived(passFocused || password.length > 0);
  let inputEl = $state<HTMLInputElement | null>(null);
  let unlocking = $state(false);
  let errorMsg = $state<string | null>(null);
  let failedAttempts = $state(0);
  let cooldownSecs = $state(0);
  let cooldownTimer: ReturnType<typeof setInterval> | null = null;
  // Phase 3A · 三通道切换：passphrase 主口令 / recovery 24 词 / avbackup 灾备复活
  let mode = $state<"passphrase" | "recovery" | "avbackup">("passphrase");
  let recoveryPhrase = $state("");
  let newPass = $state("");
  let confirmNewPass = $state("");
  let recovering = $state(false);
  let backupPath = $state("");
  let credMode = $state<"passphrase" | "recovery_phrase">("passphrase");
  let avPassphrase = $state("");
  let avRecoveryPhrase = $state("");
  let confirmReplace = $state(false);
  let restoring = $state(false);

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

  function clearAllSecrets(): void {
    password = "";
    if (inputEl) inputEl.value = "";
    recoveryPhrase = "";
    newPass = "";
    confirmNewPass = "";
    avPassphrase = "";
    avRecoveryPhrase = "";
    backupPath = "";
    confirmReplace = false;
    errorMsg = null;
  }

  // 锁屏进入即擦除残留明文，并从探测态恢复失败计数/冷却。
  $effect(() => {
    if (appState.locked) {
      clearAllSecrets();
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
      clearAllSecrets();
    }
  });

  onDestroy(() => {
    clearCooldown();
    clearAllSecrets();
  });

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
      appState.unlockAnimSeq += 1;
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
      appState.unlockAnimSeq += 1;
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

  function switchMode(next: "passphrase" | "recovery" | "avbackup"): void {
    if (mode === next) return;
    mode = next;
    errorMsg = null;
  }

  async function unlockByRecovery(): Promise<void> {
    const phrase = recoveryPhrase.trim();
    const np = newPass;
    const cn = confirmNewPass;
    recoveryPhrase = "";
    newPass = "";
    confirmNewPass = "";
    if (!phrase) {
      errorMsg = appState.lang === "zh" ? "请输入 24 词恢复短语" : "Enter the 24-word recovery phrase";
      return;
    }
    if ((np || cn) && (np.length < 12 || np !== cn)) {
      errorMsg = appState.lang === "zh" ? "同步重置的新口令需至少 12 位且两次一致" : "Reset passphrase must be 12+ chars and match";
      return;
    }
    if (!hasTauriRuntime()) {
      errorMsg =
        appState.lang === "zh"
          ? "预览模式：未连接真实加密内核，未执行实际解封"
          : "Preview mode: encryption kernel disconnected; recovery not executed";
      showToast(errorMsg);
      return;
    }
    if (recovering) return;
    recovering = true;
    errorMsg = null;
    try {
      const req: { recovery_phrase: string; new_passphrase?: string } =
        np ? { recovery_phrase: phrase, new_passphrase: np } : { recovery_phrase: phrase };
      const startEpoch = vaultStore.sessionEpoch;
      const res = await unlockWithRecovery(req);
      if (!res.unlocked) {
        errorMsg = res.message ?? (appState.lang === "zh" ? "恢复失败" : "Recovery failed");
        return;
      }
      failedAttempts = 0;
      clearCooldown();
      cooldownSecs = 0;
      errorMsg = null;
      try {
        await bootstrap();
      } catch (raw) {
        const err = raw as { message?: string };
        appState.locked = true;
        errorMsg =
          vaultStore.error?.message ??
          err.message ??
          (appState.lang === "zh" ? "会话状态加载失败或已重新锁定，请重试" : "Session bootstrap failed or re-locked, please retry");
        return;
      }
      if (vaultStore.sessionEpoch !== startEpoch || vaultStore.error !== null || !vaultStore.initialized) {
        appState.locked = true;
        errorMsg =
          vaultStore.error?.message ??
          (appState.lang === "zh" ? "会话状态加载失败或已重新锁定，请重试" : "Session bootstrap failed or re-locked, please retry");
        return;
      }
      await getEnvelopeInfo().catch(() => null);
      appState.unlockAnimSeq += 1;
      appState.locked = false;
      showToast(t("lock_unlocked_toast"));
    } catch (raw) {
      const err = raw as { code?: string; message?: string };
      errorMsg = err.message ?? (appState.lang === "zh" ? "恢复失败" : "Recovery failed");
    } finally {
      recovering = false;
    }
  }

  async function pickBackupFile(): Promise<void> {
    if (!hasTauriRuntime()) {
      errorMsg = appState.lang === "zh" ? "预览模式·请选择真实桌面环境" : "Preview mode · desktop required";
      return;
    }
    try {
      const res = await pickFile({ title: t("native_pick_backup"), filters: [{ name: "Anchor Vault Backup", extensions: ["avbackup"] }] });
      if (res.cancelled || !res.path) return;
      backupPath = res.path;
      errorMsg = null;
    } catch {
      // 取消时保留手填值，不报错。
    }
  }

  async function restoreFromBackup(): Promise<void> {
    const path = backupPath.trim();
    const credPass = avPassphrase;
    const credRec = avRecoveryPhrase.trim();
    avPassphrase = "";
    avRecoveryPhrase = "";
    if (!path) {
      errorMsg = appState.lang === "zh" ? "请输入 .avbackup 文件路径" : "Enter the .avbackup file path";
      return;
    }
    if (!confirmReplace) {
      errorMsg = appState.lang === "zh" ? "请先勾选确认覆盖当前本地金库" : "Confirm overwrite first";
      return;
    }
    if (credMode === "passphrase" && !credPass) {
      errorMsg = appState.lang === "zh" ? "请输入主口令" : "Enter the master passphrase";
      return;
    }
    if (credMode === "recovery_phrase" && !credRec) {
      errorMsg = appState.lang === "zh" ? "请输入 24 词恢复短语" : "Enter the 24-word recovery phrase";
      return;
    }
    if (!hasTauriRuntime()) {
      errorMsg =
        appState.lang === "zh"
          ? "预览模式：未连接真实加密内核，未执行实际复活"
          : "Preview mode: encryption kernel disconnected; restore not executed";
      showToast(errorMsg);
      return;
    }
    if (restoring) return;
    restoring = true;
    errorMsg = null;
    try {
      const res = await restoreAvBackup({
        backup_path: path,
        passphrase: credMode === "passphrase" ? credPass : undefined,
        recovery_phrase: credMode === "recovery_phrase" ? credRec : undefined,
        confirm_replace: true,
      });
      errorMsg = null;
      const probe = await probeEnvelope().catch(() => null);
      if (probe && !probe.locked) {
        const startEpoch = vaultStore.sessionEpoch;
        try {
          await bootstrap();
        } catch (raw) {
          const err = raw as { message?: string };
          appState.locked = true;
          errorMsg =
            vaultStore.error?.message ??
            err.message ??
            (appState.lang === "zh" ? "会话状态加载失败或已重新锁定，请重试" : "Session bootstrap failed or re-locked, please retry");
          return;
        }
        if (vaultStore.sessionEpoch !== startEpoch || vaultStore.error !== null || !vaultStore.initialized) {
          appState.locked = true;
          errorMsg =
            vaultStore.error?.message ??
            (appState.lang === "zh" ? "会话状态加载失败或已重新锁定，请重试" : "Session bootstrap failed or re-locked, please retry");
          return;
        }
        await getEnvelopeInfo().catch(() => null);
        appState.unlockAnimSeq += 1;
        appState.locked = false;
        showToast(t("lock_unlocked_toast"));
      } else {
        mode = "passphrase";
        showToast(
          appState.lang === "zh"
            ? `已复活 ${res.restored_blob_count} 个加密记录 · 设备已重铸 ${res.recast_device_id ?? "—"} · 请输入主口令解锁`
            : `Restored ${res.restored_blob_count} encrypted records · recast ${res.recast_device_id ?? "—"} · enter passphrase`,
        );
        failedAttempts = 0;
      }
    } catch (raw) {
      const err = raw as { code?: string; message?: string };
      errorMsg = err.message ?? (appState.lang === "zh" ? "复活失败" : "Restore failed");
    } finally {
      restoring = false;
    }
  }
</script>

{#if appState.locked}
  <div class="lock-screen" class:stream-active={streamActive} role="dialog" aria-modal="true" aria-label={t("lock_title")} out:fly={{ y: -16, duration: 240 }}>
    <!-- 左翼：无背景极细矢量代码流（上行） -->
    <div class="lock-stream lock-stream-left" aria-hidden="true">
      <div class="lock-stream-track">
        {#each [0, 1] as dup (dup)}
          <div class="lock-stream-half">
            <svg width="52" height="340" viewBox="0 0 52 340" fill="none">
              <path d="M26 0v340" stroke="var(--l-g)" stroke-width="1" />
              <path d="M10 0v340M42 0v340" stroke="var(--l-1)" stroke-width="1" />
              <path d="M10 40h9M33 40h9M10 120h9M33 120h9M10 200h9M33 200h9M10 280h9M33 280h9" stroke="var(--l-g)" stroke-width="1" />
              <circle cx="26" cy="80" r="2" stroke="var(--l-g)" stroke-width="1" />
              <circle cx="26" cy="240" r="2" stroke="var(--l-1)" stroke-width="1" />
              <path d="M20 158h12M20 162h12" stroke="var(--l-1)" stroke-width="1" />
            </svg>
            <div class="lock-stream-hex"><span>a3 9f</span><span>5d e2</span><span>07 b4</span><span>c8 11</span><span>f0 6a</span><span>3b 9d</span></div>
          </div>
        {/each}
      </div>
    </div>
    <!-- 右翼：无背景极细矢量代码流（下行） -->
    <div class="lock-stream lock-stream-right" aria-hidden="true">
      <div class="lock-stream-track">
        {#each [0, 1] as dup (dup)}
          <div class="lock-stream-half">
            <svg width="52" height="340" viewBox="0 0 52 340" fill="none">
              <path d="M26 0v340" stroke="var(--l-g)" stroke-width="1" />
              <path d="M10 0v340M42 0v340" stroke="var(--l-1)" stroke-width="1" />
              <path d="M10 80h9M33 80h9M10 160h9M33 160h9M10 240h9M33 240h9M10 300h9M33 300h9" stroke="var(--l-g)" stroke-width="1" />
              <circle cx="26" cy="120" r="2" stroke="var(--l-1)" stroke-width="1" />
              <circle cx="26" cy="280" r="2" stroke="var(--l-g)" stroke-width="1" />
              <path d="M20 38h12M20 42h12" stroke="var(--l-1)" stroke-width="1" />
            </svg>
            <div class="lock-stream-hex"><span>77 c1</span><span>e4 08</span><span>9b 52</span><span>2f ad</span><span>60 d3</span><span>14 7e</span></div>
          </div>
        {/each}
      </div>
    </div>
    <div class="lock-plate">
      <div class="lock-brand">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" aria-hidden="true">
          <path class="av-emblem-path" d="M4 3H17L20 6V21H4V3Z" stroke="var(--gold)" stroke-width="1.4"/>
          <circle class="av-emblem-path" cx="12" cy="12" r="2.6" stroke="var(--t-1)" stroke-width="1.2"/>
        </svg>
        <span>Anchor Vault</span>
      </div>

      <div class="lock-icon" aria-hidden="true">
        <svg width="30" height="34" viewBox="0 0 30 34" fill="none">
          <rect class="av-emblem-path" x="3" y="14" width="24" height="17" rx="1.5" stroke="var(--gold)" stroke-width="1.2"/>
          <path class="av-emblem-path" d="M8 14V10a7 7 0 0 1 14 0v4" stroke="var(--gold)" stroke-width="1.2"/>
          <circle cx="15" cy="22" r="2" stroke="var(--t-2)" stroke-width="1.2"/>
          <path d="M15 24v3" stroke="var(--t-2)" stroke-width="1.2"/>
        </svg>
      </div>

      <h1>{t("lock_title")}</h1>
      <p class="lock-desc f-mono">{t("lock_desc")}</p>

      <div class="lock-seg" role="tablist" aria-label={appState.lang === "zh" ? "解锁通道" : "Unlock channels"}>
        <button class="lock-seg-b" class:on={mode === "passphrase"} onclick={() => switchMode("passphrase")} role="tab" aria-selected={mode === "passphrase"}>
          {appState.lang === "zh" ? "主口令" : "Passphrase"}
        </button>
        <button class="lock-seg-b" class:on={mode === "recovery"} onclick={() => switchMode("recovery")} role="tab" aria-selected={mode === "recovery"}>
          {appState.lang === "zh" ? "24 词恢复" : "Recovery"}
        </button>
        <button class="lock-seg-b" class:on={mode === "avbackup"} onclick={() => switchMode("avbackup")} role="tab" aria-selected={mode === "avbackup"}>
          {appState.lang === "zh" ? ".avbackup 复活" : "Avbackup"}
        </button>
      </div>

      {#if mode === "passphrase"}
        <div class="lock-pane">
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
              onfocus={() => { passFocused = true; }}
              onblur={() => { passFocused = false; }}
              onkeydown={(e) => { if (e.key === "Enter") void unlock(); }}
            />
            <button class="lock-btn" onclick={() => void unlock()} disabled={unlocking || cooldownSecs > 0}>
              {unlocking ? (appState.lang === "zh" ? "解锁中" : "Unlocking") : t("lock_unlock")}
            </button>
          </div>
        </div>
      {:else if mode === "recovery"}
        <div class="lock-pane">
          <label class="lock-field">
            <span>{appState.lang === "zh" ? "24 词恢复短语（空格分隔）" : "24-word recovery phrase (space-separated)"}</span>
            <textarea
              class="lock-textarea f-mono"
              bind:value={recoveryPhrase}
              placeholder={appState.lang === "zh" ? "输入 24 个 BIP-39 单词，以空格分隔" : "Enter 24 BIP-39 words, space-separated"}
              autocomplete="off"
              autocapitalize="off"
              spellcheck={false}
              rows={3}
            ></textarea>
          </label>
          <label class="lock-field">
            <span>{appState.lang === "zh" ? "同步重置新口令（可选，至少 12 位）" : "Reset new passphrase (optional, 12+ chars)"}</span>
            <div class="lock-input-wrap" style="margin-top:0;">
              <input class="lock-input f-mono" type="password" bind:value={newPass} placeholder={appState.lang === "zh" ? "新主口令（留空则不重置）" : "New passphrase (blank keeps old)"} autocomplete="new-password" />
            </div>
          </label>
          <label class="lock-field">
            <span>{appState.lang === "zh" ? "确认新口令" : "Confirm new passphrase"}</span>
            <div class="lock-input-wrap" style="margin-top:0;">
              <input class="lock-input f-mono" type="password" bind:value={confirmNewPass} placeholder={appState.lang === "zh" ? "再次输入新口令" : "Repeat new passphrase"} autocomplete="new-password" onkeydown={(e) => { if (e.key === "Enter") void unlockByRecovery(); }} />
            </div>
          </label>
          <div class="st-actions" style="margin-top:10px;">
            <button class="btn btn-xs btn-gold" onclick={() => void unlockByRecovery()} disabled={recovering}>
              {recovering ? (appState.lang === "zh" ? "恢复中" : "Recovering") : (appState.lang === "zh" ? "用恢复短语解锁" : "Unlock with recovery")}
            </button>
          </div>
          <div class="lock-hint f-mono">{appState.lang === "zh" ? "提交前已清空内存中的助记词与口令明文" : "Mnemonic and passphrase are cleared from memory before submit"}</div>
        </div>
      {:else}
        <div class="lock-pane">
          <label class="lock-field">
            <span>{appState.lang === "zh" ? ".avbackup 文件路径" : ".avbackup file path"}</span>
            <div class="lock-input-wrap" style="margin-top:0;">
              <input class="lock-input f-mono" type="text" bind:value={backupPath} placeholder="D:\backups\vault.avbackup" autocomplete="off" spellcheck={false} />
              <button class="lock-btn" onclick={() => void pickBackupFile()}>{t("native_pick_backup")}</button>
            </div>
          </label>
          <div class="lock-field">
            <span>{appState.lang === "zh" ? "凭证方式" : "Credential mode"}</span>
            <div class="lock-seg" style="margin-top:0;">
              <button class="lock-seg-b" class:on={credMode === "passphrase"} onclick={() => { credMode = "passphrase"; }}>{appState.lang === "zh" ? "主口令" : "Passphrase"}</button>
              <button class="lock-seg-b" class:on={credMode === "recovery_phrase"} onclick={() => { credMode = "recovery_phrase"; }}>{appState.lang === "zh" ? "24 词恢复短语" : "Recovery phrase"}</button>
            </div>
          </div>
          {#if credMode === "passphrase"}
            <label class="lock-field">
              <span>{appState.lang === "zh" ? "主口令" : "Master passphrase"}</span>
              <div class="lock-input-wrap" style="margin-top:0;">
                <input class="lock-input f-mono" type="password" bind:value={avPassphrase} placeholder={t("lock_placeholder")} autocomplete="current-password" />
              </div>
            </label>
          {:else}
            <label class="lock-field">
              <span>{appState.lang === "zh" ? "24 词恢复短语" : "24-word recovery phrase"}</span>
              <textarea class="lock-textarea f-mono" bind:value={avRecoveryPhrase} placeholder={appState.lang === "zh" ? "输入 24 个单词，以空格分隔" : "Enter 24 words, space-separated"} autocomplete="off" autocapitalize="off" spellcheck={false} rows={2}></textarea>
            </label>
          {/if}
          <label class="lock-check">
            <input type="checkbox" bind:checked={confirmReplace} />
            <span>{appState.lang === "zh" ? "确认覆盖当前本地金库并重铸设备 ID" : "Confirm overwrite local vault and recast device ID"}</span>
          </label>
          <div class="st-actions" style="margin-top:10px;">
            <button class="btn btn-xs btn-gold" onclick={() => void restoreFromBackup()} disabled={restoring || !confirmReplace}>
              {restoring ? (appState.lang === "zh" ? "复活中" : "Restoring") : (appState.lang === "zh" ? "从备份复活金库" : "Restore vault")}
            </button>
          </div>
        </div>
      {/if}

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
    width: 420px; max-width: 92vw; display: flex; flex-direction: column; align-items: stretch;
    padding: 30px 28px 24px; min-height: 480px;
    border: 1px solid var(--l-g); background: var(--bg-1);
  }
  .lock-brand {
    align-self: flex-start; display: flex; align-items: center; gap: 7px;
    font-size: 11.5px; color: var(--t-2); letter-spacing: 0.04em; line-height: 1.45;
    margin-bottom: 26px;
  }
  .lock-icon { margin-bottom: 12px; align-self: center; }
  .lock-plate h1 { font-size: 20px; font-weight: 600; color: var(--t-1); letter-spacing: 0.04em; text-align: center; }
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
  .lock-btn:disabled { cursor: default; background: var(--bg-2); border-left-color: var(--l-1); color: var(--t-4); }
  .lock-error { font-size: 11.5px; color: var(--err); text-align: center; line-height: 1.45; margin-top: 10px; }
  .lock-note { font-size: 11.5px; color: var(--t-4); text-align: center; line-height: 1.5; margin-top: 12px; }
  .lock-seg { display: flex; width: 100%; margin-top: 18px; border: 1px solid var(--l-1); }
  .lock-seg-b { flex: 1; border: none; background: transparent; color: var(--t-3); font-size: 11.5px; padding: 7px 4px; cursor: pointer; line-height: 1.45; min-height: 32px; }
  .lock-seg-b.on { background: var(--act); color: var(--gold); }
  .lock-pane { display: flex; flex-direction: column; width: 100%; }
  .lock-field { display: flex; flex-direction: column; gap: 5px; margin-top: 10px; font-size: 11.5px; color: var(--t-2); line-height: 1.45; }
  .lock-textarea { border: 1px solid var(--l-2); background: var(--bg-in); color: var(--t-1); font-size: 12px; padding: 8px 10px; outline: none; min-height: 72px; resize: vertical; width: 100%; box-sizing: border-box; }
  .lock-textarea:focus { border-color: var(--gold); }
  .lock-check { display: flex; align-items: flex-start; gap: 7px; margin-top: 10px; font-size: 11.5px; color: var(--t-2); line-height: 1.45; cursor: pointer; }
  .lock-hint { font-size: 11.5px; color: var(--t-4); line-height: 1.45; margin-top: 6px; }
  .st-actions { display: flex; gap: 6px; margin-top: 4px; flex-wrap: wrap; }
  .btn:disabled { background: var(--bg-2); color: var(--t-4); border-color: var(--l-1); cursor: default; }
</style>
