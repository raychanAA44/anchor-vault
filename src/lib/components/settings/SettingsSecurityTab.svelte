<!-- Anchor Vault · 设置抽屉安全页签（拆自 SettingsPanel，状态由父组件绑定持有） -->
<script lang="ts">
  import { untrack } from "svelte";
  import { appState, setAuditIntegrityAlert, setEmergencyKitStatus, setSoundPreference, showPrivacyMaskBlockedToast, showToast } from "../../stores/appState.svelte";
  import { getAuditChainStatus, getEmergencyKitStatus } from "../../ipc/r5TrustBridge";
  import type { AuditIntegrityAlertDto } from "../../ipc/r5TrustBridge";
  import { disableBiometricV6, enrollBiometricV6, getBiometricStatusV6, verifyReauthV6 } from "../../ipc/v6Bridge";
  import type { BiometricStatusDto } from "../../ipc/v6Bridge";
  import { navigationStore } from "../../stores/navigationStore.svelte";
  import { checkPassphraseStrength, getEnvelopeInfo, getSecurityPrefs, privateCopy, hasTauriRuntime, listSnapshots, prepareRotationChallenge, refreshSecurityStatus, rotateMasterKey, updateLifecyclePrefsV6, updateSecurityPrefs, vaultStore } from "../../stores/vaultStore.svelte";
  import type { CheckPassphraseStrengthResponse, SecurityPrefs, VaultRotateMasterKeyResponse } from "../../types";
  import { t } from "../../i18n";
  import { localizeBackendMessage } from "../../ipc/r6Bridge";
  import { isImeComposing } from "../../attachments/uxGuards";
  import { claimClipboardLease } from "../../stores/clipboardLease.svelte";
  import RecoveryFlipCard, { type RecoveryReauthRequest, type RecoveryReauthResult } from "../cards/RecoveryFlipCard.svelte";
  import SettingsR6SpendPrivacySection from "./SettingsR6SpendPrivacySection.svelte";
  type SettingsTab = "general" | "security" | "backup" | "network";
  interface Props {
    biometricStatus: BiometricStatusDto | null; auditStatus: AuditIntegrityAlertDto | null;
    activeTab: SettingsTab; lockVault: () => void;
  }
  let { biometricStatus = $bindable(), auditStatus = $bindable(), activeTab = $bindable(), lockVault }: Props = $props();
  // 生物识别 / 口令轮换本地状态（原父壳下沉）
  let biometricReauthOpen = $state(false), biometricPassphrase = $state(""), biometricBusy = $state(false), biometricError = $state<string | null>(null);
  let prefBusy = $state(false);
  async function persistLifecyclePrefs(patch: {
    closeAction?: "tray" | "lock_quit";
    backgroundBlurShield?: boolean;
    lockOnMinimize?: boolean;
    soundEnabled?: boolean;
  }): Promise<void> {
    if (prefBusy) return;
    const prev = {
      closeAction: appState.closeAction,
      backgroundBlurShield: appState.backgroundBlurShield,
      lockOnMinimize: appState.lockOnMinimize,
      soundEnabled: appState.soundEnabled,
    };
    const next = { ...prev, ...patch };
    appState.closeAction = next.closeAction;
    appState.backgroundBlurShield = next.backgroundBlurShield;
    appState.lockOnMinimize = next.lockOnMinimize;
    if (patch.soundEnabled !== undefined) setSoundPreference(next.soundEnabled);
    if (isPreview) return;
    prefBusy = true;
    try {
      await updateLifecyclePrefsV6({
        close_action: next.closeAction,
        background_blur_shield: next.backgroundBlurShield,
        lock_on_minimize: next.lockOnMinimize,
        sound_enabled: next.soundEnabled,
      });
    } catch {
      appState.closeAction = prev.closeAction;
      appState.backgroundBlurShield = prev.backgroundBlurShield;
      appState.lockOnMinimize = prev.lockOnMinimize;
      if (patch.soundEnabled !== undefined) setSoundPreference(prev.soundEnabled);
      showToast(appState.lang === "zh" ? "安全偏好写入失败，已恢复原设置" : "Failed to save preference; reverted");
    } finally {
      prefBusy = false;
    }
  }
  function formatStrengthLevel(level: string): string {
    const zh = appState.lang === "zh";
    if (level === "very_weak") return zh ? "极弱" : "Very weak";
    if (level === "weak") return zh ? "较弱" : "Weak";
    if (level === "fair") return zh ? "一般" : "Fair";
    if (level === "strong") return zh ? "强" : "Strong";
    if (level === "very_strong") return zh ? "极强" : "Very strong";
    return zh ? "待评估" : "Pending";
  }
  let savingPrefs = $state(false), rotationOpen = $state(false), rotCur = $state(""), rotNew = $state(""), rotConfirm = $state("");
  let rotPreSnapshot = $state(true), rotBusy = $state(false), rotPreparing = $state(false), rotationError = $state<string | null>(null);
  let rotationReport = $state<CheckPassphraseStrengthResponse | null>(null), rotAnswers = $state<string[]>(["", "", ""]);
  let rotCooldownSecs = $state(0), rotLastPreSnapshotId = $state<string | null>(null);
  async function copyRecoveryPhrase(phrase: string, leaseKey: string): Promise<void> {
    if (!phrase) return;
    try {
      await privateCopy(
        { text: phrase, target_field: "recovery_phrase", action: "private_copy" },
        appState.lang === "zh" ? "已复制 · 24词助记词" : "Copied · 24-word phrase",
      );
      claimClipboardLease(leaseKey, 30_000);
    } catch {
      showToast(appState.lang === "zh" ? "复制失败" : "Copy failed");
    }
  }
  async function refreshBiometricStatus(): Promise<void> {
    if (!hasTauriRuntime() || appState.locked) return;
    try {
      biometricStatus = await getBiometricStatusV6();
    } catch {
      /* 保持现状 */
    }
  }
  async function refreshTrustAndKitStatus(): Promise<void> {
    if (!hasTauriRuntime() || appState.locked) return;
    try {
      const [audit, kit] = await Promise.all([
        getAuditChainStatus(),
        getEmergencyKitStatus(),
      ]);
      auditStatus = audit;
      setAuditIntegrityAlert(audit);
      setEmergencyKitStatus(kit);
    } catch {
      /* ignore transient refresh failure */
    }
  }
  function startBiometricEnroll(): void {
    const fullMask = appState.mask || appState.maskingMode === "full";
    if (fullMask) {
      showPrivacyMaskBlockedToast("启用生物识别", "Enable Windows Hello");
      return;
    }
    biometricError = null;
    biometricPassphrase = "";
    biometricReauthOpen = true;
  }
  async function confirmBiometricEnroll(): Promise<void> {
    if (biometricBusy || appState.locked) return;
    const fullMask = appState.mask || appState.maskingMode === "full";
    if (fullMask) {
      showPrivacyMaskBlockedToast("启用生物识别", "Enable Windows Hello");
      return;
    }
    const pwd = biometricPassphrase;
    if (!pwd.trim()) {
      biometricError = appState.lang === "zh" ? "请输入主口令以核验身份" : "Enter master passphrase to verify";
      return;
    }
    biometricBusy = true;
    biometricError = null;
    try {
      const reauth = await verifyReauthV6({
        method: "passphrase",
        passphrase: pwd,
        reason: appState.lang === "zh"
          ? "验证主口令以启用 Windows Hello 快速解锁"
          : "Verify master passphrase to enable Windows Hello",
      });
      if (!reauth.ok) {
        biometricError = appState.lang === "zh" ? "主口令核验未通过，请重试" : "Passphrase verification failed";
        return;
      }
      biometricStatus = await enrollBiometricV6();
      biometricPassphrase = "";
      biometricReauthOpen = false;
      showToast(appState.lang === "zh" ? "已启用 Windows Hello 快速解锁" : "Windows Hello quick unlock enabled");
    } catch {
      biometricError = appState.lang === "zh" ? "启用未成功，请核对主口令或本机认证状态" : "Could not enable Windows Hello; check passphrase or device prompt";
    } finally {
      biometricPassphrase = "";
      biometricBusy = false;
    }
  }
  async function handleDisableBiometric(): Promise<void> {
    if (biometricBusy || appState.locked) return;
    biometricBusy = true;
    biometricError = null;
    try {
      biometricStatus = await disableBiometricV6();
      biometricReauthOpen = false;
      biometricPassphrase = "";
      showToast(appState.lang === "zh" ? "已关闭 Windows Hello" : "Windows Hello disabled");
    } catch {
      biometricError = appState.lang === "zh" ? "关闭失败，请稍后重试" : "Failed to disable Windows Hello";
    } finally {
      biometricBusy = false;
    }
  }
  async function handleRecoveryReauth(req: RecoveryReauthRequest): Promise<RecoveryReauthResult> {
    try {
      const res = await verifyReauthV6({
        method: req.method,
        passphrase: req.passphrase,
        reason: appState.lang === "zh"
          ? "核验身份以解封 24 词急救短语"
          : "Verify identity to unseal 24-word recovery phrase",
      });
      if (res.ok) {
        return { ok: true };
      }
      return {
        ok: false,
        error: appState.lang === "zh" ? "身份核验未通过，请重试" : "Verification failed; please try again",
      };
    } catch {
      return {
        ok: false,
        error: appState.lang === "zh" ? "身份核验未通过或已取消，请重试" : "Verification failed or cancelled; please try again",
      };
    }
  }
  const prefs = $derived<SecurityPrefs | null>(vaultStore.securityPrefs);
  async function setIdleLock(minutes: number) {
    if (!hasTauriRuntime() || !prefs || savingPrefs) return;
    savingPrefs = true;
    try {
      await updateSecurityPrefs({ ...prefs, idle_lock_minutes: minutes });
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "保存失败" : "Save failed"));
    } finally {
      savingPrefs = false;
    }
  }

  async function setClipboardTtl(secs: number) {
    if (!hasTauriRuntime() || !prefs || savingPrefs) return;
    savingPrefs = true;
    try {
      await updateSecurityPrefs({ ...prefs, clipboard_ttl_secs: secs });
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "保存失败" : "Save failed"));
    } finally {
      savingPrefs = false;
    }
  }

  async function toggleSuspendLock() {
    if (!hasTauriRuntime() || !prefs || savingPrefs) return;
    savingPrefs = true;
    try {
      await updateSecurityPrefs({ ...prefs, lock_on_suspend: !prefs.lock_on_suspend });
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "保存失败" : "Save failed"));
    } finally {
      savingPrefs = false;
    }
  }
  let rotationSeq = 0;
  let rotCooldownTimer: ReturnType<typeof setInterval> | null = null;
  function clearRotCooldown(): void {
    if (rotCooldownTimer) {
      clearInterval(rotCooldownTimer);
      rotCooldownTimer = null;
    }
  }
  $effect(() => {
    const pwd = rotNew;
    if (!rotationOpen || !hasTauriRuntime() || pwd.length === 0) {
      rotationReport = null;
      return;
    }
    const seq = ++rotationSeq;
    const timer = setTimeout(() => {
      void checkPassphraseStrength(pwd).then((res) => {
        if (seq === rotationSeq) rotationReport = res;
      }).catch(() => {
        if (seq === rotationSeq) rotationReport = null;
      });
    }, 220);
    return () => clearTimeout(timer);
  });

  // 轮换挑战就绪即启动 min_display_secs 倒计时；关闭/完成即清理。
  $effect(() => {
    const ch = vaultStore.rotationChallenge;
    if (rotationOpen && ch) {
      clearRotCooldown();
      rotCooldownSecs = ch.min_display_secs ?? 10;
      rotCooldownTimer = setInterval(() => {
        if (rotCooldownSecs > 0) rotCooldownSecs -= 1;
        if (rotCooldownSecs <= 0) {
          rotCooldownSecs = 0;
          clearRotCooldown();
        }
      }, 1000);
      return () => clearRotCooldown();
    } else if (!ch) {
      clearRotCooldown();
      rotCooldownSecs = 0;
    }
  });
  // 锁屏或关闭抽屉时清零轮换与生物识别敏感输入，防止口令明文残留。
  $effect(() => {
    if (appState.locked || navigationStore.activeDrawer !== "settings") {
      rotCur = "";
      rotNew = "";
      rotConfirm = "";
      rotAnswers = ["", "", ""];
      rotPreSnapshot = true;
      rotLastPreSnapshotId = null;
      rotationError = null;
      rotationReport = null;
      rotCooldownSecs = 0;
      rotationOpen = false;
      clearRotCooldown();
      if (vaultStore.rotationChallenge) vaultStore.rotationChallenge = null;
      biometricPassphrase = "";
      biometricError = null;
      biometricReauthOpen = false;
      if (appState.locked) biometricStatus = null;
    }
  });
  const rotationMeets = $derived(
    !hasTauriRuntime() ? rotNew.length >= 12 : (rotationReport?.report.meets_minimum ?? (rotNew.length >= 12)),
  );
  const rotQuizOk = $derived.by(() => {
    const ch = vaultStore.rotationChallenge;
    if (!ch) return false;
    if (rotAnswers.length !== 3) return false;
    for (let i = 0; i < 3; i++) {
      if (!rotAnswers[i] || !rotAnswers[i].trim()) return false;
    }
    return true;
  });
  const rotationValid = $derived(
    vaultStore.rotationChallenge !== null &&
      rotCur.length > 0 &&
      rotNew.length >= 12 &&
      rotNew === rotConfirm &&
      rotationMeets &&
      rotQuizOk &&
      rotCooldownSecs === 0 &&
      !rotBusy &&
      !rotPreparing,
  );
  async function prepareChallenge(): Promise<void> {
    if (rotPreparing) return;
    if (!hasTauriRuntime()) {
      showToast(appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent");
      return;
    }
    rotPreparing = true;
    rotationError = null;
    rotAnswers = ["", "", ""];
    try {
      await prepareRotationChallenge();
      rotLastPreSnapshotId = null;
    } catch (raw) {
      const err = raw as { code?: string; message?: string };
      rotationError = err.message ?? (appState.lang === "zh" ? "生成挑战失败" : "Prepare failed");
    } finally {
      rotPreparing = false;
    }
  }
  async function submitRotation(): Promise<void> {
    const ch = vaultStore.rotationChallenge;
    if (!ch || !rotationValid) return;
    if (!hasTauriRuntime()) {
      showToast(appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent");
      return;
    }
    rotBusy = true;
    rotationError = null;
    const cur = rotCur;
    const nxt = rotNew;
    const answers = ch.word_positions.map((pos, i) => ({
      position: pos,
      word: (rotAnswers[i] ?? "").trim(),
    }));
    rotCur = "";
    rotNew = "";
    rotConfirm = "";
    try {
      const res: VaultRotateMasterKeyResponse = await rotateMasterKey({
        current_passphrase: cur,
        new_passphrase: nxt,
        confirm_weak_ack: false,
        strength_check: rotationReport?.report,
        recovery_challenge: {
          challenge_id: ch.challenge_id,
          word_positions: ch.word_positions,
          min_display_secs: ch.min_display_secs,
          expires_at_ms: ch.expires_at_ms,
          answers,
        },
        create_pre_snapshot: rotPreSnapshot,
      });
      rotLastPreSnapshotId = res.pre_snapshot_id ?? null;
      rotationOpen = false;
      clearRotCooldown();
      rotCooldownSecs = 0;
      rotAnswers = ["", "", ""];
      await refreshSecurityStatus().catch(() => null);
      await getEnvelopeInfo().catch(() => null);
      await listSnapshots().catch(() => null);
      showToast(appState.lang === "zh" ? "主口令已轮换" : "Master key rotated");
    } catch (raw) {
      const err = raw as { code?: string; message?: string };
      rotationError = err.message ?? (appState.lang === "zh" ? "轮换失败" : "Rotation failed");
    } finally {
      rotBusy = false;
    }
  }
  const isPreview = $derived(appState.isPreviewMode || !hasTauriRuntime());
  const sec = $derived(vaultStore.securityStatus);

  const cipherDot = $derived.by(() => {
    if (isPreview) return "dot-warn";
    if (!sec) return "dot-warn";
    if (sec.cipher_integrity === true) return "dot-ok";
    if (sec.cipher_integrity === false) return "dot-err";
    return "dot-warn";
  });
  const netDot = $derived.by(() => {
    if (isPreview) return "dot-warn";
    if (!sec) return "dot-warn";
    return sec.outbound_connections === 0 ? "dot-ok" : "dot-err";
  });
  const envLabel = $derived.by(() => {
    if (isPreview) return appState.lang === "zh" ? "预览模式" : "Preview";
    if (!sec) return appState.lang === "zh" ? "未检查" : "Unchecked";
    const parts: string[] = [`v${sec.envelope_version ?? "—"}`];
    if (sec.argon2_params) {
      parts.push(`Argon2id ${Math.round(sec.argon2_params.memory_kib / 1024)}MiB · t=${sec.argon2_params.iterations} · p=${sec.argon2_params.parallelism}`);
    }
    parts.push(sec.envelope_status);
    if (sec.dev_mode) parts.push("dev");
    parts.push(sec.locked
      ? (appState.lang === "zh" ? "已锁定" : "locked")
      : (appState.lang === "zh" ? "已解锁" : "unlocked"));
    return parts.join(" · ");
  });
  const outboundLabel = $derived.by(() => {
    if (isPreview) return appState.lang === "zh" ? "预览模式·不出网" : "Preview · offline";
    if (!sec) return appState.lang === "zh" ? "未检查" : "Unchecked";
    return appState.lang === "zh"
      ? `外部连接 ${sec.outbound_connections} · 默认离线隔离`
      : `External connections: ${sec.outbound_connections} · Offline by default`;
  });
  const sqlcipherLabel = $derived.by(() => {
    if (isPreview) return appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent";
    if (!sec) return appState.lang === "zh" ? "未检查" : "Unchecked";
    return `SQLCipher / WAL ${sec.sqlcipher_wal ? "on" : "off"} / Schema v${sec.schema_version ?? "—"} / ${sec.cipher_integrity === true ? "integrity ok" : sec.cipher_integrity === false ? (appState.lang === "zh" ? "完整性异常" : "integrity error") : (appState.lang === "zh" ? "未检查" : "unchecked")}`;
  });
  let wasOpen = false;
  $effect(() => {
    const open = navigationStore.activeDrawer === "settings";
    if (!open) { wasOpen = false; return; }
    if (wasOpen) return;
    wasOpen = true;
    untrack(() => {
      void getSecurityPrefs().catch(() => {});
      void refreshBiometricStatus();
      void refreshTrustAndKitStatus();
    });
  });
</script>
      <section class="st-section" data-section="02">
        <div class="st-sec-title">{t("settings_security")}</div>
        <div class="st-status-row">
          <span class={cipherDot}></span>
          <span>{t("settings_db")}</span>
          <b>{sec?.locked ? (appState.lang === "zh" ? "已锁定" : "Locked") : (appState.lang === "zh" ? "本机加密运行中" : "Encrypted locally")}</b>
        </div>
        <div class="st-status-row">
          <span class={netDot}></span>
          <span>{t("settings_airgap")}</span>
          <b class="f-mono">{outboundLabel}</b>
        </div>
        <div
          class="st-status-row"
          data-audit-chain-health={auditStatus?.status ?? "ok"}
        >
          <span class={auditStatus?.status === "broken" ? "dot-err" : "dot-ok"}></span>
          <span>
            {#if auditStatus?.status === "broken"}
              {appState.lang === "zh"
                ? "本地安全审计记录疑似遭到外部篡改"
                : "Audit chain anomaly detected"}
            {:else}
              {appState.lang === "zh"
                ? `防篡改审计链完整 · 已保护 ${auditStatus?.checked_count ?? 0} 条关键记录`
                : `Tamper-evident audit chain intact · ${auditStatus?.checked_count ?? 0} records protected`}
            {/if}
          </span>
          {#if auditStatus?.status === "broken"}
            <button
              type="button"
              class="btn btn-xs btn-gold"
              onclick={() => { activeTab = "backup"; }}
            >
              {appState.lang === "zh" ? "导出备份" : "Backup"}
            </button>
          {/if}
        </div>

        <div class="st-sub-title f-mono">{appState.lang === "zh" ? "安全偏好" : "Security prefs"}</div>
        <div class="st-row">
          <span class="st-label">{appState.lang === "zh" ? "空闲锁定" : "Idle lock"}</span>
          <div class="seg" role="group" aria-label={appState.lang === "zh" ? "空闲锁定" : "Idle lock"}>
            {#each [5, 15, 30, 60] as m (m)}
              <button class="seg-b" class:on={prefs?.idle_lock_minutes === m} onclick={() => void setIdleLock(m)} disabled={isPreview || savingPrefs}>{m}m</button>
            {/each}
          </div>
        </div>
        <div class="st-row">
          <span class="st-label">{appState.lang === "zh" ? "隐私剪贴板清空" : "Clipboard TTL"}</span>
          <div class="seg" role="group" aria-label={appState.lang === "zh" ? "隐私剪贴板清空" : "Clipboard TTL"}>
            {#each [15, 30, 60] as s (s)}
              <button class="seg-b" class:on={prefs?.clipboard_ttl_secs === s} onclick={() => void setClipboardTtl(s)} disabled={isPreview || savingPrefs}>{s}s</button>
            {/each}
          </div>
        </div>
        <div class="st-row">
          <span class="st-label">{appState.lang === "zh" ? "系统挂起自动锁定" : "Lock on suspend"}</span>
          <button class="st-toggle" class:on={prefs?.lock_on_suspend === true} onclick={() => void toggleSuspendLock()} disabled={isPreview || savingPrefs} aria-pressed={prefs?.lock_on_suspend === true}>
            {prefs?.lock_on_suspend ? "ON" : "OFF"}
          </button>
        </div>
        <div class="st-sub-title f-mono">{appState.lang === "zh" ? "窗口生命周期安全" : "Window Lifecycle Security"}</div>
        <div class="st-row">
          <span class="st-label">{appState.lang === "zh" ? "关闭按钮行为" : "Close button action"}</span>
          <button
            type="button"
            class="st-toggle"
            class:on={appState.closeAction === "lock_quit"}
            data-pref-close-action={appState.closeAction}
            disabled={prefBusy}
            onclick={() => void persistLifecyclePrefs({ closeAction: appState.closeAction === "tray" ? "lock_quit" : "tray" })}
          >
            {appState.closeAction === "tray"
              ? (appState.lang === "zh" ? "退至托盘" : "Minimize to Tray")
              : (appState.lang === "zh" ? "锁定并退出" : "Lock & Quit")}
          </button>
        </div>
        <div class="st-row">
          <span class="st-label">{appState.lang === "zh" ? "切后台防窥幕布" : "Background privacy shield"}</span>
          <button
            type="button"
            class="st-toggle"
            class:on={appState.backgroundBlurShield}
            aria-pressed={appState.backgroundBlurShield}
            data-pref-blur-shield={appState.backgroundBlurShield ? "on" : "off"}
            disabled={prefBusy}
            onclick={() => void persistLifecyclePrefs({ backgroundBlurShield: !appState.backgroundBlurShield })}
          >
            {appState.backgroundBlurShield ? "ON" : "OFF"}
          </button>
        </div>
        <div class="st-pref-row">
          <div class="st-pref-meta">
            <span class="st-pref-title">{appState.lang === "zh" ? "精密机械声学反馈" : "Mechanical Sound Feedback"}</span>
            <span class="st-pref-desc">{appState.lang === "zh" ? "默认关闭（零 AudioContext 占用）；开启后启用 2400Hz 低疲劳机械提示音" : "Off by default (zero AudioContext); enables 2400Hz low-fatigue tactile cues"}</span>
          </div>
          <button
            type="button"
            class="st-toggle-btn f-mono"
            class:on={appState.soundEnabled}
            aria-pressed={appState.soundEnabled}
            data-pref-sound-feedback={appState.soundEnabled ? "on" : "off"}
            disabled={prefBusy}
            onclick={() => void persistLifecyclePrefs({ soundEnabled: !appState.soundEnabled })}
          >
            {appState.soundEnabled ? "ON" : "OFF"}
          </button>
        </div>
        <div class="st-row">
          <span class="st-label">{appState.lang === "zh" ? "最小化自动锁定" : "Lock on minimize"}</span>
          <button
            type="button"
            class="st-toggle"
            class:on={appState.lockOnMinimize}
            aria-pressed={appState.lockOnMinimize}
            data-pref-lock-minimize={appState.lockOnMinimize ? "on" : "off"}
            disabled={prefBusy}
            onclick={() => void persistLifecyclePrefs({ lockOnMinimize: !appState.lockOnMinimize })}
          >
            {appState.lockOnMinimize ? "ON" : "OFF"}
          </button>
        </div>
        {#if isPreview}
          <div class="st-hint f-mono">{appState.lang === "zh" ? "预览模式·偏好不可调" : "Preview · prefs read-only"}</div>
        {/if}
        <div class="st-sub-title f-mono">{appState.lang === "zh" ? "主权密钥保护" : "Sovereign key protection"}</div>
        <div class="st-status-row">
          <span class={vaultStore.envelopeInfo ? "dot-ok" : "dot-warn"}></span>
          <span>{t("sec_key_status")}</span>
          <b class="f-mono">{vaultStore.envelopeInfo ? (vaultStore.envelopeInfo.has_pending_rekey ? t("sec_key_pending") : (vaultStore.envelopeInfo.has_recovery_slot ? t("sec_key_ready") : t("sec_key_v1"))) : (appState.lang === "zh" ? "未加载" : "Not loaded")}</b>
        </div>
        <div class="st-status-row">
          <span class={vaultStore.envelopeInfo?.has_recovery_slot ? "dot-ok" : "dot-warn"}></span>
          <span>{appState.lang === "zh" ? "24 词恢复保护" : "24-word recovery"}</span>
          <b class="f-mono">{vaultStore.envelopeInfo ? (vaultStore.envelopeInfo.has_recovery_slot ? (appState.lang === "zh" ? "已就绪" : "Ready") : (appState.lang === "zh" ? "未启用" : "Missing")) : "—"}</b>
        </div>
        {#if vaultStore.envelopeInfo?.has_pending_rekey}
          <div class="st-warn f-mono" role="status">
            <span>{t("sec_key_pending_hint")}</span>
          </div>
        {/if}
        <details class="st-details">
          <summary class="st-summary">{t("tech_details")}</summary>
          <div class="st-status-row">
            <span>{appState.lang === "zh" ? "本地存储状态" : "Local storage"}</span>
            <b class="f-mono">{sec?.sqlcipher_wal ? (appState.lang === "zh" ? "正常" : "Healthy") : "—"}</b>
          </div>
          <div class="st-status-row">
            <span>{appState.lang === "zh" ? "密钥信封" : "Key envelope"}</span>
            <b class="f-mono">{envLabel}</b>
          </div>
          <div class="st-snap-meta f-mono">{appState.lang === "zh" ? "密钥派生强度" : "Key derivation"}: {vaultStore.envelopeInfo?.argon2_params ? `${Math.round(vaultStore.envelopeInfo.argon2_params.memory_kib / 1024)} MiB · ${vaultStore.envelopeInfo.argon2_params.iterations}x` : "—"}</div>
        </details>
        <div class="st-status-row">
          <span class={biometricStatus?.status === "available_enrolled" ? "dot-ok" : "dot-warn"}></span>
          <span>{appState.lang === "zh" ? "Windows Hello / 生物识别" : "Windows Hello"}</span>
          {#if biometricStatus?.status === "available_enrolled"}
            <b class="f-mono">{appState.lang === "zh" ? "已启用" : "Enabled"}</b>
            <button
              type="button"
              class="btn btn-xs"
              disabled={biometricBusy}
              onclick={() => void handleDisableBiometric()}
            >
              {appState.lang === "zh" ? "关闭验证" : "Disable"}
            </button>
          {:else if biometricStatus?.status === "available_not_enrolled"}
            <b class="f-mono">{appState.lang === "zh" ? "未启用" : "Not enabled"}</b>
            <button
              type="button"
              class="btn btn-xs btn-gold"
              disabled={biometricBusy}
              onclick={startBiometricEnroll}
            >
              {appState.lang === "zh" ? "启用验证" : "Enable"}
            </button>
          {:else}
            <span class="st-hint">
              {appState.lang === "zh"
                ? "当前设备暂不支持硬件生物识别（需 Windows Hello 与受信任平台模块）"
                : "Hardware biometric unlock is unavailable on this device"}
            </span>
          {/if}
        </div>
        {#if biometricReauthOpen && biometricStatus?.status === "available_not_enrolled"}
          <div class="st-block">
            <label class="st-field">
              <span>{appState.lang === "zh" ? "核验当前主口令后绑定 Windows Hello" : "Verify master passphrase to enable"}</span>
              <input
                class="st-input f-mono"
                type="password"
                bind:value={biometricPassphrase}
                autocomplete="current-password"
                placeholder={appState.lang === "zh" ? "输入当前主口令" : "Current master passphrase"}
                onkeydown={(e) => { if (e.key === "Enter" && !isImeComposing(e)) { e.preventDefault(); void confirmBiometricEnroll(); } }}
              />
            </label>
            {#if biometricError}
              <div class="st-err f-mono" role="alert">{biometricError}</div>
            {/if}
            <div class="st-actions">
              <button
                type="button"
                class="btn btn-xs btn-gold"
                disabled={biometricBusy}
                onclick={() => void confirmBiometricEnroll()}
              >
                {biometricBusy ? (appState.lang === "zh" ? "核验中" : "Verifying") : (appState.lang === "zh" ? "确认启用" : "Confirm")}
              </button>
              <button
                type="button"
                class="btn btn-xs"
                disabled={biometricBusy}
                onclick={() => { biometricReauthOpen = false; biometricPassphrase = ""; biometricError = null; }}
              >
                {appState.lang === "zh" ? "取消" : "Cancel"}
              </button>
            </div>
          </div>
        {/if}
        <button class="st-lab-row" onclick={() => { rotationOpen = !rotationOpen; rotationError = null; }} aria-expanded={rotationOpen}>
          <span>{appState.lang === "zh" ? "两阶段防变砖主口令轮换" : "Two-phase master key rotation"}</span>
          <span class="lab-go f-mono">{rotationOpen ? "—" : "+"}</span>
        </button>
        {#if rotationOpen}
          <div class="st-block">
            <div class="st-hint f-mono">{appState.lang === "zh" ? "步骤 A：生成新 24 词与抽检题；步骤 B：抄写 10 秒并填写抽检；步骤 C：提交轮换" : "Step A: prepare 24 words; Step B: copy 10s and answer; Step C: rotate"}</div>
            {#if !vaultStore.rotationChallenge}
              <div class="st-actions">
                <button class="btn btn-xs btn-gold" onclick={() => void prepareChallenge()} disabled={rotPreparing}>{rotPreparing ? (appState.lang === "zh" ? "生成中" : "Preparing") : (appState.lang === "zh" ? "生成新 24 词与抽检题" : "Prepare 24 words")}</button>
              </div>
            {:else}
              <div class="st-hint f-mono">{appState.lang === "zh" ? `抽检倒计时 ${rotCooldownSecs}s · 挑战 ${vaultStore.rotationChallenge.challenge_id}` : `Countdown ${rotCooldownSecs}s · ${vaultStore.rotationChallenge.challenge_id}`}</div>
              <RecoveryFlipCard
                cardId="settings:rotation-seal"
                fingerprint={vaultStore.rotationChallenge.challenge_id}
                verified={false}
                words={vaultStore.rotationChallenge.recovery_phrase_words}
                biometricAvailable={biometricStatus?.status === "available_enrolled"}
                onVerifyReauth={handleRecoveryReauth}
                onCopyPhrase={(phrase, key) => { void copyRecoveryPhrase(phrase, key); }}
              />
              {#each vaultStore.rotationChallenge.word_positions as pos, qi (pos)}
                <label class="st-field">
                  <span>{appState.lang === "zh" ? `抽检第 ${pos} 个词` : `Word #${pos}`}</span>
                  <input class="st-input f-mono" type="text" bind:value={rotAnswers[qi]} autocomplete="off" autocapitalize="off" spellcheck={false} placeholder={appState.lang === "zh" ? `输入第 ${pos} 个词` : `Enter word #${pos}`} />
                </label>
              {/each}
              <label class="st-field">
                <span>{appState.lang === "zh" ? "当前主口令" : "Current passphrase"}</span>
                <input class="st-input f-mono" type="password" bind:value={rotCur} autocomplete="current-password" />
              </label>
              <label class="st-field">
                <span>{appState.lang === "zh" ? "新主口令" : "New passphrase"}</span>
                <input class="st-input f-mono" type="password" bind:value={rotNew} autocomplete="new-password" />
              </label>
              {#if rotNew.length > 0 && rotationReport}
                <div class="st-hint f-mono">
                  {appState.lang === "zh" ? "强度" : "Strength"}: {formatStrengthLevel(rotationReport.report.level)} ({rotationReport.report.score}/100)
                </div>
                {#if (rotationReport.report.warnings ?? []).length > 0}
                  <div class="st-warn f-mono">
                    {#each rotationReport.report.warnings ?? [] as w (w)}
                      <span>{localizeBackendMessage(w, appState.lang === "zh", "Increase length and avoid common patterns")}</span>
                    {/each}
                  </div>
                {/if}
              {/if}
              <label class="st-field">
                <span>{appState.lang === "zh" ? "确认新主口令" : "Confirm new"}</span>
                <input class="st-input f-mono" type="password" bind:value={rotConfirm} autocomplete="new-password" />
              </label>
              {#if rotConfirm.length > 0 && rotNew !== rotConfirm}
                <div class="st-err f-mono">{t("cold_mismatch")}</div>
              {/if}
              <label class="st-check">
                <input type="checkbox" bind:checked={rotPreSnapshot} />
                <span>{t("prerekey_snapshot")}</span>
              </label>
              <div class="st-actions">
                <button class="btn btn-xs" onclick={() => void prepareChallenge()} disabled={rotPreparing}>{appState.lang === "zh" ? "重新生成" : "Regenerate"}</button>
                <button class="btn btn-xs btn-gold" onclick={() => void submitRotation()} disabled={!rotationValid}>{rotBusy ? (appState.lang === "zh" ? "轮换中" : "Rotating") : (appState.lang === "zh" ? "确认轮换" : "Rotate")}</button>
              </div>
              {#if rotLastPreSnapshotId}
                <div class="st-hint f-mono">PreRekey: {rotLastPreSnapshotId}</div>
              {/if}
            {/if}
            {#if rotationError}
              <div class="st-err f-mono" role="alert">{rotationError}</div>
            {/if}
          </div>
        {/if}
        <div class="st-actions">
          <button class="btn btn-xs" onclick={lockVault}>{t("settings_lock")}</button>
        </div>
      </section>
      <SettingsR6SpendPrivacySection />
<style>

  .st-section { display: flex; flex-direction: column; gap: 8px; padding-bottom: 14px; border-bottom: 1px solid var(--l-1); }
  .st-section:last-child { border-bottom: none; padding-bottom: 0; }
  .st-sec-title { font-size: 13.5px; font-weight: 600; font-family: var(--font-serif); color: var(--t-1); letter-spacing: 0.01em; margin-bottom: 2px; }
  .st-row { display: flex; align-items: center; justify-content: space-between; min-height: 32px; gap: 8px; }
  .st-pref-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 4px 0; }
  .st-pref-meta { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
  .st-pref-title { font-size: 12.5px; color: var(--t-2); }
  .st-pref-desc { font-size: 11px; color: var(--t-4); line-height: 1.4; }
  .st-label { font-size: 12.5px; color: var(--t-2); line-height: 1.45; }
  /* 2026 Segmented Track */
  .seg {
    display: inline-flex;
    gap: 2px;
    padding: 2px;
    border: none;
    border-radius: 8px;
    background: var(--bg-in);
    overflow: hidden;
  }
  .seg-b {
    border: none;
    border-radius: 6px;
    background: transparent;
    color: var(--t-3);
    font-size: 11.5px;
    padding: 4px 10px;
    cursor: pointer;
    min-height: 24px;
    line-height: 1.4;
    transition: background-color 140ms ease, color 140ms ease;
  }
  .seg-b:hover { color: var(--t-1); }
  .seg-b.on {
    background: var(--bg-3);
    color: var(--t-1);
    font-weight: 600;
    box-shadow: var(--dark-ridge), 0 1px 2px rgba(0, 0, 0, 0.18);
  }
  :global([data-theme="light"]) .seg-b.on {
    background: #FAF7F0;
    color: var(--gold);
    box-shadow: 0 1px 2px rgba(26, 25, 23, 0.08);
  }
  .st-toggle,
  .st-toggle-btn {
    border: 1px solid transparent;
    background: var(--bg-in);
    color: var(--t-3);
    font-size: 11.5px;
    padding: 3px 11px;
    border-radius: 7px;
    cursor: pointer;
    min-height: 26px;
    line-height: 1.4;
    white-space: nowrap;
  }
  .st-toggle.on,
  .st-toggle-btn.on {
    color: var(--gold);
    background: var(--act);
    font-weight: 600;
  }
  .st-status-row { display: flex; align-items: center; gap: 8px; min-height: 30px; font-size: 12.5px; color: var(--t-2); line-height: 1.45; }
  .st-status-row b { margin-left: auto; font-size: 11.5px; font-weight: 500; color: var(--t-2); text-align: right; line-height: 1.45; min-width: 0; overflow-wrap: anywhere; }
  .st-actions { display: flex; gap: 6px; margin-top: 4px; flex-wrap: wrap; }
  .st-actions .btn { border-radius: 7px; height: 28px; padding: 0 11px; }
  .st-sub-title { font-size: 11.5px; font-weight: 600; color: var(--t-3); letter-spacing: 0.03em; margin-top: 6px; line-height: 1.45; }
  .st-hint { font-size: 11.5px; color: var(--t-4); line-height: 1.45; overflow-wrap: anywhere; }.st-block{
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px 12px;
    border: none;
    border-radius: 10px;
    background: var(--bg-in);
  }
  /* 2026 Custom Themed Checkbox (zero browser blue) */
  .st-check {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    font-size: 11.5px;
    color: var(--t-2);
    line-height: 1.45;
    cursor: pointer;
  }
  .st-check input[type="checkbox"] {
    appearance: none;
    -webkit-appearance: none;
    width: 15px;
    height: 15px;
    margin-top: 1px;
    border-radius: 4px;
    border: 1px solid var(--l-2);
    background: var(--bg-in);
    cursor: pointer;
    flex-shrink: 0;
    position: relative;
    transition: background-color 140ms ease, border-color 140ms ease;
  }
  .st-check input[type="checkbox"]:checked {
    background: var(--gold);
    border-color: var(--gold);
  }
  .st-check input[type="checkbox"]:checked::after {
    content: "";
    position: absolute;
    left: 4px;
    top: 1.5px;
    width: 4px;
    height: 8px;
    border: solid var(--gold-ink);
    border-width: 0 1.8px 1.8px 0;
    transform: rotate(45deg);
  }
  .st-snap-meta { font-size: 11.5px; color: var(--t-4); line-height: 1.45; overflow-wrap: anywhere; }
  .btn:disabled { background: var(--bg-in); color: var(--t-4); border-color: transparent; cursor: default; }
  .st-field { display: flex; flex-direction: column; gap: 4px; font-size: 11.5px; color: var(--t-3); line-height: 1.45; }
  .st-input {
    border: 1px solid transparent;
    border-radius: 7px;
    background: var(--bg-in);
    color: var(--t-1);
    font-size: 12px;
    padding: 6px 10px;
    outline: none;
    min-height: 32px;
    transition: border-color 140ms ease;
  }
  .st-input:focus { border-color: var(--gold); }
  .st-warn { display: flex; flex-direction: column; gap: 3px; font-size: 11.5px; color: var(--warn); line-height: 1.45; overflow-wrap: anywhere; }
  .st-err { font-size: 11.5px; color: var(--err); line-height: 1.45; overflow-wrap: anywhere; }

  .st-lab-row {
    width: 100%;
    display: flex;
    align-items: center;
    justify-content: space-between;
    border: none;
    border-radius: 7px;
    background: transparent;
    padding: 6px 8px;
    cursor: pointer;
    text-align: left;
    font-size: 11.5px;
    color: var(--t-2);
    line-height: 1.45;
  }
  .st-lab-row:hover { background: var(--hov); color: var(--gold); }
  .lab-go { font-size: 11.5px; color: var(--t-4); line-height: 1.45; }

  .st-details { border: none; border-radius: 8px; background: var(--bg-in); padding: 6px 10px; }
  .st-summary { font-size: 11.5px; color: var(--t-2); cursor: pointer; line-height: 1.45; padding: 2px 0; }</style>
