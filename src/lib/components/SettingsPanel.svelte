<!-- Anchor Vault v4.4 · 设置抽屉（S6）
     P1A-FE-WIRE：02 安全状态接真实 vaultStore.securityStatus，预览态显式 warn，桌面态如实渲染。
-->
<script lang="ts">
  let settingsDrawerEl = $state<HTMLElement | null>(null);
  $effect(() => {
    if (appState.settingsOpen) {
      const tok = sharedOverlayCoordinator.pushOverlay({
        id: "settings-drawer",
        containerEl: settingsDrawerEl,
        triggersStageRetreat: true,
        onRequestClose: () => { appState.settingsOpen = false; },
      });
      return () => {
        sharedOverlayCoordinator.popOverlay("settings-drawer", tok);
      };
    }
  });
  import { onMount, tick, untrack } from "svelte";
  import { sharedOverlayCoordinator } from "../shared-ux/shared-ui";
  import DiagnosticExportPanel from "./settings/DiagnosticExportPanel.svelte";
  import BrowserBridgeCard from "./settings/BrowserBridgeCard.svelte";
  import {
    appState,
    openSyncChannelDrawer,
    requestVaultLock,
    setAuditIntegrityAlert,
    setEmergencyKitStatus,
    setTheme,
    setSoundPreference,
    showPrivacyMaskBlockedToast,
    showToast,
  } from "../stores/appState.svelte";
  import {
    confirmEmergencyKitVerified,
    exportEmergencyKitPdf,
    extractR5TrustErrorMessage,
    getAuditChainStatus,
    getEmergencyKitStatus,
    type AuditIntegrityAlertDto,
    type EmergencyKitPaperSize,
    type ExportEmergencyKitPdfResponse,
  } from "../ipc/r5TrustBridge";
  import {
    disableBiometricV6,
    enrollBiometricV6,
    getBiometricStatusV6,
    verifyReauthV6,
    type BiometricStatusDto,
  } from "../ipc/v6Bridge";
  import { navigationStore, closeDrawer, focusSyncConflict, registerEscHandler, returnToOrigin } from "../stores/navigationStore.svelte";
  import {
    addScanWhitelistRoot,
    backfillPasswordHmac,
    checkPassphraseStrength,
    createSnapshot,
    executeShred,
    exportAvBackup,
    exportOfflineCapsule,
    exportPortableArchive,
    getEnvelopeInfo,
    getSecurityPrefs,
    getSyncConfig,
    updateSyncConfig,
    listSyncPeers,
    trustSyncPeer,
    exportSyncDelta,
    scanAndApplySync,
    pickFile,
    privateCopy,
    saveFile,
    pickFolder,
    revealInFolder,
    hasTauriRuntime,
    listMailChannels,
    listPasswordPatterns,
    listProxyNodeDetails,
    listScanWhitelistRoots,
    listShredReceipts,
    listSnapshots,
    lockVault as lockVaultIpc,
    prepareRotationChallenge,
    refreshSecurityStatus,
    removeScanWhitelistRoot,
    reset as resetVaultStore,
    restoreAvBackup,
    rollbackSnapshot,
    rotateMasterKey,
    rotatePassphrase,
    runColdGc,
    scanWhitelist,
    setMailPolicy,
    setProxyEgressPolicy,
    stageScannedFiles,
    updateLifecyclePrefsV6,
    updateSecurityPrefs,
    upsertMailChannel,
    upsertPasswordPattern,
    vaultStore,
  } from "../stores/vaultStore.svelte";
  import type { CheckPassphraseStrengthResponse, Entity, ExportOfflineCapsuleResponse, ExportAvBackupResponse, ExportPortableArchiveResponse, PasswordPatternSummary, PortableArchiveFormat, RollbackSnapshotResponse, RunColdGcResponse, SecurityPrefs, SyncConfigDto, SyncPeerDto, SyncScanApplyResponse, SyncDeltaExportResponse, UpsertMailChannelRequest, VaultRotateMasterKeyResponse } from "../types";
  import { formatDisplayPath, t } from "../i18n";
  import { claimClipboardLease } from "../stores/clipboardLease.svelte";
  import RecoveryFlipCard, {
    type RecoveryReauthRequest,
    type RecoveryReauthResult,
  } from "./cards/RecoveryFlipCard.svelte";

  function close() {
    clearRotationInputs();
    clearPhase3ASecrets();
    clearReprintSecrets();
    closeDrawer(true);
  }

  const recoveryFingerprint = $derived.by(() => {
    const info = vaultStore.envelopeInfo;
    if (info && info.format_version != null && typeof info.generation === "number") {
      return `V${info.format_version} · GEN-${String(info.generation).padStart(2, "0")}`;
    }
    return "SHA256 · 8F4A-91C2";
  });
  const recoveryVerified = $derived(vaultStore.envelopeInfo?.has_recovery_slot ?? true);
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

  // 统一 Esc 栈 + 捕获阶段兜底：设置抽屉打开时优先清理敏感输入并关闭。
  onMount(() => {
    const unregister = registerEscHandler("settings-drawer", () => {
      if (navigationStore.activeDrawer !== "settings") return false;
      close();
      return true;
    });
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key !== "Escape" || appState.locked || ev.defaultPrevented) return;
      const snap = sharedOverlayCoordinator.getSnapshot(); if (snap.depth > 0 && snap.topId !== "settings-drawer") return;
      if (navigationStore.activeDrawer !== "settings") return;
      close();
    };
    window.addEventListener("keydown", onKey, true);
    return () => {
      unregister();
      window.removeEventListener("keydown", onKey, true);
    };
  });

  function toggleMask() {
    appState.mask = !appState.mask;
    document.body.classList.toggle("masked", appState.mask);
  }

  function openKeymap() {
    closeDrawer(true);
    appState.keymapOpen = true;
  }

  function lockVault() {
    clearRotationInputs();
    clearPhase3ASecrets();
    closeDrawer(false);
    void requestVaultLock();
  }

  // ── 3B-FE-UX-ROUTE-A · 顶部 4 等高分段 Tab（0px 抖动 / 1px 发丝线） ──
  type SettingsTab = "general" | "security" | "backup" | "network";
  let activeTab = $state<SettingsTab>("general");

  function tabForSection(sec: string | null | undefined): SettingsTab | null {
    if (!sec) return null;
    if (sec === "05" || sec === "06" || sec === "07") return "network";
    if (sec === "08" || sec === "09" || sec === "10" || sec === "sync") return "backup";
    if (sec === "02" || sec === "security") return "security";
    if (sec === "01" || sec === "04" || sec === "general") return "general";
    return null;
  }

  // ── 3B · 本地多端同步状态（全部走 vaultStore 真实 IPC） ──
  let syncLoading = $state(false);
  let syncError = $state<string | null>(null);
  let syncDeviceName = $state("");
  let syncSaving = $state(false);
  let syncExportBusy = $state(false);
  let syncScanBusy = $state(false);
  let syncExportResult = $state<SyncDeltaExportResponse | null>(null);
  let syncScanResult = $state<SyncScanApplyResponse | null>(null);

  async function refreshSync(): Promise<void> {
    if (!hasTauriRuntime()) {
      syncError = null;
      return;
    }
    if (syncLoading) return;
    syncLoading = true;
    syncError = null;
    try {
      const cfg = await getSyncConfig();
      if (cfg) syncDeviceName = cfg.device_name ?? "";
      await listSyncPeers();
    } catch (raw) {
      const err = raw as { message?: string };
      syncError = err.message ?? (appState.lang === "zh" ? "同步状态加载失败" : "Sync status failed");
    } finally {
      syncLoading = false;
    }
  }

  async function toggleSyncEnabled(): Promise<void> {
    const cfg = vaultStore.syncConfig;
    if (!hasTauriRuntime() || !cfg || syncSaving) return;
    syncSaving = true;
    syncError = null;
    try {
      await updateSyncConfig({ enabled: !cfg.enabled });
    } catch (raw) {
      const err = raw as { message?: string };
      syncError = err.message ?? (appState.lang === "zh" ? "保存失败" : "Save failed");
    } finally {
      syncSaving = false;
    }
  }

  async function toggleSyncExcludeMail(): Promise<void> {
    const cfg = vaultStore.syncConfig;
    if (!hasTauriRuntime() || !cfg || syncSaving) return;
    syncSaving = true;
    syncError = null;
    try {
      await updateSyncConfig({ exclude_mail_messages: !cfg.exclude_mail_messages });
    } catch (raw) {
      const err = raw as { message?: string };
      syncError = err.message ?? (appState.lang === "zh" ? "保存失败" : "Save failed");
    } finally {
      syncSaving = false;
    }
  }

  async function saveSyncDeviceName(): Promise<void> {
    if (!hasTauriRuntime() || syncSaving) return;
    const name = syncDeviceName.trim();
    if (!name) {
      syncError = appState.lang === "zh" ? "请输入本机设备名" : "Enter device name";
      return;
    }
    syncSaving = true;
    syncError = null;
    try {
      await updateSyncConfig({ device_name: name });
      showToast(t("sync_saved"));
    } catch (raw) {
      const err = raw as { message?: string };
      syncError = err.message ?? (appState.lang === "zh" ? "保存失败" : "Save failed");
    } finally {
      syncSaving = false;
    }
  }

  async function doExportSyncDelta(): Promise<void> {
    if (!hasTauriRuntime() || syncExportBusy) return;
    syncExportBusy = true;
    syncError = null;
    try {
      syncExportResult = await exportSyncDelta();
      showToast(t("sync_exported"));
    } catch (raw) {
      const err = raw as { message?: string };
      syncError = err.message ?? (appState.lang === "zh" ? "导出失败" : "Export failed");
    } finally {
      syncExportBusy = false;
    }
  }

  async function doScanApplySync(): Promise<void> {
    if (!hasTauriRuntime() || syncScanBusy) return;
    syncScanBusy = true;
    syncError = null;
    try {
      syncScanResult = await scanAndApplySync();
      showToast(t("sync_scanned"));
    } catch (raw) {
      const err = raw as { message?: string };
      syncError = err.message ?? (appState.lang === "zh" ? "合并失败" : "Merge failed");
    } finally {
      syncScanBusy = false;
    }
  }

  // ── 3B · 原生路径选择（全部走 vault 原生对话框 IPC，取消不报错） ──
  async function browseSaveAvBackup(target: "export" | "restore" | "capsule" | "portable"): Promise<void> {
    if (!hasTauriRuntime()) {
      showToast(appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent");
      return;
    }
    try {
      if (target === "export" || target === "restore") {
        const res = target === "export"
          ? await saveFile({ title: t("native_save_backup"), filters: [{ name: "Anchor Vault Backup", extensions: ["avbackup"] }], default_file_name: "vault.avbackup", default_extension: "avbackup" })
          : await pickFile({ title: t("native_pick_backup"), filters: [{ name: "Anchor Vault Backup", extensions: ["avbackup"] }] });
        if (res.cancelled || !res.path) return;
        if (target === "export") avExpPath = res.path;
        else avResPath = res.path;
      } else if (target === "capsule") {
        const res = await saveFile({ title: t("native_save_capsule"), filters: [{ name: "Offline Capsule", extensions: ["html"] }], default_file_name: "offline.html", default_extension: "html" });
        if (res.cancelled || !res.path) return;
        capPath = res.path;
      } else {
        const res = await saveFile({ title: t("native_save_export"), filters: [{ name: "Vault export", extensions: ["json", "csv", "zip"] }] });
        if (res.cancelled || !res.path) return;
        paPath = res.path;
      }
    } catch {
      // 取消或原生对话框不可用时保持手填值，不报错阻断。
    }
  }

  async function browsePickFolder(target: "sync" | "whitelist"): Promise<void> {
    if (!hasTauriRuntime()) {
      showToast(appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent");
      return;
    }
    try {
      const res = await pickFolder({ title: t("native_pick_folder") });
      if (res.cancelled || !res.path) return;
      if (target === "sync") {
        try {
          syncError = null;
          await updateSyncConfig({ sync_folder_path: res.path });
          showToast(t("sync_saved"));
        } catch (raw) {
          const err = raw as { message?: string };
          syncError = err.message ?? (appState.lang === "zh" ? "同步目录保存失败" : "Failed to save sync folder");
        }
      } else {
        whitelistPath = res.path;
      }
    } catch {
      // 取消时保留手填值。
    }
  }

  async function revealPath(path: string): Promise<void> {
    const p = path.trim();
    if (!p || !hasTauriRuntime()) return;
    try {
      await revealInFolder({ path: p });
    } catch {
      // 打开失败不阻断，保留路径供手查。
    }
  }

  function shortFp(fp: string): string {
    const s = fp.trim();
    if (s.length <= 20) return s || "—";
    return `${s.slice(0, 12)}…${s.slice(-6)}`;
  }

  // 抽屉打开即刷新真实安全状态 + 安全偏好 + 通道列表；预览态由 store 短路为空并标记 preview。
  // P0 guard：plain boolean 边沿触发 + untrack，避免同步读写 patternsLoading 造成无限微任务循环。
  let wasDrawerOpen = false;
  $effect(() => {
    const open = navigationStore.activeDrawer === "settings";
    if (!open) {
      wasDrawerOpen = false;
      return;
    }
    if (wasDrawerOpen) return;
    wasDrawerOpen = true;
    untrack(() => {
      if (hasTauriRuntime()) {
        void refreshSecurityStatus().catch(() => {});
        void getSecurityPrefs().catch(() => {});
        void listMailChannels().catch(() => {});
        void refreshProxyEgressList().catch(() => {});
        void refreshLocalData().catch(() => {});
      }
      void getEnvelopeInfo().catch(() => null);
      void listSnapshots().catch(() => null);
      void loadPatterns();
      void refreshSync().catch(() => {});
    });
  });

  // 锁屏或关闭抽屉时立即擦除轮换与灾备输入框，防止口令残留。
  $effect(() => {
    if (appState.locked || navigationStore.activeDrawer !== "settings") {
      clearRotationInputs();
      clearPhase3ASecrets();
      rollbackTargetId = null;
      rollbackConfirm = false;
      avResConfirm = false;
      rotationOpen = false;
      biometricPassphrase = "";
      biometricError = null;
      biometricReauthOpen = false;
      if (appState.locked) {
        biometricStatus = null;
      }
    }
  });

  let biometricStatus = $state<BiometricStatusDto | null>(null);
  let biometricReauthOpen = $state(false);
  let biometricPassphrase = $state("");
  let biometricBusy = $state(false);
  let biometricError = $state<string | null>(null);

  async function refreshBiometricStatus(): Promise<void> {
    if (!hasTauriRuntime() || appState.locked) return;
    try {
      biometricStatus = await getBiometricStatusV6();
    } catch {
      /* 保持现状 */
    }
  }

  let auditStatus = $state<AuditIntegrityAlertDto | null>(null);
  let kitPaperSize = $state<EmergencyKitPaperSize>("a4");
  let reprintOpen = $state(false);
  let reprintWordsInput = $state("");
  let reprintPassphrase = $state("");
  let reprintBusy = $state(false);
  let reprintError = $state<string | null>(null);
  let reprintReceipt = $state<ExportEmergencyKitPdfResponse | null>(null);

  function clearReprintSecrets(): void {
    reprintWordsInput = "";
    reprintPassphrase = "";
    reprintError = null;
    reprintOpen = false;
  }

  $effect(() => {
    if (appState.locked) {
      clearReprintSecrets();
      auditStatus = null;
    }
  });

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

  function formatKitDate(ms?: number | null): string {
    if (!ms || !Number.isFinite(ms)) return "";
    try {
      return new Date(ms).toLocaleDateString(appState.lang === "zh" ? "zh-CN" : "en-US");
    } catch {
      return "";
    }
  }

  async function handleConfirmKitFromSettings(): Promise<void> {
    if (reprintBusy) return;
    reprintBusy = true;
    try {
      const res = await confirmEmergencyKitVerified();
      setEmergencyKitStatus(res);
      showToast(appState.lang === "zh" ? "已完成急救卡备份确认" : "Emergency kit verified");
    } catch (err) {
      showToast(
        extractR5TrustErrorMessage(
          err,
          appState.lang === "zh" ? "确认核验失败" : "Verification failed",
        ),
      );
    } finally {
      reprintBusy = false;
    }
  }

  async function handleReprintKit(method: "passphrase" | "biometric"): Promise<void> {
    const zh = appState.lang === "zh";
    if (reprintBusy || appState.locked) return;
    if (appState.mask || appState.maskingMode === "full") {
      showPrivacyMaskBlockedToast("导出急救卡", "Export emergency kit");
      return;
    }
    const rotationWords = vaultStore.rotationChallenge?.recovery_phrase_words ?? [];
    const words =
      rotationWords.length === 24
        ? [...rotationWords]
        : reprintWordsInput
            .trim()
            .split(/[\s,;]+/)
            .filter(Boolean);
    if (words.length !== 24) {
      reprintError = zh ? "请输入或生成完整的 24 词恢复短语" : "Enter all 24 recovery words";
      return;
    }
    if (method === "passphrase" && !reprintPassphrase.trim()) {
      reprintError = zh ? "请输入主口令完成二次鉴权" : "Enter master passphrase";
      return;
    }
    reprintBusy = true;
    reprintError = null;
    try {
      const saved = await saveFile({
        title: zh ? "保存离线矢量 PDF 急救卡" : "Save Offline Emergency Kit PDF",
        default_file_name: "AnchorVault-Emergency-Kit.pdf",
        default_extension: "pdf",
        filters: [{ name: "PDF", extensions: ["pdf"] }],
      });
      if (!saved?.path) return;
      const res = await exportEmergencyKitPdf({
        output_path: saved.path,
        recovery_phrase_words: words,
        paper_size: kitPaperSize,
        reauth:
          method === "biometric"
            ? { method: "biometric", reason: zh ? "重印离线急救卡" : "Reprint emergency kit" }
            : {
                method: "passphrase",
                passphrase: reprintPassphrase,
                reason: zh ? "重印离线急救卡" : "Reprint emergency kit",
              },
        confirm_verified: false,
      });
      reprintReceipt = res;
      clearReprintSecrets();
      setEmergencyKitStatus({
        exported_at_ms: res.exported_at_ms,
        verified_at_ms: res.verified_at_ms ?? null,
      });
      showToast(zh ? "离线 PDF 急救卡已重印保存" : "Emergency kit PDF saved");
    } catch (err) {
      reprintError = extractR5TrustErrorMessage(
        err,
        zh ? "导出急救卡失败" : "Failed to export emergency kit",
      );
    } finally {
      reprintBusy = false;
    }
  }

  let wasBiometricTab = false;
  $effect(() => {
    const active =
      !appState.locked &&
      navigationStore.activeDrawer === "settings" &&
      (activeTab === "security" || activeTab === "backup");
    if (!active) {
      wasBiometricTab = false;
      return;
    }
    if (wasBiometricTab) return;
    wasBiometricTab = true;
    untrack(() => {
      void refreshBiometricStatus();
      void refreshTrustAndKitStatus();
    });
  });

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

  // 外部跳转精确直达：先切 Tab 再 scroll，确保目标 DOM 已挂载。
  let pulseProxyId = $state<string | null>(null);
  let pulseSection = $state<string | null>(null);
  $effect(() => {
    const open = navigationStore.activeDrawer === "settings";
    const pid = navigationStore.settingsFocusProxyId;
    const secFocus = navigationStore.settingsFocusSection;
    if (!open) {
      pulseProxyId = null;
      pulseSection = null;
      return;
    }
    pulseProxyId = pid;
    pulseSection = secFocus;
    const want = pid ? "network" as SettingsTab : tabForSection(secFocus);
    untrack(() => {
      if (want && want !== activeTab) activeTab = want;
    });
    if (!pid && !secFocus) return;
    const sel = pid ? '[data-proxy-id="' + pid + '"]' : '[data-section="' + (secFocus ?? "") + '"]';
    void tick().then(() => {
      const el = document.querySelector(sel);
      if (el instanceof HTMLElement) el.scrollIntoView({ block: "nearest" });
    });
  });

  // 切到备份 Tab 时边沿触发拉取同步配置与对端列表，禁止跟踪 syncLoading 造成循环。
  let wasBackupTab = false;
  $effect(() => {
    const onBackup = navigationStore.activeDrawer === "settings" && activeTab === "backup";
    if (!onBackup) {
      wasBackupTab = false;
      return;
    }
    if (wasBackupTab) return;
    wasBackupTab = true;
    untrack(() => {
      void refreshSync().catch(() => {});
    });
  });

  function shredReceiptInvalid(status: string, recoverableValid?: boolean): boolean {
    return status === "ready" && recoverableValid === false;
  }

  function shredInvalidText(invalidReason?: string): string {
    if (invalidReason) return invalidReason;
    const keyed = t("shred_invalid_reason");
    if (keyed && keyed !== "shred_invalid_reason") return keyed;
    return appState.lang === "zh" ? "回执已失效" : "Receipt expired";
  }

  function gotoConsoleMcp(): void {
    appState.consoleTab = "mcp";
    appState.consoleOpen = true;
  }

  let whitelistPathEl = $state<HTMLInputElement | null>(null);
  function focusWhitelistPath(): void {
    whitelistPathEl?.focus();
  }

  function gotoVaultNew(): void {
    appState.page = "vault";
    closeDrawer(true);
  }

  // ── 安全偏好（直连 vault_get/update_security_prefs） ──
  const prefs = $derived<SecurityPrefs | null>(vaultStore.securityPrefs);
  let savingPrefs = $state(false);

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

  // ── Phase 3A · 两阶段防变砖主口令轮换（vault_prepare_rotation_challenge → vault_rotate_master_key） ──
  let rotationOpen = $state(false);
  let rotCur = $state("");
  let rotNew = $state("");
  let rotConfirm = $state("");
  let rotPreSnapshot = $state(true);
  let rotBusy = $state(false);
  let rotPreparing = $state(false);
  let rotationError = $state<string | null>(null);
  let rotationReport = $state<CheckPassphraseStrengthResponse | null>(null);
  let rotationSeq = 0;
  let rotAnswers = $state<string[]>(["", "", ""]);
  let rotCooldownSecs = $state(0);
  let rotCooldownTimer: ReturnType<typeof setInterval> | null = null;
  let rotLastPreSnapshotId = $state<string | null>(null);

  function clearRotCooldown(): void {
    if (rotCooldownTimer) {
      clearInterval(rotCooldownTimer);
      rotCooldownTimer = null;
    }
  }

  function clearRotationInputs(): void {
    rotCur = "";
    rotNew = "";
    rotConfirm = "";
    rotAnswers = ["", "", ""];
    rotPreSnapshot = true;
    rotLastPreSnapshotId = null;
    rotationError = null;
    rotationReport = null;
    rotCooldownSecs = 0;
    clearRotCooldown();
    if (vaultStore.rotationChallenge) vaultStore.rotationChallenge = null;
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

  // ── Phase 3A · 快照 / GC / .avbackup / 便携 / 胶囊 ──
  let snapBusy = $state(false);
  let snapError = $state<string | null>(null);
  let snapOk = $state<string | null>(null);
  let rollbackTargetId = $state<string | null>(null);
  let rollbackPass = $state("");
  let rollbackConfirm = $state(false);
  let rollbackBusy = $state(false);
  let rollbackResult = $state<RollbackSnapshotResponse | null>(null);
  let gcBusy = $state(false);
  let gcError = $state<string | null>(null);
  let avExpPath = $state("");
  let avExpPass = $state("");
  let avExpIncludeCold = $state(true);
  let avExpBusy = $state(false);
  let avExpError = $state<string | null>(null);
  let avExpResult = $state<ExportAvBackupResponse | null>(null);
  let avResPath = $state("");
  let avResMode = $state<"passphrase" | "recovery_phrase">("passphrase");
  let avResPass = $state("");
  let avResPhrase = $state("");
  let avResConfirm = $state(false);
  let avResBusy = $state(false);
  let avResError = $state<string | null>(null);
  let avResDevice = $state<string | null>(null);
  let avResCount = $state<number | null>(null);
  let paPath = $state("");
  let paFormat = $state<PortableArchiveFormat>("json_bundle");
  let paPass = $state("");
  let paIncludeSecrets = $state(false);
  let paIncludeArchived = $state(false);
  let paBusy = $state(false);
  let paError = $state<string | null>(null);
  let paResult = $state<ExportPortableArchiveResponse | null>(null);
  let capMaster = $state("");
  let capPhrase = $state("");
  let capPath = $state("");
  let capTotp = $state(false);
  let capBusy = $state(false);
  let capPreviewBusy = $state(false);
  let capError = $state<string | null>(null);
  let capResult = $state<ExportOfflineCapsuleResponse | null>(null);

  function clearPhase3ASecrets(): void {
    rollbackPass = "";
    avExpPass = "";
    avResPass = "";
    avResPhrase = "";
    paPass = "";
    capMaster = "";
    capPhrase = "";
  }

  function fmtBytes(n: number): string {
    if (!Number.isFinite(n) || n < 0) return "—";
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
    return `${(n / 1024 / 1024).toFixed(2)} MiB`;
  }

  function fmtTime(ms: number): string {
    try {
      const d = new Date(ms);
      const p = (x: number) => String(x).padStart(2, "0");
      return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
    } catch {
      return String(ms);
    }
  }

  async function doCreateSnapshot(): Promise<void> {
    if (snapBusy) return;
    if (!hasTauriRuntime()) {
      showToast(appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent");
      return;
    }
    snapBusy = true;
    snapError = null;
    snapOk = null;
    try {
      const res = await createSnapshot({ kind: "manual" });
      snapOk = appState.lang === "zh"
        ? `已创建 ${res.snapshot.id} · 保留 ${res.retained_count} 步`
        : `Created ${res.snapshot.id} · retained ${res.retained_count}`;
    } catch (raw) {
      const err = raw as { message?: string };
      snapError = err.message ?? (appState.lang === "zh" ? "快照失败" : "Snapshot failed");
    } finally {
      snapBusy = false;
    }
  }

  async function doListSnapshots(): Promise<void> {
    snapError = null;
    try {
      await listSnapshots();
    } catch (raw) {
      const err = raw as { message?: string };
      snapError = err.message ?? (appState.lang === "zh" ? "刷新失败" : "Refresh failed");
    }
  }

  async function doRollback(snapId: string): Promise<void> {
    if (rollbackBusy) return;
    if (!rollbackConfirm) {
      snapError = appState.lang === "zh" ? "请先勾选确认覆盖" : "Confirm overwrite first";
      return;
    }
    if (!rollbackPass) {
      snapError = appState.lang === "zh" ? "请输入主口令" : "Enter master passphrase";
      return;
    }
    if (!hasTauriRuntime()) {
      showToast(appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent");
      return;
    }
    rollbackBusy = true;
    snapError = null;
    const pwd = rollbackPass;
    rollbackPass = "";
    try {
      const res = await rollbackSnapshot({
        snapshot_id: snapId,
        master_password: pwd,
        confirm_overwrite: true,
      });
      rollbackResult = res;
      rollbackTargetId = null;
      rollbackConfirm = false;
      snapOk = appState.lang === "zh"
        ? `已回滚到代次 ${res.restored_generation} · 安全快照 ${res.safety_pre_snapshot_id ?? "—"}`
        : `Rolled back to generation ${res.restored_generation} · safety ${res.safety_pre_snapshot_id ?? "—"}`;
    } catch (raw) {
      const err = raw as { message?: string };
      snapError = err.message ?? (appState.lang === "zh" ? "回滚失败" : "Rollback failed");
    } finally {
      rollbackBusy = false;
    }
  }

  async function doColdGc(): Promise<void> {
    if (gcBusy) return;
    if (!hasTauriRuntime()) {
      showToast(appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent");
      return;
    }
    gcBusy = true;
    gcError = null;
    try {
      await runColdGc();
    } catch (raw) {
      const err = raw as { message?: string };
      gcError = err.message ?? (appState.lang === "zh" ? "GC 失败" : "GC failed");
    } finally {
      gcBusy = false;
    }
  }

  async function doExportAv(): Promise<void> {
    if (avExpBusy) return;
    if (!avExpPath.trim() || !avExpPass) {
      avExpError = appState.lang === "zh" ? "请填写输出路径与主口令" : "Enter output path and passphrase";
      return;
    }
    if (!hasTauriRuntime()) {
      showToast(appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent");
      return;
    }
    avExpBusy = true;
    avExpError = null;
    const pwd = avExpPass;
    avExpPass = "";
    try {
      avExpResult = await exportAvBackup({
        output_path: avExpPath.trim(),
        master_password: pwd,
        include_cold_blobs: avExpIncludeCold,
      });
    } catch (raw) {
      const err = raw as { message?: string };
      avExpError = err.message ?? (appState.lang === "zh" ? "导出失败" : "Export failed");
    } finally {
      avExpBusy = false;
    }
  }

  async function doRestoreAv(): Promise<void> {
    if (avResBusy) return;
    if (!avResPath.trim()) {
      avResError = appState.lang === "zh" ? "请输入备份路径" : "Enter backup path";
      return;
    }
    if (!avResConfirm) {
      avResError = appState.lang === "zh" ? "请先勾选确认覆盖" : "Confirm replace first";
      return;
    }
    if (avResMode === "passphrase" && !avResPass) {
      avResError = appState.lang === "zh" ? "请输入主口令" : "Enter passphrase";
      return;
    }
    if (avResMode === "recovery_phrase" && !avResPhrase.trim()) {
      avResError = appState.lang === "zh" ? "请输入 24 词恢复短语" : "Enter recovery phrase";
      return;
    }
    if (!hasTauriRuntime()) {
      showToast(appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent");
      return;
    }
    avResBusy = true;
    avResError = null;
    const pwd = avResPass;
    const phrase = avResPhrase.trim();
    avResPass = "";
    avResPhrase = "";
    try {
      const res = await restoreAvBackup({
        backup_path: avResPath.trim(),
        passphrase: avResMode === "passphrase" ? pwd : undefined,
        recovery_phrase: avResMode === "recovery_phrase" ? phrase : undefined,
        confirm_replace: true,
      });
      avResDevice = res.recast_device_id ?? null;
      avResCount = res.restored_blob_count;
    } catch (raw) {
      const err = raw as { message?: string };
      avResError = err.message ?? (appState.lang === "zh" ? "还原失败" : "Restore failed");
    } finally {
      avResBusy = false;
    }
  }

  async function doExportPortable(): Promise<void> {
    if (paBusy) return;
    if (!paPath.trim() || !paPass) {
      paError = appState.lang === "zh" ? "请填写输出路径与主口令" : "Enter output path and passphrase";
      return;
    }
    if (!hasTauriRuntime()) {
      showToast(appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent");
      return;
    }
    paBusy = true;
    paError = null;
    const pwd = paPass;
    paPass = "";
    try {
      paResult = await exportPortableArchive({
        output_path: paPath.trim(),
        format: paFormat,
        master_password: pwd,
        include_secrets: paIncludeSecrets,
        include_archived: paIncludeArchived,
        group_ids: [],
      });
    } catch (raw) {
      const err = raw as { message?: string };
      paError = err.message ?? (appState.lang === "zh" ? "导出失败" : "Export failed");
    } finally {
      paBusy = false;
    }
  }

  async function doCapsule(previewOnly: boolean): Promise<void> {
    if (!capPath.trim() || !capMaster || !capPhrase) {
      capError = appState.lang === "zh" ? "请填写主口令、胶囊口令与输出路径" : "Enter master, capsule passphrase and output path";
      return;
    }
    if (capMaster === capPhrase) {
      capError = appState.lang === "zh" ? "胶囊口令切勿与主口令混用" : "Capsule passphrase must differ from master";
      return;
    }
    if (!hasTauriRuntime() && !previewOnly) {
      showToast(appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent");
      return;
    }
    if (previewOnly) capPreviewBusy = true;
    else capBusy = true;
    capError = null;
    const m = capMaster;
    const c = capPhrase;
    if (!previewOnly) {
      capMaster = "";
      capPhrase = "";
    }
    try {
      capResult = await exportOfflineCapsule({
        output_path: capPath.trim(),
        master_password: m,
        capsule_passphrase: c,
        include_totp_seeds: capTotp,
        allowed_fields_preview: [],
        group_ids: [],
        preview_only: previewOnly,
      });
    } catch (raw) {
      const err = raw as { message?: string };
      capError = err.message ?? (appState.lang === "zh" ? "胶囊失败" : "Capsule failed");
    } finally {
      capBusy = false;
      capPreviewBusy = false;
    }
  }

  // ── 05 · 邮箱中枢与通道隔离（读 vaultStore.mailPolicy 真源，经 setMailPolicy 合并） ──
  const mailPolicy = $derived(vaultStore.mailPolicy);
  let syncingCache = $state(false);
  let lastCacheSync = $state<string | null>(null);
  const mailChannelViews = $derived(vaultStore.mailChannels ?? []);
  let proxyDetails = $state<Entity[]>([]);
  let proxyLoading = $state(false);
  let proxyTogglingId = $state<string | null>(null);

  function proxyEgressOf(e: Entity): boolean {
    const a = (e.attributes ?? {}) as unknown as Record<string, unknown>;
    return a.egress_private_ip_blocked === true;
  }
  function proxyHostPort(e: Entity): string {
    const a = (e.attributes ?? {}) as unknown as Record<string, unknown>;
    const h = typeof a.host === "string" ? a.host : "";
    const p = typeof a.port === "number" ? String(a.port) : "";
    if (h && p) return h + ":" + p;
    return h || p || "";
  }
  async function refreshProxyEgressList(): Promise<void> {
    if (!hasTauriRuntime()) {
      proxyDetails = [];
      return;
    }
    if (proxyLoading) return;
    proxyLoading = true;
    try {
      const list = await listProxyNodeDetails();
      untrack(() => {
        proxyDetails = (list ?? []).filter((e) => e.entity_type === "proxy_node");
      });
    } catch {
      untrack(() => {
        proxyDetails = [];
      });
    } finally {
      proxyLoading = false;
    }
  }
  async function toggleProxyEgress(e: Entity): Promise<void> {
    if (!hasTauriRuntime() || proxyTogglingId) return;
    proxyTogglingId = e.id;
    try {
      const next = !proxyEgressOf(e);
      const saved = await setProxyEgressPolicy(e.id, next);
      if (saved) {
        await refreshProxyEgressList();
        showToast(appState.lang === "zh" ? (next ? "已开启受信出口" : "已关闭受信出口") : (next ? "Egress enforced ON" : "Egress enforced OFF"));
      }
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "切换失败" : "Toggle failed"));
    } finally {
      proxyTogglingId = null;
    }
  }

  function setCacheDays(days: 0 | 30 | 90) {
    setMailPolicy({ defaultCacheDays: days });
    lastCacheSync = null;
    if (hasTauriRuntime()) {
      void syncCacheToChannels();
    } else {
      showToast(appState.lang === "zh" ? "已设为默认 · 新建通道生效（预览态非持久化）" : "Saved as default · applies to new channels (preview non-persistent)");
    }
  }

  function isLoopbackHost(host: string | undefined): boolean {
    return host?.trim() === "127.0.0.1";
  }

  async function syncCacheToChannels() {
    if (!hasTauriRuntime()) {
      showToast(appState.lang === "zh" ? "预览模式·通道同步不可用" : "Preview · channel sync unavailable");
      return;
    }
    if (syncingCache) return;
    syncingCache = true;
    try {
      const views = await listMailChannels();
      if (views.length === 0) {
        lastCacheSync = appState.lang === "zh"
          ? "已设为默认 · 新建通道生效"
          : "Saved as default · applies to new channels";
        showToast(lastCacheSync);
        return;
      }
      let updated = 0;
      let skipped = 0;
      for (const view of views) {
        const ch = view.channel;
        // 缺代理告警的通道跳过，避免写入不合法编辑；隔离开启时非本地直连同样跳过。
        if (view.proxy_missing_warning) { skipped += 1; continue; }
        if (mailPolicy.requireProxyIsolation && ch.protocol === "imap_readonly" && !ch.proxy_node_id && !isLoopbackHost(ch.host)) { skipped += 1; continue; }
        try {
          // 保留既有凭据：不传 secret_plaintext / credential_ref，后端沿用已封存凭据。
          const req: UpsertMailChannelRequest = {
            id: ch.id,
            mailbox_entity_id: ch.mailbox_entity_id,
            protocol: ch.protocol,
            tls_mode: ch.tls_mode,
            host: ch.host,
            port: ch.port,
            username: ch.username,
            proxy_node_id: ch.proxy_node_id,
            folder: ch.folder,
            cache_days: mailPolicy.defaultCacheDays,
            expected_channel_version: ch.channel_version,
          };
          const saved = await upsertMailChannel(req);
          if (saved) updated += 1; else skipped += 1;
        } catch { skipped += 1; }
      }
      lastCacheSync = appState.lang === "zh"
        ? "已同步 " + updated + " 个通道 · 跳过 " + skipped + " 个（缺代理）"
        : "Synced " + updated + " · skipped " + skipped + " (missing proxy)";
      showToast(lastCacheSync);
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "同步失败" : "Sync failed"));
    } finally {
      syncingCache = false;
    }
  }

  // ── 06 · 密码习惯公式模板（经 vault_list/upsert_password_pattern + 回填指纹） ──
  const patterns = $derived<PasswordPatternSummary[]>(vaultStore.passwordPatterns);
  let patternsLoading = $state(false);
  let patternsError = $state<string | null>(null);
  let patternName = $state("");
  let patternTemplate = $state("");
  let minLengthText = $state("12");
  let minClassesText = $state("3");
  let patternIsDefault = $state(false);
  let submittingPattern = $state(false);
  let backfilling = $state(false);

  // ── 07 · 本地数据与自动化（白名单扫盘 / 两阶段粉碎） ──
  let whitelistPath = $state("");
  let whitelistLabel = $state("");
  let whitelistBusy = $state(false);
  let scanning = $state(false);
  let stagingChecked = $state(false);
  let stageSuccess = $state(false);
  let shredBusyId = $state<string | null>(null);
  let shredConfirmId = $state<string | null>(null);
  let shredRefreshing = $state(false);
  let checkedIds = $state<Record<string, boolean>>({});
  const whitelistRoots = $derived(vaultStore.whitelistRoots);
  const scanResult = $derived(vaultStore.scanResult);
  const shredReceipts = $derived(vaultStore.shredReceipts);

  async function refreshLocalData(): Promise<void> {
    if (!hasTauriRuntime()) return;
    try {
      await listScanWhitelistRoots().catch(() => undefined);
    } catch { /* 保持空态 */ }
    try {
      await listShredReceipts({}).catch(() => undefined);
    } catch { /* 保持空态 */ }
  }

  async function addWhitelist(): Promise<void> {
    if (whitelistBusy || !hasTauriRuntime()) return;
    const p = whitelistPath.trim();
    if (!p) {
      showToast(appState.lang === "zh" ? "请填写目录路径" : "Directory path required");
      return;
    }
    whitelistBusy = true;
    try {
      await addScanWhitelistRoot({ path: p, label: whitelistLabel.trim() || undefined });
      whitelistPath = "";
      whitelistLabel = "";
      showToast(appState.lang === "zh" ? "已添加白名单" : "Whitelist added");
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "添加失败" : "Add failed"));
    } finally {
      whitelistBusy = false;
    }
  }

  async function removeWhitelist(rootId: string): Promise<void> {
    if (whitelistBusy || !hasTauriRuntime()) return;
    whitelistBusy = true;
    try {
      await removeScanWhitelistRoot({ root_id: rootId });
      showToast(appState.lang === "zh" ? "已移除" : "Removed");
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "移除失败" : "Remove failed"));
    } finally {
      whitelistBusy = false;
    }
  }

  async function runScan(rootId?: string): Promise<void> {
    if (scanning || !hasTauriRuntime()) return;
    scanning = true;
    stageSuccess = false;
    try {
      await scanWhitelist(rootId ? { root_ids: [rootId] } : { root_ids: [] });
      checkedIds = {};
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "扫盘失败" : "Scan failed"));
    } finally {
      scanning = false;
    }
  }

  function toggleChecked(findingId: string): void {
    if (checkedIds[findingId]) {
      const next = { ...checkedIds };
      delete next[findingId];
      checkedIds = next;
    } else {
      checkedIds = { ...checkedIds, [findingId]: true };
    }
  }

  async function stageChecked(): Promise<void> {
    if (stagingChecked || !hasTauriRuntime() || !scanResult) return;
    const picks = scanResult.findings.filter((f) => checkedIds[f.finding_id] && !f.already_staged);
    if (picks.length === 0) {
      showToast(appState.lang === "zh" ? "请先勾选未入审的发现项" : "Select unstaged findings first");
      return;
    }
    stagingChecked = true;
    try {
      await stageScannedFiles({
        selections: picks.map((f) => ({
          whitelist_root_id: f.whitelist_root_id,
          canonical_path: f.canonical_path,
          expected_file_sha256: f.file_sha256,
          display_name: f.suggested_display_name,
        })),
      });
      checkedIds = {};
      stageSuccess = true;
      showToast(appState.lang === "zh" ? "已送入待审提案" : "Staged for review");
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "送审失败" : "Stage failed"));
    } finally {
      stagingChecked = false;
    }
  }

  async function confirmShred(receiptId: string): Promise<void> {
    if (shredBusyId || !hasTauriRuntime()) return;
    shredBusyId = receiptId;
    try {
      const res = await executeShred({ receipt_id: receiptId, confirm_irreversible: true });
      shredConfirmId = null;
      const st = res?.receipt?.status;
      if (st === "shredded") {
        showToast(appState.lang === "zh" ? "已执行粉碎" : "Shredded");
      } else {
        showToast(res?.receipt?.error_message ?? (appState.lang === "zh" ? "粉碎失败" : "Shred failed"));
      }
      void listShredReceipts({}).catch(() => undefined);
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "粉碎失败" : "Shred failed"));
    } finally {
      shredBusyId = null;
    }
  }

  async function refreshShredReceipts(): Promise<void> {
    if (shredRefreshing || !hasTauriRuntime()) return;
    shredRefreshing = true;
    try {
      await listShredReceipts({});
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "刷新失败" : "Refresh failed"));
    } finally {
      shredRefreshing = false;
    }
  }

  async function loadPatterns() {
    if (patternsLoading) return;
    patternsLoading = true;
    patternsError = null;
    try {
      await listPasswordPatterns();
    } catch (raw) {
      const err = raw as { message?: string };
      patternsError = err.message ?? (appState.lang === "zh" ? "加载失败" : "Load failed");
    } finally {
      patternsLoading = false;
    }
  }

  const PATTERN_TOKENS: string[] = ["{prefix}", "{site_code:4}", "{sep}", "{rand_digits:4}", "{sym:2}", "{salt_hash:4}"];
  const ALLOWED_PATTERN_TOKENS = new Set(["prefix", "site_code", "sep", "rand_digits", "sym", "salt_hash"]);

  const hmacLabel = $derived(
    appState.lang === "zh" ? "本地 HMAC 密码公式" : "Local HMAC pattern",
  );
  const backfillDone = $derived(patterns.length > 0 && patterns.every((p) => p.backfill_completed));

  function appendToken(tok: string) {
    patternTemplate += tok;
  }

  function estimateTemplateLength(tpl: string): number {
    const re = /\{([^{}]*)\}/g;
    let len = 0;
    let last = 0;
    let m: RegExpExecArray | null;
    re.lastIndex = 0;
    while ((m = re.exec(tpl)) !== null) {
      len += m.index - last;
      const inner = m[1] ?? "";
      const parts = inner.split(":");
      if (parts.length > 1) {
        const n = Number(parts[1] ?? "");
        len += Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
      } else {
        len += (parts[0] ?? "") === "sep" ? 1 : 4;
      }
      last = m.index + m[0].length;
    }
    return len + (tpl.length - last);
  }

  const patternIssues = $derived.by((): string[] => {
    const zh = appState.lang === "zh";
    const issues: string[] = [];
    const tpl = patternTemplate;
    if (tpl.trim().length === 0) return [];
    const opens = (tpl.match(/\{/g) ?? []).length;
    const closes = (tpl.match(/\}/g) ?? []).length;
    if (opens !== closes) issues.push(zh ? "花括号未闭合：每个 { 需配对 }" : "Unbalanced braces: every { needs }");
    const re = /\{([^{}]*)\}/g;
    re.lastIndex = 0;
    const seen: string[] = [];
    let m: RegExpExecArray | null;
    while ((m = re.exec(tpl)) !== null) seen.push(m[1] ?? "");
    for (const inner of seen) {
      const mm = /^([a-z_]+)(?::(\d+))?$/.exec(inner);
      const tokName = mm?.[1] ?? "";
      if (!mm || !ALLOWED_PATTERN_TOKENS.has(tokName)) {
        issues.push(zh
          ? "非法占位 {" + inner + "}：仅支持 prefix / site_code / sep / rand_digits / sym / salt_hash"
          : "Invalid token {" + inner + "}: allowed prefix / site_code / sep / rand_digits / sym / salt_hash");
        break;
      }
    }
    const hasRand = seen.some((s) => s === "rand_digits" || s.startsWith("rand_digits:"));
    const hasSalt = seen.some((s) => s === "salt_hash" || s.startsWith("salt_hash:"));
    if (!hasRand && !hasSalt) {
      issues.push(zh
        ? "静态模板风险：缺少随机源，请追加 {rand_digits:4} 或 {salt_hash:4}"
        : "Static-only template: append {rand_digits:4} or {salt_hash:4}");
    }
    if (estimateTemplateLength(tpl) < 12) {
      issues.push(zh
        ? "展开长度不足 12 位：加长字面量或调大 :N 参数"
        : "Expanded length under 12: extend literals or raise :N");
    }
    const minLen = Number(minLengthText);
    if (!Number.isFinite(minLen) || minLen < 12) issues.push(zh ? "最小长度须 >= 12" : "min_length must be >= 12");
    const minCls = Number(minClassesText);
    if (!Number.isFinite(minCls) || minCls < 3) issues.push(zh ? "字符类别数须 >= 3" : "min_char_classes must be >= 3");
    return issues;
  });

  const patternValid = $derived(patternName.trim().length > 0 && patternIssues.length === 0);

  async function submitPattern() {
    if (!patternValid || submittingPattern) return;
    submittingPattern = true;
    try {
      const saved = await upsertPasswordPattern({
        name: patternName.trim(),
        template_plaintext: patternTemplate,
        is_default: patternIsDefault,
        min_length: Number(minLengthText),
        min_char_classes: Number(minClassesText),
      });
      if (saved) {
        // 模板与 16B salt 已入 ColdStore：立即擦除明文输入并刷新列表。
        patternName = "";
        patternTemplate = "";
        patternIsDefault = false;
        showToast(appState.lang === "zh" ? "模板已封存" : "Pattern sealed");
      }
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "保存失败" : "Save failed"));
    } finally {
      submittingPattern = false;
    }
  }

  async function backfillHmac() {
    if (backfilling) return;
    backfilling = true;
    try {
      const res = await backfillPasswordHmac();
      showToast(appState.lang === "zh"
        ? "已扫描 " + res.scanned_blobs + " 条密文记录 · 新增指纹 " + res.inserted_fingerprints + " 条"
        : "Scanned " + res.scanned_blobs + " blobs · inserted " + res.inserted_fingerprints);
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err.message ?? (appState.lang === "zh" ? "回填失败" : "Backfill failed"));
    } finally {
      backfilling = false;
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
</script>

{#if navigationStore.activeDrawer === "settings"}
  <div class="drawer-scrim" onclick={() => close()} aria-hidden="true"></div>
  <div bind:this={settingsDrawerEl} class="settings-drawer" role="dialog" aria-modal="true" aria-label={t("settings_title")}>
    <header class="st-head">
      <div>
        <strong>{t("settings_title")}</strong>
        <span class="f-mono st-sub">{t("settings_sub")}</span>
      </div>
      <span class="st-head-actions">
        {#if navigationStore.returnStack.length > 0}
          <button class="btn btn-xs" onclick={() => { returnToOrigin(); }}>{appState.lang === "zh" ? "返回邮件重试" : "Back to mail retry"}</button>
        {/if}
        <button class="lnk btn-xs" onclick={close} aria-label={t("settings_close")}>{t("collapse")}</button>
      </span>
    </header>

    <div class="st-tabs" role="tablist" aria-label={t("settings_title")}>
      <button type="button" role="tab" aria-selected={activeTab === "general"} class="st-tab" class:on={activeTab === "general"} onclick={() => { activeTab = "general"; }}>{t("settings_tab_general")}</button>
      <button type="button" role="tab" aria-selected={activeTab === "security"} class="st-tab" class:on={activeTab === "security"} onclick={() => { activeTab = "security"; }}>{t("settings_tab_security")}</button>
      <button type="button" role="tab" aria-selected={activeTab === "backup"} class="st-tab" class:on={activeTab === "backup"} onclick={() => { activeTab = "backup"; }}>{t("settings_tab_backup")}</button>
      <button type="button" role="tab" aria-selected={activeTab === "network"} class="st-tab" class:on={activeTab === "network"} onclick={() => { activeTab = "network"; }}>{t("settings_tab_network")}</button>
    </div>

    <div class="st-body">
      {#if activeTab === "general"}
      <section class="st-section" data-section="01">
        <div class="st-sec-title">{appState.lang === "zh" ? "工作区与启动" : "Workspace & Startup"}</div>
        <div class="st-row">
          <span class="st-label">{appState.lang === "zh" ? "默认启动视图" : "Default Landing View"}</span>
          <div class="seg">
            <button class="seg-b" class:on={appState.page === "overview"} onclick={() => { appState.page = "overview"; }}>{t("nav_ov")}</button>
            <button class="seg-b" class:on={appState.page === "vault"} onclick={() => { appState.page = "vault"; }}>{t("nav_va")}</button>
            <button class="seg-b" class:on={appState.page === "register"} onclick={() => { appState.page = "register"; }}>{t("nav_re")}</button>
          </div>
        </div>
        <div class="st-row">
          <span class="st-label">{t("settings_lock")}</span>
          <button class="btn btn-xs btn-gold" onclick={lockVault} data-settings-lock-btn="true">{appState.lang === "zh" ? "立即锁定金库" : "Lock Vault Now"}</button>
        </div>
        <div class="st-row">
          <span class="st-label">{t("settings_replay_boot")}</span>
          <button class="btn btn-xs" onclick={() => { close(); appState.coldStartOpen = true; }}>{appState.lang === "zh" ? "打开引导" : "Open Guide"}</button>
        </div>
        <div class="st-hint">{appState.lang === "zh" ? "主题、语言与隐私遮蔽可在顶栏随时一键切换；快捷键可从底栏打开。" : "Theme, language, and privacy mask are in the top bar; shortcuts are in the bottom bar."}</div>
      </section>
      {/if}
      {#if activeTab === "security"}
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
            onclick={() => {
              const nextClose = appState.closeAction === "tray" ? "lock_quit" : "tray";
              appState.closeAction = nextClose;
              void updateLifecyclePrefsV6({
                close_action: nextClose,
                background_blur_shield: appState.backgroundBlurShield,
                lock_on_minimize: appState.lockOnMinimize,
              }).catch(() => {});
            }}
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
            onclick={() => {
              const nextShield = !appState.backgroundBlurShield;
              appState.backgroundBlurShield = nextShield;
              void updateLifecyclePrefsV6({
                close_action: appState.closeAction,
                background_blur_shield: nextShield,
                lock_on_minimize: appState.lockOnMinimize,
              }).catch(() => {});
            }}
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
            onclick={() => { setSoundPreference(!appState.soundEnabled); }}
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
            onclick={() => {
              const nextMin = !appState.lockOnMinimize;
              appState.lockOnMinimize = nextMin;
              void updateLifecyclePrefsV6({
                close_action: appState.closeAction,
                background_blur_shield: appState.backgroundBlurShield,
                lock_on_minimize: nextMin,
              }).catch(() => {});
            }}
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
                onkeydown={(e) => { if (e.key === "Enter") { e.preventDefault(); void confirmBiometricEnroll(); } }}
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
                  {appState.lang === "zh" ? "强度" : "Strength"}: {rotationReport.report.level} ({rotationReport.report.score}/100)
                </div>
                {#if (rotationReport.report.warnings ?? []).length > 0}
                  <div class="st-warn f-mono">
                    {#each rotationReport.report.warnings ?? [] as w (w)}
                      <span>{w}</span>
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
      <BrowserBridgeCard />
      {/if}
      {#if activeTab === "general"}
      <section class="st-section st-about" data-section="04">
        <div class="st-sec-title">{t("settings_about")}</div>
        <div class="about-brand">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true">
            <path d="M4 3H17L20 6V21H4V3Z" stroke="var(--gold)" stroke-width="1.5"/>
            <circle cx="12" cy="12" r="2.6" stroke="var(--t-1)" stroke-width="1.3"/>
          </svg>
          <span>{t("settings_version")}</span>
        </div>
        <p>{t("settings_about_body")}</p>
      </section>
      {/if}
      {#if activeTab === "network"}
      <section class="st-section" data-section="05" class:diff-pulse={pulseSection === "05"}>
        <div class="st-sec-title">{appState.lang === "zh" ? "邮箱中枢与通道隔离" : "Mail hub & channel isolation"}</div>
        {#if navigationStore.returnStack.length > 0}
          <div class="st-actions">
            <button class="btn btn-xs" onclick={() => { returnToOrigin(); }}>{appState.lang === "zh" ? "返回邮件重试" : "Back to mail retry"}</button>
          </div>
        {/if}
        <div class="st-status-row">
          <span class="dot-ok"></span>
          <span>{appState.lang === "zh" ? "强制非本地 IMAP 绑定独立代理节点" : "Require proxy for non-local IMAP"}</span>
          <b class="f-mono">{appState.lang === "zh" ? "强制锁定 · 仅本机 Proton Bridge 免代理" : "Enforced · Local Proton Bridge only"}</b>
        </div>
        <div class="st-hint">{appState.lang === "zh" ? "非本地 IMAP 统一经独立代理出站；仅本机 Proton Bridge 例外" : "Non-local IMAP always routes via bound proxy; local Proton Bridge exempt"}</div>
        <div class="st-row">
          <span class="st-label">{appState.lang === "zh" ? "默认缓存窗口" : "Default cache window"}</span>
          <div class="seg" role="group" aria-label={appState.lang === "zh" ? "默认缓存窗口" : "Default cache window"}>
            <button class="seg-b" class:on={mailPolicy.defaultCacheDays === 30} onclick={() => setCacheDays(30)}>{appState.lang === "zh" ? "30 天" : "30d"}</button>
            <button class="seg-b" class:on={mailPolicy.defaultCacheDays === 90} onclick={() => setCacheDays(90)}>{appState.lang === "zh" ? "90 天" : "90d"}</button>
            <button class="seg-b" class:on={mailPolicy.defaultCacheDays === 0} onclick={() => setCacheDays(0)}>{appState.lang === "zh" ? "仅元数据" : "Meta"}</button>
          </div>
        </div>
        <div class="st-actions">
          <button class="btn btn-xs" onclick={() => void syncCacheToChannels()} disabled={syncingCache}>{syncingCache ? (appState.lang === "zh" ? "同步中" : "Syncing") : (appState.lang === "zh" ? "同步到已有通道" : "Sync to channels")}</button>
        </div>
        {#if mailChannelViews.length > 0}
          <div class="st-hint f-mono">{appState.lang === "zh" ? "已有 " + mailChannelViews.length + " 个通道" : mailChannelViews.length + " channels"}</div>
        {/if}
        {#if lastCacheSync}
          <div class="st-hint f-mono diff-pulse">{lastCacheSync}</div>
        {/if}
        <div class="st-sub-title f-mono">{appState.lang === "zh" ? "受信出口策略（代理服务端硬拦截）" : "Trusted-egress policy"}</div>
        {#if proxyLoading}
          <div class="st-hint f-mono">{appState.lang === "zh" ? "加载中" : "Loading"}</div>
        {:else if proxyDetails.length === 0}
          <div class="st-hint f-mono">{appState.lang === "zh" ? "暂无代理节点 · 新建代理请去资产" : "No proxy nodes · create one in Vault"}</div>
          <div class="st-actions">
            <button class="btn btn-xs" onclick={gotoVaultNew}>{appState.lang === "zh" ? "去资产新建" : "New in Vault"}</button>
          </div>
        {:else}
          {#each proxyDetails as px (px.id)}
            <div class="st-row" data-proxy-id={px.id} class:diff-pulse={pulseProxyId === px.id}>
              <span class="st-label f-mono">{px.display_name}{proxyHostPort(px) ? " · " + proxyHostPort(px) : ""}</span>
              <button
                class="st-toggle"
                class:on={proxyEgressOf(px)}
                onclick={() => void toggleProxyEgress(px)}
                disabled={proxyTogglingId === px.id}
                aria-pressed={proxyEgressOf(px)}
              >{proxyEgressOf(px) ? "ON" : "OFF"}</button>
            </div>
          {/each}
        {/if}
        <div class="st-warn f-mono">
          <span>{appState.lang === "zh" ? "默认关闭。仅当您确认该代理服务端已拦截私网与本地回环出口时才可开启，否则邮件远图与域名代收将保持拦截。" : "Disabled by default. Enable only after verifying the proxy blocks private and local loopback egress; otherwise remote images and catch-all workers stay blocked."}</span>
        </div>
        <div class="st-status-row">
          <span class="dot-ok"></span>
          <span>{appState.lang === "zh" ? "远程追踪图与外链资源" : "Remote tracking & externals"}</span>
          <b>{appState.lang === "zh" ? "默认全部硬拦截" : "Blocked by default"}</b>
        </div>
      </section>

      <section class="st-section" data-section="06" class:diff-pulse={pulseSection === "06"}>
        <div class="st-sec-title">{appState.lang === "zh" ? "密码习惯公式模板" : "Password formula patterns"}</div>
        <div class="st-status-row">
          <span class={backfillDone ? "dot-ok" : "dot-warn"}></span>
          <span class="f-mono">{hmacLabel}</span>
          <b><span class="diff-badge">{backfillDone ? (appState.lang === "zh" ? "已回填" : "backfilled") : (appState.lang === "zh" ? "待回填" : "pending")}</span></b>
        </div>
        {#if patternsLoading}
          <div class="st-hint f-mono">{appState.lang === "zh" ? "加载中" : "Loading"}</div>
        {:else if patternsError}
          <div class="st-err f-mono" role="alert">{patternsError}</div>
        {:else if patterns.length === 0}
          <div class="st-hint f-mono">{appState.lang === "zh" ? "暂无已存模板" : "No saved patterns"}</div>
        {:else}
          {#each patterns as p (p.id)}
            <div class="st-row">
              <span class="st-label f-mono">{p.template_masked_hint}</span>
              {#if p.is_default}
                <span class="diff-badge">DEFAULT</span>
              {/if}
            </div>
          {/each}
        {/if}
        <label class="st-field">
          <span>{appState.lang === "zh" ? "模板名称" : "Name"}</span>
          <input class="st-input f-mono" type="text" bind:value={patternName} maxlength={64} />
        </label>
        <div class="seg st-tokens-seg" role="group" aria-label="tokens">
          {#each PATTERN_TOKENS as tok (tok)}
            <button class="seg-b" onclick={() => appendToken(tok)} title={tok}>{tok}</button>
          {/each}
        </div>
        <label class="st-field">
          <span>{appState.lang === "zh" ? "公式模板" : "Formula template"}</span>
          <input class="st-input f-mono" type="text" bind:value={patternTemplate} autocomplete="off" spellcheck={false} />
        </label>
        <details class="st-details">
          <summary class="st-summary">{appState.lang === "zh" ? "进阶参数" : "Advanced params"}</summary>
          <label class="st-field">
            <span>{appState.lang === "zh" ? "最小长度（至少 12 位）" : "Min length (12+)"}</span>
            <input class="st-input f-mono" type="number" min={12} bind:value={minLengthText} />
          </label>
          <label class="st-field">
            <span>{appState.lang === "zh" ? "字符类别数（至少 3 类）" : "Char classes (3+)"}</span>
            <input class="st-input f-mono" type="number" min={3} bind:value={minClassesText} />
          </label>
          <div class="st-row">
            <span class="st-label">{appState.lang === "zh" ? "设为默认" : "Set as default"}</span>
            <button class="st-toggle" class:on={patternIsDefault} onclick={() => { patternIsDefault = !patternIsDefault; }} aria-pressed={patternIsDefault}>
              {patternIsDefault ? "ON" : "OFF"}
            </button>
          </div>
          <div class="st-actions">
            <button class="btn btn-xs" onclick={() => void backfillHmac()} disabled={backfilling}>{backfilling ? (appState.lang === "zh" ? "回填中" : "Backfilling") : (appState.lang === "zh" ? "回填存量指纹" : "Backfill fingerprints")}</button>
          </div>
        </details>
        {#if patternIssues.length > 0}
          <div class="st-err f-mono" role="alert">
            {#each patternIssues as issue (issue)}
              <div>{issue}</div>
            {/each}
          </div>
        {/if}
        <div class="st-actions">
          <button class="btn btn-xs btn-gold" onclick={() => void submitPattern()} disabled={!patternValid || submittingPattern}>{submittingPattern ? (appState.lang === "zh" ? "保存中" : "Saving") : (appState.lang === "zh" ? "保存模板" : "Save pattern")}</button>
        </div>
      </section>

      <section class="st-section" data-section="07" class:diff-pulse={pulseSection === "07"}>
        <details class="st-details" open={pulseSection === "07" || shredReceipts.length > 0}>
          <summary class="st-summary">
            <span class="st-sec-title">{appState.lang === "zh" ? "本地文件扫描与安全粉碎" : "Local scan & secure shred"}</span>
            <span class="st-hint f-mono">
              {appState.lang === "zh"
                ? `白名单 ${whitelistRoots.length} · 回执 ${shredReceipts.length}`
                : `${whitelistRoots.length} roots · ${shredReceipts.length} receipts`}
            </span>
          </summary>
        <div class="st-sub-title f-mono">{appState.lang === "zh" ? "白名单目录" : "Whitelist directories"}</div>
        <label class="st-field">
          <span>{appState.lang === "zh" ? "目录路径" : "Directory path"}</span>
          <div class="st-path-row">
            <input class="st-input f-mono" type="text" bind:this={whitelistPathEl} bind:value={whitelistPath} placeholder="C:\Users\..." autocomplete="off" spellcheck={false} />
            <button class="btn btn-xs" onclick={() => void browsePickFolder("whitelist")}>{t("native_pick_folder")}</button>
          </div>
        </label>
        <label class="st-field">
          <span>{appState.lang === "zh" ? "标签（可选）" : "Label (optional)"}</span>
          <input class="st-input f-mono" type="text" bind:value={whitelistLabel} maxlength={64} />
        </label>
        <div class="st-actions">
          <button class="btn btn-xs btn-gold" onclick={() => void addWhitelist()} disabled={whitelistBusy || !whitelistPath.trim()}>{whitelistBusy ? (appState.lang === "zh" ? "添加中" : "Adding") : (appState.lang === "zh" ? "添加白名单" : "Add whitelist")}</button>
          <button class="btn btn-xs" onclick={() => void refreshLocalData()}>{appState.lang === "zh" ? "刷新" : "Refresh"}</button>
        </div>
        {#if whitelistRoots.length === 0}
          <div class="st-hint f-mono">{appState.lang === "zh" ? "暂无白名单目录 · 先填写上方目录路径" : "No whitelisted directories · fill the path above"}</div>
          <div class="st-actions">
            <button class="btn btn-xs" onclick={focusWhitelistPath}>{appState.lang === "zh" ? "去填写目录" : "Fill path"}</button>
          </div>
        {:else}
          {#each whitelistRoots as root (root.id)}
            <div class="st-row">
              <span class="st-label f-mono st-trunc" title={root.canonical_path}>{root.canonical_path}</span>
              <span style="display:flex;gap:6px;">
                <button class="btn btn-xs" onclick={() => void runScan(root.id)} disabled={scanning}>{scanning ? (appState.lang === "zh" ? "扫盘中" : "Scanning") : (appState.lang === "zh" ? "只读扫盘" : "Scan")}</button>
                <button class="btn btn-xs" onclick={() => void removeWhitelist(root.id)} disabled={whitelistBusy}>{appState.lang === "zh" ? "移除" : "Remove"}</button>
              </span>
            </div>
          {/each}
        {/if}
        <div class="st-sub-title">{appState.lang === "zh" ? "第一步 · 只读扫描（不直接入库）" : "Step 1 · Read-only scan (zero direct writes)"}</div>
        {#if !scanResult}
          <div class="st-hint f-mono">{appState.lang === "zh" ? "尚未扫盘" : "Not scanned yet"}</div>
        {:else if scanResult.findings.length === 0}
          <div class="st-hint f-mono">{appState.lang === "zh" ? "无发现项" : "No findings"}</div>
        {:else}
          {#each scanResult.findings as f (f.finding_id)}
            <div class="st-row">
              <button
                class="st-toggle"
                class:on={Boolean(checkedIds[f.finding_id])}
                onclick={() => toggleChecked(f.finding_id)}
                disabled={Boolean(f.already_staged)}
                aria-pressed={Boolean(checkedIds[f.finding_id])}
              >{checkedIds[f.finding_id] ? "ON" : "OFF"}</button>
              <span class="st-label f-mono st-trunc" title={`${f.relative_path} · ${f.file_sha256}`}>
                <span class="diff-badge">{f.kind}</span> {f.relative_path} · {f.masked_preview} · {f.file_sha256.slice(0, 12)}
                {#if f.already_staged}
                  <span class="diff-badge">{appState.lang === "zh" ? "已送审" : "staged"}</span>
                {/if}
              </span>
            </div>
          {/each}
          <div class="st-actions">
            <button class="btn btn-xs btn-gold" onclick={() => void stageChecked()} disabled={stagingChecked}>{stagingChecked ? (appState.lang === "zh" ? "送审中" : "Staging") : (appState.lang === "zh" ? "勾选送入待审提案" : "Stage checked")}</button>
          </div>
          {#if stageSuccess}
            <div class="st-actions">
              <button class="btn btn-xs" onclick={gotoConsoleMcp}>{appState.lang === "zh" ? "去数字助手审核" : "Review in Assistant"}</button>
            </div>
          {/if}
        {/if}
        <div class="st-sub-title f-mono">{appState.lang === "zh" ? "阶段 2 凭据粉碎回执" : "Stage 2 shred receipts"}</div>
        {#if shredReceipts.length === 0}
          <div class="st-hint f-mono">{appState.lang === "zh" ? "暂无粉碎回执" : "No shred receipts"}</div>
        {:else}
          {#each shredReceipts as r (r.id)}
            <div class="st-row">
              <span class="st-label f-mono st-trunc" title={r.canonical_path}>
                <span class="diff-badge">{r.status}</span> {r.canonical_path} · {r.file_sha256.slice(0, 12)}
              </span>
              {#if r.status === "ready"}
                <button
                  class="btn btn-xs"
                  onclick={() => { shredConfirmId = shredConfirmId === r.id ? null : r.id; }}
                  disabled={shredReceiptInvalid(r.status, r.recoverable_valid)}
                >{appState.lang === "zh" ? "按句柄粉碎" : "Shred by handle"}</button>
              {/if}
            </div>
            {#if shredReceiptInvalid(r.status, r.recoverable_valid)}
              <div class="st-err f-mono" role="alert">{shredInvalidText(r.invalid_reason)}</div>
            {/if}
            {#if shredConfirmId === r.id && r.status === "ready" && !shredReceiptInvalid(r.status, r.recoverable_valid)}
              <div class="st-rotate">
                <span class="st-label f-mono st-trunc" title={r.canonical_path}>{r.canonical_path}</span>
                <span class="st-hint f-mono">{r.file_sha256}</span>
                <span class="st-warn f-mono">
                  <span>{appState.lang === "zh" ? "仅从当前卷按 Win32 排他句柄三遍覆写并删除。SSD 磨损均衡、NTFS 日志与 Git 历史副本无法通过文件覆写抹除。" : "Overwrites 3 passes and unlinks via exclusive Win32 handle. SSD wear-leveling, NTFS journal, and Git history copies cannot be erased by file overwrite."}</span>
                </span>
                <div class="st-actions">
                  <button class="btn btn-xs btn-gold" onclick={() => void confirmShred(r.id)} disabled={shredBusyId === r.id}>{shredBusyId === r.id ? (appState.lang === "zh" ? "粉碎中" : "Shredding") : (appState.lang === "zh" ? "确认不可逆粉碎" : "Confirm irreversible shred")}</button>
                  <button class="btn btn-xs" onclick={() => { shredConfirmId = null; }}>{appState.lang === "zh" ? "取消" : "Cancel"}</button>
                </div>
              </div>
            {/if}
            {#if r.status === "shred_failed"}
              <div class="st-err f-mono" role="alert">{r.error_message ?? (appState.lang === "zh" ? "粉碎失败" : "Shred failed")}</div>
              <div class="st-actions">
                <button class="btn btn-xs" onclick={() => void refreshShredReceipts()} disabled={shredRefreshing}>{shredRefreshing ? (appState.lang === "zh" ? "刷新中" : "Refreshing") : (appState.lang === "zh" ? "刷新回执" : "Refresh receipts")}</button>
              </div>
            {/if}
          {/each}
        {/if}
        </details>
      </section>
      {/if}
      {#if activeTab === "backup"}
      <section class="st-section st-recovery-sec" data-section="00">
        <div class="st-sec-title">{appState.lang === "zh" ? "主权急救封缄" : "Sovereign Recovery Seal"}</div>
        <div class="st-status-row">
          <span class={appState.emergencyKitStatus?.verified_at_ms ? "dot-ok" : "dot-warn"}></span>
          <span>
            {#if appState.emergencyKitStatus?.verified_at_ms}
              {appState.lang === "zh"
                ? `急救卡已核验（${formatKitDate(appState.emergencyKitStatus.verified_at_ms)}）`
                : `Emergency kit verified (${formatKitDate(appState.emergencyKitStatus.verified_at_ms)})`}
            {:else if appState.emergencyKitStatus?.exported_at_ms}
              {appState.lang === "zh" ? "急救卡已导出，待确认核验" : "Emergency kit exported, pending verification"}
            {:else}
              {appState.lang === "zh" ? "尚未导出离线 PDF 急救卡" : "Offline PDF emergency kit not exported"}
            {/if}
          </span>
          {#if appState.emergencyKitStatus?.exported_at_ms && !appState.emergencyKitStatus?.verified_at_ms}
            <button
              type="button"
              class="btn btn-xs btn-gold"
              disabled={reprintBusy}
              onclick={() => void handleConfirmKitFromSettings()}
            >
              {appState.lang === "zh" ? "确认核验" : "Confirm"}
            </button>
          {/if}
        </div>

        <div class="st-block" data-settings-reprint-kit="true">
          <div class="st-actions">
            <button
              type="button"
              class="btn btn-xs"
              onclick={() => {
                reprintOpen = !reprintOpen;
                reprintError = null;
              }}
            >
              {reprintOpen
                ? (appState.lang === "zh" ? "收起重印" : "Hide Reprint")
                : (appState.lang === "zh" ? "重印离线 PDF 急救卡" : "Reprint Offline PDF Kit")}
            </button>
          </div>
          {#if reprintOpen}
            <div class="st-row">
              <span class="st-label">{appState.lang === "zh" ? "纸张规格" : "Paper"}</span>
              <div class="seg">
                <button type="button" class="seg-b" class:on={kitPaperSize === "a4"} onclick={() => { kitPaperSize = "a4"; }}>A4</button>
                <button type="button" class="seg-b" class:on={kitPaperSize === "letter"} onclick={() => { kitPaperSize = "letter"; }}>Letter</button>
              </div>
            </div>
            {#if (vaultStore.rotationChallenge?.recovery_phrase_words?.length ?? 0) !== 24}
              <label class="st-field">
                <span>{appState.lang === "zh" ? "24 词恢复短语（空格分隔）" : "24 recovery words (space-separated)"}</span>
                <textarea
                  class="st-input f-mono"
                  rows="2"
                  bind:value={reprintWordsInput}
                  autocomplete="off"
                ></textarea>
              </label>
            {/if}
            <label class="st-field">
              <span>{appState.lang === "zh" ? "主口令二次鉴权" : "Master passphrase re-auth"}</span>
              <input
                type="password"
                class="st-input f-mono"
                bind:value={reprintPassphrase}
                autocomplete="current-password"
              />
            </label>
            <div class="st-actions">
              <button
                type="button"
                class="btn btn-xs btn-gold"
                disabled={reprintBusy}
                onclick={() => void handleReprintKit("passphrase")}
              >
                {reprintBusy ? (appState.lang === "zh" ? "导出中" : "Saving") : (appState.lang === "zh" ? "保存急救卡" : "Save Kit")}
              </button>
              {#if biometricStatus?.status === "available_enrolled"}
                <button
                  type="button"
                  class="btn btn-xs"
                  disabled={reprintBusy}
                  onclick={() => void handleReprintKit("biometric")}
                >
                  {appState.lang === "zh" ? "生物识别" : "Biometric"}
                </button>
              {/if}
            </div>
            {#if reprintError}
              <div class="st-err f-mono" role="alert">{reprintError}</div>
            {/if}
          {/if}
          {#if reprintReceipt}
            <div class="st-hint f-mono">
              {appState.lang === "zh" ? "已保存：" : "Saved: "}{reprintReceipt.output_path} · {reprintReceipt.vault_fingerprint}
            </div>
          {/if}
        </div>

        <RecoveryFlipCard
          cardId="settings:backup-seal"
          fingerprint={recoveryFingerprint}
          verified={recoveryVerified}
          words={vaultStore.rotationChallenge?.recovery_phrase_words ?? (!hasTauriRuntime() ? ["anchor","harbor","quartz","cedar","lantern","velvet","compass","summit","marble","timber","meadow","cobalt","silver","horizon","prism","canyon","amber","voyage","cipher","beacon","glacier","aurora","shield","zenith"] : [])}
          biometricAvailable={biometricStatus?.status === "available_enrolled"}
          onVerifyReauth={handleRecoveryReauth}
          onCopyPhrase={(phrase, key) => { void copyRecoveryPhrase(phrase, key); }}
        />
      </section>
      <section class="st-section" data-section="08" class:diff-pulse={pulseSection === "08"}>
        <div class="st-sec-title">{t("backup_snapshots")}</div>
        <div class="st-status-row">
          <span class="dot-ok"></span>
          <span>{appState.lang === "zh" ? "保留" : "Retained"}</span>
          <b class="f-mono">{vaultStore.snapshots.length} / {vaultStore.snapshotsMaxRetained}</b>
        </div>
        <div class="st-hint f-mono">{t("backup_auto_note")}</div>
        {#if !hasTauriRuntime()}
          <div class="st-hint f-mono">{appState.lang === "zh" ? "预览模式·非持久化 · 展示只读示例" : "Preview · non-persistent · read-only sample"}</div>
        {/if}
        <div class="st-actions">
          <button class="btn btn-xs btn-gold" onclick={() => void doCreateSnapshot()} disabled={snapBusy}>{snapBusy ? (appState.lang === "zh" ? "创建中" : "Creating") : (appState.lang === "zh" ? "创建手动快照" : "Create manual snapshot")}</button>
          <button class="btn btn-xs" onclick={() => void doListSnapshots()}>{appState.lang === "zh" ? "刷新" : "Refresh"}</button>
        </div>
        {#if snapOk}
          <div class="st-hint f-mono">{snapOk}</div>
        {/if}
        {#if snapError}
          <div class="st-err f-mono" role="alert">{snapError}</div>
        {/if}
        {#if vaultStore.snapshots.length === 0}
          <div class="st-hint f-mono">{appState.lang === "zh" ? "暂无快照" : "No snapshots"}</div>
        {:else}
          {#each vaultStore.snapshots as s (s.id)}
            <div class="st-snap-item">
              <div class="st-snap-line">
                <span class="f-mono st-snap-time">{fmtTime(s.created_at)}</span>
                <span class="st-snap-kind">{s.kind === "manual" ? (appState.lang === "zh" ? "手动快照" : "Manual") : (appState.lang === "zh" ? "自动快照" : "Auto")}</span>
                <span class="f-mono st-snap-size">{fmtBytes(s.size_bytes)}</span>
                <button class="btn btn-xs" onclick={() => { rollbackTargetId = rollbackTargetId === s.id ? null : s.id; rollbackResult = null; }}>{rollbackTargetId === s.id ? (appState.lang === "zh" ? "收起" : "Hide") : (appState.lang === "zh" ? "恢复" : "Restore")}</button>
              </div>
              {#if rollbackTargetId === s.id}
                <div class="st-block">
                  <div class="st-hint f-mono">{appState.lang === "zh" ? "回滚将覆盖当前主库（先自动创建 safety 预快照），需主口令确认" : "Rollback overwrites current DB after safety snapshot · master password required"}</div>
                  <label class="st-field">
                    <span>{appState.lang === "zh" ? "主口令" : "Master passphrase"}</span>
                    <input class="st-input f-mono" type="password" bind:value={rollbackPass} autocomplete="current-password" />
                  </label>
                  <label class="st-check">
                    <input type="checkbox" bind:checked={rollbackConfirm} />
                    <span>{appState.lang === "zh" ? "确认覆盖当前主库（将先自动创建 safety 预快照）" : "Confirm overwrite (safety snapshot first)"}</span>
                  </label>
                  <div class="st-actions">
                    <button class="btn btn-xs btn-gold" onclick={() => void doRollback(s.id)} disabled={rollbackBusy || !rollbackConfirm}>{rollbackBusy ? (appState.lang === "zh" ? "回滚中" : "Rolling back") : (appState.lang === "zh" ? "确认回滚" : "Confirm rollback")}</button>
                    <button class="btn btn-xs" onclick={() => { rollbackTargetId = null; rollbackConfirm = false; }}>{appState.lang === "zh" ? "取消" : "Cancel"}</button>
                  </div>
                </div>
              {/if}
            </div>
          {/each}
        {/if}
        {#if rollbackResult}
          <div class="st-hint f-mono">{appState.lang === "zh" ? `已恢复代次 ${rollbackResult.restored_generation} · 安全快照 ${rollbackResult.safety_pre_snapshot_id ?? "—"}` : `Restored generation ${rollbackResult.restored_generation} · safety ${rollbackResult.safety_pre_snapshot_id ?? "—"}`}</div>
        {/if}
      </section>
      <section class="st-section" data-section="09">
        <details class="st-details" open={pulseSection === "09"}>
          <summary class="st-summary"><span class="st-sec-title">{t("backup_avbackup")}</span></summary>
        <div class="st-sub-title">{appState.lang === "zh" ? "导出加密备份包" : "Export backup"}</div>
        <label class="st-field">
          <span>{appState.lang === "zh" ? "输出路径" : "Output path"}</span>
          <div class="st-path-row">
            <input class="st-input f-mono" type="text" bind:value={avExpPath} placeholder="D:\backups\vault.avbackup" autocomplete="off" spellcheck={false} />
            <button class="btn btn-xs" onclick={() => void browseSaveAvBackup("export")}>{t("native_save_backup")}</button>
            <button class="btn btn-xs" onclick={() => void revealPath(avExpPath)} disabled={!avExpPath.trim()}>{t("native_open_folder")}</button>
          </div>
        </label>
        <label class="st-field">
          <span>{appState.lang === "zh" ? "主口令" : "Master passphrase"}</span>
          <input class="st-input f-mono" type="password" bind:value={avExpPass} autocomplete="current-password" />
        </label>
        <label class="st-check">
          <input type="checkbox" bind:checked={avExpIncludeCold} />
          <span>{appState.lang === "zh" ? "包含加密附件与密文" : "Include encrypted attachments & ciphertext"}</span>
        </label>
        <div class="st-actions">
          <button class="btn btn-xs btn-gold" onclick={() => void doExportAv()} disabled={avExpBusy}>{avExpBusy ? (appState.lang === "zh" ? "导出中" : "Exporting") : (appState.lang === "zh" ? "导出 .avbackup" : "Export .avbackup")}</button>
        </div>
        {#if avExpError}
          <div class="st-err f-mono" role="alert">{avExpError}</div>
        {/if}
        {#if avExpResult}
          <div class="st-snap-meta f-mono">{t("backup_av_ok")}</div>
          <details class="st-details">
            <summary class="st-summary">{t("tech_details")}</summary>
            <div class="st-snap-meta f-mono">gen #{avExpResult.generation} · {avExpResult.blob_count} blobs · {fmtBytes(avExpResult.total_bytes)} · {avExpResult.cipher_integrity_ok ? "integrity ok" : "integrity error"}</div>
          </details>
        {/if}
        <div class="st-sub-title f-mono">.avbackup · {appState.lang === "zh" ? "档案还原" : "Restore"}</div>
        <label class="st-field">
          <span>{appState.lang === "zh" ? "备份路径" : "Backup path"}</span>
          <div class="st-path-row">
            <input class="st-input f-mono" type="text" bind:value={avResPath} placeholder="D:\backups\vault.avbackup" autocomplete="off" spellcheck={false} />
            <button class="btn btn-xs" onclick={() => void browseSaveAvBackup("restore")}>{t("native_pick_backup")}</button>
          </div>
        </label>
        <div class="st-row">
          <span class="st-label">{appState.lang === "zh" ? "凭证方式" : "Credential"}</span>
          <div class="seg" role="group" aria-label="credential">
            <button class="seg-b" class:on={avResMode === "passphrase"} onclick={() => { avResMode = "passphrase"; }}>{appState.lang === "zh" ? "主口令" : "Passphrase"}</button>
            <button class="seg-b" class:on={avResMode === "recovery_phrase"} onclick={() => { avResMode = "recovery_phrase"; }}>{appState.lang === "zh" ? "恢复短语" : "Phrase"}</button>
          </div>
        </div>
        {#if avResMode === "passphrase"}
          <label class="st-field">
            <span>{appState.lang === "zh" ? "主口令" : "Passphrase"}</span>
            <input class="st-input f-mono" type="password" bind:value={avResPass} autocomplete="current-password" />
          </label>
        {:else}
          <label class="st-field">
            <span>{appState.lang === "zh" ? "24 词恢复短语" : "Recovery phrase"}</span>
            <input class="st-input f-mono" type="text" bind:value={avResPhrase} autocomplete="off" autocapitalize="off" spellcheck={false} />
          </label>
        {/if}
        <label class="st-check">
          <input type="checkbox" bind:checked={avResConfirm} />
          <span>{appState.lang === "zh" ? "确认替换当前金库" : "Confirm replace vault"}</span>
        </label>
        <div class="st-actions">
          <button class="btn btn-xs btn-gold" onclick={() => void doRestoreAv()} disabled={avResBusy || !avResConfirm}>{avResBusy ? (appState.lang === "zh" ? "还原中" : "Restoring") : (appState.lang === "zh" ? "从备份还原" : "Restore backup")}</button>
        </div>
        {#if avResError}
          <div class="st-err f-mono" role="alert">{avResError}</div>
        {/if}
        {#if avResDevice !== null || avResCount !== null}
          <details class="st-details">
            <summary class="st-summary">{t("tech_details")}</summary>
            <div class="st-snap-meta f-mono">recast {avResDevice ?? "—"} · {avResCount ?? 0} blobs</div>
          </details>
        {/if}
        </details>
      </section>
      <section class="st-section" data-section="10">
        <details class="st-details" open={pulseSection === "10"}>
          <summary class="st-summary"><span class="st-sec-title">{t("backup_capsule")}</span></summary>
        <div class="st-redline" role="note">
          <span>{appState.lang === "zh" ? "安全红线：邮件正文/附件、验证码、SSH 私钥与浏览器会话态永久禁止导出" : "Red line: mail bodies, verification codes, SSH keys, and browser sessions are never exported"}</span>
        </div>
        <label class="st-field">
          <span>{appState.lang === "zh" ? "主口令（二次鉴权）" : "Master passphrase"}</span>
          <input class="st-input f-mono" type="password" bind:value={capMaster} autocomplete="current-password" />
        </label>
        <label class="st-field">
          <span>{appState.lang === "zh" ? "独立胶囊口令（切勿与主口令混用）" : "Capsule passphrase (must differ from master)"}</span>
          <input class="st-input f-mono" type="password" bind:value={capPhrase} autocomplete="new-password" />
        </label>
        <label class="st-field">
          <span>{appState.lang === "zh" ? "输出路径" : "Output path"}</span>
          <div class="st-path-row">
            <input class="st-input f-mono" type="text" bind:value={capPath} placeholder="D:\capsule\offline.html" autocomplete="off" spellcheck={false} />
            <button class="btn btn-xs" onclick={() => void browseSaveAvBackup("capsule")}>{t("native_save_capsule")}</button>
            <button class="btn btn-xs" onclick={() => void revealPath(capPath)} disabled={!capPath.trim()}>{t("native_open_folder")}</button>
          </div>
        </label>
        <label class="st-check">
          <input type="checkbox" bind:checked={capTotp} />
          <span>{appState.lang === "zh" ? "包含 TOTP 种子（默认关闭）" : "Include TOTP seeds (default off)"}</span>
        </label>
        <details class="st-details">
          <summary class="st-summary">{appState.lang === "zh" ? "可选字段与分组（保持简洁）" : "Optional fields & groups"}</summary>
          <div class="st-hint f-mono">{appState.lang === "zh" ? "默认导出最小可用字段；如需限定可在桌面端按分组筛选" : "Minimal fields by default · filter by groups on desktop if needed"}</div>
        </details>
        <div class="st-actions">
          <button class="btn btn-xs" onclick={() => void doCapsule(true)} disabled={capPreviewBusy}>{capPreviewBusy ? (appState.lang === "zh" ? "预览中" : "Previewing") : (appState.lang === "zh" ? "预览导出范围" : "Preview scope")}</button>
          <button class="btn btn-xs btn-gold" onclick={() => void doCapsule(false)} disabled={capBusy}>{capBusy ? (appState.lang === "zh" ? "生成中" : "Generating") : (appState.lang === "zh" ? "生成离线胶囊 HTML" : "Generate capsule")}</button>
        </div>
        {#if capError}
          <div class="st-err f-mono" role="alert">{capError}</div>
        {/if}
        {#if capResult}
          <div class="st-snap-meta f-mono">{t("capsule_size_ok", { n: capResult.entity_count })}</div>
          {#if capResult.size_bytes === 0}
            <div class="st-snap-meta f-mono">{appState.lang === "zh" ? "体积待实际生成时测算（上限 300 KB / 解压明文上限 1 MiB）" : "Size measured on generate (limit 300 KB / 1 MiB plaintext)"}</div>
          {:else}
            <div class="st-snap-meta f-mono">{fmtBytes(capResult.size_bytes)} · {capResult.under_300kb_budget ? t("capsule_budget_ok") : t("capsule_budget_over")}</div>
          {/if}
          <details class="st-details">
            <summary class="st-summary">{t("tech_details")}</summary>
            <div class="st-snap-meta f-mono">csp {capResult.csp_script_sha256}</div>
            <div class="st-snap-meta f-mono">fields: {(capResult.allowed_fields_applied ?? []).join(", ") || "—"}</div>
            <div class="st-snap-meta f-mono">excluded mail {capResult.excluded_sensitive_counts.mail_messages} · otp {capResult.excluded_sensitive_counts.mail_otp_codes} · ssh {capResult.excluded_sensitive_counts.ssh_private_keys} · session {capResult.excluded_sensitive_counts.session_states} · totp_omitted {capResult.excluded_sensitive_counts.totp_seeds_omitted} · other {capResult.excluded_sensitive_counts.other_restricted_blobs}</div>
          </details>
        {/if}
        </details>
      </section>
      <DiagnosticExportPanel />
      <section class="st-section" data-section="sync">
        <div class="st-sec-title">{t("sync_title")}</div>
        {#if syncLoading}
          <div class="st-hint f-mono">{appState.lang === "zh" ? "加载中" : "Loading"}</div>
        {/if}
        {#if syncError}
          <div class="st-err f-mono" role="alert">{syncError}</div>
        {/if}
        <div class="st-row">
          <span class="st-label">{t("sync_enable")}</span>
          <button class="st-toggle" class:on={vaultStore.syncConfig?.enabled === true} onclick={() => void toggleSyncEnabled()} disabled={!hasTauriRuntime() || syncSaving} aria-pressed={vaultStore.syncConfig?.enabled === true}>
            {vaultStore.syncConfig?.enabled ? "ON" : "OFF"}
          </button>
        </div>
        <label class="st-field">
          <span>{t("sync_folder")}</span>
          <div class="st-path-row">
            <input class="st-input f-mono" type="text" value={formatDisplayPath(vaultStore.syncConfig?.sync_folder_path)} placeholder={appState.lang === "zh" ? "尚未选择同步目录" : "No sync folder selected"} readonly autocomplete="off" spellcheck={false} />
            <button class="btn btn-xs" onclick={() => void browsePickFolder("sync")}>{t("native_pick_folder")}</button>
            <button class="btn btn-xs" onclick={() => void revealPath(vaultStore.syncConfig?.sync_folder_path ?? "")} disabled={!vaultStore.syncConfig?.sync_folder_path}>{t("native_open_folder")}</button>
          </div>
        </label>
        <label class="st-check">
          <input type="checkbox" checked={vaultStore.syncConfig?.exclude_mail_messages ?? true} onchange={() => void toggleSyncExcludeMail()} disabled={!hasTauriRuntime() || syncSaving} />
          <span>{t("sync_exclude_mail")}</span>
        </label>
        <label class="st-field">
          <span>{t("sync_device_name")}</span>
          <div class="st-path-row">
            <input class="st-input f-mono" type="text" bind:value={syncDeviceName} placeholder={vaultStore.syncConfig?.device_name ?? ""} autocomplete="off" spellcheck={false} />
            <button class="btn btn-xs" onclick={() => void saveSyncDeviceName()} disabled={syncSaving}>{t("sync_save_name")}</button>
          </div>
        </label>
        <details class="st-details">
          <summary class="st-summary">{t("sync_local_fp")}</summary>
          <div class="st-snap-meta f-mono st-trunc" title={vaultStore.syncConfig?.device_public_key_b64 ?? ""}>{vaultStore.syncConfig?.device_public_key_b64 ?? "—"}</div>
        </details>
        <div class="st-sub-title f-mono">{t("sync_peers")}</div>
        {#if vaultStore.syncPeers.length === 0}
          <div class="st-hint f-mono">{appState.lang === "zh" ? "暂无对端设备" : "No peer devices"}</div>
        {:else}
          {#each vaultStore.syncPeers as peer (peer.device_id)}
            <div class="st-snap-item">
              <div class="st-snap-head">
                <span class="f-mono st-trunc" title={peer.device_id}>{peer.device_name}</span>
                <span class="st-snap-meta f-mono" title={peer.public_key_b64}>{shortFp(peer.public_key_b64)}</span>
              </div>
              <div class="st-snap-meta f-mono">seq {peer.last_verified_seq} · pending {peer.pending_count} · {peer.trusted ? t("sync_trusted") : t("sync_untrusted")}</div>
              {#if peer.fork_quarantined}
                <div class="st-warn f-mono" role="alert"><span>{t("sync_fork_alert")}</span></div>
                <div class="st-actions">
                  <button class="btn btn-xs btn-gold" onclick={() => void trustSyncPeer({ device_id: peer.device_id, trusted: peer.trusted, clear_fork_quarantine: true }).catch(() => {})}>{t("sync_clear_fork")}</button>
                </div>
              {/if}
              <div class="st-actions">
                <button class="btn btn-xs" onclick={() => void trustSyncPeer({ device_id: peer.device_id, trusted: !peer.trusted }).catch(() => {})}>{peer.trusted ? t("sync_untrust") : t("sync_trust")}</button>
              </div>
            </div>
          {/each}
        {/if}
        <div class="st-actions">
          <button class="btn btn-xs" onclick={() => void refreshSync()} disabled={syncLoading}>{appState.lang === "zh" ? "刷新" : "Refresh"}</button>
          <button class="btn btn-xs btn-gold" onclick={() => void doExportSyncDelta()} disabled={syncExportBusy}>{syncExportBusy ? (appState.lang === "zh" ? "导出中" : "Exporting") : t("sync_export")}</button>
          <button class="btn btn-xs btn-gold" onclick={() => void doScanApplySync()} disabled={syncScanBusy}>{syncScanBusy ? (appState.lang === "zh" ? "合并中" : "Merging") : t("sync_scan")}</button>
          <button class="btn btn-xs" onclick={() => openSyncChannelDrawer()}>{appState.lang === "zh" ? "通道 / 扫码配对 / 移动索引" : "Channels / Pair / Mobile"}</button>
        </div>
        {#if syncExportResult}
          <div class="st-snap-meta f-mono">exported seq {syncExportResult.exported_seq} · {syncExportResult.op_count} ops · {syncExportResult.blob_count} blobs</div>
        {/if}
        {#if syncScanResult}
          <div class="st-snap-meta f-mono">applied {syncScanResult.applied_deltas} deltas · {syncScanResult.applied_ops} ops · conflicts {syncScanResult.conflicts_staged}</div>
          {#if syncScanResult.conflicts_staged > 0}
            <div class="st-warn f-mono" role="alert">
              <span>{t("sync_conflicts_hint", { n: syncScanResult.conflicts_staged })}</span>
              <button class="btn btn-xs btn-gold" onclick={() => {
                appState.settingsOpen = false;
                appState.consoleTab = "mcp";
                appState.consoleOpen = true;
                const firstId = vaultStore.syncConflictEntityIds[0];
                if (firstId) focusSyncConflict(firstId);
              }}>{appState.lang === "zh" ? "前往逐字段 Diff 裁决" : "Open Field Diff"}</button>
            </div>
          {/if}
        {/if}
      </section>
      <section class="st-section" data-section="adv">
        <details class="st-details">
          <summary class="st-summary">{t("adv_title")}</summary>
          <div class="st-sub-title f-mono">{t("adv_plain")}</div>
          <label class="st-field">
            <span>{appState.lang === "zh" ? "输出路径" : "Output path"}</span>
            <div class="st-path-row">
              <input class="st-input f-mono" type="text" bind:value={paPath} placeholder="D:\exports\vault.json" autocomplete="off" spellcheck={false} />
              <button class="btn btn-xs" onclick={() => void browseSaveAvBackup("portable")}>{t("native_save_export")}</button>
              <button class="btn btn-xs" onclick={() => void revealPath(paPath)} disabled={!paPath.trim()}>{t("native_open_folder")}</button>
            </div>
          </label>
          <div class="st-row">
            <span class="st-label">{appState.lang === "zh" ? "格式" : "Format"}</span>
            <div class="seg" role="group" aria-label="format">
              <button class="seg-b" class:on={paFormat === "json_bundle"} onclick={() => { paFormat = "json_bundle"; }}>json</button>
              <button class="seg-b" class:on={paFormat === "csv_table"} onclick={() => { paFormat = "csv_table"; }}>csv</button>
              <button class="seg-b" class:on={paFormat === "zip_archive"} onclick={() => { paFormat = "zip_archive"; }}>zip</button>
            </div>
          </div>
          <label class="st-field">
            <span>{appState.lang === "zh" ? "主口令" : "Master passphrase"}</span>
            <input class="st-input f-mono" type="password" bind:value={paPass} autocomplete="current-password" />
          </label>
          <label class="st-check">
            <input type="checkbox" bind:checked={paIncludeSecrets} />
            <span>{appState.lang === "zh" ? "包含明文秘密（高风险）" : "Include secrets (high risk)"}</span>
          </label>
          {#if paIncludeSecrets}
            <div class="st-warn f-mono" role="alert">
              <span>{t("adv_plain_warn")}</span>
            </div>
          {/if}
          <label class="st-check">
            <input type="checkbox" bind:checked={paIncludeArchived} />
            <span>{appState.lang === "zh" ? "包含已归档" : "Include archived"}</span>
          </label>
          <div class="st-actions">
            <button class="btn btn-xs btn-gold" onclick={() => void doExportPortable()} disabled={paBusy}>{paBusy ? (appState.lang === "zh" ? "导出中" : "Exporting") : (appState.lang === "zh" ? "导出便携包" : "Export package")}</button>
          </div>
          {#if paError}
            <div class="st-err f-mono" role="alert">{paError}</div>
          {/if}
          {#if paResult}
            <div class="st-snap-meta f-mono">{paResult.entity_count} entities · {paResult.edge_count} edges · secrets {paResult.secret_fields_exported} · {fmtBytes(paResult.size_bytes)}</div>
            <details class="st-details">
              <summary class="st-summary">{t("tech_details")}</summary>
              <div class="st-snap-meta f-mono">{paResult.sha256}</div>
            </details>
          {/if}
          <div class="st-sub-title f-mono">{t("adv_gc")}</div>
          <div class="st-hint f-mono">{t("adv_gc_note")}</div>
          <div class="st-actions">
            <button class="btn btn-xs" onclick={() => void doColdGc()} disabled={gcBusy}>{gcBusy ? (appState.lang === "zh" ? "执行中" : "Running") : t("adv_gc_run")}</button>
          </div>
          {#if gcError}
            <div class="st-err f-mono" role="alert">{gcError}</div>
          {/if}
          {#if vaultStore.lastGcResult}
            <details class="st-details">
              <summary class="st-summary">{t("tech_details")}</summary>
              <div class="st-snap-meta f-mono">scanned {vaultStore.lastGcResult.scanned_blobs} · kept_root {vaultStore.lastGcResult.kept_by_root_set} · grace_24h {vaultStore.lastGcResult.kept_by_grace_24h} · deleted {vaultStore.lastGcResult.deleted_blobs} · {fmtBytes(vaultStore.lastGcResult.reclaimed_bytes)}</div>
            </details>
            {#if vaultStore.lastGcResult.aborted_reason}
              <div class="st-warn f-mono" role="alert">
                <span>{appState.lang === "zh" ? `未清理任何加密条目：${vaultStore.lastGcResult.aborted_reason}` : `No encrypted entries deleted: ${vaultStore.lastGcResult.aborted_reason}`}</span>
              </div>
            {/if}
          {/if}
        </details>
      </section>
      {/if}
    </div>
  </div>
{/if}

<style>
  .drawer-scrim {
    position: fixed;
    top: 44px;
    left: 0;
    right: 0;
    bottom: 28px;
    background: rgba(10, 9, 8, 0.52);
    z-index: 160;
  }
  :global([data-theme="light"]) .drawer-scrim {
    background: rgba(26, 25, 23, 0.28);
  }
  .settings-drawer {
    position: fixed;
    top: 44px;
    right: 0;
    bottom: 28px;
    width: 448px;
    max-width: 92vw;
    background: #1B1814;
    border-left: 1px solid var(--l-1);
    box-shadow: -12px 0 32px rgba(0, 0, 0, 0.42);
    display: flex;
    flex-direction: column;
    z-index: 161;
    overflow-x: hidden;
  }
  :global([data-theme="light"]) .settings-drawer {
    background: #FAF7F0;
    border-left: 1px solid rgba(26, 25, 23, 0.10);
    box-shadow: -8px 0 24px rgba(26, 25, 23, 0.06);
  }
  .st-head {
    height: 44px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 18px;
    border-bottom: 1px solid var(--l-1);
    flex: none;
  }
  .st-head strong { font-size: 13.5px; color: var(--t-1); }
  .st-head-actions { display: flex; align-items: center; gap: 6px; }
  .st-sub { font-size: 11px; color: var(--t-4); margin-left: 6px; line-height: 1.45; }
  .st-tabs {
    display: flex;
    gap: 4px;
    padding: 8px 16px;
    border-bottom: 1px solid var(--l-1);
    flex: none;
    background: transparent;
  }
  .st-tab {
    flex: 1;
    border: none;
    border-radius: 7px;
    background: transparent;
    color: var(--t-3);
    font-size: 11.5px;
    line-height: 1.45;
    padding: 5px 6px;
    cursor: pointer;
    min-height: 28px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    transition: background-color 140ms ease, color 140ms ease;
  }
  .st-tab:hover { color: var(--t-1); background: var(--hov); }
  .st-tab.on { color: var(--gold); background: var(--act); font-weight: 600; }
  .st-path-row { display: flex; gap: 6px; align-items: stretch; }
  .st-path-row .st-input { flex: 1; min-width: 0; height: 32px; border-radius: 7px; }
  .st-path-row .btn { height: 32px; padding: 0 11px; border-radius: 7px; flex-shrink: 0; }
  .st-body { overflow-y: auto; padding: 14px 18px 22px; display: flex; flex-direction: column; gap: 18px; }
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
  .st-hint { font-size: 11.5px; color: var(--t-4); line-height: 1.45; overflow-wrap: anywhere; }
  .st-trunc { max-width: 170px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; display: inline-block; vertical-align: bottom; }
  .st-rotate,
  .st-block {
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
  .st-snap-item { display: flex; flex-direction: column; gap: 4px; padding: 7px 0; border-top: 1px solid var(--l-1); }
  .st-snap-head { display: flex; align-items: center; gap: 8px; font-size: 11.5px; color: var(--t-2); line-height: 1.45; min-height: 30px; flex-wrap: wrap; }
  .st-snap-meta { font-size: 11.5px; color: var(--t-4); line-height: 1.45; overflow-wrap: anywhere; }
  .st-tokens-seg { flex-wrap: wrap; }
  .st-redline {
    border: none;
    border-radius: 8px;
    background: color-mix(in srgb, var(--err) 10%, transparent);
    padding: 8px 10px;
    font-size: 11.5px;
    color: var(--err);
    line-height: 1.45;
  }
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
  .lab-switch {
    font-family: var(--font-mono);
    font-size: 11px;
    color: var(--t-4);
    border: none;
    background: var(--bg-in);
    padding: 2px 6px;
    border-radius: 5px;
    line-height: 1.4;
  }
  .lab-switch.on { color: var(--gold); background: var(--act); }
  .lab-go { font-size: 11.5px; color: var(--t-4); line-height: 1.45; }

  .st-details { border: none; border-radius: 8px; background: var(--bg-in); padding: 6px 10px; }
  .st-summary { font-size: 11.5px; color: var(--t-2); cursor: pointer; line-height: 1.45; padding: 2px 0; }
  .diff-pulse { box-shadow: inset 2px 0 0 var(--gold); background: var(--act); }

  .about-brand { display: flex; align-items: center; gap: 7px; font-size: 13px; font-weight: 600; color: var(--t-1); }
  .st-about p { font-size: 11.5px; color: var(--t-4); margin-top: 4px; line-height: 1.45; }
  .st-snap-line { display: flex; align-items: center; gap: 8px; min-height: 28px; }
  .st-snap-time { font-size: 0.84rem; color: var(--t-1); white-space: nowrap; font-variant-numeric: tabular-nums; }
  .st-snap-kind { font-size: 0.82rem; color: var(--t-3); flex: 1; }
  .st-snap-size { font-size: 0.8rem; color: var(--t-4); white-space: nowrap; font-variant-numeric: tabular-nums; }
</style>
