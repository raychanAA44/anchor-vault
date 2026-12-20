<!-- Anchor Vault Wave R3-3 · 跨端同步通道、局域网扫码配对与移动端 AutoFill 索引独立抽屉
     - 独立解耦于 SettingsPanel 与 vaultStore；
     - 严守零外网请求、零浏览器持久化写入、零装饰动效与零 Emoji 红线；
     - 接入 Esc 退栈、未保存脏态守卫与锁屏/防窥态瞬态擦除。
-->
<script lang="ts">
  import { onDestroy, onMount, untrack } from "svelte";
  import {
    appState,
    closeSyncChannelDrawer,
    setMaskingMode,
    showPrivacyMaskBlockedToast,
    showToast,
  } from "../../stores/appState.svelte";
  import {
    focusSyncConflict,
    registerEscHandler,
  } from "../../stores/navigationStore.svelte";
  import { claimClipboardLease } from "../../stores/clipboardLease.svelte";
  import { sharedOverlayCoordinator } from "../../shared-ux/shared-ui";
  import {
    exportSyncDelta,
    getSyncConfig,
    hasTauriRuntime,
    listSyncPeers,
    pickFolder,
    privateCopy,
    refreshSyncConflictEntityIds,
    scanAndApplySync,
    updateSyncConfig,
    vaultStore,
  } from "../../stores/vaultStore.svelte";
  import {
    extractR5TrustErrorMessage,
    getCloudDirSyncStatus,
    type CloudDirSyncStatusDto,
  } from "../../ipc/r5TrustBridge";
  import { generateQrSvg } from "../../vault/wifiQr";
  import { registerDirtyGuard } from "../../lifecycle/lifecycleGuard";
  import {
    confirmLanPair,
    createLanPairSession,
    exportAutofillIndex,
    extractSyncIpcError,
    isPrivacyMaskBlockedError,
    updateSyncChannelConfig,
  } from "../../ipc/syncBridge";
  import type {
    ExportAutofillIndexResponse,
    LanPairSessionDto,
  } from "../../types";
  import VaultIcon from "../VaultIcon.svelte";

  const zh = $derived(appState.lang === "zh");
  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");
  const conflictIds = $derived(vaultStore.syncConflictEntityIds);
  let drawerEl = $state<HTMLElement | null>(null);
  let confirmDiscardOpen = $state(false);

  function requestCloseDrawer(): void {
    if (!isWebdavDirty) {
      confirmDiscardOpen = false;
      closeSyncChannelDrawer();
      return;
    }
    confirmDiscardOpen = true;
  }

  function discardAndCloseDrawer(): void {
    confirmDiscardOpen = false;
    closeSyncChannelDrawer();
  }

  $effect(() => {
    if (appState.syncChannelDrawerOpen && !appState.locked && !appState.privacyCurtainActive) {
      untrack(() => {
        void refreshCloudDirStatus();
      });
      const tok = sharedOverlayCoordinator.pushOverlay({
        id: "sync-channel-drawer",
        containerEl: drawerEl,
        triggersStageRetreat: true,
        onRequestClose: requestCloseDrawer,
      });
      return () => {
        sharedOverlayCoordinator.popOverlay("sync-channel-drawer", tok);
      };
    } else {
      confirmDiscardOpen = false;
    }
  });

  // ---- 0. 本机云盘目录首选同步状态（R5-1） ----
  let dirStatus = $state<CloudDirSyncStatusDto | null>(null);
  let dirBusy = $state(false);
  let dirSyncBusy = $state(false);
  let dirError = $state<string | null>(null);

  const cloudDirHealthNotice = $derived.by(() => {
    const hs = dirStatus?.health_state;
    if (hs === "dir_offline") {
      return zh
        ? "未找到所选云盘文件夹，可能已被移动或云盘尚未就绪"
        : "Selected sync folder not found; it may have moved or is offline";
    }
    if (hs === "permission_denied") {
      return zh
        ? "无法读写该文件夹，请检查系统目录权限"
        : "Cannot read or write this folder; check OS permissions";
    }
    if (hs === "partial_fragments_waiting") {
      return zh
        ? "另一台设备正在上传加密分片，已跳过未传完文件，稍后可重试"
        : "Another device is still uploading encrypted chunks; skipped incomplete files";
    }
    if (hs === "tampered_fragment_skipped") {
      return zh
        ? "检测到异常或损坏的加密分片，已自动跳过以保护本地数据"
        : "Detected abnormal or damaged encrypted chunks; skipped to protect local data";
    }
    return dirStatus?.human_notice ?? null;
  });

  async function refreshCloudDirStatus(): Promise<void> {
    if (!hasTauriRuntime() || appState.locked) return;
    try {
      dirStatus = await getCloudDirSyncStatus();
    } catch {
      /* ignore transient status failure */
    }
  }

  async function pickCloudSyncFolder(): Promise<void> {
    if (dirBusy || appState.locked) return;
    if (fullMaskBlocked) {
      showPrivacyMaskBlockedToast("选择同步文件夹", "Select sync folder");
      return;
    }
    dirBusy = true;
    dirError = null;
    try {
      const res = await pickFolder({ title: zh ? "选择本机云盘同步文件夹" : "Choose cloud sync folder" });
      if (!res?.path) return;
      await updateSyncConfig({ enabled: true, sync_folder_path: res.path });
      await refreshCloudDirStatus();
      showToast(zh ? "已绑定本机云盘同步目录" : "Cloud sync folder selected");
    } catch (err) {
      dirError = extractR5TrustErrorMessage(
        err,
        zh ? "选择同步文件夹失败" : "Failed to select sync folder",
      );
    } finally {
      dirBusy = false;
    }
  }

  async function runCloudDirSyncNow(): Promise<void> {
    if (dirSyncBusy || appState.locked) return;
    if (fullMaskBlocked) {
      showPrivacyMaskBlockedToast("立即同步", "Sync now");
      return;
    }
    dirSyncBusy = true;
    dirError = null;
    try {
      await exportSyncDelta();
      await scanAndApplySync();
      await refreshCloudDirStatus();
      await refreshSyncConflictEntityIds();
      showToast(zh ? "已完成本机云盘加密分片同步" : "Cloud folder sync completed");
    } catch (err) {
      dirError = extractR5TrustErrorMessage(
        err,
        zh ? "执行目录同步失败" : "Failed to run folder sync",
      );
      await refreshCloudDirStatus();
    } finally {
      dirSyncBusy = false;
    }
  }

  function formatSyncTime(ms?: number | null): string {
    if (!ms || !Number.isFinite(ms)) return zh ? "尚未同步" : "Never";
    try {
      return new Date(ms).toLocaleTimeString(zh ? "zh-CN" : "en-US", {
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
      });
    } catch {
      return "";
    }
  }

  // ---- 1. 受控 WebDAV 加密通道状态 ----
  let webdavEnabled = $state(false);
  let webdavEndpoint = $state("");
  let webdavUsername = $state("");
  let webdavPassword = $state("");
  let webdavTlsPin = $state("");
  let webdavHasPassword = $state(false);
  let webdavSaving = $state(false);
  let webdavError = $state<string | null>(null);
  let baselineSnapshot = $state("");

  // ---- 2. 局域网扫码配对状态 ----
  let pairSession = $state<LanPairSessionDto | null>(null);
  let pairNowMs = $state(Date.now());
  let pairBusy = $state(false);
  let pairError = $state<string | null>(null);
  let peerDeviceId = $state("");
  let peerDeviceName = $state("");
  let peerPublicKey = $state("");
  let peerFingerprint = $state("");
  let confirmBusy = $state(false);
  let pairTimer: ReturnType<typeof setInterval> | null = null;

  // ---- 3. 移动端 autofill_index.enc 导出状态 ----
  let autofillOutputPath = $state("");
  let autofillBusy = $state(false);
  let autofillError = $state<string | null>(null);
  let autofillReceipt = $state<ExportAutofillIndexResponse | null>(null);

  function computeDraftKey(): string {
    return JSON.stringify({
      e: webdavEnabled,
      ep: webdavEndpoint.trim(),
      u: webdavUsername.trim(),
      p: webdavPassword.length > 0,
      pin: webdavTlsPin.trim().toLowerCase(),
    });
  }

  const isWebdavDirty = $derived(
    appState.syncChannelDrawerOpen &&
      baselineSnapshot !== "" &&
      computeDraftKey() !== baselineSnapshot,
  );

  const pairRemainingSecs = $derived.by(() => {
    if (!pairSession) return 0;
    const diff = Math.ceil((pairSession.expires_at_ms - pairNowMs) / 1000);
    return diff > 0 ? diff : 0;
  });

  const autofillBudgetPct = $derived.by(() => {
    if (!autofillReceipt || autofillReceipt.max_bytes <= 0) return 0;
    return Math.min(
      100,
      Math.max(1, Math.round((autofillReceipt.size_bytes / autofillReceipt.max_bytes) * 1000) / 10),
    );
  });

  function syncFormFromStore(): void {
    const cfg = vaultStore.syncConfig;
    webdavEnabled = cfg?.webdav_enabled === true;
    webdavEndpoint = cfg?.webdav_endpoint ?? "";
    webdavUsername = cfg?.webdav_username ?? "";
    webdavTlsPin = cfg?.webdav_tls_pinned_sha256 ?? "";
    webdavHasPassword = cfg?.webdav_has_password === true;
    webdavPassword = "";
    webdavError = null;
    baselineSnapshot = computeDraftKey();
  }

  function wipeTransientSensitiveState(): void {
    webdavPassword = "";
    webdavError = null;
    pairSession = null;
    pairError = null;
    peerDeviceId = "";
    peerDeviceName = "";
    peerPublicKey = "";
    peerFingerprint = "";
    autofillError = null;
    if (pairTimer) {
      clearInterval(pairTimer);
      pairTimer = null;
    }
  }

  const pairQr = $derived(
    pairSession && !fullMaskBlocked
      ? generateQrSvg(
          pairSession.pairing_uri,
          148,
          zh ? "离线公钥指纹配对二维码" : "Offline public key pairing QR",
        )
      : null,
  );

  $effect(() => {
    if (appState.syncChannelDrawerOpen && !appState.locked && !appState.privacyCurtainActive) {
      untrack(() => syncFormFromStore());
    } else {
      wipeTransientSensitiveState();
    }
  });

  $effect(() => {
    if (pairSession && appState.syncChannelDrawerOpen) {
      if (!pairTimer) {
        pairNowMs = Date.now();
        pairTimer = setInterval(() => {
          pairNowMs = Date.now();
          if (pairSession && pairNowMs > pairSession.expires_at_ms) {
            pairSession = null;
            if (pairTimer) {
              clearInterval(pairTimer);
              pairTimer = null;
            }
          }
        }, 1000);
      }
    } else if (pairTimer) {
      clearInterval(pairTimer);
      pairTimer = null;
    }
  });

  async function saveWebdavConfig(): Promise<void> {
    webdavError = null;
    const ep = webdavEndpoint.trim();
    if (webdavEnabled && !ep.toLowerCase().startsWith("https://")) {
      webdavError = zh
        ? "启用 WebDAV 必须使用 HTTPS 端点（严禁明文 HTTP）"
        : "HTTPS endpoint is required when WebDAV is enabled";
      return;
    }
    const pin = webdavTlsPin.trim().toLowerCase();
    if (pin && !/^[0-9a-f]{64}$/.test(pin)) {
      webdavError = zh
        ? "TLS 证书指纹 Pin 必须为 64 位小写十六进制 SHA-256"
        : "TLS SHA-256 pin must be 64 lowercase hex characters";
      return;
    }
    webdavSaving = true;
    try {
      const updated = await updateSyncChannelConfig({
        webdav_enabled: webdavEnabled,
        webdav_endpoint: ep,
        webdav_username: webdavUsername.trim(),
        webdav_password: webdavPassword.length > 0 ? webdavPassword : undefined,
        webdav_tls_pinned_sha256: pin,
      });
      if (hasTauriRuntime()) {
        await getSyncConfig().catch(() => {});
      }
      webdavHasPassword = updated.webdav_has_password === true;
      webdavPassword = "";
      baselineSnapshot = computeDraftKey();
      confirmDiscardOpen = false;
      showToast(zh ? "WebDAV 加密通道配置已保存" : "WebDAV channel config saved");
    } catch (err) {
      webdavError = extractSyncIpcError(
        err,
        zh ? "保存 WebDAV 通道配置失败" : "Failed to save WebDAV config",
      );
    } finally {
      webdavSaving = false;
    }
  }

  async function clearWebdavPassword(): Promise<void> {
    webdavError = null;
    webdavSaving = true;
    try {
      await updateSyncChannelConfig({ clear_webdav_password: true });
      if (hasTauriRuntime()) {
        await getSyncConfig().catch(() => {});
      }
      webdavHasPassword = false;
      webdavPassword = "";
      baselineSnapshot = computeDraftKey();
      showToast(zh ? "已清除已加密保存的 WebDAV 口令" : "Stored WebDAV password cleared");
    } catch (err) {
      webdavError = extractSyncIpcError(
        err,
        zh ? "清除 WebDAV 口令失败" : "Failed to clear WebDAV password",
      );
    } finally {
      webdavSaving = false;
    }
  }

  async function handleGeneratePairCode(): Promise<void> {
    pairError = null;
    if (fullMaskBlocked) {
      pairError = zh
        ? "当前处于全防窥遮蔽模式，请先切回标准掩码再生成配对码"
        : "Blocked in full privacy mask mode";
      showPrivacyMaskBlockedToast("生成配对码", "Generate pairing code");
      return;
    }
    pairBusy = true;
    try {
      pairSession = await createLanPairSession(180);
      pairNowMs = Date.now();
    } catch (err) {
      if (isPrivacyMaskBlockedError(err)) {
        pairError = zh ? "全防窥遮蔽模式已阻断配对码生成" : "Blocked by full privacy mask";
        showPrivacyMaskBlockedToast("生成配对码", "Generate pairing code");
      } else {
        pairError = extractSyncIpcError(err, zh ? "生成配对码失败" : "Failed to generate pair session");
      }
    } finally {
      pairBusy = false;
    }
  }

  async function copyPairingUri(): Promise<void> {
    if (!pairSession || appState.locked) return;
    if (fullMaskBlocked) {
      pairError = zh ? "全防窥遮蔽模式已阻断复制配对 URI" : "Clipboard copy blocked in full privacy mask";
      showPrivacyMaskBlockedToast("复制配对码", "Copy pairing URI");
      return;
    }
    try {
      const res = await privateCopy({
        text: pairSession.pairing_uri,
        target_field: "pairing_uri",
        action: "private_copy",
        context: "system",
        ttl_secs: 30,
      });
      if (!res) {
        showToast(zh ? "剪贴板写入失败，未签发租约" : "Clipboard write failed");
        return;
      }
      claimClipboardLease("sync:pairing-uri", 30_000, zh ? "离线配对 URI" : "Offline pairing URI");
      showToast(zh ? "已复制一次性配对 URI（30s 自动清空，不含主密钥）" : "Copied single-use pairing URI (30s auto-clear)");
    } catch {
      showToast(zh ? "剪贴板写入失败" : "Clipboard write failed");
    }
  }

  async function handleConfirmPair(): Promise<void> {
    pairError = null;
    if (!pairSession) {
      pairError = zh ? "请先生成一次性配对码" : "Generate a pairing session first";
      return;
    }
    if (!peerDeviceId.trim() || !peerDeviceName.trim() || !peerPublicKey.trim() || !peerFingerprint.trim()) {
      pairError = zh ? "请完整填写对端设备 ID、名称、Ed25519 公钥与核对指纹" : "Complete all peer fields";
      return;
    }
    confirmBusy = true;
    try {
      const peer = await confirmLanPair({
        pair_token: pairSession.pair_token,
        peer_device_id: peerDeviceId.trim(),
        peer_device_name: peerDeviceName.trim(),
        peer_public_key_b64: peerPublicKey.trim(),
        verified_fingerprint: peerFingerprint.trim(),
      });
      pairSession = null;
      peerDeviceId = "";
      peerDeviceName = "";
      peerPublicKey = "";
      peerFingerprint = "";
      if (hasTauriRuntime()) {
        await listSyncPeers().catch(() => {});
      }
      showToast(
        zh
          ? `已核对指纹并信任设备：${peer.device_name}`
          : `Verified and trusted peer: ${peer.device_name}`,
      );
    } catch (err) {
      pairError = extractSyncIpcError(
        err,
        zh ? "对端指纹核对或配对确认失败" : "Peer pairing confirmation failed",
      );
    } finally {
      confirmBusy = false;
    }
  }

  async function handleExportAutofill(): Promise<void> {
    autofillError = null;
    if (fullMaskBlocked) {
      autofillError = zh
        ? "当前处于全防窥遮蔽模式，已阻断移动端索引导出"
        : "Blocked in full privacy mask mode";
      showPrivacyMaskBlockedToast("导出索引", "Export index");
      return;
    }
    autofillBusy = true;
    try {
      const req = autofillOutputPath.trim() ? { output_path: autofillOutputPath.trim() } : {};
      autofillReceipt = await exportAutofillIndex(req);
      showToast(
        zh
          ? `已导出移动端索引（${autofillReceipt.entry_count} 条）`
          : `Exported mobile autofill index (${autofillReceipt.entry_count} entries)`,
      );
    } catch (err) {
      if (isPrivacyMaskBlockedError(err)) {
        autofillError = zh ? "全防窥遮蔽模式已阻断索引导出" : "Blocked by full privacy mask";
        showPrivacyMaskBlockedToast("导出索引", "Export index");
      } else {
        autofillError = extractSyncIpcError(err, zh ? "导出移动端索引失败" : "Failed to export autofill index");
      }
    } finally {
      autofillBusy = false;
    }
  }

  function jumpToConflictDiff(): void {
    closeSyncChannelDrawer();
    appState.settingsOpen = false;
    appState.consoleTab = "mcp";
    appState.consoleOpen = true;
    if (conflictIds.length > 0) {
      focusSyncConflict(conflictIds[0]);
    }
  }

  function formatBytes(bytes: number): string {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  }

  onMount(() => {
    const unregisterEsc = registerEscHandler("sync-channel-drawer", () => {
      if (!appState.syncChannelDrawerOpen) return false;
      requestCloseDrawer();
      return true;
    });
    const unregisterDirty = registerDirtyGuard(
      "sync-channel-drawer",
      zh ? "跨端同步通道配置" : "Sync Channel Settings",
      () => isWebdavDirty,
    );
    return () => {
      unregisterEsc();
      unregisterDirty();
    };
  });

  onDestroy(() => {
    wipeTransientSensitiveState();
  });
</script>

{#if appState.syncChannelDrawerOpen && !appState.locked && !appState.privacyCurtainActive}
  <div
    class="sc-backdrop"
    role="presentation"
    onclick={(e) => { if (e.target === e.currentTarget) requestCloseDrawer(); }}
  >
    <div
      bind:this={drawerEl}
      class="sc-drawer"
      data-sync-channel-drawer="true"
      role="dialog"
      aria-modal="true"
      tabindex="-1"
      aria-label={zh ? "跨端同步通道、扫码配对与移动端索引" : "Sync Channels, LAN Pairing and Mobile Index"}
    >
      <header class="sc-head">
        <div class="sc-head-l">
          <VaultIcon name="shield" size={16} />
          <div>
            <h3>{zh ? "跨端同步通道与移动端索引" : "Sync Channels & Mobile Index"}</h3>
            <div class="sc-sub f-mono">
              {zh ? "WebDAV 密文通道 · 离线公钥指纹配对 · 移动端加密索引" : "Encrypted WebDAV · Offline Public-Key Pair · Mobile Index"}
            </div>
          </div>
        </div>
        <button
          type="button"
          class="sc-close"
          onclick={requestCloseDrawer}
          aria-label={zh ? "关闭跨端同步抽屉" : "Close sync channel drawer"}
        >
          <VaultIcon name="close" size={14} />
        </button>
      </header>

      <div class="sc-body">
        {#if confirmDiscardOpen && isWebdavDirty}
          <div class="sc-discard-banner" role="alert" data-sc-discard-confirm="true">
            <span>{zh ? "存在未保存的 WebDAV 配置" : "Unsaved WebDAV changes"}</span>
            <div class="sc-discard-actions">
              <button type="button" class="btn btn-xs" onclick={() => { confirmDiscardOpen = false; }}>
                {zh ? "继续编辑" : "Keep Editing"}
              </button>
              <button type="button" class="btn btn-xs btn-gold" onclick={discardAndCloseDrawer}>
                {zh ? "放弃并关闭" : "Discard & Close"}
              </button>
            </div>
          </div>
        {/if}
        {#if (dirStatus?.pending_conflict_count ?? 0) > 0 || conflictIds.length > 0}
          {@const totalConflicts = Math.max(dirStatus?.pending_conflict_count ?? 0, conflictIds.length)}
          <div class="sc-conflict-banner" data-sync-conflict-banner="true" role="alert">
            <span class="f-mono">
              {zh
                ? `发现 ${totalConflicts} 项同步冲突 · 前往待审变更对比`
                : `${totalConflicts} pending sync conflict(s) · review diff`}
            </span>
            <button type="button" class="btn btn-xs btn-gold" title={zh ? "前往逐字段 Diff 裁决" : "Open field-by-field diff resolution"} onclick={jumpToConflictDiff}>
              {zh ? "前往对比" : "Review"}
            </button>
          </div>
        {/if}

        <!-- 区块一：本机云盘文件夹同步（推荐） -->
        <section class="sc-card" data-sync-cloud-dir="true">
          <div class="sc-card-head">
            <span class="sc-card-title">{zh ? "1. 本机云盘文件夹同步（推荐）" : "1. Local Cloud Folder Sync (Recommended)"}</span>
            <span class="sc-dir-pill f-mono" class:on={Boolean(dirStatus?.enabled && dirStatus?.sync_dir_path)}>
              {dirStatus?.enabled && dirStatus?.sync_dir_path
                ? (zh ? "端到端加密" : "E2E Encrypted")
                : (zh ? "未配置" : "Not Set")}
            </span>
          </div>
          <p class="sc-note">
            {zh
              ? "选择您电脑上的 OneDrive / iCloud / Dropbox / 同步盘文件夹，金库仅向其中写入端到端加密碎片，云盘无法读取任何内容。"
              : "Pick your OneDrive / iCloud / Dropbox / sync folder. Only end-to-end encrypted fragments are written."}
          </p>

          {#if dirStatus?.sync_dir_path}
            <div class="sc-dir-meta f-mono">
              <div class="sc-path">{dirStatus.sync_dir_path}</div>
              <div>
                {zh ? `最近同步：${formatSyncTime(dirStatus.last_sync_at_ms)}` : `Last sync: ${formatSyncTime(dirStatus.last_sync_at_ms)}`} ·
                {zh ? `可信设备 ${dirStatus.trusted_peer_count} 台` : `${dirStatus.trusted_peer_count} trusted peer(s)`}
              </div>
            </div>
          {/if}

          {#if cloudDirHealthNotice}
            <div class="sc-dir-warn" data-health-state={dirStatus?.health_state ?? "idle"} role="status">
              <span>{cloudDirHealthNotice}</span>
              <div class="sc-dir-warn-acts">
                {#if dirStatus?.health_state === "dir_offline" || dirStatus?.health_state === "permission_denied"}
                  <button type="button" class="btn btn-xs" onclick={() => void pickCloudSyncFolder()}>
                    {zh ? "重新选择" : "Reselect"}
                  </button>
                {/if}
                <button type="button" class="btn btn-xs" onclick={() => void runCloudDirSyncNow()}>
                  {dirStatus?.health_state === "partial_fragments_waiting"
                    ? (zh ? "立即重试" : "Retry Now")
                    : (zh ? "重试" : "Retry")}
                </button>
              </div>
            </div>
          {/if}

          {#if dirError}
            <div class="sc-err f-mono" role="alert">{dirError}</div>
          {/if}

          <div class="sc-actions">
            <button
              type="button"
              class="btn btn-xs"
              disabled={dirBusy || fullMaskBlocked}
              onclick={() => void pickCloudSyncFolder()}
            >
              {dirBusy ? (zh ? "选择中" : "Picking") : (zh ? "选文件夹" : "Pick Dir")}
            </button>
            <button
              type="button"
              class="btn btn-xs btn-gold"
              disabled={dirSyncBusy || fullMaskBlocked || !dirStatus?.sync_dir_path}
              onclick={() => void runCloudDirSyncNow()}
            >
              {dirSyncBusy ? (zh ? "同步中" : "Syncing") : (zh ? "立即同步" : "Sync Now")}
            </button>
          </div>
        </section>

        <!-- 进阶折叠：自托管 WebDAV 服务器 -->
        <details class="sc-adv-details">
          <summary class="sc-adv-summary">
            {zh ? "进阶：自托管 WebDAV 服务器" : "Advanced: Self-hosted WebDAV Server"}
          </summary>
          <section class="sc-card">
            <div class="sc-card-head">
              <span class="sc-card-title">{zh ? "受控 WebDAV 加密通道" : "Controlled WebDAV Channel"}</span>
            <button
              type="button"
              class="sc-toggle f-mono"
              class:on={webdavEnabled}
              aria-pressed={webdavEnabled}
              onclick={() => { webdavEnabled = !webdavEnabled; }}
            >
              {webdavEnabled ? "ON" : "OFF"}
            </button>
          </div>
          <p class="sc-note">
            {zh
              ? "默认关闭。开启后仅通过 HTTPS 传输端到端加密分片，绝不上传明文数据库或主密钥。"
              : "Disabled by default. Transmits only end-to-end encrypted chunks over HTTPS."}
          </p>
          {#if webdavError}
            <div class="sc-err f-mono" role="alert">{webdavError}</div>
          {/if}
          <label class="sc-field">
            <span>{zh ? "HTTPS 端点 URL" : "HTTPS Endpoint"}</span>
            <input
              class="sc-input f-mono"
              type="url"
              bind:value={webdavEndpoint}
              placeholder="https://webdav.local/anchor-vault"
              autocomplete="off"
              spellcheck={false}
            />
          </label>
          <div class="sc-grid-2">
            <label class="sc-field">
              <span>{zh ? "用户名" : "Username"}</span>
              <input
                class="sc-input f-mono"
                type="text"
                bind:value={webdavUsername}
                placeholder="anchor-sync"
                autocomplete="off"
                spellcheck={false}
              />
            </label>
            <label class="sc-field">
              <span>
                {zh ? "访问口令（仅写入）" : "Password (write-only)"}
                {#if webdavHasPassword}
                  <em class="sc-badge f-mono">{zh ? "已加密保存" : "Encrypted"}</em>
                {/if}
              </span>
              <input
                class="sc-input f-mono"
                type="password"
                bind:value={webdavPassword}
                placeholder={webdavHasPassword
                  ? (zh ? "留空保持原口令不变" : "Leave blank to keep stored")
                  : (zh ? "输入 WebDAV 应用专用密码" : "App-specific password")}
                autocomplete="new-password"
              />
            </label>
          </div>
          <label class="sc-field">
            <span>{zh ? "可选 TLS 证书 SHA-256 指纹 Pin（64 位小写 hex）" : "Optional TLS SHA-256 Pin (64 hex)"}</span>
            <input
              class="sc-input f-mono"
              type="text"
              bind:value={webdavTlsPin}
              placeholder={zh ? "留空则使用系统根证书校验" : "Leave empty for system CA"}
              autocomplete="off"
              spellcheck={false}
            />
          </label>
          <div class="sc-actions">
            <button type="button" class="btn btn-xs btn-gold" title={zh ? "保存 WebDAV 加密通道配置" : "Save WebDAV channel configuration"} disabled={webdavSaving} onclick={() => void saveWebdavConfig()}>
              {webdavSaving ? (zh ? "保存中" : "Saving") : (zh ? "保存配置" : "Save Config")}
            </button>
            {#if webdavHasPassword}
              <button type="button" class="btn btn-xs" disabled={webdavSaving} onclick={() => void clearWebdavPassword()}>
                {zh ? "清除口令" : "Clear Password"}
              </button>
            {/if}
          </div>
          </section>
        </details>

        <!-- 区块二：首次新增设备离线配对 -->
        <section class="sc-card">
          <div class="sc-card-head">
            <span class="sc-card-title">{zh ? "2. 首次新增设备离线配对" : "2. First-Time Device Pairing"}</span>
            <button
              type="button"
              class="btn btn-xs btn-gold"
              title={zh ? "生成一次性离线公钥指纹配对码（180s 有效）" : "Generate single-use offline pairing code (180s TTL)"}
              disabled={pairBusy || fullMaskBlocked}
              onclick={() => void handleGeneratePairCode()}
            >
              {pairBusy ? (zh ? "生成中" : "Generating") : (zh ? "生成配对" : "Pair Code")}
            </button>
          </div>
          <p class="sc-note">
            {zh
              ? "仅首次添加新设备时核对离线公钥指纹二维码；日常数据经上方云盘文件夹或 WebDAV 加密通道自动交换。"
              : "Use only when adding a new device for the first time; daily data exchanges automatically via the cloud folder or WebDAV above."}
          </p>
          {#if pairError}
            <div class="sc-err f-mono" role="alert">{pairError}</div>
          {/if}
          {#if pairSession}
            <div class="sc-pair-box">
              {#if fullMaskBlocked}
                <div
                  class="sc-qr sc-qr-masked f-mono"
                  role="status"
                  aria-label={zh ? "全防窥态已遮蔽配对二维码" : "Pairing QR masked in full privacy mode"}
                >
                  {zh ? "全防窥已遮蔽" : "Masked"}
                </div>
              {:else if pairQr}
                <svg
                  class="sc-qr"
                  viewBox={`0 0 ${pairQr.viewBoxSize} ${pairQr.viewBoxSize}`}
                  width="148"
                  height="148"
                  shape-rendering="crispEdges"
                  role="img"
                  data-qr-version={pairQr.version}
                  data-qr-modules={pairQr.moduleCount}
                  aria-label={zh ? "离线公钥指纹配对二维码" : "Offline public key pairing QR"}
                >
                  <rect width={pairQr.viewBoxSize} height={pairQr.viewBoxSize} fill="#FFFFFF" />
                  <path d={pairQr.pathD} fill="#141210" />
                </svg>
              {/if}
              <div class="sc-pair-meta">
                <div class="sc-fp-row f-mono">
                  <span>{zh ? "本机指纹" : "Local FP"}</span>
                  <strong>{fullMaskBlocked ? "••••-••••" : pairSession.public_key_fingerprint}</strong>
                </div>
                <div class="sc-ttl f-mono">
                  {zh ? `剩余有效期 ${pairRemainingSecs}s · 单次消费` : `Expires in ${pairRemainingSecs}s · Single-use`}
                </div>
                <input
                  class="sc-input f-mono"
                  type="text"
                  readonly
                  value={fullMaskBlocked ? "••••••••••••••••••••••••" : pairSession.pairing_uri}
                  aria-label="Pairing URI"
                />
                <button
                  type="button"
                  class="btn btn-xs"
                  disabled={fullMaskBlocked}
                  onclick={() => void copyPairingUri()}
                >
                  {zh ? "复制配对 URI" : "Copy Pairing URI"}
                </button>
              </div>
            </div>

            <div class="sc-sub-head f-mono">{zh ? "核对对端指纹并完成信任绑定" : "Verify Peer Fingerprint & Trust"}</div>
            <div class="sc-grid-2">
              <label class="sc-field">
                <span>{zh ? "对端 Device ID" : "Peer Device ID"}</span>
                <input class="sc-input f-mono" type="text" bind:value={peerDeviceId} placeholder="mobile-device-01" autocomplete="off" spellcheck={false} />
              </label>
              <label class="sc-field">
                <span>{zh ? "对端设备名称" : "Peer Device Name"}</span>
                <input class="sc-input f-mono" type="text" bind:value={peerDeviceName} placeholder="Pixel / iPhone" autocomplete="off" spellcheck={false} />
              </label>
            </div>
            <label class="sc-field">
              <span>{zh ? "对端 Ed25519 公钥（Base64）" : "Peer Ed25519 Public Key (Base64)"}</span>
              <input class="sc-input f-mono" type="text" bind:value={peerPublicKey} autocomplete="off" spellcheck={false} />
            </label>
            <label class="sc-field">
              <span>{zh ? "人工核对的对端指纹（如 A1B2-C3D4-E5F6-7890）" : "Verified Peer Fingerprint"}</span>
              <input class="sc-input f-mono" type="text" bind:value={peerFingerprint} placeholder="A1B2-C3D4-E5F6-7890" autocomplete="off" spellcheck={false} />
            </label>
            <div class="sc-actions">
              <button type="button" class="btn btn-xs btn-gold" title={zh ? "核对对端指纹并信任该设备" : "Verify peer fingerprint and trust device"} disabled={confirmBusy} onclick={() => void handleConfirmPair()}>
                {confirmBusy ? (zh ? "核对中" : "Verifying") : (zh ? "信任设备" : "Trust Peer")}
              </button>
            </div>
          {/if}
        </section>

        <!-- 区块三：移动端 autofill_index.enc 导出 -->
        <section class="sc-card">
          <div class="sc-card-head">
            <span class="sc-card-title">{zh ? "3. 移动端 AutoFill 加密索引" : "3. Mobile AutoFill Index"}</span>
            <button
              type="button"
              class="btn btn-xs btn-gold"
              title={zh ? "导出移动端加密自动填充索引" : "Export encrypted mobile autofill index"}
              disabled={autofillBusy}
              onclick={() => void handleExportAutofill()}
            >
              {autofillBusy ? (zh ? "导出中" : "Exporting") : (zh ? "导出索引" : "Export Index")}
            </button>
          </div>
          <p class="sc-note">
            {zh
              ? "使用独立派生密钥加密，体积小于 10 MiB，仅含活跃账号密码与可选 TOTP，排除恢复码/CVV/邮件正文。"
              : "Encrypted with an isolated key, under 10 MiB, active logins and optional TOTP only."}
          </p>
          {#if fullMaskBlocked}
            <div class="sc-warn f-mono" role="alert" data-error-code="PRIVACY_MASK_BLOCKED" style="display:flex;align-items:center;justify-content:space-between;gap:8px;">
              <span>
                {zh
                  ? "当前处于全防窥遮蔽态，移动端索引导出已自动锁定。"
                  : "Full privacy mask active: mobile index export is blocked."}
              </span>
              <button
                type="button"
                class="btn btn-xs"
                onclick={() => setMaskingMode("head_tail")}
              >
                {zh ? "解除防窥" : "Unmask"}
              </button>
            </div>
          {/if}
          {#if autofillError}
            <div class="sc-err f-mono" role="alert">{autofillError}</div>
          {/if}
          <label class="sc-field">
            <span>{zh ? "自定义输出路径（留空默认写入数据目录 mobile/autofill_index.enc）" : "Custom Output Path (blank for default)"}</span>
            <input
              class="sc-input f-mono"
              type="text"
              bind:value={autofillOutputPath}
              placeholder={zh ? "留空使用默认安全路径" : "Leave blank for default safe path"}
              autocomplete="off"
              spellcheck={false}
            />
          </label>
          {#if autofillReceipt}
            <div class="sc-receipt">
              <div class="sc-receipt-row f-mono">
                <VaultIcon name="check" size={13} />
                <span>
                  {zh
                    ? `活跃凭据 ${autofillReceipt.entry_count} 条 · ${formatBytes(autofillReceipt.size_bytes)} / ${formatBytes(autofillReceipt.max_bytes)}`
                    : `${autofillReceipt.entry_count} active entries · ${formatBytes(autofillReceipt.size_bytes)} / ${formatBytes(autofillReceipt.max_bytes)}`}
                </span>
              </div>
              <div class="sc-bar-track" aria-label="10 MiB budget">
                <div class="sc-bar-fill" style={`width: ${autofillBudgetPct}%`}></div>
              </div>
              <div class="sc-path f-mono" title={autofillReceipt.output_path}>{autofillReceipt.output_path}</div>
            </div>
          {/if}
        </section>
      </div>
    </div>
  </div>
{/if}

<style>
  .sc-backdrop {
    position: fixed;
    inset: 0;
    z-index: 195;
    background: rgba(8, 10, 15, 0.48);
    display: flex;
    justify-content: flex-end;
  }
  .sc-drawer {
    width: min(520px, 94vw);
    height: 100%;
    background: var(--bg-1);
    border-left: 1px solid var(--l-2);
    display: flex;
    flex-direction: column;
    color: var(--t-1);
  }
  .sc-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 14px 16px;
    border-bottom: 1px solid var(--l-1);
  }
  .sc-head-l {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .sc-head h3 {
    margin: 0;
    font-size: 14px;
    font-weight: 600;
  }
  .sc-sub {
    font-size: 11px;
    color: var(--t-3);
    margin-top: 2px;
  }
  .sc-close {
    border: 1px solid var(--l-2);
    background: transparent;
    color: var(--t-2);
    width: 28px;
    height: 28px;
    border-radius: 6px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
  }
  .sc-body {
    flex: 1;
    overflow-y: auto;
    padding: 14px 16px 24px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .sc-discard-banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 8px 12px;
    border-radius: 7px;
    border: 1px solid var(--warn);
    background: var(--act);
    font-size: 11.5px;
    color: var(--t-1);
  }
  .sc-discard-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }
  .sc-conflict-banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 10px 12px;
    border-radius: 8px;
    border: 1px solid var(--warn);
    background: var(--act);
    font-size: 11px;
  }
  .sc-card {
    border: 1px solid var(--l-1);
    background: var(--bg-0);
    border-radius: 8px;
    padding: 12px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .sc-card-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .sc-card-title {
    font-size: 12.5px;
    font-weight: 600;
  }
  .sc-note {
    margin: 0;
    font-size: 11.5px;
    line-height: 1.45;
    color: var(--t-3);
  }
  .sc-toggle {
    padding: 2px 10px;
    border-radius: 999px;
    border: 1px solid var(--l-2);
    background: transparent;
    color: var(--t-2);
    font-size: 11px;
    cursor: pointer;
  }
  .sc-toggle.on {
    border-color: var(--gold);
    background: var(--act);
    color: var(--gold);
  }
  .sc-field {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 11px;
    color: var(--t-2);
  }
  .sc-input {
    width: 100%;
    box-sizing: border-box;
    padding: 6px 8px;
    border-radius: 6px;
    border: 1px solid var(--l-2);
    background: var(--bg-in);
    color: var(--t-1);
    font-size: 11.5px;
  }
  .sc-grid-2 {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 8px;
  }
  .sc-badge {
    font-style: normal;
    margin-left: 6px;
    padding: 1px 6px;
    border-radius: 4px;
    font-size: 10px;
    background: var(--act);
    color: var(--ok);
  }
  .sc-actions {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-top: 2px;
  }
  .sc-err {
    padding: 6px 8px;
    border-radius: 6px;
    background: var(--bg-0);
    border: 1px solid var(--err);
    color: var(--err);
    font-size: 11px;
  }
  .sc-warn {
    padding: 6px 8px;
    border-radius: 6px;
    background: var(--bg-0);
    border: 1px solid var(--warn);
    color: var(--warn);
    font-size: 11px;
  }
  .sc-pair-box {
    display: flex;
    gap: 12px;
    align-items: flex-start;
    padding: 8px;
    border-radius: 6px;
    border: 1px solid var(--l-1);
  }
  .sc-qr {
    flex-shrink: 0;
    display: block;
    background: #FFFFFF;
    border-radius: 4px;
    border: 1px solid var(--l-2);
  }
  .sc-qr-masked {
    width: 148px;
    height: 148px;
    display: flex;
    align-items: center;
    justify-content: center;
    background: var(--bg-0);
    color: var(--t-3);
    font-size: 11px;
    text-align: center;
  }
  .sc-pair-meta {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .sc-fp-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 11px;
  }
  .sc-ttl {
    font-size: 10.5px;
    color: var(--gold);
  }
  .sc-sub-head {
    font-size: 11px;
    color: var(--t-2);
    margin-top: 4px;
  }
  .sc-receipt {
    padding: 8px;
    border-radius: 6px;
    border: 1px solid var(--l-1);
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .sc-receipt-row {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    color: var(--ok);
  }
  .sc-bar-track {
    height: 5px;
    border-radius: 999px;
    background: var(--l-1);
    overflow: hidden;
  }
  .sc-bar-fill {
    height: 100%;
    background: var(--gold);
  }
  .sc-path {
    font-size: 10.5px;
    color: var(--t-3);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .sc-dir-pill {
    font-size: 10.5px;
    padding: 1px 7px;
    border-radius: 4px;
    border: 1px solid var(--l-2);
    color: var(--t-3);
  }
  .sc-dir-pill.on {
    border-color: var(--ok);
    color: var(--ok);
  }
  .sc-dir-meta {
    display: flex;
    flex-direction: column;
    gap: 3px;
    padding: 7px 9px;
    border-radius: 6px;
    border: 1px solid var(--l-1);
    background: var(--bg-1);
    font-size: 11px;
    color: var(--t-2);
    font-variant-numeric: tabular-nums;
  }
  .sc-dir-warn {
    padding: 8px 10px;
    border-radius: 6px;
    border: 1px solid var(--warn);
    background: var(--bg-1);
    color: var(--warn);
    font-size: 11.5px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .sc-dir-warn-acts {
    display: flex;
    gap: 6px;
  }
  .sc-adv-details {
    border: 1px solid var(--l-1);
    border-radius: 8px;
    background: var(--bg-2);
    padding: 8px 10px;
  }
  .sc-adv-summary {
    cursor: pointer;
    font-size: 12px;
    font-weight: 600;
    color: var(--t-2);
    user-select: none;
  }
  .sc-adv-details .sc-card {
    margin-top: 8px;
    border: none;
    padding: 0;
  }
</style>
