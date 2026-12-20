<!-- Anchor Vault · 设置抽屉同步与高级导出区段（拆自 SettingsPanel，状态由父组件绑定持有） -->
<script lang="ts">
  import { untrack } from "svelte";
  import { appState, openSyncChannelDrawer, showToast } from "../../stores/appState.svelte";
  import { navigationStore, focusSyncConflict } from "../../stores/navigationStore.svelte";
  import { exportPortableArchive, getSyncConfig, updateSyncConfig, listSyncPeers, trustSyncPeer, exportSyncDelta, scanAndApplySync, pickFile, saveFile, pickFolder, revealInFolder, hasTauriRuntime, runColdGc, vaultStore } from "../../stores/vaultStore.svelte";
  import type { ExportPortableArchiveResponse, PortableArchiveFormat, SyncScanApplyResponse, SyncDeltaExportResponse } from "../../types";
  import { formatDisplayPath, t } from "../../i18n";
  interface Props {
    syncLoading: boolean; syncError: string | null; syncDeviceName: string; syncSaving: boolean;
    syncExportBusy: boolean; syncScanBusy: boolean; syncExportResult: SyncDeltaExportResponse | null;
    syncScanResult: SyncScanApplyResponse | null; gcBusy: boolean; gcError: string | null;
    paPath: string; paFormat: PortableArchiveFormat; paPass: string; paIncludeSecrets: boolean;
    paIncludeArchived: boolean; paBusy: boolean; paError: string | null; paResult: ExportPortableArchiveResponse | null;
    avExpPath: string; avResPath: string; capPath: string;
  }
  let { syncLoading = $bindable(), syncError = $bindable(), syncDeviceName = $bindable(), syncSaving = $bindable(), syncExportBusy = $bindable(), syncScanBusy = $bindable(), syncExportResult = $bindable(), syncScanResult = $bindable(), gcBusy = $bindable(), gcError = $bindable(), paPath = $bindable(), paFormat = $bindable(), paPass = $bindable(), paIncludeSecrets = $bindable(), paIncludeArchived = $bindable(), paBusy = $bindable(), paError = $bindable(), paResult = $bindable(), avExpPath = $bindable(), avResPath = $bindable(), capPath = $bindable() }: Props = $props();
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
  async function browsePickFolder(_target: "sync" | "whitelist"): Promise<void> {
    if (!hasTauriRuntime()) {
      showToast(appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent");
      return;
    }
    try {
      const res = await pickFolder({ title: t("native_pick_folder") });
      if (res.cancelled || !res.path) return;
      try {
        syncError = null;
        await updateSyncConfig({ sync_folder_path: res.path });
        showToast(t("sync_saved"));
      } catch (raw) {
        const err = raw as { message?: string };
        syncError = err.message ?? (appState.lang === "zh" ? "同步目录保存失败" : "Failed to save sync folder");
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
  function fmtBytes(n: number): string {
    if (!Number.isFinite(n) || n < 0) return "—";
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
    return `${(n / 1024 / 1024).toFixed(2)} MiB`;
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
  let wasOpen = false;
  $effect(() => {
    const open = navigationStore.activeDrawer === "settings";
    if (!open) { wasOpen = false; return; }
    if (wasOpen) return;
    wasOpen = true;
    untrack(() => {
      void refreshSync().catch(() => {});
    });
  });
</script>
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
<style>

  .st-path-row { display: flex; gap: 6px; align-items: stretch; }
  .st-path-row .st-input { flex: 1; min-width: 0; height: 32px; border-radius: 7px; }
  .st-path-row .btn { height: 32px; padding: 0 11px; border-radius: 7px; flex-shrink: 0; }
  .st-section { display: flex; flex-direction: column; gap: 8px; padding-bottom: 14px; border-bottom: 1px solid var(--l-1); }
  .st-section:last-child { border-bottom: none; padding-bottom: 0; }
  .st-sec-title { font-size: 13.5px; font-weight: 600; font-family: var(--font-serif); color: var(--t-1); letter-spacing: 0.01em; margin-bottom: 2px; }
  .st-row { display: flex; align-items: center; justify-content: space-between; min-height: 32px; gap: 8px; }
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
  }.st-toggle{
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
  }.st-toggle.on{
    color: var(--gold);
    background: var(--act);
    font-weight: 600;
  }
  .st-actions { display: flex; gap: 6px; margin-top: 4px; flex-wrap: wrap; }
  .st-actions .btn { border-radius: 7px; height: 28px; padding: 0 11px; }
  .st-sub-title { font-size: 11.5px; font-weight: 600; color: var(--t-3); letter-spacing: 0.03em; margin-top: 6px; line-height: 1.45; }
  .st-hint { font-size: 11.5px; color: var(--t-4); line-height: 1.45; overflow-wrap: anywhere; }
  .st-trunc { max-width: 170px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; display: inline-block; vertical-align: bottom; }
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

  .st-details { border: none; border-radius: 8px; background: var(--bg-in); padding: 6px 10px; }
  .st-summary { font-size: 11.5px; color: var(--t-2); cursor: pointer; line-height: 1.45; padding: 2px 0; }</style>
