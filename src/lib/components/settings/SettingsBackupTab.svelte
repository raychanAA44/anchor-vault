<!-- Anchor Vault · 设置抽屉备份页签（拆自 SettingsPanel，非跨页签状态本地持有） -->
<script lang="ts">
  import { appState, showToast } from "../../stores/appState.svelte";
  import { closeDrawer, navigationStore, openTravelShield, requestRecoverySovereignFocus } from "../../stores/navigationStore.svelte";
  import { createSnapshot, exportAvBackup, exportOfflineCapsule, pickFile, saveFile, revealInFolder, hasTauriRuntime, listSnapshots, lockVault, restoreAvBackup, rollbackSnapshot, vaultStore } from "../../stores/vaultStore.svelte";
  import type { ExportOfflineCapsuleResponse, ExportAvBackupResponse, RollbackSnapshotResponse } from "../../types";
  import { t } from "../../i18n";
  import DiagnosticExportPanel from "./DiagnosticExportPanel.svelte";
  import SettingsR6PasskeyCxfSection from "./SettingsR6PasskeyCxfSection.svelte";
  interface Props {
    avExpPath: string; avResPath: string; capPath: string; paPath: string; pulseSection: string | null;
  }
  let { avExpPath = $bindable(), avResPath = $bindable(), capPath = $bindable(), paPath = $bindable(), pulseSection }: Props = $props();
  // 备份 / 快照 / 胶囊本地状态（原父壳下沉）
  let snapBusy = $state(false), snapError = $state<string | null>(null), snapOk = $state<string | null>(null);
  let rollbackTargetId = $state<string | null>(null), rollbackPass = $state(""), rollbackConfirm = $state(false);
  let rollbackBusy = $state(false), rollbackResult = $state<RollbackSnapshotResponse | null>(null);
  let avExpPass = $state(""), avExpIncludeCold = $state(true), avExpBusy = $state(false);
  let avExpError = $state<string | null>(null), avExpResult = $state<ExportAvBackupResponse | null>(null);
  let avResMode = $state<"passphrase" | "recovery_phrase">("passphrase"), avResPass = $state(""), avResPhrase = $state("");
  let avResConfirm = $state(false), avResBusy = $state(false), avResError = $state<string | null>(null);
  let avResDevice = $state<string | null>(null), avResCount = $state<number | null>(null);
  let capMaster = $state(""), capPhrase = $state(""), capTotp = $state(false);
  let capBusy = $state(false), capPreviewBusy = $state(false), capError = $state<string | null>(null);
  let capResult = $state<ExportOfflineCapsuleResponse | null>(null);
  // 锁屏或关闭抽屉时立即清零敏感口令输入，防止明文残留。
  $effect(() => {
    if (appState.locked || navigationStore.activeDrawer !== "settings") {
      rollbackPass = "";
      avExpPass = "";
      avResPass = "";
      avResPhrase = "";
      capMaster = "";
      capPhrase = "";
      rollbackTargetId = null;
      rollbackConfirm = false;
      avResConfirm = false;
    }
  });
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
  async function revealPath(path: string): Promise<void> {
    const p = path.trim();
    if (!p || !hasTauriRuntime()) return;
    try {
      await revealInFolder({ path: p });
    } catch {
      // 打开失败不阻断，保留路径供手查。
    }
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

  export async function doRestoreAv(): Promise<void> {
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
</script>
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
        <div class="st-hint f-mono" role="note">
          {appState.lang === "zh"
            ? "安全边界：覆盖当前主金库需在锁屏态验密执行；点击下方按钮将立即落锁并进入锁屏恢复入口。"
            : "Safety guard: overwriting the active vault requires locked-state verification. Click below to lock and continue on the Lock Screen."}
        </div>
        <div class="st-actions">
          <button
            class="btn btn-xs btn-gold"
            disabled={avResBusy}
            onclick={() => {
              avResPass = "";
              avResPhrase = "";
              avResError = null;
              closeDrawer(false);
              if (hasTauriRuntime()) {
                void lockVault().catch(() => {});
              }
              appState.locked = true;
              showToast(appState.lang === "zh" ? "已安全落锁，请在锁屏下方选择「从 .avbackup 恢复」" : "Vault locked; choose Restore from .avbackup on the Lock Screen");
            }}
          >{appState.lang === "zh" ? "锁定并前往锁屏还原" : "Lock & restore on Lock Screen"}</button>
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
      <SettingsR6PasskeyCxfSection />
      <div class="st-r6-guide">
        <button type="button" class="st-guide-line" onclick={() => { appState.page = "vault"; requestRecoverySovereignFocus(); }}>{appState.lang === "zh" ? "Shamir M-of-N / 家庭共享子库 → 找回抽屉 · 主权容灾分页" : "Shamir M-of-N / family share → Recovery drawer · sovereign tab"}</button>
        <button type="button" class="st-guide-line" onclick={() => { closeDrawer(false); openTravelShield(); }}>{appState.lang === "zh" ? "Travel Mode 过境物理瘦身 → 顶栏过境盾牌" : "Travel Mode physical slimming → top bar Travel Shield"}</button>
      </div>
<style>

  .st-path-row { display: flex; gap: 6px; align-items: stretch; }
  .st-path-row .st-input { flex: 1; min-width: 0; height: 32px; border-radius: 7px; }
  .st-path-row .btn { height: 32px; padding: 0 11px; border-radius: 7px; flex-shrink: 0; }
  .st-section { display: flex; flex-direction: column; gap: 8px; padding-bottom: 14px; border-bottom: 1px solid var(--l-1); }
  .st-section:last-child { border-bottom: none; padding-bottom: 0; }
  .st-r6-guide { display: flex; flex-direction: column; gap: 4px; }
  .st-guide-line { border: 1px solid var(--l-1); border-radius: 7px; background: transparent; color: var(--t-2); font-size: 11.5px; line-height: 1.45; padding: 6px 10px; text-align: left; cursor: pointer; transition: background-color 140ms ease, border-color 140ms ease; }
  .st-guide-line:hover { background: var(--hov); border-color: var(--gold); }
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
  .st-snap-item { display: flex; flex-direction: column; gap: 4px; padding: 7px 0; border-top: 1px solid var(--l-1); }
  .st-snap-meta { font-size: 11.5px; color: var(--t-4); line-height: 1.45; overflow-wrap: anywhere; }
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
  .st-err { font-size: 11.5px; color: var(--err); line-height: 1.45; overflow-wrap: anywhere; }

  .st-details { border: none; border-radius: 8px; background: var(--bg-in); padding: 6px 10px; }
  /* WO-UX-U3-03 · 渐进增强：仅支持 interpolate-size 的内核启用 details 折展呼吸，旧内核瞬开瞬闭 */
  @supports (interpolate-size: allow-keywords) {
    @media (prefers-reduced-motion: no-preference) {
      .st-details::details-content {
        block-size: 0;
        opacity: 0;
        overflow: clip;
        transition:
          block-size var(--av-t2, 165ms) var(--ease-vault),
          opacity var(--av-t2, 165ms) var(--ease-vault),
          content-visibility var(--av-t2, 165ms) allow-discrete;
      }
      .st-details[open]::details-content {
        block-size: auto;
        opacity: 1;
      }
    }
  }
  .st-summary { font-size: 11.5px; color: var(--t-2); cursor: pointer; line-height: 1.45; padding: 2px 0; }
  .diff-pulse { box-shadow: inset 2px 0 0 var(--gold); background: var(--act); }
  .st-snap-line { display: flex; align-items: center; gap: 8px; min-height: 28px; }
  .st-snap-time { font-size: 0.84rem; color: var(--t-1); white-space: nowrap; font-variant-numeric: tabular-nums; }
  .st-snap-kind { font-size: 0.82rem; color: var(--t-3); flex: 1; }
  .st-snap-size { font-size: 0.8rem; color: var(--t-4); white-space: nowrap; font-variant-numeric: tabular-nums; }</style>
