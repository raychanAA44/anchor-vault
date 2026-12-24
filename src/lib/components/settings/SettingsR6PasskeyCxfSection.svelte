<!-- Anchor Vault · R6 设置备份页签折叠区：原生 Passkey 托管与 FIDO CXF v1.0 迁移（默认收起，敏感输出离开即清零） -->
<script lang="ts">
  import { onDestroy, untrack } from "svelte";
  import { appState, showToast } from "../../stores/appState.svelte";
  import { navigationStore } from "../../stores/navigationStore.svelte";
  import { hasTauriRuntime, privateCopy } from "../../stores/vaultStore.svelte";
  import {
    cxfExport,
    cxfImport,
    extractR6ErrorMessage,
    passkeyCreate,
    passkeyDelete,
    passkeyList,
    passkeySignAssertion,
    R6_PREVIEW_HINT,
  } from "../../ipc/r6Bridge";
  import type {
    CxfExportResponse,
    CxfImportResponse,
    PasskeyAssertionDto,
    PasskeyDto,
  } from "../../generated/ipcTypes";

  const zh = $derived(appState.lang === "zh");
  const isPreview = $derived(!hasTauriRuntime());
  const fullMask = $derived(appState.maskingMode === "full" || appState.mask);

  let open = $state(false);
  let busy = $state(false);
  let err = $state<string | null>(null);
  let ok = $state<string | null>(null);

  // Passkey 列表与新建
  let items = $state<PasskeyDto[]>([]);
  let filterRp = $state("");
  let newEntityId = $state("");
  let newRpId = $state("");
  let newRpName = $state("");
  let newUserName = $state("");
  let newAlg = $state(-7);
  let newTransports = $state("internal");
  let deleteTarget = $state<string | null>(null);
  let signOrigin = $state("");
  let signChallenge = $state("");
  let signResult = $state<PasskeyAssertionDto | null>(null);

  // CXF 导出与导入
  let exportPass = $state("");
  let exportResult = $state<CxfExportResponse | null>(null);
  let importPayload = $state("");
  let importPass = $state("");
  let importResult = $state<CxfImportResponse | null>(null);

  function clearSensitive(): void {
    exportPass = "";
    exportResult = null;
    importPayload = "";
    importPass = "";
    importResult = null;
    signResult = null;
    signChallenge = "";
  }

  function clearAll(): void {
    clearSensitive();
    items = [];
    deleteTarget = null;
    err = null;
    ok = null;
  }

  // 锁屏即清空全部本地敏感缓冲，避免明文滞留
  $effect(() => {
    if (appState.locked) clearAll();
  });

  // ⌘K 直达该设置段时自动展开并按需刷新 Passkey 列表
  $effect(() => {
    if (
      navigationStore.activeDrawer === "settings" &&
      navigationStore.settingsFocusSection === "r6-passkey-cxf" &&
      !appState.locked
    ) {
      untrack(() => {
        if (!open) {
          open = true;
          if (items.length === 0 && !isPreview) void refreshList();
        }
      });
    }
  });

  onDestroy(() => clearSensitive());

  function toggleOpen(): void {
    open = !open;
    if (!open) clearSensitive();
    if (open && items.length === 0 && !isPreview) void refreshList();
  }

  function algLabel(alg: number): string {
    if (alg === -7) return "ES256";
    if (alg === -8) return "Ed25519";
    return zh ? "其他算法" : "Other";
  }

  function fmtTime(ms?: number): string {
    if (!ms) return "—";
    try {
      const d = new Date(ms);
      const p = (x: number) => String(x).padStart(2, "0");
      return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
    } catch {
      return String(ms);
    }
  }

  async function refreshList(): Promise<void> {
    err = null;
    try {
      items = await passkeyList(filterRp.trim() ? { rp_id: filterRp.trim() } : {});
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "加载失败" : "Load failed");
    }
  }

  async function createPasskey(): Promise<void> {
    if (busy) return;
    if (!newRpId.trim() || !newRpName.trim() || !newUserName.trim()) {
      err = zh ? "请填写依赖方标识、名称与用户名" : "Enter relying party id, name and user name";
      return;
    }
    busy = true;
    err = null;
    ok = null;
    try {
      const created = await passkeyCreate({
        entity_id: newEntityId.trim() || undefined,
        rp_id: newRpId.trim(),
        rp_name: newRpName.trim(),
        user_name: newUserName.trim(),
        cose_alg: newAlg,
        transports: newTransports.split(",").map((s) => s.trim()).filter(Boolean),
      });
      ok = zh ? `已托管 · ${created.user_name}` : `Hosted · ${created.user_name}`;
      await refreshList();
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "新建失败" : "Create failed");
    } finally {
      busy = false;
    }
  }

  async function signWith(item: PasskeyDto): Promise<void> {
    if (busy) return;
    if (!signOrigin.trim() || !signChallenge.trim()) {
      err = zh ? "请先填写来源与挑战值" : "Enter origin and challenge first";
      return;
    }
    busy = true;
    err = null;
    try {
      signResult = await passkeySignAssertion({
        passkey_id: item.id,
        origin: signOrigin.trim(),
        rp_id: item.rp_id,
        challenge: signChallenge.trim(),
      });
      signChallenge = "";
      ok = zh ? `签名完成 · 计数 ${signResult.sign_count}` : `Signed · count ${signResult.sign_count}`;
      await refreshList();
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "签名失败" : "Sign failed");
    } finally {
      busy = false;
    }
  }

  async function removePasskey(id: string): Promise<void> {
    if (busy) return;
    busy = true;
    err = null;
    try {
      await passkeyDelete({ passkey_id: id });
      deleteTarget = null;
      ok = zh ? "已删除" : "Deleted";
      await refreshList();
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "删除失败" : "Delete failed");
    } finally {
      busy = false;
    }
  }

  async function doExport(): Promise<void> {
    if (busy || fullMask) return;
    if (!exportPass) {
      err = zh ? "请输入临时加密导出口令" : "Enter temporary export passphrase";
      return;
    }
    busy = true;
    err = null;
    ok = null;
    const pwd = exportPass;
    exportPass = "";
    try {
      exportResult = await cxfExport({ passphrase: pwd });
      ok = zh
        ? `已生成加密归档 · 账号 ${exportResult.accounts_exported} · 条目 ${exportResult.items_exported}`
        : `Encrypted archive ready · accounts ${exportResult.accounts_exported} · items ${exportResult.items_exported}`;
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "导出失败" : "Export failed");
    } finally {
      busy = false;
    }
  }

  function downloadArchive(): void {
    const text = exportResult?.encrypted_archive;
    if (!text) return;
    const blob = new Blob([text], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "anchor-vault-cxf.json";
    a.click();
    URL.revokeObjectURL(url);
  }

  async function copyArchive(): Promise<void> {
    const text = exportResult?.encrypted_archive;
    if (!text) return;
    try {
      await privateCopy({ text }, zh ? "已复制加密归档" : "Encrypted archive copied");
    } catch {
      showToast(zh ? "复制失败" : "Copy failed");
    }
  }

  function loadImportFile(event: Event): void {
    const file = (event.target as HTMLInputElement).files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      importPayload = String(reader.result ?? "");
    };
    reader.readAsText(file);
  }

  async function doImport(): Promise<void> {
    if (busy) return;
    if (!importPayload.trim()) {
      err = zh ? "请粘贴或载入 CXF 内容" : "Paste or load CXF content first";
      return;
    }
    busy = true;
    err = null;
    ok = null;
    const payload = importPayload;
    const pwd = importPass;
    importPayload = "";
    importPass = "";
    try {
      importResult = await cxfImport({ payload, passphrase: pwd || undefined });
      ok = zh
        ? `导入完成 · 密钥 ${importResult.passkeys_imported} · 密码 ${importResult.passwords_imported} · 动态码 ${importResult.totp_imported} · 备注 ${importResult.notes_imported}`
        : `Imported · passkeys ${importResult.passkeys_imported} · passwords ${importResult.passwords_imported} · codes ${importResult.totp_imported} · notes ${importResult.notes_imported}`;
      await refreshList();
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "导入失败" : "Import failed");
    } finally {
      busy = false;
    }
  }
</script>

<section class="r6-sec" data-section="r6-passkey-cxf">
  <button type="button" class="r6-head" onclick={toggleOpen} aria-expanded={open}>
    <span class="r6-title">{zh ? "通行密钥与跨库迁移" : "Passkeys & CXF migration"}</span>
    <span class="f-mono r6-go">{open ? "—" : "+"}</span>
  </button>

  {#if open}
    <div class="r6-body">
      {#if isPreview}
        <div class="r6-hint f-mono" role="status">{R6_PREVIEW_HINT} · {zh ? "预览只读" : "Preview read-only"}</div>
      {/if}
      {#if fullMask}
        <div class="r6-hint f-mono" role="alert">{zh ? "全防窥模式下已禁用导出等高敏操作" : "High-sensitivity actions are disabled in full shield mode"}</div>
      {/if}
      {#if err}
        <div class="r6-err f-mono" role="alert">{err}</div>
      {/if}
      {#if ok}
        <div class="r6-hint f-mono" role="status">{ok}</div>
      {/if}

      <div class="r6-sub">{zh ? "原生通行密钥托管" : "Native passkey hosting"}</div>
      <div class="r6-row">
        <input class="r6-input f-mono" bind:value={filterRp} placeholder={zh ? "按依赖方标识筛选" : "Filter by relying party"} autocomplete="off" spellcheck={false} />
        <button type="button" class="btn btn-xs" onclick={() => void refreshList()} disabled={busy || isPreview}>{zh ? "刷新" : "Refresh"}</button>
      </div>
      {#if items.length === 0}
        <div class="r6-hint f-mono">{zh ? "暂无已托管通行密钥" : "No hosted passkeys"}</div>
      {:else}
        {#each items as item (item.id)}
          <div class="r6-item">
            <div class="r6-item-line">
              <span class="r6-badge f-mono">{algLabel(item.cose_alg)}</span>
              <span class="r6-item-main">{item.rp_name} · {item.user_name}</span>
            </div>
            <div class="r6-meta f-mono">
              {zh ? "依赖方" : "Relying party"} {item.rp_id} · {zh ? "签名计数" : "Sign count"} {item.sign_count} ·
              {zh ? "最后使用" : "Last used"} {fmtTime(item.last_used_at)}
            </div>
            <div class="r6-actions">
              <button type="button" class="btn btn-xs" onclick={() => void signWith(item)} disabled={busy || isPreview || fullMask}>{zh ? "签名验证" : "Sign"}</button>
              {#if deleteTarget === item.id}
                <button type="button" class="btn btn-xs btn-gold" onclick={() => void removePasskey(item.id)} disabled={busy}>{zh ? "确认删除" : "Confirm delete"}</button>
                <button type="button" class="btn btn-xs" onclick={() => { deleteTarget = null; }}>{zh ? "取消" : "Cancel"}</button>
              {:else}
                <button type="button" class="btn btn-xs" onclick={() => { deleteTarget = item.id; }} disabled={isPreview}>{zh ? "删除" : "Delete"}</button>
              {/if}
            </div>
          </div>
        {/each}
      {/if}
      {#if signResult}
        <div class="r6-meta f-mono">
          {zh ? "最近签名" : "Latest signature"} · {signResult.signature_b64u.slice(0, 24)}… · {zh ? "计数" : "Count"} {signResult.sign_count}
        </div>
      {/if}

      <label class="r6-field">
        <span>{zh ? "签名来源与挑战值" : "Sign origin & challenge"}</span>
        <div class="r6-row">
          <input class="r6-input f-mono" bind:value={signOrigin} placeholder="https://example.com" autocomplete="off" spellcheck={false} />
          <input class="r6-input f-mono" bind:value={signChallenge} placeholder={zh ? "挑战值" : "Challenge"} autocomplete="off" spellcheck={false} />
        </div>
      </label>

      <label class="r6-field">
        <span>{zh ? "新建托管（绑定实体可选）" : "New host (optional entity binding)"}</span>
        <div class="r6-grid">
          <input class="r6-input f-mono" bind:value={newRpId} placeholder={zh ? "依赖方标识" : "Relying party id"} autocomplete="off" spellcheck={false} />
          <input class="r6-input f-mono" bind:value={newRpName} placeholder={zh ? "依赖方名称" : "Relying party name"} autocomplete="off" spellcheck={false} />
          <input class="r6-input f-mono" bind:value={newUserName} placeholder={zh ? "用户名" : "User name"} autocomplete="off" spellcheck={false} />
          <input class="r6-input f-mono" bind:value={newEntityId} placeholder={zh ? "实体标识（可选）" : "Entity id (optional)"} autocomplete="off" spellcheck={false} />
          <select class="r6-input f-mono" bind:value={newAlg} aria-label={zh ? "算法" : "Algorithm"}>
            <option value={-7}>ES256</option>
            <option value={-8}>Ed25519</option>
          </select>
          <input class="r6-input f-mono" bind:value={newTransports} placeholder={zh ? "传输方式（逗号分隔）" : "Transports (comma separated)"} autocomplete="off" spellcheck={false} />
        </div>
      </label>
      <div class="r6-actions">
        <button type="button" class="btn btn-xs btn-gold" onclick={() => void createPasskey()} disabled={busy || isPreview}>{zh ? "新建托管" : "Create"}</button>
      </div>

      <div class="r6-sub">{zh ? "FIDO CXF v1.0 无损跨库迁移 · 导出" : "FIDO CXF v1.0 migration · Export"}</div>
      <label class="r6-field">
        <span>{zh ? "临时加密导出口令（必填）" : "Temporary export passphrase (required)"}</span>
        <input class="r6-input f-mono" type="password" bind:value={exportPass} autocomplete="new-password" disabled={fullMask} />
      </label>
      <div class="r6-actions">
        <button type="button" class="btn btn-xs btn-gold" onclick={() => void doExport()} disabled={busy || isPreview || fullMask || !exportPass}>{zh ? "生成加密归档" : "Generate archive"}</button>
        {#if exportResult}
          <button type="button" class="btn btn-xs" onclick={() => void copyArchive()}>{zh ? "复制归档" : "Copy"}</button>
          <button type="button" class="btn btn-xs" onclick={downloadArchive}>{zh ? "保存文件" : "Save file"}</button>
        {/if}
      </div>
      {#if exportResult}
        <textarea class="r6-textarea f-mono" readonly value={exportResult.encrypted_archive} rows="6" aria-label={zh ? "加密归档" : "Encrypted archive"}></textarea>
        <div class="r6-meta f-mono">{zh ? "关闭或锁屏将立即清空口令与归档" : "Closing or locking clears passphrase and archive now"}</div>
      {/if}

      <div class="r6-sub">{zh ? "FIDO CXF v1.0 无损跨库迁移 · 导入" : "FIDO CXF v1.0 migration · Import"}</div>
      <label class="r6-field">
        <span>{zh ? "CXF 内容（粘贴或载入文件）" : "CXF content (paste or load file)"}</span>
        <div class="r6-row">
          <input class="r6-file f-mono" type="file" accept=".json,.txt" onchange={loadImportFile} />
        </div>
        <textarea class="r6-textarea f-mono" bind:value={importPayload} rows="5" autocomplete="off" spellcheck={false} placeholder={zh ? "粘贴 CXF JSON 或加密信封" : "Paste CXF JSON or encrypted envelope"}></textarea>
      </label>
      <label class="r6-field">
        <span>{zh ? "解密口令（可选）" : "Decrypt passphrase (optional)"}</span>
        <input class="r6-input f-mono" type="password" bind:value={importPass} autocomplete="current-password" />
      </label>
      <div class="r6-actions">
        <button type="button" class="btn btn-xs btn-gold" onclick={() => void doImport()} disabled={busy || isPreview || !importPayload.trim()}>{zh ? "原子导入" : "Import"}</button>
      </div>
      {#if importResult}
        <div class="r6-meta f-mono">
          {zh ? "明细" : "Detail"} · {zh ? "账号" : "Accounts"} {importResult.accounts_imported} · {zh ? "密钥" : "Passkeys"} {importResult.passkeys_imported} ·
          {zh ? "密码" : "Passwords"} {importResult.passwords_imported} · {zh ? "动态码" : "Codes"} {importResult.totp_imported} ·
          {zh ? "备注" : "Notes"} {importResult.notes_imported} · {zh ? "新建实体" : "Entities"} {importResult.entities_created}
        </div>
      {/if}
      {#if appState.locked}
        <div class="r6-hint f-mono" role="status">{zh ? "金库已锁定" : "Vault locked"}</div>
      {/if}
    </div>
  {/if}
</section>

<style>
  .r6-sec { display: flex; flex-direction: column; gap: 8px; padding-bottom: 14px; border-bottom: 1px solid var(--l-1); }
  .r6-head { width: 100%; display: flex; align-items: center; justify-content: space-between; border: none; border-radius: 8px; background: transparent; padding: 6px 8px; cursor: pointer; text-align: left; }
  .r6-head:hover { background: var(--hov); }
  .r6-title { font-size: 13.5px; font-weight: 600; font-family: var(--font-serif); color: var(--t-1); letter-spacing: 0.01em; line-height: 1.45; }
  .r6-go { font-size: 11.5px; color: var(--t-4); }
  .r6-body { display: flex; flex-direction: column; gap: 8px; }
  .r6-sub { font-size: 11.5px; font-weight: 600; color: var(--t-3); letter-spacing: 0.03em; margin-top: 6px; line-height: 1.45; }
  .r6-hint { font-size: 11.5px; color: var(--t-4); line-height: 1.45; overflow-wrap: anywhere; }
  .r6-err { font-size: 11.5px; color: var(--err); line-height: 1.45; overflow-wrap: anywhere; }
  .r6-meta { font-size: 11.5px; color: var(--t-4); line-height: 1.45; overflow-wrap: anywhere; }
  .r6-row { display: flex; gap: 6px; align-items: stretch; flex-wrap: wrap; }
  .r6-row .r6-input { flex: 1; min-width: 0; }
  .r6-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; }
  .r6-field { display: flex; flex-direction: column; gap: 4px; font-size: 11.5px; color: var(--t-3); line-height: 1.45; }
  .r6-input { border: 1px solid transparent; border-radius: 7px; background: var(--bg-in); color: var(--t-1); font-size: 12px; padding: 6px 10px; outline: none; min-height: 32px; min-width: 0; transition: border-color 140ms ease; }
  .r6-input:focus { border-color: var(--gold); }
  .r6-input:disabled { color: var(--t-4); }
  .r6-textarea { border: 1px solid transparent; border-radius: 7px; background: var(--bg-in); color: var(--t-1); font-size: 11.5px; padding: 8px 10px; outline: none; width: 100%; min-width: 0; resize: vertical; overflow-wrap: anywhere; transition: border-color 140ms ease; }
  .r6-textarea:focus { border-color: var(--gold); }
  .r6-file { flex: 1; min-width: 0; font-size: 11.5px; color: var(--t-3); }
  .r6-actions { display: flex; gap: 6px; flex-wrap: wrap; margin-top: 2px; }
  .r6-actions .btn { border-radius: 7px; height: 28px; padding: 0 11px; }
  .r6-actions .btn:disabled { background: var(--bg-in); color: var(--t-4); border-color: transparent; cursor: default; }
  .r6-item { display: flex; flex-direction: column; gap: 3px; padding: 7px 0; border-top: 1px solid var(--l-1); }
  .r6-item-line { display: flex; align-items: center; gap: 8px; min-height: 26px; min-width: 0; }
  .r6-badge { font-size: 10.5px; color: var(--gold); background: var(--act); border-radius: 6px; padding: 2px 7px; white-space: nowrap; }
  .r6-item-main { font-size: 12.5px; color: var(--t-1); flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
</style>
