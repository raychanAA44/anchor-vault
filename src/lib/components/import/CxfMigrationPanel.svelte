<!-- Anchor Vault · FIDO CXF v1.0 两步无损迁移面板（导入向导内嵌，零新 IPC；离开/防窥/锁屏即清零） -->
<script lang="ts">
  import { onDestroy, onMount, untrack } from "svelte";
  import { appState, showToast } from "../../stores/appState.svelte";
  import { hasTauriRuntime } from "../../stores/vaultStore.svelte";
  import { cxfExport, cxfImport, extractR6ErrorMessage, passkeyList, R6_PREVIEW_HINT } from "../../ipc/r6Bridge";
  import { EquilibriumSweep } from "../../shared-ux/shared-ui";
  import type { CxfExportResponse, CxfImportResponse, PasskeyDto } from "../../generated/ipcTypes";
  import VernierTabs from "../shared/VernierTabs.svelte";
  import VaultIcon from "../VaultIcon.svelte";

  let {
    active = true,
    initialDirection = "import",
  }: {
    active?: boolean;
    initialDirection?: "import" | "export";
  } = $props();

  const zh = $derived(appState.lang === "zh");
  const isPreview = $derived(!hasTauriRuntime());
  const fullMask = $derived(appState.mask || appState.maskingMode === "full");

  let direction = $state<"import" | "export">("import");
  $effect(() => {
    const init = initialDirection;
    untrack(() => {
      direction = init;
      step = 1;
    });
  });
  let step = $state<1 | 2>(1);
  let busy = $state(false);
  let err = $state<string | null>(null);
  let ok = $state<string | null>(null);
  let announce = $state("");
  let importPayload = $state("");
  let importPass = $state("");
  let importResult = $state<CxfImportResponse | null>(null);
  let exportPass = $state("");
  let exportResult = $state<CxfExportResponse | null>(null);
  let passkeys = $state<PasskeyDto[]>([]);
  let passkeyLoading = $state(false);
  let sweepActive = $state(false);
  let sweepKey = $state(0);
  let runSeq = 0;

  const dirItems = $derived([
    { key: "import", label: zh ? "迁入 CXF" : "Import CXF" },
    { key: "export", label: zh ? "导出 CXF" : "Export CXF" },
  ]);

  const payloadPreview = $derived.by(() => {
    const text = importPayload.trim();
    if (!text) return { chars: 0, json: false, keys: 0 };
    try {
      const parsed: unknown = JSON.parse(text);
      const keys = parsed && typeof parsed === "object" && !Array.isArray(parsed)
        ? Object.keys(parsed as Record<string, unknown>).length : 0;
      return { chars: text.length, json: true, keys };
    } catch {
      return { chars: text.length, json: false, keys: 0 };
    }
  });
  function invalidate(): void {
    runSeq += 1;
    busy = false;
    passkeyLoading = false;
  }

  function clearAll(): void {
    invalidate();
    importPayload = "";
    importPass = "";
    exportPass = "";
    importResult = null;
    exportResult = null;
    passkeys = [];
    err = null;
    ok = null;
    announce = "";
    sweepActive = false;
    step = 1;
  }
  function report(message: string): void {
    ok = message;
    announce = message;
  }
  function fireSweep(): void {
    sweepKey += 1;
    sweepActive = true;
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

  function setDirection(next: "import" | "export"): void {
    if (direction === next) return;
    direction = next;
    clearAll();
    if (next === "export") void loadPasskeys();
  }
  async function loadPasskeys(): Promise<void> {
    if (isPreview || fullMask || appState.locked) return;
    const seq = runSeq;
    passkeyLoading = true;
    try {
      const list = await passkeyList({});
      if (seq !== runSeq) return;
      passkeys = list;
    } catch (raw) {
      if (seq !== runSeq) return;
      err = extractR6ErrorMessage(raw, zh ? "Passkey 清单加载失败" : "Passkey list failed");
    } finally {
      if (seq === runSeq) passkeyLoading = false;
    }
  }

  function onFilePicked(event: Event): void {
    if (fullMask || appState.locked) return;
    const input = event.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    if (!file) return;
    const seq = runSeq;
    const reader = new FileReader();
    reader.onload = () => {
      if (seq !== runSeq || fullMask || appState.locked) return;
      importPayload = String(reader.result ?? "");
      importResult = null;
      err = null;
      report(zh ? `已载入 ${file.name} · ${importPayload.length} 字符` : `Loaded ${file.name} · ${importPayload.length} chars`);
    };
    reader.onerror = () => { err = zh ? "读取本地文件失败" : "Failed to read local file"; };
    reader.readAsText(file);
    input.value = "";
  }

  function goStep(next: 1 | 2): void {
    if (fullMask || appState.locked) return;
    err = null;
    if (next === 1) {
      invalidate();
      importResult = null;
      exportResult = null;
      ok = null;
      announce = "";
      sweepActive = false;
      step = 1;
      return;
    }
    ok = null;
    announce = "";
    if (direction === "import") {
      if (payloadPreview.chars === 0) { err = zh ? "请粘贴或载入 CXF JSON 内容" : "Paste or load CXF JSON content first"; return; }
    } else if (!exportPass) {
      err = zh ? "请输入临时加密导出口令" : "Enter temporary export passphrase";
      return;
    }
    step = 2;
  }

  function resetFlow(): void {
    const dir = direction;
    clearAll();
    if (dir === "export") void loadPasskeys();
  }

  async function executeImport(): Promise<void> {
    if (busy || fullMask || appState.locked) return;
    const payload = importPayload;
    const pass = importPass;
    if (!payload.trim()) { err = zh ? "请粘贴或载入 CXF JSON 内容" : "Paste or load CXF JSON content first"; return; }
    const seq = ++runSeq;
    busy = true;
    err = null;
    ok = null;
    announce = "";
    importResult = null;
    sweepActive = false;
    importPayload = "";
    importPass = "";
    try {
      const res = await cxfImport({ payload, passphrase: pass || undefined });
      if (seq !== runSeq) return;
      importResult = res;
      report(zh ? `导入完成 · 账号 ${res.accounts_imported} · 条目 ${res.items_imported}` : `Imported · accounts ${res.accounts_imported} · items ${res.items_imported}`);
      fireSweep();
      showToast(zh ? "CXF 导入完成，审计回执已生成" : "CXF import complete; audit receipt recorded");
    } catch (raw) {
      if (seq !== runSeq) return;
      err = extractR6ErrorMessage(raw, zh ? "CXF 导入失败" : "CXF import failed");
    } finally {
      if (seq === runSeq) busy = false;
    }
  }

  async function executeExport(): Promise<void> {
    if (busy || fullMask || appState.locked) return;
    const pwd = exportPass;
    if (!pwd) { err = zh ? "请输入临时加密导出口令" : "Enter temporary export passphrase"; return; }
    const seq = ++runSeq;
    busy = true;
    err = null;
    ok = null;
    announce = "";
    exportResult = null;
    sweepActive = false;
    exportPass = "";
    try {
      const res = await cxfExport({ passphrase: pwd });
      if (seq !== runSeq) return;
      exportResult = res;
      report(zh ? `导出包已生成 · 账号 ${res.accounts_exported} · 条目 ${res.items_exported} · Passkey ${res.passkeys_exported}` : `Export ready · accounts ${res.accounts_exported} · items ${res.items_exported} · passkeys ${res.passkeys_exported}`);
      fireSweep();
      showToast(zh ? "CXF 导出包已生成" : "CXF export archive ready");
    } catch (raw) {
      if (seq !== runSeq) return;
      err = extractR6ErrorMessage(raw, zh ? "CXF 导出失败" : "CXF export failed");
    } finally {
      if (seq === runSeq) busy = false;
    }
  }

  function downloadArchive(): void {
    if (fullMask || appState.locked) return;
    const text = exportResult?.encrypted_archive;
    if (!text) return;
    const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "anchor-vault-cxf.json";
    a.click();
    URL.revokeObjectURL(url);
  }

  function onVisibilityChange(): void {
    if (typeof document !== "undefined" && document.hidden) clearAll();
  }
  $effect(() => {
    if (appState.locked || fullMask || !active) clearAll();
  });
  onMount(() => {
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => document.removeEventListener("visibilitychange", onVisibilityChange);
  });
  onDestroy(() => { clearAll(); });
</script>

<div class="cw-panel" data-cxf-migration>
  <EquilibriumSweep active={sweepActive} triggerKey={sweepKey} theme={appState.theme} />
  <div class="cw-dir-row">
    <VernierTabs items={dirItems} activeKey={direction} onSelect={(k) => { setDirection(k === "export" ? "export" : "import"); }} ariaLabel={zh ? "CXF 迁移方向" : "CXF migration direction"} size="compact" />
    <span class="cw-badge f-mono">FIDO CXF v1.0</span>
  </div>
  {#if isPreview}<div class="cw-note f-mono" role="status">{R6_PREVIEW_HINT}</div>{/if}
  {#if !fullMask && !appState.locked}
    <div class="cw-steps" aria-label={zh ? "迁移步骤" : "Migration steps"}>

      <button type="button" class="cw-step" class:is-on={step === 1} aria-current={step === 1 ? "step" : undefined} onclick={() => goStep(1)}>
        <span class="f-mono">1</span><span>{zh ? "载入与预览" : "Load & preview"}</span>
      </button>
      <span class="cw-step-sep f-mono" aria-hidden="true">→</span>
      <button type="button" class="cw-step" class:is-on={step === 2} aria-current={step === 2 ? "step" : undefined} disabled={step === 1} onclick={() => goStep(2)}>
        <span class="f-mono">2</span><span>{zh ? "执行与审计回执" : "Execute & audit receipt"}</span>
      </button>
    </div>

    {#if err}<div class="cw-err f-mono" role="alert">{err}</div>{/if}
    {#if ok}<div class="cw-ok f-mono" role="status" aria-live="polite">{ok}</div>{/if}

    {#if step === 1}
      {#if direction === "import"}
        <section class="cw-card">
          <div class="cw-card-title">{zh ? "载入 FIDO CXF v1.0 JSON" : "Load FIDO CXF v1.0 JSON"}</div>
          <div class="cw-hint">{zh ? "支持 Apple Passwords / 1Password / Proton Pass 导出的 CXF JSON 文件，或直接粘贴文本；载荷仅驻留组件内存。" : "Load a CXF JSON exported from Apple Passwords / 1Password / Proton Pass, or paste text. Payload stays in component memory only."}</div>
          <input class="cw-file" type="file" accept=".json,application/json" onchange={onFilePicked} aria-label={zh ? "选择 CXF JSON 文件" : "Pick CXF JSON file"} />
          <textarea class="cw-input f-mono" bind:value={importPayload} rows="5" placeholder={zh ? "粘贴 CXF JSON 载荷" : "Paste CXF JSON payload"} autocomplete="off" spellcheck={false}></textarea>
          {#if payloadPreview.chars > 0}
            <div class="cw-preview f-mono" aria-live="polite">
              {zh
                ? `预览 · ${payloadPreview.chars} 字符 · JSON ${payloadPreview.json ? `可解析（顶层字段 ${payloadPreview.keys}）` : "待后端校验"}`
                : `Preview · ${payloadPreview.chars} chars · JSON ${payloadPreview.json ? `parsed (${payloadPreview.keys} top-level keys)` : "to be validated by backend"}`}
            </div>
          {/if}
          <label class="cw-field">
            <span>{zh ? "CXF 加密口令（可选）" : "CXF passphrase (optional)"}</span>
            <input class="cw-input f-mono" type="password" bind:value={importPass} autocomplete="off" placeholder={zh ? "若导出包已加密请填写" : "Required if the archive is encrypted"} />
          </label>
        </section>
        <div class="cw-actions">
          <button type="button" class="btn btn-xs btn-gold" disabled={busy || payloadPreview.chars === 0} onclick={() => goStep(2)}>{zh ? "下一步：核对并执行" : "Next: review & execute"}</button>
        </div>
      {:else}
        <section class="cw-card">
          <div class="cw-card-title">{zh ? "生成 FIDO CXF v1.0 导出包" : "Build FIDO CXF v1.0 export"}</div>
          <div class="cw-hint">{zh ? "导出内容含账号、密码、TOTP、备注、自定义字段与 Passkey，临时口令仅用于本次加密。" : "Exports accounts, passwords, TOTP, notes, custom fields and passkeys; the temporary passphrase encrypts this run only."}</div>
          <div class="cw-preview f-mono" aria-live="polite">
            {passkeyLoading ? (zh ? "正在读取 Passkey 清单…" : "Loading passkeys…") : zh ? `待导出 Passkey · ${passkeys.length} 项` : `Passkeys to export · ${passkeys.length}`}
          </div>
          {#if passkeys.length > 0}
            <div class="cw-passkeys">
              {#each passkeys as pk (pk.id)}
                <div class="cw-passkey f-mono">{pk.rp_id} · {pk.user_name}</div>
              {/each}
            </div>
          {/if}
          <label class="cw-field">
            <span>{zh ? "临时加密导出口令（必填）" : "Temporary export passphrase (required)"}</span>
            <input class="cw-input f-mono" type="password" bind:value={exportPass} autocomplete="off" placeholder={zh ? "执行后立即清零" : "Zeroed right after execution"} />
          </label>
        </section>
        <div class="cw-actions">
          <button type="button" class="btn btn-xs btn-gold" disabled={busy || exportPass.length === 0} onclick={() => goStep(2)}>{zh ? "下一步：核对并执行" : "Next: review & execute"}</button>
        </div>
      {/if}
    {:else}
      <section class="cw-card">
        <div class="cw-card-title">{zh ? "步骤 2 · 执行与审计回执" : "Step 2 · Execute & audit receipt"}</div>
        {#if direction === "import"}
          {#if !importResult}
            <div class="cw-preview f-mono">
              {zh
                ? `待导入 · ${payloadPreview.chars} 字符 · JSON ${payloadPreview.json ? "结构可解析" : "交由后端校验"} · 口令 ${importPass ? "已填写" : "未填写"}`
                : `Pending import · ${payloadPreview.chars} chars · JSON ${payloadPreview.json ? "parsed" : "backend-validated"} · passphrase ${importPass ? "set" : "none"}`}
            </div>
          {/if}
          <div class="cw-actions">
            <button type="button" class="btn btn-xs btn-gold" disabled={busy || fullMask || appState.locked} onclick={() => void executeImport()}>{busy ? (zh ? "导入中…" : "Importing…") : (zh ? "执行 CXF 导入" : "Run CXF import")}</button>
            <button type="button" class="btn btn-xs" disabled={busy} onclick={resetFlow}>{zh ? "重新开始" : "Start over"}</button>
          </div>
          {#if importResult}
            <div class="cw-receipt" aria-live="polite">
              <div class="cw-meta f-mono">
                {zh
                  ? `账号 ${importResult.accounts_imported} · 条目 ${importResult.items_imported} · Passkey ${importResult.passkeys_imported} · 密码 ${importResult.passwords_imported} · 动态码 ${importResult.totp_imported} · 备注 ${importResult.notes_imported} · 自定义字段 ${importResult.custom_fields_imported} · 新建实体 ${importResult.entities_created}`
                  : `accounts ${importResult.accounts_imported} · items ${importResult.items_imported} · passkeys ${importResult.passkeys_imported} · passwords ${importResult.passwords_imported} · totp ${importResult.totp_imported} · notes ${importResult.notes_imported} · custom fields ${importResult.custom_fields_imported} · entities created ${importResult.entities_created}`}
              </div>
              <div class="cw-meta f-mono">{zh ? "审计回执" : "Audit receipt"} · seq {importResult.audit_seq} · {importResult.audit_entry_hash}</div>
            </div>
          {/if}
        {:else}
          {#if !exportResult}
            <div class="cw-preview f-mono">
              {zh ? `待导出 · 临时口令已设置 · Passkey ${passkeys.length} 项` : `Pending export · passphrase set · ${passkeys.length} passkeys`}
            </div>
          {/if}
          <div class="cw-actions">
            <button type="button" class="btn btn-xs btn-gold" disabled={busy || fullMask || appState.locked} onclick={() => void executeExport()}>{busy ? (zh ? "导出中…" : "Exporting…") : (zh ? "执行 CXF 导出" : "Run CXF export")}</button>
            <button type="button" class="btn btn-xs" disabled={busy} onclick={resetFlow}>{zh ? "重新开始" : "Start over"}</button>
          </div>
          {#if exportResult}
            <div class="cw-receipt" aria-live="polite">
              <div class="cw-meta f-mono">
                {zh
                  ? `账号 ${exportResult.accounts_exported} · 条目 ${exportResult.items_exported} · Passkey ${exportResult.passkeys_exported} · 生成于 ${fmtTime(exportResult.generated_at)}`
                  : `accounts ${exportResult.accounts_exported} · items ${exportResult.items_exported} · passkeys ${exportResult.passkeys_exported} · generated ${fmtTime(exportResult.generated_at)}`}
              </div>
              <div class="cw-meta f-mono">{zh ? "审计回执" : "Audit receipt"} · seq {exportResult.audit_seq} · {exportResult.audit_entry_hash}</div>
              <div class="cw-actions">
                <button type="button" class="btn btn-xs btn-gold" disabled={fullMask || appState.locked} onclick={downloadArchive}>{zh ? "纯本地下载 JSON" : "Download JSON locally"}</button>
              </div>
              <pre class="cw-pre f-mono">{exportResult.encrypted_archive}</pre>
            </div>
          {/if}
        {/if}
      </section>
    {/if}
  {:else}
    <div class="cw-blocked" role="alert">
      <VaultIcon name="lock" size={13} />
      <span>{zh ? "全防窥 / 锁定态已拦截 CXF 载荷、导出与明文预览；退出后重新载入" : "Full-mask / locked state blocks CXF payloads, export and plaintext preview"}</span>
    </div>
  {/if}
  <div class="cw-live f-mono" role="status" aria-live="polite">{announce}</div>
</div>

<style>
  .cw-panel { position: relative; flex: 1; min-height: 0; overflow-y: auto; overflow-x: hidden; padding: 10px 12px 16px; display: flex; flex-direction: column; gap: 10px; }
  .cw-dir-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; border-bottom: 1px solid var(--l-1); flex-wrap: wrap; }
  .cw-badge { font-size: 10.5px; color: var(--gold); background: var(--act); border-radius: 6px; padding: 2px 7px; white-space: nowrap; }
  .cw-note, .cw-hint, .cw-preview, .cw-meta, .cw-err, .cw-ok, .cw-live { font-size: 11.5px; line-height: 1.5; overflow-wrap: anywhere; }
  .cw-note { color: var(--t-4); }
  .cw-hint { color: var(--t-3); }
  .cw-preview, .cw-meta { color: var(--t-2); }
  .cw-err { color: var(--err); }
  .cw-ok { color: var(--ok); }
  .cw-live { color: var(--t-3); }
  .cw-live:empty { display: none; }
  .cw-steps { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .cw-step { display: inline-flex; align-items: center; gap: 6px; border: 1px solid var(--l-1); border-radius: 8px; background: var(--bg-2); color: var(--t-3); font-size: 12px; line-height: 1.45; padding: 5px 9px; cursor: pointer; font-family: var(--font-sans); }
  .cw-step.is-on { border-color: var(--l-g); background: var(--act); color: var(--gold); font-weight: 600; }
  .cw-step:disabled { cursor: default; opacity: 0.65; }
  .cw-step-sep { color: var(--t-4); font-size: 11px; }
  .cw-card { display: flex; flex-direction: column; gap: 8px; border-top: 1px solid var(--l-1); padding-top: 10px; min-width: 0; }
  .cw-card-title { font-size: 12.5px; font-weight: 600; color: var(--t-1); line-height: 1.45; }
  .cw-file { font-size: 11.5px; color: var(--t-3); min-width: 0; }
  .cw-input { border: 1px solid transparent; border-radius: 7px; background: var(--bg-in); color: var(--t-1); font-size: 12px; padding: 6px 10px; outline: none; width: 100%; min-width: 0; min-height: 32px; resize: vertical; overflow-wrap: anywhere; transition: border-color 140ms ease; }
  .cw-input:focus { border-color: var(--gold); }
  .cw-field { display: flex; flex-direction: column; gap: 4px; font-size: 11.5px; color: var(--t-3); line-height: 1.45; }
  .cw-passkeys { display: flex; flex-direction: column; gap: 2px; max-height: 112px; overflow-y: auto; border-radius: 7px; background: var(--bg-in); padding: 6px 8px; }
  .cw-passkey { font-size: 11px; color: var(--t-2); line-height: 1.5; overflow-wrap: anywhere; }
  .cw-actions { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; }
  .cw-receipt { display: flex; flex-direction: column; gap: 6px; border-radius: 8px; background: var(--bg-in); padding: 8px 10px; min-width: 0; }
  .cw-pre { font-size: 11px; color: var(--t-2); line-height: 1.5; overflow-wrap: anywhere; white-space: pre-wrap; margin: 0; max-height: 180px; overflow: auto; }
  .cw-blocked { display: flex; align-items: flex-start; gap: 7px; border-radius: 8px; background: var(--act); color: var(--t-1); padding: 10px 11px; font-size: 12px; line-height: 1.5; }
</style>
