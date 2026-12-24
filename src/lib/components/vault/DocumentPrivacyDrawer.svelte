<!-- WO-UX-D2-02 · 离线本地证件隐私抽屉（单右抽屉 activeDrawer=document_privacy）
     三项纯离线工具归位：EXIF 擦除 / 斜向水印 / 只读 SD-JWT 解码 + SpendSigningSheet 选择性披露核验。
     高敏载荷（Base64 / 水印结果 / SD-JWT 令牌与声明）仅抽屉开启未锁屏时挂载，
     关闭 / 切抽屉 / 锁屏 / 切后台隐藏 / 卸载瞬间原地清零；全防窥态禁止展示解码声明明文。 -->
<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import { appState } from "../../stores/appState.svelte";
  import { hasTauriRuntime } from "../../stores/vaultStore.svelte";
  import {
    closeDrawer,
    navigationStore,
    registerEscHandler,
  } from "../../stores/navigationStore.svelte";
  import {
    extractR6ErrorMessage,
    privacyApplyWatermark,
    privacyDecodeSdJwt,
    privacyStripImageMetadata,
    R6_PREVIEW_HINT,
  } from "../../ipc/r6Bridge";
  import type {
    PrivacyApplyWatermarkResponse,
    PrivacyDecodeSdJwtResponse,
    PrivacyStripImageMetadataResponse,
    WatermarkOutputFormat,
  } from "../../generated/ipcTypes";
  import { sharedOverlayCoordinator } from "../../shared-ux/shared-ui";
  import SpendSigningSheet, { type SpendSheetReceipt } from "../spend/SpendSigningSheet.svelte";
  import VaultIcon from "../VaultIcon.svelte";

  const OVERLAY_ID = "document-privacy-drawer";
  const zh = $derived(appState.lang === "zh");
  const isPreview = $derived(!hasTauriRuntime());
  const fullMask = $derived(Boolean(appState.mask || appState.maskingMode === "full"));
  const drawerOpen = $derived(
    navigationStore.activeDrawer === "document_privacy" && !appState.locked && !appState.privacyCurtainActive,
  );

  let drawerEl = $state<HTMLElement | null>(null);
  let busy = $state(false);
  let err = $state<string | null>(null);
  let ok = $state<string | null>(null);
  let sheetOpen = $state(false);

  // EXIF 擦除
  let stripFileName = $state("");
  let stripB64 = $state("");
  let stripResult = $state<PrivacyStripImageMetadataResponse | null>(null);

  // 斜向水印
  let watermarkText = $state("");
  let watermarkFormat = $state<WatermarkOutputFormat>("svg");
  let watermarkImageB64 = $state("");
  let watermarkResult = $state<PrivacyApplyWatermarkResponse | null>(null);

  // 只读 SD-JWT
  let sdToken = $state("");
  let sdResult = $state<PrivacyDecodeSdJwtResponse | null>(null);

  function clearSensitive(): void {
    stripFileName = "";
    stripB64 = "";
    stripResult = null;
    watermarkText = "";
    watermarkImageB64 = "";
    watermarkResult = null;
    sdToken = "";
    sdResult = null;
    sheetOpen = false;
  }

  function clearAll(): void {
    clearSensitive();
    err = null;
    ok = null;
    busy = false;
  }

  function closePrivacyDrawer(): void {
    clearAll();
    closeDrawer(true);
  }

  // 关闭 / 切换其他抽屉 / 锁屏瞬间全部清零（drawerOpen 派生自 activeDrawer，互斥切换即失活）。
  $effect(() => {
    if (!drawerOpen) clearAll();
  });

  $effect(() => {
    if (!drawerOpen) return;
    const tok = sharedOverlayCoordinator.pushOverlay({
      id: OVERLAY_ID,
      containerEl: drawerEl,
      triggersStageRetreat: false,
      onRequestClose: () => closePrivacyDrawer(),
    });
    const unregisterEsc = registerEscHandler(OVERLAY_ID, () => {
      closePrivacyDrawer();
      return true;
    });
    return () => {
      unregisterEsc();
      sharedOverlayCoordinator.popOverlay(OVERLAY_ID, tok);
    };
  });

  function onVisibilityChange(): void {
    if (document.hidden) clearAll();
  }

  onMount(() => {
    document.addEventListener("visibilitychange", onVisibilityChange);
  });

  onDestroy(() => {
    document.removeEventListener("visibilitychange", onVisibilityChange);
    clearAll();
  });

  function readFileAsB64(file: File, apply: (b64: string) => void): void {
    const reader = new FileReader();
    reader.onload = () => {
      const text = String(reader.result ?? "");
      const comma = text.indexOf(",");
      apply(comma >= 0 ? text.slice(comma + 1) : text);
    };
    reader.readAsDataURL(file);
  }

  function loadStripFile(event: Event): void {
    const file = (event.target as HTMLInputElement).files?.[0];
    if (!file) return;
    stripFileName = file.name;
    stripResult = null;
    readFileAsB64(file, (b64) => { stripB64 = b64; });
  }

  function loadWatermarkFile(event: Event): void {
    const file = (event.target as HTMLInputElement).files?.[0];
    if (!file) return;
    readFileAsB64(file, (b64) => { watermarkImageB64 = b64; });
  }

  async function doStrip(): Promise<void> {
    if (busy) return;
    if (!stripB64) {
      err = zh ? "请先选择本地图片" : "Select a local image first";
      return;
    }
    busy = true;
    err = null;
    ok = null;
    try {
      stripResult = await privacyStripImageMetadata({ image_b64: stripB64 });
      ok = zh ? `已剔除 ${stripResult.removed_items.length} 项敏感段` : `Removed ${stripResult.removed_items.length} sensitive segments`;
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "擦除失败，请确认图片格式" : "Strip failed; check image format");
    } finally {
      busy = false;
    }
  }

  function downloadB64(b64: string, mime: string, name: string): void {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    const blob = new Blob([bytes], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    a.click();
    URL.revokeObjectURL(url);
  }

  function downloadStripped(): void {
    if (!stripResult) return;
    const mime = stripResult.format.toLowerCase().includes("png") ? "image/png" : "image/jpeg";
    downloadB64(stripResult.stripped_image_b64, mime, "stripped-image");
  }

  async function doWatermark(): Promise<void> {
    if (busy) return;
    if (!watermarkText.trim()) {
      err = zh ? "请输入水印用途文字" : "Enter watermark text";
      return;
    }
    busy = true;
    err = null;
    ok = null;
    try {
      watermarkResult = await privacyApplyWatermark({
        text: watermarkText.trim(),
        image_b64: watermarkImageB64 || undefined,
        output_format: watermarkFormat,
      });
      ok = zh ? `水印已生成 · ${watermarkResult.width}×${watermarkResult.height}` : `Watermark ready · ${watermarkResult.width}×${watermarkResult.height}`;
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "生成失败" : "Generate failed");
    } finally {
      busy = false;
    }
  }

  function downloadWatermark(): void {
    if (!watermarkResult) return;
    if (watermarkResult.svg) {
      const blob = new Blob([watermarkResult.svg], { type: "image/svg+xml" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "watermark.svg";
      a.click();
      URL.revokeObjectURL(url);
      return;
    }
    if (watermarkResult.output_b64) {
      const mime = watermarkResult.format === "bmp" ? "image/bmp" : "image/png";
      downloadB64(watermarkResult.output_b64, mime, `watermark.${watermarkResult.format}`);
    }
  }

  async function doDecodeSd(): Promise<void> {
    if (busy) return;
    if (!sdToken.trim()) {
      err = zh ? "请粘贴凭证字符串" : "Paste credential token first";
      return;
    }
    busy = true;
    err = null;
    ok = null;
    const token = sdToken;
    sdToken = "";
    try {
      sdResult = await privacyDecodeSdJwt({ token });
      ok = zh
        ? `本地只读解码完成 · 已匹配 ${sdResult.matched_disclosure_count} 项`
        : `Local read-only decode done · matched ${sdResult.matched_disclosure_count}`;
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "解码失败，请检查字符串完整性" : "Decode failed; check token integrity");
    } finally {
      busy = false;
    }
  }

  async function sdConfirmViaSheet(): Promise<SpendSheetReceipt> {
    if (!sdResult) {
      throw new Error(zh ? "请先完成本地只读解码再核验" : "Decode locally before verification");
    }
    return {
      summary: zh
        ? `已匹配 ${sdResult.matched_disclosure_count} 项 · 全部匹配 ${sdResult.all_disclosures_matched ? "YES" : "NO"}`
        : `matched ${sdResult.matched_disclosure_count} · all matched ${sdResult.all_disclosures_matched ? "YES" : "NO"}`,
    };
  }

  function claimValueText(value: unknown): string {
    if (typeof value === "string") return value;
    try {
      return JSON.stringify(value);
    } catch {
      return String(value ?? "");
    }
  }
</script>

{#if drawerOpen}
  <div class="dpd-backdrop" role="presentation" onclick={closePrivacyDrawer}></div>
  <div
    bind:this={drawerEl}
    class="dpd-drawer"
    role="dialog"
    aria-modal="true"
    tabindex="-1"
    aria-label={zh ? "离线证件隐私工具箱" : "Offline document privacy toolbox"}
    data-document-privacy-drawer="true"
  >
    <header class="dpd-head">
      <div class="dpd-head-l">
        <span class="dpd-kicker f-mono">{zh ? "纯离线 · 零外连" : "OFFLINE · ZERO NETWORK"}</span>
        <h2>{zh ? "证件隐私工具箱" : "Document privacy toolbox"}</h2>
      </div>
      <button
        type="button"
        class="dpd-close"
        onclick={closePrivacyDrawer}
        aria-label={zh ? "关闭" : "Close"}
      >
        <VaultIcon name="close" size={14} />
      </button>
    </header>

    <div class="dpd-body">
      {#if isPreview}
        <div class="dpd-hint f-mono" role="status">{R6_PREVIEW_HINT} · {zh ? "预览只读" : "Preview read-only"}</div>
      {/if}
      {#if fullMask}
        <div class="dpd-hint f-mono" role="alert">
          {zh ? "全防窥模式下已遮蔽解码声明明文，核验 Sheet 已阻断。" : "Full mask hides decoded claims in plaintext and blocks the verification sheet."}
        </div>
      {/if}
      {#if err}
        <div class="dpd-err f-mono" role="alert">{err}</div>
      {/if}
      {#if ok}
        <div class="dpd-hint f-mono" role="status">{ok}</div>
      {/if}

      <section class="dpd-sec">
        <h3>{zh ? "图片元数据擦除（EXIF）" : "Strip image metadata (EXIF)"}</h3>
        <label class="dpd-field">
          <span>{zh ? "本地选取图片（JPEG / PNG）" : "Select local image (JPEG / PNG)"}</span>
          <input class="dpd-file f-mono" type="file" accept="image/jpeg,image/png" onchange={loadStripFile} />
        </label>
        {#if stripFileName}
          <div class="dpd-meta f-mono">{stripFileName}</div>
        {/if}
        <div class="dpd-actions">
          <button type="button" class="btn btn-xs btn-gold" onclick={() => void doStrip()} disabled={busy || isPreview || !stripB64}>
            {zh ? "擦除元数据" : "Strip metadata"}
          </button>
          {#if stripResult}
            <button type="button" class="btn btn-xs" onclick={downloadStripped}>{zh ? "下载擦除后图片" : "Download stripped"}</button>
          {/if}
        </div>
        {#if stripResult}
          <div class="dpd-meta f-mono">{stripResult.format} · {stripResult.original_byte_len} → {stripResult.stripped_byte_len} B</div>
          {#if stripResult.removed_items.length === 0}
            <div class="dpd-hint f-mono">{zh ? "未检出敏感段" : "No sensitive segments found"}</div>
          {:else}
            {#each stripResult.removed_items as reason (reason)}
              <div class="dpd-meta f-mono">· {reason}</div>
            {/each}
          {/if}
        {/if}
      </section>

      <section class="dpd-sec">
        <h3>{zh ? "证件斜向防盗水印" : "Diagonal anti-theft watermark"}</h3>
        <label class="dpd-field">
          <span>{zh ? "水印用途文字" : "Watermark purpose text"}</span>
          <input
            class="dpd-input f-mono"
            bind:value={watermarkText}
            autocomplete="off"
            spellcheck={false}
            placeholder={zh ? "例如：仅供实名核验 · 他用无效" : "e.g. verification only · no other use"}
          />
        </label>
        <div class="dpd-row">
          <select class="dpd-input f-mono dpd-grow" bind:value={watermarkFormat} aria-label={zh ? "输出格式" : "Output format"}>
            <option value="svg">SVG</option>
            <option value="png">PNG</option>
            <option value="bmp">BMP</option>
          </select>
          <input
            class="dpd-file f-mono dpd-grow"
            type="file"
            accept="image/bmp"
            onchange={loadWatermarkFile}
            aria-label={zh ? "可选底图（仅位图）" : "Optional base image (bitmap only)"}
          />
        </div>
        <div class="dpd-actions">
          <button type="button" class="btn btn-xs btn-gold" onclick={() => void doWatermark()} disabled={busy || isPreview || !watermarkText.trim()}>
            {zh ? "生成水印" : "Generate watermark"}
          </button>
          {#if watermarkResult}
            <button type="button" class="btn btn-xs" onclick={downloadWatermark}>{zh ? "下载水印文件" : "Download watermark"}</button>
          {/if}
        </div>
        {#if watermarkResult?.svg}
          <pre class="dpd-pre f-mono">{watermarkResult.svg}</pre>
        {:else if watermarkResult}
          <div class="dpd-meta f-mono">{watermarkResult.format} · {watermarkResult.width}×{watermarkResult.height} · sha256 {watermarkResult.sha256_hex.slice(0, 12)}…</div>
        {/if}
      </section>

      <section class="dpd-sec">
        <h3>{zh ? "只读 SD-JWT 凭证解码（dc+sd-jwt）" : "Read-only SD-JWT decode (dc+sd-jwt)"}</h3>
        <label class="dpd-field">
          <span>{zh ? "本地解码，零外网请求；令牌提交后即从输入框清零" : "Local decode, zero network; token clears from the field on submit"}</span>
          <textarea class="dpd-textarea f-mono" bind:value={sdToken} rows="3" autocomplete="off" spellcheck={false} placeholder={zh ? "粘贴凭证字符串" : "Paste credential token"}></textarea>
        </label>
        <div class="dpd-actions">
          <button type="button" class="btn btn-xs btn-gold" onclick={() => void doDecodeSd()} disabled={busy || isPreview || !sdToken.trim()}>
            {zh ? "本地解码" : "Decode locally"}
          </button>
          <button type="button" class="btn btn-xs" onclick={() => { sheetOpen = true; }} disabled={busy || fullMask || !sdResult}>
            {zh ? "选择性披露核验（Sheet）" : "Disclosure verification sheet"}
          </button>
        </div>
        {#if sdResult}
          <div class="dpd-meta f-mono">
            {zh ? "算法" : "Algorithm"} {sdResult.sd_alg} · {zh ? "签名已核验" : "Signature checked"} {sdResult.signature_checked ? "YES" : "NO"} ·
            {zh ? "含密钥绑定" : "Key binding"} {sdResult.key_binding_present ? "YES" : "NO"} ·
            {zh ? "全部披露匹配" : "All disclosures matched"} {sdResult.all_disclosures_matched ? "YES" : "NO"}
          </div>
          <div class="dpd-sub">{zh ? "可核验声明" : "Verifiable claims"}</div>
          {#if sdResult.disclosures.length === 0}
            <div class="dpd-hint f-mono">{zh ? "无披露声明" : "No disclosures"}</div>
          {:else}
            {#each sdResult.disclosures as claim (claim.index)}
              <div class="dpd-item-line">
                <span class="dpd-badge f-mono">{claim.matched ? (zh ? "已匹配" : "Matched") : "—"}</span>
                <span class="dpd-item-main">
                  {fullMask
                    ? "••••••••"
                    : `${claim.claim_name ?? (zh ? "未命名声明" : "Unnamed claim")} · ${claimValueText(claim.claim_value)}`}
                </span>
              </div>
              <div class="dpd-meta f-mono">{zh ? "选择性披露哈希" : "Selective disclosure digest"} {fullMask ? "••••" : `${claim.digest_b64u.slice(0, 16)}…`}</div>
            {/each}
          {/if}
          {#if sdResult.unmatched_digests.length > 0}
            <div class="dpd-hint f-mono">{zh ? `尚有 ${sdResult.unmatched_digests.length} 项哈希未匹配披露` : `${sdResult.unmatched_digests.length} digests unmatched`}</div>
          {/if}
          <pre class="dpd-pre f-mono">{fullMask ? "••••••••" : claimValueText(sdResult.issuer_payload)}</pre>
        {/if}
      </section>
    </div>
  </div>

  {#if sheetOpen && sdResult}
    <SpendSigningSheet
      mode="sd_jwt"
      disclosures={sdResult.disclosures.map((d) => ({
        name: d.claim_name ?? (zh ? "未命名声明" : "Unnamed claim"),
        matched: d.matched,
        digest: d.digest_b64u,
      }))}
      sdAlg={sdResult.sd_alg}
      signatureChecked={sdResult.signature_checked}
      keyBindingPresent={sdResult.key_binding_present}
      onConfirm={sdConfirmViaSheet}
      onClose={() => {
        sheetOpen = false;
      }}
    />
  {/if}
{/if}

<style>
  .dpd-backdrop {
    position: fixed;
    inset: 0;
    z-index: 190;
    background: var(--drawer-scrim);
  }
  .dpd-drawer {
    position: fixed;
    top: 0;
    right: 0;
    bottom: 0;
    width: min(460px, 92vw);
    z-index: 192;
    display: flex;
    flex-direction: column;
    background: var(--bg-1);
    border-left: 1px solid var(--l-g);
    color: var(--t-1);
  }
  .dpd-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 14px 16px 10px;
    border-bottom: 1px solid var(--l-1);
  }
  .dpd-head-l {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }
  .dpd-kicker {
    font-size: 10.5px;
    letter-spacing: 0.08em;
    color: var(--gold);
  }
  .dpd-head h2 {
    margin: 0;
    font-size: 15px;
    font-weight: 600;
  }
  .dpd-close {
    width: 28px;
    height: 28px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border: 1px solid var(--l-1);
    background: transparent;
    color: var(--t-3);
    cursor: pointer;
    flex-shrink: 0;
  }
  .dpd-close:hover {
    border-color: var(--l-g);
    color: var(--t-1);
  }
  .dpd-body {
    flex: 1;
    overflow-y: auto;
    padding: 14px 16px 20px;
    display: flex;
    flex-direction: column;
    gap: 16px;
  }
  .dpd-sec {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding-bottom: 14px;
    border-bottom: 1px solid var(--l-1);
  }
  .dpd-sec h3 {
    margin: 0;
    font-size: 13px;
    font-weight: 600;
    font-family: var(--font-serif);
    color: var(--t-1);
  }
  .dpd-sub {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--t-3);
    letter-spacing: 0.03em;
    margin-top: 4px;
  }
  .dpd-hint {
    font-size: 11.5px;
    color: var(--t-4);
    line-height: 1.45;
    overflow-wrap: anywhere;
  }
  .dpd-err {
    font-size: 11.5px;
    color: var(--err);
    line-height: 1.45;
    overflow-wrap: anywhere;
  }
  .dpd-meta {
    font-size: 11.5px;
    color: var(--t-4);
    line-height: 1.45;
    overflow-wrap: anywhere;
  }
  .dpd-field {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 11.5px;
    color: var(--t-3);
    line-height: 1.45;
  }
  .dpd-input {
    border: 1px solid var(--l-1);
    border-radius: 7px;
    background: var(--bg-in);
    color: var(--t-1);
    font-size: 12px;
    padding: 6px 10px;
    outline: none;
    min-height: 32px;
    min-width: 0;
    transition: border-color var(--av-t2, 165ms) ease;
  }
  .dpd-input:focus {
    border-color: var(--gold);
  }
  .dpd-input:disabled {
    color: var(--t-4);
  }
  .dpd-textarea {
    border: 1px solid var(--l-1);
    border-radius: 7px;
    background: var(--bg-in);
    color: var(--t-1);
    font-size: 11.5px;
    padding: 8px 10px;
    outline: none;
    width: 100%;
    min-width: 0;
    resize: vertical;
    overflow-wrap: anywhere;
    transition: border-color var(--av-t2, 165ms) ease;
  }
  .dpd-textarea:focus {
    border-color: var(--gold);
  }
  .dpd-file {
    flex: 1;
    min-width: 0;
    font-size: 11.5px;
    color: var(--t-3);
  }
  .dpd-row {
    display: flex;
    gap: 6px;
    align-items: stretch;
    flex-wrap: wrap;
  }
  .dpd-grow {
    flex: 1;
    min-width: 0;
  }
  .dpd-actions {
    display: flex;
    gap: 6px;
    flex-wrap: wrap;
    margin-top: 2px;
  }
  .dpd-actions .btn {
    border-radius: 7px;
    height: 28px;
    padding: 0 11px;
  }
  .dpd-actions .btn:disabled {
    background: var(--bg-in);
    color: var(--t-4);
    border-color: transparent;
    cursor: default;
  }
  .dpd-item-line {
    display: flex;
    align-items: center;
    gap: 8px;
    min-height: 28px;
    min-width: 0;
  }
  .dpd-item-main {
    font-size: 12px;
    color: var(--t-1);
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .dpd-badge {
    font-size: 10.5px;
    color: var(--gold);
    background: var(--act);
    border-radius: 6px;
    padding: 2px 7px;
    white-space: nowrap;
  }
  .dpd-pre {
    font-size: 11px;
    color: var(--t-2);
    background: var(--bg-in);
    border-radius: 8px;
    padding: 8px 10px;
    line-height: 1.5;
    overflow-wrap: anywhere;
    white-space: pre-wrap;
    max-height: 180px;
    overflow-y: auto;
    margin: 0;
  }
</style>
