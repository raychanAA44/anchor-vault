<!-- WO-UX-D3-01 · 离线证件隐私工具箱唯一真源
     三项纯离线能力：EXIF 元数据擦除 / 斜向防盗水印 / 只读 SD-JWT 解码 + 原位 SpendSigningSheet 核验。
     高敏载荷仅在 active 且未锁屏时挂载；失活 / 锁屏 / 切后台隐藏 / 卸载瞬间清零。 -->
<script lang="ts">
  import { onDestroy, onMount, tick } from "svelte";
  import { appState } from "../../stores/appState.svelte";
  import { hasTauriRuntime } from "../../stores/vaultStore.svelte";
  import {
    extractR6ErrorMessage,
    privacyApplyWatermark,
    privacyApplyWatermarkBin,
    privacyDecodeSdJwt,
    privacyStripImageMetadata,
    R6_PREVIEW_HINT,
  } from "../../ipc/r6Bridge";
  import {
    generateWatermarkOverlayPng,
    normalizeImageToPng,
  } from "../../vault/watermarkCanvas";
  import type {
    PrivacyApplyWatermarkResponse,
    PrivacyDecodeSdJwtResponse,
    PrivacyStripImageMetadataResponse,
    WatermarkOutputFormat,
  } from "../../generated/ipcTypes";
  import AnchoredSelect from "../shared/AnchoredSelect.svelte";
  import SpendSigningSheet, { type SpendSheetReceipt } from "../spend/SpendSigningSheet.svelte";

  interface Props {
    active?: boolean;
    compact?: boolean;
    initialTool?: "exif" | "watermark" | "sdjwt";
  }

  let { active = true, compact = false, initialTool = "exif" }: Props = $props();
  let dptRootEl = $state<HTMLElement | null>(null);
  $effect(() => {
    const tool = initialTool;
    if (!active || !dptRootEl) return;
    void tick().then(() => {
      const idx = tool === "watermark" ? 1 : tool === "sdjwt" ? 2 : 0;
      const cards = dptRootEl?.querySelectorAll<HTMLElement>(".dpt-card");
      const targetCard = cards?.[idx];
      targetCard?.scrollIntoView({ block: "nearest" });
      targetCard?.querySelector<HTMLElement>("input:not([type='file']), textarea, button")?.focus();
    });
  });

  const zh = $derived(appState.lang === "zh");
  const isPreview = $derived(!hasTauriRuntime());
  const fullMask = $derived(Boolean(appState.mask || appState.maskingMode === "full"));
  const sensitiveLive = $derived(active && !appState.locked);

  let busy = $state(false);
  let err = $state<string | null>(null);
  let ok = $state<string | null>(null);
  let sheetOpen = $state(false);

  // EXIF 擦除
  let stripFileName = $state("");
  let stripB64 = $state("");
  let stripResult = $state<PrivacyStripImageMetadataResponse | null>(null);
  let stripFileEl = $state<HTMLInputElement | null>(null);

  // 斜向水印
  let watermarkText = $state("");
  let watermarkFormat = $state<WatermarkOutputFormat>("svg");
  let watermarkImageB64 = $state("");
  let watermarkImageDims = $state<{ width: number; height: number } | null>(null);
  let watermarkResult = $state<PrivacyApplyWatermarkResponse | null>(null);
  let watermarkPreviewUrl = $state<string | null>(null);
  let watermarkBinFormat = $state<"png" | "bmp">("png");
  let watermarkBinSize = $state(0);
  let watermarkFileEl = $state<HTMLInputElement | null>(null);
  const watermarkFormatOptions = [
    { value: "svg", label: "SVG" },
    { value: "png", label: "PNG" },
    { value: "bmp", label: "BMP" },
  ];

  // 只读 SD-JWT
  let sdToken = $state("");
  let sdResult = $state<PrivacyDecodeSdJwtResponse | null>(null);

  // 单调代际号：清零后丢弃在途异步结果，避免关闭/锁屏后回流
  let generation = 0;

  function revokeWatermarkPreview(): void {
    if (watermarkPreviewUrl) {
      URL.revokeObjectURL(watermarkPreviewUrl);
      watermarkPreviewUrl = null;
    }
    watermarkBinSize = 0;
  }

  export function clearSensitive(): void {
    generation += 1;
    if (stripFileEl) stripFileEl.value = "";
    if (watermarkFileEl) watermarkFileEl.value = "";
    stripFileName = "";
    stripB64 = "";
    stripResult = null;
    watermarkText = "";
    watermarkFormat = "svg";
    watermarkImageB64 = "";
    watermarkImageDims = null;
    watermarkResult = null;
    revokeWatermarkPreview();
    watermarkBinFormat = "png";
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

  $effect(() => {
    if (!active || appState.locked) clearAll();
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
    const gen = generation;
    const reader = new FileReader();
    reader.onload = () => {
      if (gen !== generation || !sensitiveLive) return;
      const text = String(reader.result ?? "");
      const comma = text.indexOf(",");
      apply(comma >= 0 ? text.slice(comma + 1) : text);
    };
    reader.readAsDataURL(file);
  }

  function loadStripFile(event: Event): void {
    const file = (event.target as HTMLInputElement).files?.[0];
    if (!file || !sensitiveLive) return;
    stripFileName = file.name;
    stripB64 = "";
    stripResult = null;
    readFileAsB64(file, (b64) => { stripB64 = b64; });
  }

  async function loadWatermarkFile(event: Event): Promise<void> {
    const file = (event.target as HTMLInputElement).files?.[0];
    if (!file || !sensitiveLive) return;
    const gen = generation;
    watermarkImageB64 = "";
    watermarkImageDims = null;
    watermarkResult = null;
    revokeWatermarkPreview();
    try {
      const normalized = await normalizeImageToPng(file);
      if (gen !== generation || !sensitiveLive) return;
      watermarkImageB64 = normalized.pngBase64;
      watermarkImageDims = { width: normalized.width, height: normalized.height };
    } catch (raw) {
      if (gen === generation && sensitiveLive) {
        err = extractR6ErrorMessage(raw, zh ? "底图解码失败，请重试选择 PNG/JPEG/BMP" : "Base image decode failed");
      }
    }
  }

  async function doStrip(): Promise<void> {
    if (busy || !sensitiveLive) return;
    if (!stripB64) {
      err = zh ? "请先选择本地图片" : "Select a local image first";
      return;
    }
    busy = true;
    err = null;
    ok = null;
    const gen = generation;
    try {
      const res = await privacyStripImageMetadata({ image_b64: stripB64 });
      if (gen !== generation || !sensitiveLive) return;
      stripResult = res;
      ok = zh
        ? `已剔除 ${res.removed_items.length} 项敏感段`
        : `Removed ${res.removed_items.length} sensitive segments`;
    } catch (raw) {
      if (gen === generation && sensitiveLive) {
        err = extractR6ErrorMessage(raw, zh ? "擦除失败，请确认图片格式" : "Strip failed; check image format");
      }
    } finally {
      if (gen === generation) busy = false;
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
    if (busy || !sensitiveLive) return;
    const text = watermarkText.trim();
    if (!text) {
      err = zh ? "请输入水印用途文字" : "Enter watermark text";
      return;
    }
    busy = true;
    err = null;
    ok = null;
    const gen = generation;
    try {
      if (watermarkFormat === "svg") {
        const res = await privacyApplyWatermark({
          text,
          image_b64: undefined,
          overlay_png_b64: undefined,
          width: watermarkImageDims?.width,
          height: watermarkImageDims?.height,
          output_format: "svg",
        });
        if (gen !== generation || !sensitiveLive) return;
        revokeWatermarkPreview();
        watermarkResult = res;
        ok = zh
          ? `水印已生成 · ${res.width}×${res.height}`
          : `Watermark ready · ${res.width}×${res.height}`;
      } else {
        const width = watermarkImageDims?.width ?? 800;
        const height = watermarkImageDims?.height ?? 600;
        const overlay = await generateWatermarkOverlayPng({ width, height, text });
        if (gen !== generation || !sensitiveLive) return;
        const bytes = await privacyApplyWatermarkBin({
          text,
          image_b64: watermarkImageB64 || undefined,
          overlay_png_b64: overlay.pngBase64,
          width: watermarkImageDims ? undefined : width,
          height: watermarkImageDims ? undefined : height,
          output_format: watermarkFormat,
        });
        if (gen !== generation || !sensitiveLive) return;
        revokeWatermarkPreview();
        watermarkResult = null;
        watermarkBinFormat = watermarkFormat;
        const mime = watermarkBinFormat === "bmp" ? "image/bmp" : "image/png";
        const buffer = bytes.buffer.slice(
          bytes.byteOffset,
          bytes.byteOffset + bytes.byteLength,
        ) as ArrayBuffer;
        watermarkPreviewUrl = URL.createObjectURL(new Blob([buffer], { type: mime }));
        watermarkBinSize = bytes.length;
        ok = zh
          ? `水印已生成 · ${width}×${height}`
          : `Watermark ready · ${width}×${height}`;
      }
    } catch (raw) {
      if (gen === generation && sensitiveLive) {
        err = extractR6ErrorMessage(raw, zh ? "生成失败" : "Generate failed");
      }
    } finally {
      if (gen === generation) busy = false;
    }
  }

  function downloadWatermark(): void {
    if (watermarkPreviewUrl) {
      const a = document.createElement("a");
      a.href = watermarkPreviewUrl;
      a.download = `watermark.${watermarkBinFormat}`;
      a.click();
      return;
    }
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
  }

  async function doDecodeSd(): Promise<void> {
    if (busy || !sensitiveLive) return;
    if (!sdToken.trim()) {
      err = zh ? "请粘贴凭证字符串" : "Paste credential token first";
      return;
    }
    busy = true;
    err = null;
    ok = null;
    const token = sdToken;
    sdToken = "";
    sdResult = null;
    sheetOpen = false;
    const gen = generation;
    try {
      const res = await privacyDecodeSdJwt({ token });
      if (gen !== generation || !sensitiveLive) return;
      sdResult = res;
      ok = zh
        ? `本地只读解码完成 · 已匹配 ${res.matched_disclosure_count} 项`
        : `Local read-only decode done · matched ${res.matched_disclosure_count}`;
    } catch (raw) {
      if (gen === generation && sensitiveLive) {
        err = extractR6ErrorMessage(raw, zh ? "解码失败，请检查字符串完整性" : "Decode failed; check token integrity");
      }
    } finally {
      if (gen === generation) busy = false;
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

<div bind:this={dptRootEl} class="dpt-root" class:dpt-compact={compact} data-document-privacy-toolkit="true">
  {#if sensitiveLive}
    {#if compact}
      <div class="dpt-title">{zh ? "本地证件隐私工具箱（纯离线）" : "Local document privacy toolbox (offline)"}</div>
    {/if}
    {#if isPreview}
      <div class="dpt-hint f-mono" role="status">{R6_PREVIEW_HINT} · {zh ? "预览只读" : "Preview read-only"}</div>
    {/if}
    {#if fullMask}
      <div class="dpt-hint f-mono" role="alert">
        {zh ? "全防窥模式下已遮蔽解码声明明文，核验 Sheet 已阻断。" : "Full mask hides decoded claims in plaintext and blocks the verification sheet."}
      </div>
    {/if}
    {#if err}
      <div class="dpt-err f-mono" role="alert">{err}</div>
    {/if}
    {#if ok}
      <div class="dpt-hint f-mono" role="status">{ok}</div>
    {/if}

    <section class="dpt-sec">
      <h3>{zh ? "图片元数据擦除（EXIF）" : "Strip image metadata (EXIF)"}</h3>
      <label class="dpt-field">
        <span>{zh ? "本地选取图片（JPEG / PNG）" : "Select local image (JPEG / PNG)"}</span>
        <input bind:this={stripFileEl} class="dpt-file f-mono" type="file" accept="image/jpeg,image/png" onchange={loadStripFile} />
      </label>
      {#if stripFileName}
        <div class="dpt-meta f-mono">{stripFileName}</div>
      {/if}
      <div class="dpt-actions">
        <button type="button" class="btn btn-xs btn-gold" onclick={() => void doStrip()} disabled={busy || isPreview || !stripB64}>
          {zh ? "擦除元数据" : "Strip metadata"}
        </button>
        {#if stripResult}
          <button type="button" class="btn btn-xs" onclick={downloadStripped}>{zh ? "下载擦除后图片" : "Download stripped"}</button>
        {/if}
      </div>
      {#if stripResult}
        <div class="dpt-meta f-mono">{stripResult.format} · {stripResult.original_byte_len} → {stripResult.stripped_byte_len} B</div>
        {#if stripResult.removed_items.length === 0}
          <div class="dpt-hint f-mono">{zh ? "未检出敏感段" : "No sensitive segments found"}</div>
        {:else}
          {#each stripResult.removed_items as reason (reason)}
            <div class="dpt-meta f-mono">· {reason}</div>
          {/each}
        {/if}
      {/if}
    </section>

    <section class="dpt-sec">
      <h3>{zh ? "证件斜向防盗水印" : "Diagonal anti-theft watermark"}</h3>
      <label class="dpt-field">
        <span>{zh ? "水印用途文字" : "Watermark purpose text"}</span>
        <input
          class="dpt-input f-mono"
          bind:value={watermarkText}
          autocomplete="off"
          spellcheck={false}
          placeholder={zh ? "例如：仅供实名核验 · 他用无效" : "e.g. verification only · no other use"}
        />
      </label>
      <div class="dpt-row">
        <div class="dpt-select-wrap dpt-grow">
          <AnchoredSelect
            options={watermarkFormatOptions}
            value={watermarkFormat}
            onchange={(next) => { watermarkFormat = next as WatermarkOutputFormat; }}
            ariaLabel={zh ? "输出格式" : "Output format"}
          />
        </div>
        <input
          bind:this={watermarkFileEl}
          class="dpt-file f-mono dpt-grow"
          type="file"
          accept="image/png,image/jpeg,image/bmp"
          onchange={(event) => void loadWatermarkFile(event)}
          aria-label={zh ? "可选底图（PNG/JPEG/BMP）" : "Optional base image (PNG/JPEG/BMP)"}
        />
      </div>
      <div class="dpt-actions">
        <button type="button" class="btn btn-xs btn-gold" onclick={() => void doWatermark()} disabled={busy || isPreview || !watermarkText.trim()}>
          {zh ? "生成水印" : "Generate watermark"}
        </button>
        {#if watermarkResult || watermarkPreviewUrl}
          <button type="button" class="btn btn-xs" onclick={downloadWatermark}>{zh ? "下载水印文件" : "Download watermark"}</button>
        {/if}
      </div>
      {#if watermarkResult?.svg}
        <pre class="dpt-pre f-mono">{watermarkResult.svg}</pre>
      {:else if watermarkPreviewUrl}
        <div class="dpt-meta f-mono">{watermarkBinFormat} · {watermarkBinSize} B · {zh ? "二进制直出（零 Base64 膨胀）" : "binary response"}</div>
        <img class="dpt-preview" src={watermarkPreviewUrl} alt={zh ? "水印预览" : "Watermark preview"} />
      {:else if watermarkResult}
        <div class="dpt-meta f-mono">{watermarkResult.format} · {watermarkResult.width}×{watermarkResult.height} · sha256 {watermarkResult.sha256_hex.slice(0, 12)}…</div>
      {/if}
    </section>

    <section class="dpt-sec">
      <h3>{zh ? "只读 SD-JWT 凭证解码（dc+sd-jwt）" : "Read-only SD-JWT decode (dc+sd-jwt)"}</h3>
      <label class="dpt-field">
        <span>{zh ? "本地解码，零外网请求；令牌提交后即从输入框清零" : "Local decode, zero network; token clears from the field on submit"}</span>
        <textarea class="dpt-textarea f-mono" bind:value={sdToken} rows="3" autocomplete="off" spellcheck={false} placeholder={zh ? "粘贴凭证字符串" : "Paste credential token"}></textarea>
      </label>
      <div class="dpt-actions">
        <button type="button" class="btn btn-xs btn-gold" onclick={() => void doDecodeSd()} disabled={busy || isPreview || !sdToken.trim()}>
          {zh ? "本地解码" : "Decode locally"}
        </button>
        <button type="button" class="btn btn-xs" onclick={() => { sheetOpen = true; }} disabled={busy || fullMask || !sdResult}>
          {zh ? "选择性披露核验（Sheet）" : "Disclosure verification sheet"}
        </button>
      </div>
      {#if sdResult}
        <div class="dpt-meta f-mono">
          {zh ? "算法" : "Algorithm"} {sdResult.sd_alg} · {zh ? "签名已核验" : "Signature checked"} {sdResult.signature_checked ? "YES" : "NO"} ·
          {zh ? "含密钥绑定" : "Key binding"} {sdResult.key_binding_present ? "YES" : "NO"} ·
          {zh ? "全部披露匹配" : "All disclosures matched"} {sdResult.all_disclosures_matched ? "YES" : "NO"}
        </div>
        <div class="dpt-sub">{zh ? "可核验声明" : "Verifiable claims"}</div>
        {#if sdResult.disclosures.length === 0}
          <div class="dpt-hint f-mono">{zh ? "无披露声明" : "No disclosures"}</div>
        {:else}
          {#each sdResult.disclosures as claim (claim.index)}
            <div class="dpt-item-line">
              <span class="dpt-badge f-mono">{claim.matched ? (zh ? "已匹配" : "Matched") : "—"}</span>
              <span class="dpt-item-main">
                {fullMask
                  ? "••••••••"
                  : `${claim.claim_name ?? (zh ? "未命名声明" : "Unnamed claim")} · ${claimValueText(claim.claim_value)}`}
              </span>
            </div>
            <div class="dpt-meta f-mono">{zh ? "选择性披露哈希" : "Selective disclosure digest"} {fullMask ? "••••" : `${claim.digest_b64u.slice(0, 16)}…`}</div>
          {/each}
        {/if}
        {#if sdResult.unmatched_digests.length > 0}
          <div class="dpt-hint f-mono">{zh ? `尚有 ${sdResult.unmatched_digests.length} 项哈希未匹配披露` : `${sdResult.unmatched_digests.length} digests unmatched`}</div>
        {/if}
        <pre class="dpt-pre f-mono">{fullMask ? "••••••••" : claimValueText(sdResult.issuer_payload)}</pre>
      {/if}
    </section>
  {/if}
</div>

{#if sensitiveLive && sheetOpen && sdResult}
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

<style>
  .dpt-root {
    display: flex;
    flex-direction: column;
    gap: 16px;
    min-width: 0;
  }
  .dpt-root.dpt-compact {
    gap: 10px;
  }
  .dpt-title {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--t-3);
    letter-spacing: 0.03em;
    line-height: 1.45;
    margin-top: 6px;
  }
  .dpt-sec {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding-bottom: 14px;
    border-bottom: 1px solid var(--l-1);
    min-width: 0;
  }
  .dpt-root.dpt-compact .dpt-sec {
    gap: 6px;
    padding-bottom: 10px;
  }
  .dpt-root.dpt-compact .dpt-sec:last-child {
    border-bottom: none;
    padding-bottom: 0;
  }
  .dpt-sec h3 {
    margin: 0;
    font-size: 13px;
    font-weight: 600;
    font-family: var(--font-serif);
    color: var(--t-1);
  }
  .dpt-root.dpt-compact .dpt-sec h3 {
    font-size: 11.5px;
    font-family: inherit;
  }
  .dpt-sub {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--t-3);
    letter-spacing: 0.03em;
    margin-top: 4px;
  }
  .dpt-hint {
    font-size: 11.5px;
    color: var(--t-4);
    line-height: 1.45;
    overflow-wrap: anywhere;
  }
  .dpt-err {
    font-size: 11.5px;
    color: var(--err);
    line-height: 1.45;
    overflow-wrap: anywhere;
  }
  .dpt-meta {
    font-size: 11.5px;
    color: var(--t-4);
    line-height: 1.45;
    overflow-wrap: anywhere;
  }
  .dpt-field {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 11.5px;
    color: var(--t-3);
    line-height: 1.45;
    min-width: 0;
  }
  .dpt-input {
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
  .dpt-input:focus {
    border-color: var(--gold);
  }
  .dpt-input:disabled {
    color: var(--t-4);
  }
  .dpt-textarea {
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
  .dpt-textarea:focus {
    border-color: var(--gold);
  }
  .dpt-file {
    flex: 1;
    min-width: 0;
    font-size: 11.5px;
    color: var(--t-3);
  }
  .dpt-row {
    display: flex;
    gap: 6px;
    align-items: stretch;
    flex-wrap: wrap;
  }
  .dpt-grow {
    flex: 1;
    min-width: 0;
  }
  .dpt-actions {
    display: flex;
    gap: 6px;
    flex-wrap: wrap;
    margin-top: 2px;
  }
  .dpt-actions .btn {
    border-radius: 7px;
    height: 28px;
    padding: 0 11px;
  }
  .dpt-actions .btn:disabled {
    background: var(--bg-in);
    color: var(--t-4);
    border-color: transparent;
    cursor: default;
  }
  .dpt-item-line {
    display: flex;
    align-items: center;
    gap: 8px;
    min-height: 28px;
    min-width: 0;
  }
  .dpt-item-main {
    font-size: 12px;
    color: var(--t-1);
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .dpt-badge {
    font-size: 10.5px;
    color: var(--gold);
    background: var(--act);
    border-radius: 6px;
    padding: 2px 7px;
    white-space: nowrap;
  }
  .dpt-pre {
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
  .dpt-select-wrap {
    min-width: 92px;
  }
  .dpt-preview {
    display: block;
    max-width: 100%;
    max-height: 240px;
    border: 1px solid var(--l-1);
    border-radius: 8px;
  }
  @media (prefers-reduced-motion: reduce) {
    .dpt-input,
    .dpt-textarea {
      transition: none;
    }
  }
</style>
