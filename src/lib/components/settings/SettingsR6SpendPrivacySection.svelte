<!-- Anchor Vault · R6 设置安全页签折叠控制面：消费护栏轨 B 与本地证件隐私工具箱（默认收起，纯离线零外连） -->
<script lang="ts">
  import { onDestroy } from "svelte";
  import { untrack } from "svelte";
  import { appState } from "../../stores/appState.svelte";
  import { navigationStore } from "../../stores/navigationStore.svelte";
  import { hasTauriRuntime } from "../../stores/vaultStore.svelte";
  import {
    extractR6ErrorMessage,
    privacyApplyWatermark,
    privacyDecodeSdJwt,
    privacyStripImageMetadata,
    R6_PREVIEW_HINT,
    spendGuardGetLimits,
    spendGuardResolve,
    spendGuardSetLimits,
    spendGuardSubmit,
  } from "../../ipc/r6Bridge";
  import type {
    PrivacyApplyWatermarkResponse,
    PrivacyDecodeSdJwtResponse,
    PrivacyStripImageMetadataResponse,
    SpendExecutionModeDto,
    SpendGuardResolveResponse,
    SpendGuardSubmitResponse,
    SpendResolveDecisionDto,
    WatermarkOutputFormat,
  } from "../../generated/ipcTypes";
  import RuleToggleList, { type RuleToggleItem } from "../policy/RuleToggleList.svelte";
  import SpendSigningSheet, { type SpendSheetReceipt } from "../spend/SpendSigningSheet.svelte";

  const zh = $derived(appState.lang === "zh");
  const isPreview = $derived(!hasTauriRuntime());
  const fullMask = $derived(appState.maskingMode === "full" || appState.mask);

  let open = $state(false);
  let busy = $state(false);
  let err = $state<string | null>(null);
  let ok = $state<string | null>(null);

  // Spend Guard 限额
  let limitsLoaded = $state(false);
  let singleLimit = $state(0);
  let dailyLimit = $state(0);
  let currency = $state("CNY");
  let allowedText = $state("");
  let blockedText = $state("");

  // Spend Guard 申请与处置（仅人工盯防填写）
  let actorId = $state("");
  let merchantName = $state("");
  let merchantOrigin = $state("");
  let amountMinor = $state(0);
  let submitCurrency = $state("CNY");
  let execMode = $state<SpendExecutionModeDto>("browser_autofill");
  let submitResult = $state<SpendGuardSubmitResponse | null>(null);
  let resolveRequestId = $state("");
  let resolveDecision = $state<SpendResolveDecisionDto>("approve");
  let resolveBill = $state(false);
  let resolveResult = $state<SpendGuardResolveResponse | null>(null);

  // 证件隐私工具箱
  let stripFileName = $state("");
  let stripB64 = $state("");
  let stripResult = $state<PrivacyStripImageMetadataResponse | null>(null);
  let watermarkText = $state("");
  let watermarkFormat = $state<WatermarkOutputFormat>("svg");
  let watermarkImageB64 = $state("");
  let watermarkResult = $state<PrivacyApplyWatermarkResponse | null>(null);
  let sdToken = $state("");
  let sdResult = $state<PrivacyDecodeSdJwtResponse | null>(null);

  // WO-UX-W2-01 · 原位审单 Sheet（spend 轨 B 审批 / sd_jwt 只读核验双模式）
  let sheetMode = $state<"spend" | "sd_jwt" | null>(null);

  function clearSensitive(): void {
    stripB64 = "";
    stripResult = null;
    watermarkImageB64 = "";
    watermarkResult = null;
    sdToken = "";
    sdResult = null;
    resolveResult = null;
  }

  function clearAll(): void {
    clearSensitive();
    err = null;
    ok = null;
  }

  $effect(() => {
    if (appState.locked) {
      clearAll();
      sheetMode = null;
    }
  });

  $effect(() => {
    if (
      navigationStore.activeDrawer === "settings" &&
      navigationStore.settingsFocusSection === "r6-spend-privacy" &&
      !appState.locked
    ) {
      untrack(() => {
        if (!open) open = true;
      });
    }
  });

  $effect(() => {
    if (open && !limitsLoaded && !isPreview) {
      untrack(() => void loadLimits());
    }
  });

  onDestroy(() => clearSensitive());

  function toggleOpen(): void {
    open = !open;
    if (!open) clearSensitive();
  }

  function splitOrigins(text: string): string[] {
    return text.split(/[\n,，]/).map((s) => s.trim()).filter(Boolean);
  }

  // WO-UX-W2-01 · 商户来源可视化：允许/禁止即开关，切换即回写下方文本域（保存仍走原限额按钮）
  const merchantSwitchItems = $derived.by<RuleToggleItem[]>(() => [
    ...splitOrigins(allowedText).map((origin) => ({
      id: `allowed:${origin}`,
      title: origin,
      enabled: true,
      tone: "default" as const,
      conditions: [zh ? "允许商户" : "Allowed merchant"],
    })),
    ...splitOrigins(blockedText).map((origin) => ({
      id: `blocked:${origin}`,
      title: origin,
      enabled: false,
      tone: "danger" as const,
      conditions: [zh ? "禁止商户" : "Blocked merchant"],
    })),
  ]);

  function handleMerchantToggle(item: RuleToggleItem, nextEnabled: boolean): void {
    if (fullMask || isPreview) return;
    const origin = item.title;
    const allowed = splitOrigins(allowedText).filter((o) => o !== origin);
    const blocked = splitOrigins(blockedText).filter((o) => o !== origin);
    (nextEnabled ? allowed : blocked).push(origin);
    allowedText = [...new Set(allowed)].join("\n");
    blockedText = [...new Set(blocked)].join("\n");
  }

  async function loadLimits(): Promise<void> {
    if (busy) return;
    busy = true;
    err = null;
    try {
      const res = await spendGuardGetLimits();
      limitsLoaded = true;
      if (res.limits) {
        singleLimit = res.limits.single_tx_limit_minor;
        dailyLimit = res.limits.daily_limit_minor;
        currency = res.limits.currency;
        allowedText = res.limits.allowed_merchant_origins.join("\n");
        blockedText = res.limits.blocked_merchant_origins.join("\n");
      }
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "读取限额失败" : "Failed to load limits");
    } finally {
      busy = false;
    }
  }

  async function saveLimits(): Promise<void> {
    if (busy || fullMask) return;
    busy = true;
    err = null;
    ok = null;
    try {
      const res = await spendGuardSetLimits({
        single_tx_limit_minor: Math.max(0, Math.floor(singleLimit || 0)),
        daily_limit_minor: Math.max(0, Math.floor(dailyLimit || 0)),
        currency: currency.trim() || "CNY",
        allowed_merchant_origins: splitOrigins(allowedText),
        blocked_merchant_origins: splitOrigins(blockedText),
      });
      singleLimit = res.limits.single_tx_limit_minor;
      dailyLimit = res.limits.daily_limit_minor;
      ok = zh ? "限额已保存" : "Limits saved";
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "保存失败" : "Save failed");
    } finally {
      busy = false;
    }
  }

  async function doSubmit(): Promise<void> {
    if (busy) return;
    if (!actorId.trim() || !merchantName.trim() || !merchantOrigin.trim()) {
      err = zh ? "请填写代理标识、商户名称与来源" : "Enter actor, merchant name and origin";
      return;
    }
    busy = true;
    err = null;
    ok = null;
    try {
      submitResult = await spendGuardSubmit({
        idempotency_key: `fe-${Date.now()}`,
        actor_id: actorId.trim(),
        merchant_name: merchantName.trim(),
        merchant_origin: merchantOrigin.trim(),
        amount_minor: Math.max(0, Math.floor(amountMinor || 0)),
        currency: submitCurrency.trim() || "CNY",
        execution_mode: execMode,
      });
      ok = zh ? `申请已提交 · ${submitResult.request.id}` : `Submitted · ${submitResult.request.id}`;
      resolveRequestId = submitResult.request.id;
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "提交失败" : "Submit failed");
    } finally {
      busy = false;
    }
  }

  async function doResolve(): Promise<void> {
    if (busy) return;
    if (!resolveRequestId.trim() || !actorId.trim()) {
      err = zh ? "请填写申请标识与处置标识" : "Enter request id and actor id";
      return;
    }
    busy = true;
    err = null;
    ok = null;
    try {
      resolveResult = await spendGuardResolve({
        request_id: resolveRequestId.trim(),
        decision: resolveDecision,
        actor_id: actorId.trim(),
        create_reconciliation_bill: resolveBill,
      });
      ok = resolveResult.receipt
        ? (zh ? `授权回执已签发 · ${resolveResult.receipt.receipt_id}` : `Receipt issued · ${resolveResult.receipt.receipt_id}`)
        : (zh ? "已拒绝该申请" : "Request rejected");
    } catch (raw) {
      err = extractR6ErrorMessage(raw, zh ? "处置失败" : "Resolve failed");
    } finally {
      busy = false;
    }
  }

  // WO-UX-W2-01 · Sheet 摩擦确认通过后轨 B 批准（复用既有 resolve IPC，错误上抛由 Sheet 展示）
  async function approveViaSheet(): Promise<SpendSheetReceipt> {
    if (!resolveRequestId.trim() || !actorId.trim()) {
      throw new Error(
        zh ? "请先提交申请并填写处置标识后再审单签核" : "Submit a request and actor id before signing",
      );
    }
    const res = await spendGuardResolve({
      request_id: resolveRequestId.trim(),
      decision: "approve",
      actor_id: actorId.trim(),
      create_reconciliation_bill: resolveBill,
    });
    resolveResult = res;
    if (!res.receipt) {
      throw new Error(zh ? "处置未返回授权回执" : "No authorization receipt returned");
    }
    return {
      receiptId: res.receipt.receipt_id,
      auditSeq: res.audit_seq,
      containsCardData: res.receipt.contains_card_data,
    };
  }

  async function rejectViaSheet(): Promise<void> {
    if (!resolveRequestId.trim() || !actorId.trim()) {
      throw new Error(
        zh ? "请先提交申请并填写处置标识后再拒绝" : "Submit a request and actor id before rejecting",
      );
    }
    const res = await spendGuardResolve({
      request_id: resolveRequestId.trim(),
      decision: "reject",
      actor_id: actorId.trim(),
      create_reconciliation_bill: false,
    });
    resolveResult = res;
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

  function claimValueText(value: unknown): string {
    if (typeof value === "string") return value;
    try {
      return JSON.stringify(value);
    } catch {
      return String(value ?? "");
    }
  }
</script>

<section class="r6-sec" data-section="r6-spend-privacy">
  <button type="button" class="r6-head" onclick={toggleOpen} aria-expanded={open}>
    <span class="r6-title">{zh ? "消费护栏与证件隐私" : "Spend guard & document privacy"}</span>
    <span class="f-mono r6-go">{open ? "—" : "+"}</span>
  </button>

  {#if open}
    <div class="r6-body">
      {#if isPreview}
        <div class="r6-hint f-mono" role="status">{R6_PREVIEW_HINT} · {zh ? "预览只读" : "Preview read-only"}</div>
      {/if}
      {#if fullMask}
        <div class="r6-hint f-mono" role="alert">{zh ? "全防窥模式下已禁用限额保存等高敏操作" : "Saving limits is disabled in full shield mode"}</div>
      {/if}
      {#if err}
        <div class="r6-err f-mono" role="alert">{err}</div>
      {/if}
      {#if ok}
        <div class="r6-hint f-mono" role="status">{ok}</div>
      {/if}

      <div class="r6-sub">{zh ? "代理消费护栏（轨 B）" : "Agentic spend guard (track B)"}</div>
      <div class="r6-hint f-mono">{zh ? "零真实卡号与安全码暴露给代理，仅人工盯防时直填处置" : "No real card number or security code is exposed to agents; humans review and decide"}</div>
      <div class="r6-row">
        <label class="r6-field r6-grow">
          <span>{zh ? "单笔限额（最小货币单位）" : "Single limit (minor units)"}</span>
          <input class="r6-input f-mono" type="number" min="0" bind:value={singleLimit} disabled={fullMask} />
        </label>
        <label class="r6-field r6-grow">
          <span>{zh ? "日累计限额（最小货币单位）" : "Daily limit (minor units)"}</span>
          <input class="r6-input f-mono" type="number" min="0" bind:value={dailyLimit} disabled={fullMask} />
        </label>
        <label class="r6-field r6-grow">
          <span>{zh ? "币种" : "Currency"}</span>
          <input class="r6-input f-mono" bind:value={currency} autocomplete="off" spellcheck={false} disabled={fullMask} />
        </label>
      </div>
      <label class="r6-field">
        <span>{zh ? "允许商户来源（每行或逗号分隔）" : "Allowed merchant origins (one per line or comma separated)"}</span>
        <textarea class="r6-textarea f-mono" bind:value={allowedText} rows="2" autocomplete="off" spellcheck={false} disabled={fullMask}></textarea>
      </label>
      <label class="r6-field">
        <span>{zh ? "禁止商户来源（每行或逗号分隔）" : "Blocked merchant origins (one per line or comma separated)"}</span>
        <textarea class="r6-textarea f-mono" bind:value={blockedText} rows="2" autocomplete="off" spellcheck={false} disabled={fullMask}></textarea>
      </label>
      <RuleToggleList
        items={merchantSwitchItems}
        disabled={fullMask || isPreview}
        emptyText={zh ? "暂无商户规则（在上方文本域逐行填写来源）" : "No merchant rules yet (add origins above)"}
        listLabel={zh ? "允许与禁止商户规则" : "Allowed and blocked merchant rules"}
        onToggle={handleMerchantToggle}
      />
      <div class="r6-actions">
        <button type="button" class="btn btn-xs" onclick={() => void loadLimits()} disabled={busy || isPreview}>{zh ? "重新读取" : "Reload"}</button>
        <button type="button" class="btn btn-xs btn-gold" onclick={() => void saveLimits()} disabled={busy || isPreview || fullMask}>{zh ? "保存限额" : "Save limits"}</button>
      </div>

      <div class="r6-sub">{zh ? "消费申请与人工处置" : "Spend request & human review"}</div>
      <div class="r6-grid">
        <input class="r6-input f-mono" bind:value={actorId} placeholder={zh ? "处置标识" : "Actor id"} autocomplete="off" spellcheck={false} />
        <input class="r6-input f-mono" bind:value={merchantName} placeholder={zh ? "商户名称" : "Merchant name"} autocomplete="off" spellcheck={false} />
        <input class="r6-input f-mono" bind:value={merchantOrigin} placeholder={zh ? "商户来源" : "Merchant origin"} autocomplete="off" spellcheck={false} />
        <input class="r6-input f-mono" type="number" min="0" bind:value={amountMinor} placeholder={zh ? "金额（最小货币单位）" : "Amount (minor units)"} />
        <input class="r6-input f-mono" bind:value={submitCurrency} placeholder={zh ? "币种" : "Currency"} autocomplete="off" spellcheck={false} />
        <select class="r6-input f-mono" bind:value={execMode} aria-label={zh ? "执行方式" : "Execution mode"}>
          <option value="browser_autofill">{zh ? "浏览器自动填充" : "Browser autofill"}</option>
          <option value="virtual_card">{zh ? "虚拟卡" : "Virtual card"}</option>
        </select>
      </div>
      <div class="r6-actions">
        <button type="button" class="btn btn-xs" onclick={() => void doSubmit()} disabled={busy || isPreview || fullMask}>{zh ? "提交申请" : "Submit"}</button>
        <button type="button" class="btn btn-xs btn-gold" onclick={() => { sheetMode = "spend"; }} disabled={busy || isPreview || fullMask || !merchantName.trim() || !merchantOrigin.trim()}>{zh ? "原位审单签核（Sheet）" : "In-place signing sheet"}</button>
      </div>
      {#if submitResult}
        <div class="r6-meta f-mono">{submitResult.request.id} · {submitResult.request.status} · {submitResult.request.merchant_name} · {submitResult.request.amount_minor} {submitResult.request.currency}</div>
      {/if}
      <div class="r6-row">
        <input class="r6-input f-mono r6-grow" bind:value={resolveRequestId} placeholder={zh ? "申请标识" : "Request id"} autocomplete="off" spellcheck={false} />
        <select class="r6-input f-mono" bind:value={resolveDecision} aria-label={zh ? "处置决定" : "Decision"}>
          <option value="approve">{zh ? "批准" : "Approve"}</option>
          <option value="reject">{zh ? "拒绝" : "Reject"}</option>
        </select>
        <label class="r6-check-inline">
          <input type="checkbox" bind:checked={resolveBill} />
          <span>{zh ? "生成对账单" : "Create bill"}</span>
        </label>
        <button type="button" class="btn btn-xs btn-gold" onclick={() => void doResolve()} disabled={busy || isPreview || fullMask || !resolveRequestId.trim()}>{zh ? "处置" : "Resolve"}</button>
      </div>
      {#if resolveResult?.receipt}
        <div class="r6-meta f-mono">
          {zh ? "回执" : "Receipt"} {resolveResult.receipt.receipt_id} · {resolveResult.receipt.merchant_name} ·
          {resolveResult.receipt.amount_minor} {resolveResult.receipt.currency} ·
          {zh ? "含卡数据" : "Contains card data"} {resolveResult.receipt.contains_card_data ? "YES" : "NO"}
        </div>
      {/if}

      <div class="r6-sub">{zh ? "本地证件隐私工具箱（纯离线）" : "Local document privacy toolbox (offline)"}</div>

      <label class="r6-field">
        <span>{zh ? "图片元数据擦除（本地选取）" : "Strip image metadata (local file)"}</span>
        <input class="r6-file f-mono" type="file" accept="image/jpeg,image/png" onchange={loadStripFile} />
      </label>
      {#if stripFileName}
        <div class="r6-meta f-mono">{stripFileName}</div>
      {/if}
      <div class="r6-actions">
        <button type="button" class="btn btn-xs btn-gold" onclick={() => void doStrip()} disabled={busy || isPreview || !stripB64}>{zh ? "擦除元数据" : "Strip metadata"}</button>
        {#if stripResult}
          <button type="button" class="btn btn-xs" onclick={downloadStripped}>{zh ? "下载擦除后图片" : "Download stripped"}</button>
        {/if}
      </div>
      {#if stripResult}
        <div class="r6-meta f-mono">{stripResult.format} · {stripResult.original_byte_len} → {stripResult.stripped_byte_len} B</div>
        {#if stripResult.removed_items.length === 0}
          <div class="r6-hint f-mono">{zh ? "未检出敏感段" : "No sensitive segments found"}</div>
        {:else}
          {#each stripResult.removed_items as reason (reason)}
            <div class="r6-meta f-mono">· {reason}</div>
          {/each}
        {/if}
      {/if}

      <label class="r6-field">
        <span>{zh ? "水印用途文字" : "Watermark purpose text"}</span>
        <input class="r6-input f-mono" bind:value={watermarkText} autocomplete="off" spellcheck={false} placeholder={zh ? "例如：仅供实名核验 · 他用无效" : "e.g. verification only · no other use"} />
      </label>
      <div class="r6-row">
        <select class="r6-input f-mono" bind:value={watermarkFormat} aria-label={zh ? "输出格式" : "Output format"}>
          <option value="svg">SVG</option>
          <option value="png">PNG</option>
          <option value="bmp">BMP</option>
        </select>
        <input class="r6-file f-mono" type="file" accept="image/bmp" onchange={loadWatermarkFile} aria-label={zh ? "可选底图（仅位图）" : "Optional base image (bitmap only)"} />
      </div>
      <div class="r6-actions">
        <button type="button" class="btn btn-xs btn-gold" onclick={() => void doWatermark()} disabled={busy || isPreview || !watermarkText.trim()}>{zh ? "生成水印" : "Generate watermark"}</button>
        {#if watermarkResult}
          <button type="button" class="btn btn-xs" onclick={downloadWatermark}>{zh ? "下载水印文件" : "Download watermark"}</button>
        {/if}
      </div>
      {#if watermarkResult?.svg}
        <pre class="r6-pre f-mono">{watermarkResult.svg}</pre>
      {:else if watermarkResult}
        <div class="r6-meta f-mono">{watermarkResult.format} · {watermarkResult.width}×{watermarkResult.height} · sha256 {watermarkResult.sha256_hex.slice(0, 12)}…</div>
      {/if}

      <label class="r6-field">
        <span>{zh ? "只读凭证解码（本地解码，零外网请求）" : "Read-only credential decode (local, zero network)"}</span>
        <textarea class="r6-textarea f-mono" bind:value={sdToken} rows="3" autocomplete="off" spellcheck={false} placeholder={zh ? "粘贴凭证字符串" : "Paste credential token"}></textarea>
      </label>
      <div class="r6-actions">
        <button type="button" class="btn btn-xs btn-gold" onclick={() => void doDecodeSd()} disabled={busy || isPreview || !sdToken.trim()}>{zh ? "本地解码" : "Decode locally"}</button>
        <button type="button" class="btn btn-xs" onclick={() => { sheetMode = "sd_jwt"; }} disabled={busy || fullMask || !sdResult}>{zh ? "选择性披露核验视图（Sheet）" : "Disclosure verification sheet"}</button>
      </div>
      {#if sdResult}
        <div class="r6-meta f-mono">
          {zh ? "算法" : "Algorithm"} {sdResult.sd_alg} · {zh ? "签名已核验" : "Signature checked"} {sdResult.signature_checked ? "YES" : "NO"} ·
          {zh ? "含密钥绑定" : "Key binding"} {sdResult.key_binding_present ? "YES" : "NO"} ·
          {zh ? "全部披露匹配" : "All disclosures matched"} {sdResult.all_disclosures_matched ? "YES" : "NO"}
        </div>
        <div class="r6-sub">{zh ? "可核验声明" : "Verifiable claims"}</div>
        {#if sdResult.disclosures.length === 0}
          <div class="r6-hint f-mono">{zh ? "无披露声明" : "No disclosures"}</div>
        {:else}
          {#each sdResult.disclosures as claim (claim.index)}
            <div class="r6-item-line">
              <span class="r6-badge f-mono">{claim.matched ? (zh ? "已匹配" : "Matched") : "—"}</span>
              <span class="r6-item-main">{claim.claim_name ?? (zh ? "未命名声明" : "Unnamed claim")} · {claimValueText(claim.claim_value)}</span>
            </div>
            <div class="r6-meta f-mono">{zh ? "选择性披露哈希" : "Selective disclosure digest"} {claim.digest_b64u.slice(0, 16)}…</div>
          {/each}
        {/if}
        {#if sdResult.unmatched_digests.length > 0}
          <div class="r6-hint f-mono">{zh ? `尚有 ${sdResult.unmatched_digests.length} 项哈希未匹配披露` : `${sdResult.unmatched_digests.length} digests unmatched`}</div>
        {/if}
        <pre class="r6-pre f-mono">{claimValueText(sdResult.issuer_payload)}</pre>
      {/if}
    </div>
  {/if}

  {#if sheetMode}
    <SpendSigningSheet
      mode={sheetMode}
      merchantName={submitResult?.request.merchant_name ?? merchantName}
      merchantOrigin={submitResult?.request.merchant_origin ?? merchantOrigin}
      amountMinor={submitResult?.request.amount_minor ?? amountMinor}
      currency={submitResult?.request.currency ?? submitCurrency}
      executionModeLabel={(submitResult?.request.execution_mode ?? execMode) === "virtual_card"
        ? zh
          ? "虚拟卡"
          : "Virtual card"
        : zh
          ? "浏览器自动填充"
          : "Browser autofill"}
      disclosures={sheetMode === "sd_jwt" && sdResult
        ? sdResult.disclosures.map((d) => ({
            name: d.claim_name ?? (zh ? "未命名声明" : "Unnamed claim"),
            matched: d.matched,
            digest: d.digest_b64u,
          }))
        : []}
      sdAlg={sdResult?.sd_alg ?? ""}
      signatureChecked={sdResult?.signature_checked ?? false}
      keyBindingPresent={sdResult?.key_binding_present ?? false}
      onConfirm={sheetMode === "spend" ? approveViaSheet : sdConfirmViaSheet}
      onReject={sheetMode === "spend" ? rejectViaSheet : undefined}
      onClose={() => {
        sheetMode = null;
      }}
    />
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
  .r6-grow { flex: 1; min-width: 0; }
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
  .r6-check-inline { display: flex; align-items: center; gap: 6px; font-size: 11.5px; color: var(--t-2); line-height: 1.45; cursor: pointer; }
  .r6-check-inline input[type="checkbox"] { appearance: none; -webkit-appearance: none; width: 15px; height: 15px; border-radius: 4px; border: 1px solid var(--l-2); background: var(--bg-in); cursor: pointer; flex-shrink: 0; position: relative; transition: background-color 140ms ease, border-color 140ms ease; }
  .r6-check-inline input[type="checkbox"]:checked { background: var(--gold); border-color: var(--gold); }
  .r6-check-inline input[type="checkbox"]:checked::after { content: ""; position: absolute; left: 4px; top: 1.5px; width: 4px; height: 8px; border: solid var(--gold-ink); border-width: 0 1.8px 1.8px 0; transform: rotate(45deg); }
  .r6-item-line { display: flex; align-items: center; gap: 8px; min-height: 28px; min-width: 0; }
  .r6-item-main { font-size: 12px; color: var(--t-1); flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .r6-badge { font-size: 10.5px; color: var(--gold); background: var(--act); border-radius: 6px; padding: 2px 7px; white-space: nowrap; }
  .r6-pre { font-size: 11px; color: var(--t-2); background: var(--bg-in); border-radius: 8px; padding: 8px 10px; line-height: 1.5; overflow-wrap: anywhere; white-space: pre-wrap; max-height: 180px; overflow-y: auto; margin: 0; }
</style>
