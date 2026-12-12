<!-- Anchor Vault Wave R4-1 · 脱敏诊断包导出独立轻量卡片（零凭据/路径脱敏/二次气闸校验） -->
<script lang="ts">
  import { appState, showToast } from "../../stores/appState.svelte";
  import {
    exportDiagnosticBundle,
    extractCompanionIpcError,
  } from "../../ipc/companionBridge";
  import type { ExportDiagnosticBundleResponse } from "../../types";

  const zh = $derived(appState.lang === "zh");
  let outputPath = $state("");
  let busy = $state(false);
  let errorText = $state<string | null>(null);
  let result = $state<ExportDiagnosticBundleResponse | null>(null);

  function fmtBytes(n: number): string {
    if (n < 1024) return `${n} B`;
    return `${(n / 1024).toFixed(1)} KB`;
  }

  async function handleExport(): Promise<void> {
    errorText = null;
    busy = true;
    try {
      const trimmed = outputPath.trim();
      result = await exportDiagnosticBundle(
        trimmed ? { output_path: trimmed } : {},
      );
      showToast(
        zh
          ? "脱敏诊断包已导出（零凭据气闸通过）"
          : "Sanitized diagnostic bundle exported",
      );
    } catch (err) {
      errorText = extractCompanionIpcError(
        err,
        zh ? "诊断包导出失败" : "Diagnostic export failed",
      );
    } finally {
      busy = false;
    }
  }
</script>

<section class="st-section" data-section="diagnostic-bundle">
  <div class="st-sec-title">
    {zh ? "03b · 脱敏诊断包导出（零明文凭据）" : "03b · Sanitized Diagnostic Bundle (Zero Secrets)"}
  </div>
  <div class="st-hint f-mono">
    {zh
      ? "仅包含版本、表结构与脱敏统计；路径、密码、TOTP、私钥、邮件与动态 OTP 全部拦截。"
      : "Exports version, schema and redacted counts only; paths, secrets, mail and OTPs are stripped."}
  </div>
  <label class="st-field">
    <span>{zh ? "输出路径（留空将自动写入系统安全临时目录）" : "Output path (leave blank for safe default path)"}</span>
    <input
      class="st-input f-mono"
      type="text"
      bind:value={outputPath}
      placeholder={zh ? "留空走默认安全路径，或填写外部 .json 路径" : "Leave blank for default path, or enter external .json path"}
      autocomplete="off"
      spellcheck={false}
    />
  </label>
  <div class="st-actions">
    <button
      type="button"
      class="btn btn-xs btn-gold"
      onclick={() => void handleExport()}
      disabled={busy || appState.locked}
    >
      {busy
        ? (zh ? "脱敏导出中" : "Exporting")
        : (zh ? "一键导出脱敏诊断包" : "Export Diagnostic Bundle")}
    </button>
  </div>
  {#if errorText}
    <div class="st-err f-mono" role="alert">{errorText}</div>
  {/if}
  {#if result}
    <div class="st-snap-meta f-mono" data-diag-verified>
      {zh ? "零凭据校验" : "Zero-secret"}: {result.zero_secret_verified ? "PASS" : "FAIL"}
      · {zh ? "脱敏项" : "Redacted"}: {result.redacted_items_count}
      · {fmtBytes(result.size_bytes)}
      · schema v{result.schema_version}
    </div>
    <div class="st-snap-meta f-mono">{result.output_path}</div>
  {/if}
</section>
