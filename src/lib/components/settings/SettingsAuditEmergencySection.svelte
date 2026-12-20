<!-- Anchor Vault · 设置抽屉主权急救封缄区段（拆自 SettingsPanel，状态由父组件绑定持有） -->
<script lang="ts">
  import { untrack } from "svelte";
  import { appState, setAuditIntegrityAlert, setEmergencyKitStatus, showPrivacyMaskBlockedToast, showToast } from "../../stores/appState.svelte";
  import { confirmEmergencyKitVerified, exportEmergencyKitPdf, extractR5TrustErrorMessage, getAuditChainStatus, getEmergencyKitStatus } from "../../ipc/r5TrustBridge";
  import type { AuditIntegrityAlertDto, EmergencyKitPaperSize, ExportEmergencyKitPdfResponse } from "../../ipc/r5TrustBridge";
  import { getBiometricStatusV6, verifyReauthV6 } from "../../ipc/v6Bridge";
  import type { BiometricStatusDto } from "../../ipc/v6Bridge";
  import { navigationStore } from "../../stores/navigationStore.svelte";
  import { privateCopy, saveFile, hasTauriRuntime, vaultStore } from "../../stores/vaultStore.svelte";
  import { claimClipboardLease } from "../../stores/clipboardLease.svelte";
  import RecoveryFlipCard, { type RecoveryReauthRequest, type RecoveryReauthResult } from "../cards/RecoveryFlipCard.svelte";
  interface Props {
    biometricStatus: BiometricStatusDto | null; auditStatus: AuditIntegrityAlertDto | null;
    kitPaperSize: EmergencyKitPaperSize; reprintOpen: boolean; reprintWordsInput: string;
    reprintPassphrase: string; reprintBusy: boolean; reprintError: string | null;
    reprintReceipt: ExportEmergencyKitPdfResponse | null;
  }
  let { biometricStatus = $bindable(), auditStatus = $bindable(), kitPaperSize = $bindable(), reprintOpen = $bindable(), reprintWordsInput = $bindable(), reprintPassphrase = $bindable(), reprintBusy = $bindable(), reprintError = $bindable(), reprintReceipt = $bindable() }: Props = $props();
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
  async function refreshBiometricStatus(): Promise<void> {
    if (!hasTauriRuntime() || appState.locked) return;
    try {
      biometricStatus = await getBiometricStatusV6();
    } catch {
      /* 保持现状 */
    }
  }
  function clearReprintSecrets(): void {
    reprintWordsInput = "";
    reprintPassphrase = "";
    reprintError = null;
    reprintOpen = false;
  }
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
  let wasOpen = false;
  $effect(() => {
    const open = navigationStore.activeDrawer === "settings";
    if (!open) { wasOpen = false; return; }
    if (wasOpen) return;
    wasOpen = true;
    untrack(() => {
      void refreshBiometricStatus();
      void refreshTrustAndKitStatus();
    });
  });
</script>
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
<style>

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
  }
  .st-status-row { display: flex; align-items: center; gap: 8px; min-height: 30px; font-size: 12.5px; color: var(--t-2); line-height: 1.45; }
  .st-actions { display: flex; gap: 6px; margin-top: 4px; flex-wrap: wrap; }
  .st-actions .btn { border-radius: 7px; height: 28px; padding: 0 11px; }
  .st-hint { font-size: 11.5px; color: var(--t-4); line-height: 1.45; overflow-wrap: anywhere; }.st-block{
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px 12px;
    border: none;
    border-radius: 10px;
    background: var(--bg-in);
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
  .st-err { font-size: 11.5px; color: var(--err); line-height: 1.45; overflow-wrap: anywhere; }</style>
