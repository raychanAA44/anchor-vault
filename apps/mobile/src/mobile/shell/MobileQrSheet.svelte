<script lang="ts">
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import {
    mobileState,
    closeTopSheet,
    openSheet,
    setPendingQrScan,
    showMobileToast,
  } from "@mobile/stores/mobileState.svelte";
  import {
    KOTLIN_PLUGIN_METHODS,
    isTauriAndroidRuntime,
    triggerHaptic,
  } from "@mobile/native/androidBridge";
  import { resolvePlatformByDomainOrName } from "@shared/registry/platformRegistry";
  import type { PendingQrScanResult } from "@mobile/stores/mobileState.svelte";

  const topSheet = $derived(mobileState.sheetStack.at(-1) ?? null);

  const DRILL_TOTP =
    "otpauth://totp/GitHub:ops@us-core.io?secret=JBSWY3DPEHPK3PXP&issuer=GitHub";
  const DRILL_WIFI = "WIFI:T:WPA;S:AnchorOffice;P:demo-wifi-pass;;";

  // ---- RD02 Wave 3 扫码解析（纯离线本地，零外网；原始 secret / Wi-Fi 密码解析后立即丢弃） ----
  let qrManualPayload = $state("");
  let qrScanBusy = $state(false);
  let qrScanError = $state("");

  function safeDecode(value: string): string {
    try {
      return decodeURIComponent(value);
    } catch {
      return value;
    }
  }

  function parseWifiFields(body: string): Map<string, string> {
    const segments: string[] = [];
    let current = "";
    for (let i = 0; i < body.length; i += 1) {
      const ch = body[i] ?? "";
      if (ch === "\\" && i + 1 < body.length) {
        current += body[i + 1] ?? "";
        i += 1;
      } else if (ch === ";") {
        segments.push(current);
        current = "";
      } else {
        current += ch;
      }
    }
    if (current) segments.push(current);
    const fields = new Map<string, string>();
    for (const seg of segments) {
      const sep = seg.indexOf(":");
      if (sep <= 0) continue;
      fields.set(seg.slice(0, sep).trim().toUpperCase(), seg.slice(sep + 1));
    }
    return fields;
  }

  function parseQrPayload(raw: string): PendingQrScanResult | null {
    const text = raw.trim();
    if (!text) return null;

    if (/^otpauth:\/\/totp\//i.test(text)) {
      let label = "";
      let issuerParam = "";
      let hasSecret = false;
      try {
        const url = new URL(text);
        label = safeDecode(url.pathname.replace(/^\/totp\//i, ""));
        issuerParam = url.searchParams.get("issuer") ?? "";
        hasSecret = Boolean(url.searchParams.get("secret"));
      } catch {
        return null;
      }
      const colonIdx = label.indexOf(":");
      const issuerFromLabel = colonIdx > 0 ? label.slice(0, colonIdx).trim() : "";
      const accountFromLabel =
        colonIdx >= 0 ? label.slice(colonIdx + 1).trim() : label.trim();
      const issuer = issuerParam || issuerFromLabel || "2FA";
      const accountLabel = accountFromLabel || issuer;
      const hit =
        resolvePlatformByDomainOrName(issuer) ??
        resolvePlatformByDomainOrName(accountLabel);
      return {
        kind: "totp",
        issuer,
        accountLabel,
        platformId: hit?.id,
        hasSecret,
        scannedAtMs: Date.now(),
      };
    }

    if (/^WIFI:/i.test(text)) {
      const fields = parseWifiFields(text.slice(5));
      const ssid = fields.get("S") ?? "";
      const security = fields.get("T") ?? "WPA";
      const hasSecret = Boolean(fields.get("P"));
      // P 字段原始密码仅在此判定存在性，随后丢弃，绝不写入全局状态
      return {
        kind: "wifi",
        issuer: ssid || "Wi-Fi",
        accountLabel: ssid,
        wifiSsid: ssid || undefined,
        wifiSecurity: security || undefined,
        hasSecret,
        scannedAtMs: Date.now(),
      };
    }

    return null;
  }

  function mapNativeParsedQr(parsed: unknown): PendingQrScanResult | null {
    if (!parsed || typeof parsed !== "object") return null;
    const rec = parsed as Record<string, unknown>;
    const kind = String(rec.kind ?? "").toLowerCase();
    if (kind === "otpauth" || kind === "totp") {
      // 严禁把 HOTP 误标为 TOTP（AnchorAndroidPlugin.kt 返回 type = "totp" | "hotp"）
      const otpType = String(rec.type ?? "totp").toLowerCase();
      if (otpType !== "totp") return null;
      const issuer = String(rec.issuer ?? "").trim();
      const accountLabel = String(rec.account ?? rec.label ?? "").trim();
      const matched = resolvePlatformByDomainOrName(issuer || accountLabel);
      const rawSecret = typeof rec.secret === "string" ? rec.secret.trim() : "";
      return {
        kind: "totp",
        issuer: issuer || matched?.display_name || "2FA",
        accountLabel,
        platformId: matched?.id,
        hasSecret: Boolean(rec.hasSecret ?? rec.secretPresent ?? rawSecret.length > 0),
        scannedAtMs: Date.now(),
      };
    }
    if (kind === "wifi") {
      const ssid = String(rec.ssid ?? "").trim();
      if (!ssid) return null;
      const security = String(rec.security ?? rec.authType ?? "WPA").trim() || "WPA";
      // 对齐 Kotlin parseWifi 返回的可选 password 字段，仅取存在性布尔值，绝不将明文写入全局状态
      const rawPwd = typeof rec.password === "string" ? rec.password : "";
      return {
        kind: "wifi",
        issuer: ssid,
        accountLabel: security,
        wifiSsid: ssid,
        wifiSecurity: security,
        hasSecret: Boolean(rec.hasPassword ?? rec.hasSecret ?? rawPwd.length > 0),
        scannedAtMs: Date.now(),
      };
    }
    return null;
  }

  function finishQrAccept(scan: PendingQrScanResult): boolean {
    qrScanError = "";
    qrManualPayload = "";
    closeTopSheet();
    setPendingQrScan(scan);
    openSheet("quick_add");
    triggerHaptic("click");
    showMobileToast(
      scan.kind === "totp" ? "已识别 2FA 令牌，进入速录回填" : "已识别 Wi-Fi 摘要，进入晶片确认",
      "success",
    );
    return true;
  }

  async function acceptQrRaw(raw: string): Promise<boolean> {
    const trimmed = raw.trim();
    if (!trimmed) {
      qrScanError = "请先粘贴 otpauth://totp/ 或 WIFI: 二维码内容";
      triggerHaptic("error");
      return false;
    }
    if (/^otpauth:\/\/hotp\//i.test(trimmed)) {
      qrScanError = "暂不支持 HOTP 二维码，目前仅支持 TOTP (otpauth://totp/) 与 WIFI: 码";
      triggerHaptic("error");
      showMobileToast("暂不支持 HOTP 二维码", "warn", 2200);
      return false;
    }
    qrScanBusy = true;
    qrScanError = "";
    try {
      let scan: PendingQrScanResult | null = null;
      // 对齐 Kotlin AnchorAndroidCommandRouter.openQrScanner(rawPayload) 契约：真机传 rawPayload 走原生解析
      if (isTauriAndroidRuntime()) {
        const { invoke } = await import("@tauri-apps/api/core");
        const nativeRes = await invoke<unknown>(KOTLIN_PLUGIN_METHODS.CAMERAX_SCAN, {
          rawPayload: trimmed,
        });
        scan = mapNativeParsedQr(nativeRes) ?? parseQrPayload(trimmed);
      } else {
        scan = parseQrPayload(trimmed);
      }
      if (!scan) {
        qrScanError = "未识别该码内容，仅支持 otpauth:// 2FA 与 WIFI: 码";
        triggerHaptic("error");
        showMobileToast("未识别的二维码内容", "warn", 2200);
        return false;
      }
      return finishQrAccept(scan);
    } catch {
      const fallback = parseQrPayload(trimmed);
      if (fallback) return finishQrAccept(fallback);
      qrScanError = "解析失败，请核对 otpauth:// 或 WIFI: 格式";
      triggerHaptic("error");
      showMobileToast("二维码解析失败", "warn", 2200);
      return false;
    } finally {
      qrScanBusy = false;
    }
  }

  async function invokeNativeScan(): Promise<void> {
    if (qrManualPayload.trim()) {
      await acceptQrRaw(qrManualPayload);
      return;
    }
    // 对齐后端契约：openQrScanner 需传入 rawPayload，严禁无参盲调
    qrScanError = isTauriAndroidRuntime()
      ? "请先粘贴 otpauth:// 或 WIFI: 码内容后再解析"
      : "当前为离线预览，无法打开相机；请粘贴码内容或点演练样例";
    triggerHaptic("error");
    showMobileToast("请粘贴二维码内容或点演练", "warn", 2200);
  }

  function resetQrState(): void {
    qrManualPayload = "";
    qrScanError = "";
  }
</script>

<!-- 4. 扫码托盘（RD02 Wave 3 降级：关 Sheet 后经 pendingQrScan 交接 QrResultChip，零透底变形） -->
<DetentSheet
  open={topSheet === "qr_scanner"}
  title="扫 2FA / Wi-Fi 码"
  subtitle="离线解析 · 仅回传结果晶片，密钥不入全局状态"
  mode="tray"
  onClose={() => {
    resetQrState();
    closeTopSheet();
  }}
  testId="qr-scanner-sheet"
>
  <div class="space-y-3 pb-2" data-qr-tray>
    <div
      class="rounded-[var(--mr-card,20px)] border p-3.5 space-y-2.5"
      style="background-color: var(--surface-elevated); border-color: var(--hairline);"
    >
      <button
        type="button"
        class="touch-target w-full rounded-2xl font-semibold text-[13.5px] m3-press"
        style="background-color: var(--accent); color: var(--accent-ink);"
        onclick={() => void invokeNativeScan()}
        disabled={qrScanBusy}
        data-qr-native-scan
      >
        {qrScanBusy ? "正在解析…" : "解析当前内容"}
      </button>

      <input
        type="text"
        bind:value={qrManualPayload}
        placeholder="粘贴 otpauth:// 或 WIFI: 码内容"
        class="w-full h-12 rounded-2xl border px-4 text-[13px] mono"
        style="background-color: var(--surface); border-color: var(--hairline-strong); color: var(--ink);"
        data-qr-manual-input
      />
      <button
        type="button"
        class="touch-target w-full rounded-2xl border font-semibold text-[13.5px] m3-press"
        style="background-color: var(--surface); border-color: var(--accent); color: var(--accent);"
        onclick={() => void acceptQrRaw(qrManualPayload)}
        data-qr-manual-parse
      >
        解析并进入速录回填
      </button>

      {#if qrScanError}
        <p class="text-[12.5px]" style="color: var(--err);" role="status" data-qr-scan-error>
          {qrScanError}
        </p>
      {/if}
    </div>

    <details class="rounded-2xl border px-3.5 py-2.5" style="border-color: var(--hairline); background-color: var(--surface-elevated);">
      <summary class="min-h-[48px] flex items-center text-[12.5px] font-semibold cursor-pointer" style="color: var(--ink-secondary);">
        演练样例
      </summary>
      <div class="grid grid-cols-2 gap-2 pt-2">
        <button
          type="button"
          class="touch-target rounded-2xl border text-[13px] font-semibold m3-press"
          style="background-color: var(--surface); border-color: var(--hairline); color: var(--ink);"
          onclick={() => void acceptQrRaw(DRILL_TOTP)}
          data-qr-drill-totp
        >
          演练 2FA 码
        </button>
        <button
          type="button"
          class="touch-target rounded-2xl border text-[13px] font-semibold m3-press"
          style="background-color: var(--surface); border-color: var(--hairline); color: var(--ink);"
          onclick={() => void acceptQrRaw(DRILL_WIFI)}
          data-qr-drill-wifi
        >
          演练 Wi-Fi 码
        </button>
      </div>
    </details>
  </div>
</DetentSheet>
