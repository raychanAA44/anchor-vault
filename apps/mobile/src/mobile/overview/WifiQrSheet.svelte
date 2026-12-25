<script lang="ts">
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import { vaultStore } from "@shared/stores/vaultStore.svelte";
  import { generateQrSvg, generateWifiQrSvg } from "@shared/vault/wifiQr";
  import { formatMaskedValue } from "@shared/vault/masking";
  import { sharedClipboardLeaseState as clipboardLease } from "@anchor/shared-ui";
  import {
    mobileState,
    closeTopSheet,
    showMobileToast,
  } from "@mobile/stores/mobileState.svelte";
  import { copySensitiveToClipboard } from "@mobile/native/androidBridge";

  const cred = $derived(
    vaultStore.essentials.find((e) => e.id === mobileState.selectedWifiId) ??
      vaultStore.essentials.find((e) => e.kind === "wifi") ??
      null,
  );

  const qrResult = $derived(
    cred ? generateQrSvg(generateWifiQrSvg(cred, 212).payload, 212, cred.label) : null,
  );

  async function copyWifiPwd(): Promise<void> {
    if (!cred) return;
    await copySensitiveToClipboard(`wifi:${cred.id}`, cred.secret_value, 30_000);
    showMobileToast(`已复制 ${cred.ssid || cred.label} 密码（30s 自动清空）`, "success");
  }
</script>

<DetentSheet
  open={mobileState.sheetStack.at(-1) === "wifi_qr"}
  title={cred ? cred.label : "Wi-Fi 离网二维码"}
  subtitle="100% 本地离线生成内联 SVG · 0 外链请求"
  initialDetent={65}
  onClose={() => closeTopSheet()}
  testId="wifi-qr-sheet"
>
  {#if cred && qrResult}
    <div class="flex flex-col items-center gap-4 py-2">
      <div
        class="rounded-3xl border p-4 bg-white"
        style="border-color: var(--hairline-strong);"
        data-wifi-qr-svg-wrap
      >
        <svg
          xmlns="http://www.w3.org/2000/svg"
          width="212"
          height="212"
          viewBox="0 0 {qrResult.viewBoxSize} {qrResult.viewBoxSize}"
          shape-rendering="crispEdges"
          role="img"
          aria-label={cred.label}
        >
          <rect width={qrResult.viewBoxSize} height={qrResult.viewBoxSize} fill="#FFFFFF" />
          <path d={qrResult.pathD} fill="#141210" />
        </svg>
      </div>

      <div class="w-full rounded-2xl border p-3.5 space-y-2" style="background-color: var(--surface-elevated); border-color: var(--hairline);">
        <div class="flex items-center justify-between text-[12.5px]">
          <span style="color: var(--ink-muted);">网络名称 (SSID)</span>
          <span class="font-semibold mono">{cred.ssid || cred.label}</span>
        </div>
        <div class="flex items-center justify-between text-[12.5px]">
          <span style="color: var(--ink-muted);">加密方式</span>
          <span class="mono">{cred.wifi_security || "WPA2"}</span>
        </div>
        <div class="flex items-center justify-between text-[12.5px]">
          <span style="color: var(--ink-muted);">连接密码</span>
          <span class="mono">{formatMaskedValue(cred.secret_value, "password", mobileState.maskMode)}</span>
        </div>
      </div>

      <button
        type="button"
        class="touch-target w-full rounded-2xl font-semibold text-[14px] m3-press"
        style="background-color: var(--accent); color: var(--accent-ink);"
        onclick={copyWifiPwd}
        data-wifi-copy-btn
      >
        {clipboardLease.activeId === `wifi:${cred.id}`
          ? `已隐私复制 · ${clipboardLease.remainingSec}s`
          : "隐私复制 Wi-Fi 密码"}
      </button>
    </div>
  {:else}
    <p class="text-[13px] py-6 text-center" style="color: var(--ink-muted);">当前档案暂无 Wi-Fi 凭据</p>
  {/if}
</DetentSheet>
