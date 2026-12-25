<!-- Anchor Vault Mobile · RD02 Wave 3 扫码结果晶片（降级版）
     - 严禁 WebView 透底与原生 SurfaceView 共享变形；扫码 Sheet 关闭后 T2=165ms 轻量入场
     - 仅展示非高敏摘要：类型 / 签发方或 SSID / 脱敏账号；原始 secret 与 Wi-Fi 密码从不进入此组件
     - 全防窥态账号掩为圆点；深渊墨金 / 绒面暖宣纸双主题走既有令牌 -->
<script lang="ts">
  import { formatMaskedValue } from "@shared/vault/masking";
  import { mobileState, type PendingQrScanResult } from "@mobile/stores/mobileState.svelte";

  let {
    scan,
    onApply,
    onDismiss,
  }: {
    scan: PendingQrScanResult;
    onApply: () => void;
    onDismiss: () => void;
  } = $props();

  const isWifi = $derived(scan.kind === "wifi");
  const kindLabel = $derived(isWifi ? "Wi-Fi 凭据" : "2FA 令牌");
  const headline = $derived(isWifi ? (scan.wifiSsid || scan.issuer || "Wi-Fi") : scan.issuer || "2FA");
  const maskedAccount = $derived.by(() => {
    if (mobileState.maskMode === "full") return "••••••";
    const label = scan.accountLabel || "";
    if (!label) return "—";
    const kind = label.includes("@") ? "email" : "password";
    return formatMaskedValue(label, kind, mobileState.maskMode);
  });
  const securityHint = $derived.by(() => {
    if (isWifi) return scan.wifiSecurity ? `加密 ${scan.wifiSecurity}` : "Wi-Fi";
    return scan.hasSecret ? "已含密钥 · 不落盘展示" : "未含密钥";
  });
  const liveText = $derived(
    `已识别${kindLabel}：${headline}，账号 ${maskedAccount}`,
  );
</script>

<div
  class="qr-chip rounded-[var(--mr-card,20px)] border px-3.5 py-3 space-y-2.5"
  style="background-color: var(--surface-elevated); border-color: var(--hairline);"
  data-testid="qr-result-chip"
  data-qr-kind={scan.kind}
  aria-live="polite"
>
  <div class="flex items-center justify-between gap-2">
    <span
      class="inline-flex items-center min-h-[28px] px-2 rounded-full text-[11px] font-bold"
      style="background-color: var(--accent-soft); color: var(--accent); border: 1px solid var(--hairline);"
      data-qr-kind-badge
    >
      {kindLabel}
    </span>
    <span class="text-[11px] mono" style="color: var(--ink-muted);">{securityHint}</span>
  </div>

  <div class="min-w-0">
    <div class="text-[14px] font-semibold truncate" style="color: var(--ink);" data-qr-headline>
      {headline}
    </div>
    <div class="text-[12px] mono truncate" style="color: var(--ink-secondary);" data-qr-account>
      {maskedAccount}
    </div>
  </div>

  <div class="grid grid-cols-2 gap-2">
    <button
      type="button"
      class="touch-target min-h-[48px] rounded-[var(--mr-control,12px)] text-[13px] font-semibold m3-press"
      style="background-color: var(--accent); color: var(--accent-ink);"
      onclick={onApply}
      data-qr-apply
    >
      {isWifi ? "存入并直达 Wi-Fi 区" : "一键填充"}
    </button>
    <button
      type="button"
      class="touch-target min-h-[48px] rounded-[var(--mr-control,12px)] border text-[13px] font-semibold m3-press"
      style="background-color: transparent; border-color: var(--hairline-strong); color: var(--ink-secondary);"
      onclick={onDismiss}
      data-qr-dismiss
    >
      清除
    </button>
  </div>

  <span class="qr-chip-sr-only" aria-hidden="true">{liveText}</span>
</div>

<style>
  .qr-chip {
    animation: qrChipIn var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)) both;
  }
  @keyframes qrChipIn {
    from {
      opacity: 0;
      transform: translateY(6px);
    }
    to {
      opacity: 1;
      transform: translateY(0);
    }
  }
  .qr-chip-sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    margin: -1px;
    padding: 0;
    overflow: hidden;
    clip: rect(0, 0, 0, 0);
    white-space: nowrap;
    border: 0;
  }
  @media (prefers-reduced-motion: reduce) {
    .qr-chip {
      animation: none;
    }
  }
</style>
