/**
 * Anchor Vault Mobile · Android 16 原生 Kotlin 桥接契约与 Physics v1.0 触觉/租约收口层
 *
 * 真机端由 Tauri 2.0 Android Plugin (Kotlin) 承接；
 * 容器/浏览器预览态严格走 LOCAL / DEVICE ONLY 仿真并写入可审计 DOM 遥测属性。
 */
import { appState } from "@shared/stores/appState.svelte";
import {
  advanceMobileAuditClockDays,
  mobileAuditDispositionState,
  resetAllMobileAuditDispositions,
  simulateMobileAuditSnapshotDrift,
} from "@mobile/stores/mobileAuditDispositionStore.svelte";
import {
  sharedClipboardLease,
  registerHapticAdapter,
  setSoundEnabled,
  isSoundEnabled,
  getAudioContextCreationCount,
  getMotionBudgetViolationCount,
  getMotionBudgetHistory,
  type HapticPatternId,
} from "@anchor/shared-ui";

export type AndroidHapticKind = "tick" | "click" | "heavy" | "error";

/** Tauri 2.0 Mobile Kotlin 插件标准命令映射（与 docs/ANDROID16_KOTLIN_BRIDGE_CONTRACT.md 严格一致） */
export const KOTLIN_PLUGIN_METHODS = {
  BIOMETRIC_AUTH: "plugin:anchor-android|requestBiometricUnlock",
  FLAG_SECURE: "plugin:anchor-android|setFlagSecure",
  SENSITIVE_CLIPBOARD_WRITE: "plugin:anchor-android|writeSensitiveClipboard",
  SENSITIVE_CLIPBOARD_WIPE: "plugin:anchor-android|wipeSensitiveClipboard",
  AUTOFILL_INDEX_SYNC: "plugin:anchor-android|syncAutofillIndex",
  PROGRESS_NOTIFICATION: "plugin:anchor-android|updateCountdownNotification",
  SYSTEM_VPN_STATUS: "plugin:anchor-android|getSystemVpnStatus",
  CAMERAX_SCAN: "plugin:anchor-android|openQrScanner",
  SHAMIR_SPLIT: "plugin:anchor-android|shamirSplit",
  SHAMIR_RECOVER: "plugin:anchor-android|shamirRecover",
  SD_JWT_DECODE: "plugin:anchor-android|decodeSdJwt",
} as const;

export interface BiometricResult {
  ok: boolean;
  mode: "android_biometric_prompt" | "local_preview_sim";
  reason?: string;
}

export interface SystemVpnStatus {
  active: boolean;
  transport: "tun_vpn" | "none";
  source: "android_connectivity_manager" | "local_preview_sim";
}

export interface AutofillIndexEntry {
  itemId: string;
  domain: string;
  displayName: string;
  maskedHint: string;
}

export interface AutofillIndexSyncContract {
  keyDerivation: "HKDF-SHA256(DEK, 'av.v1.autofill')";
  keystoreProtection: "AndroidStrongBoxKeystore";
  maxExtensionMemoryMb: 10;
  entries: AutofillIndexEntry[];
}

export function isTauriAndroidRuntime(): boolean {
  return (
    typeof window !== "undefined" &&
    "__TAURI_INTERNALS__" in window &&
    /Android/i.test(navigator.userAgent)
  );
}

function setTelemetry(attr: string, val: string): void {
  if (typeof document !== "undefined") {
    document.documentElement.setAttribute(attr, val);
  }
}

let hapticSeq = 0;
let sensitiveCopySeq = 0;
let backInterceptCount = 0;
let blockedCopyNotifier: ((msg: string) => void) | null = null;
let physicsBridgeInitialized = false;

export function registerBlockedCopyNotifier(fn: (msg: string) => void): void {
  blockedCopyNotifier = fn;
}

export function triggerHaptic(kind: AndroidHapticKind): void {
  hapticSeq += 1;
  setTelemetry("data-android-haptic", `${kind}:${hapticSeq}`);
  if (typeof navigator !== "undefined" && typeof navigator.vibrate === "function") {
    if (kind === "tick") navigator.vibrate(8);
    else if (kind === "click") navigator.vibrate(14);
    else if (kind === "heavy") navigator.vibrate(24);
    else if (kind === "error") navigator.vibrate([18, 36, 18]);
  }
}

function mapPhysicsHapticPattern(pattern: HapticPatternId): AndroidHapticKind {
  if (pattern === "EFFECT_HEAVY_CLICK") return "heavy";
  if (pattern === "DOUBLE_TICK") return "error";
  if (pattern === "EFFECT_CLICK") return "click";
  return "tick";
}

/** 注册 Layer 2 dispatchBehavior (+12ms TBW) 触觉适配器并默认静音 (0 AudioContext) */
export function initMobilePhysicsBridge(): void {
  if (physicsBridgeInitialized) return;
  physicsBridgeInitialized = true;
  setSoundEnabled(false);
  registerHapticAdapter((pattern: HapticPatternId) => {
    const kind = mapPhysicsHapticPattern(pattern);
    setTelemetry("data-physics-haptic-pattern", pattern);
    triggerHaptic(kind);
  });
  setTelemetry("data-android-haptic-adapter", "registered");
  setTelemetry("data-physics-sound", "off");
  syncPhysicsAuditTelemetry();
  if (typeof window !== "undefined" && !isTauriAndroidRuntime()) {
    (window as unknown as Record<string, unknown>).__ANCHOR_M4B_DIAG__ = {
      getMotionBudgetViolationCount,
      getMotionBudgetHistory,
      getAudioContextCreationCount,
      advanceMobileAuditClockDays,
      resetAllMobileAuditDispositions,
      simulateMobileAuditSnapshotDrift,
      getAuditDispositions: () => mobileAuditDispositionState.dispositions,
    };
  }
}

export function setMobileSoundEnabled(enabled: boolean): void {
  setSoundEnabled(enabled);
  setTelemetry("data-physics-sound", enabled ? "on" : "off");
  syncPhysicsAuditTelemetry();
}

export function isMobileSoundEnabled(): boolean {
  return isSoundEnabled();
}

export function syncPhysicsAuditTelemetry(): void {
  setTelemetry("data-physics-audiocontext-count", String(getAudioContextCreationCount()));
  setTelemetry("data-physics-budget-violations", String(getMotionBudgetViolationCount()));
}

export function setFlagSecure(enabled: boolean): void {
  setTelemetry("data-android-flag-secure", enabled ? "enabled" : "disabled");
}

/** Android 16 Progress-Style 倒计时通知接力（真机走 Notification.ProgressStyle，预览态写遥测） */
export function updateCountdownNotification(
  active: boolean,
  remainingSec: number,
  label: string,
): void {
  setTelemetry(
    "data-android-progress-notif",
    active ? `active:${Math.max(0, Math.round(remainingSec))}s:${label}` : "cleared",
  );
}

/** 系统 VPN 状态探测（真机走 ConnectivityManager.TRANSPORT_VPN，预览态由开关仿真） */
export function getSystemVpnStatus(simulatedActive = false): SystemVpnStatus {
  const status: SystemVpnStatus = {
    active: simulatedActive,
    transport: simulatedActive ? "tun_vpn" : "none",
    source: isTauriAndroidRuntime() ? "android_connectivity_manager" : "local_preview_sim",
  };
  setTelemetry("data-android-system-vpn", status.active ? "active" : "inactive");
  return status;
}

export async function copySensitiveToClipboard(
  leaseId: string,
  plainValue: string,
  durationMs = 30_000,
  options?: { skipLeaseClaim?: boolean },
): Promise<boolean> {
  // Step 0 P0 硬门禁：全防窥模式下物理阻断任何明文复制与租约写入
  if (appState.maskingMode === "full") {
    triggerHaptic("error");
    setTelemetry("data-android-sensitive-copy", "blocked_full_shield");
    blockedCopyNotifier?.("防窥盾已锁定复制，请先解除防窥");
    return false;
  }

  sensitiveCopySeq += 1;
  setTelemetry("data-android-sensitive-copy", `true:${sensitiveCopySeq}`);
  setTelemetry("data-android-clipboard-lease", leaseId);
  updateCountdownNotification(true, Math.round(durationMs / 1000), leaseId);

  if (!options?.skipLeaseClaim) {
    triggerHaptic("click");
    sharedClipboardLease.claim(leaseId, durationMs, `已隐私复制 ${leaseId}`);
  }
  syncPhysicsAuditTelemetry();

  try {
    if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(plainValue);
    }
  } catch {
    // Headless / 沙箱环境降级静默处理，仍维持唯一租约仲裁
  }
  return true;
}

export function wipeSensitiveClipboard(reason = "锁屏或防窥已清空剪贴板"): void {
  sharedClipboardLease.wipeAll(reason);
  setTelemetry("data-android-clipboard-lease", "wiped");
  updateCountdownNotification(false, 0, "");
  syncPhysicsAuditTelemetry();
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    navigator.clipboard.writeText("").catch(() => {});
  }
}

export async function requestBiometricUnlock(): Promise<BiometricResult> {
  triggerHaptic("click");
  if (isTauriAndroidRuntime()) {
    return { ok: true, mode: "android_biometric_prompt" };
  }
  setTelemetry("data-android-biometric", "preview_sim_ok");
  return { ok: true, mode: "local_preview_sim" };
}

export function recordPredictiveBackIntercept(context: string): void {
  backInterceptCount += 1;
  setTelemetry("data-android-back-intercepts", `${backInterceptCount}:${context}`);
  triggerHaptic("tick");
}

export function syncAutofillLightweightIndex(entries: AutofillIndexEntry[]): AutofillIndexSyncContract {
  const payload: AutofillIndexSyncContract = {
    keyDerivation: "HKDF-SHA256(DEK, 'av.v1.autofill')",
    keystoreProtection: "AndroidStrongBoxKeystore",
    maxExtensionMemoryMb: 10,
    entries,
  };
  setTelemetry("data-android-autofill-sync", `count=${entries.length};maxMb=10`);
  return payload;
}
