/**
 * Anchor Vault Mobile v4.0 · M4-A 全局移动端状态、3+1 底坞路由、卡包三态与安全锁管线
 */
import { appState } from "@shared/stores/appState.svelte";
import type { CurrencyCode, MaskingMode, ServiceDomain } from "@shared/types";
import { reset as resetVaultStore, restorePreviewSeedsIfNeeded } from "@shared/stores/vaultStore.svelte";
import { sharedOverlayCoordinator } from "@anchor/shared-ui";
import {
  getSystemVpnStatus,
  initMobilePhysicsBridge,
  isMobileSoundEnabled,
  registerBlockedCopyNotifier,
  setFlagSecure,
  setMobileSoundEnabled,
  triggerHaptic,
  wipeSensitiveClipboard,
} from "@mobile/native/androidBridge";
import {
  restoreMobileAssetsIfNeeded,
  wipeMobileAssets,
} from "@mobile/stores/mobileAssetsStore.svelte";
import { resetAllMobileAuditDispositions } from "@mobile/stores/mobileAuditDispositionStore.svelte";

export type MobileTab = "now" | "vault" | "mail";
export type VaultSubTab = "directory" | "ledger" | "graph";
export type VaultBaseSection = "none" | "profiles" | "payments" | "contacts" | "essentials";

export type MobileSheetId =
  | "profile_selector"
  | "profile_assets"
  | "wifi_qr"
  | "security_signal"
  | "quick_add"
  | "account_detail"
  | "rebind_account"
  | "recovery_kit"
  | "search"
  | "settings"
  | "qr_scanner"
  | "register_sheet"
  | "mail_reader"
  | "staging_diff"
  | "r6_capabilities";

export interface RegisterPrefillContext {
  platformId?: string;
  email?: string;
  source?: "fab" | "mail_bridge" | "directory";
}

/**
 * RD02 Wave 3 · 扫码结果晶片一次性交接摘要（仅非高敏摘要）：
 * 解析完成后立即丢弃原始 TOTP secret / Wi-Fi 密码，仅保留 `hasSecret` 标记，
 * 严禁在全局状态明文滞留任何密钥字符串。锁屏 / 全防窥切变时强制清零。
 */
export interface PendingQrScanResult {
  kind: "totp" | "wifi";
  issuer: string;
  accountLabel: string;
  platformId?: string;
  wifiSsid?: string;
  wifiSecurity?: string;
  hasSecret: boolean;
  scannedAtMs: number;
}

export interface MobileToastState {
  visible: boolean;
  message: string;
  tone: "default" | "success" | "warn" | "error";
  seq: number;
  hasUndo: boolean;
}

export const mobileState = $state({
  theme: "dark" as "dark" | "light",
  maskMode: "head_tail" as MaskingMode,
  privacyRippleSeq: 0,
  privacyResetSeq: 0,
  liveAnnouncement: "",
  soundEnabled: false,
  activeTab: "now" as MobileTab,
  vaultSubTab: "directory" as VaultSubTab,
  vaultBaseSection: "none" as VaultBaseSection,
  vaultFilterDomain: null as ServiceDomain | null,
  vaultFilterSubcategory: null as string | null,
  vaultFilterCardId: null as string | null,
  ledgerCurrency: "CNY" as CurrencyCode,
  activeProfileId: null as string | null,
  locked: false,
  coldStartActive: false,
  privacyCurtainActive: false,
  flagSecureEnabled: true,
  biometricEnabled: true,
  autoLockSeconds: 60,
  backgroundCurtainEnabled: true,
  systemVpnActive: false,
  vpnWarningAcknowledged: false,
  actionFanOpen: false,
  r6CapabilitiesSheetOpen: false,
  graphFocusBarActive: false,
  sheetStack: [] as MobileSheetId[],
  selectedAccountId: null as string | null,
  rebindAccountId: null as string | null,
  recoveryAccountId: null as string | null,
  selectedMailId: null as string | null,
  selectedWifiId: null as string | null,
  quickAddPresetPlatform: null as string | null,
  quickAddPresetEmail: null as string | null,
  registerPrefill: null as RegisterPrefillContext | null,
  pendingQrScan: null as PendingQrScanResult | null,
  registerOtpDockActive: false,
  keyboardInsetPx: 0,
  liveOtpDismissed: false,
  failedAttempts: 0,
  lockoutUntilMs: 0,
  toast: {
    visible: false,
    message: "",
    tone: "default",
    seq: 0,
    hasUndo: false,
  } as MobileToastState,
});

let pendingUndoFn: (() => void) | null = null;
let pendingUndoLabel = "已撤销上一步操作";

/**
 * 纯内存锁定快照：安全默认态（生物识别 / 防截屏开启、自动锁定 60 秒）仅驻内存，
 * 严禁落地浏览器明文存储；真机持久化由后续原生 Keystore / Tauri IPC 接管。
 */
const securityLockSnapshot = {
  locked: false,
  failedAttempts: 0,
  lockoutUntilMs: 0,
};

/** 同步当前失败计数与退避截止至纯内存快照（锁屏退避闭环） */
export function persistSecurityLockState(): void {
  securityLockSnapshot.locked = mobileState.locked;
  securityLockSnapshot.failedAttempts = mobileState.failedAttempts;
  securityLockSnapshot.lockoutUntilMs = mobileState.lockoutUntilMs;
}

function hydrateSecurityLockState(): void {
  const now = Date.now();
  const activeBackoff = securityLockSnapshot.lockoutUntilMs > now;
  if (securityLockSnapshot.locked || activeBackoff) {
    mobileState.locked = true;
    appState.locked = true;
    mobileState.failedAttempts = securityLockSnapshot.failedAttempts;
    mobileState.lockoutUntilMs = activeBackoff ? securityLockSnapshot.lockoutUntilMs : 0;
    wipeMobileAssets();
  }
}

let toastTimer: ReturnType<typeof setTimeout> | null = null;

export function syncThemeDom(): void {
  if (typeof document !== "undefined") {
    document.documentElement.setAttribute("data-theme", mobileState.theme);
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) {
      meta.setAttribute("content", mobileState.theme === "dark" ? "#070708" : "#F2EFE9");
    }
  }
  appState.theme = mobileState.theme;
}

export function setMobileTheme(next: "dark" | "light"): void {
  mobileState.theme = next;
  syncThemeDom();
  triggerHaptic("tick");
}

export function toggleMobileSound(): void {
  const next = !mobileState.soundEnabled;
  mobileState.soundEnabled = next;
  setMobileSoundEnabled(next);
  triggerHaptic("tick");
}

export function setSystemVpnSimulated(active: boolean): void {
  mobileState.systemVpnActive = active;
  if (active) mobileState.vpnWarningAcknowledged = false;
  getSystemVpnStatus(active);
  triggerHaptic("tick");
}

export function triggerPrivacyCurtain(): void {
  if (mobileState.locked || !mobileState.backgroundCurtainEnabled) return;
  mobileState.privacyCurtainActive = true;
  mobileState.privacyResetSeq += 1;
  wipeSensitiveClipboard("切后台防窥幕布已清空剪贴板");
}

export function toggleMobileMaskMode(): void {
  const next: MaskingMode = mobileState.maskMode === "full" ? "head_tail" : "full";
  mobileState.maskMode = next;
  appState.maskingMode = next;
  mobileState.privacyRippleSeq += 1;
  if (next === "full") {
    mobileState.privacyResetSeq += 1;
    mobileState.pendingQrScan = null;
    wipeSensitiveClipboard("防窥盾已激活并清空剪贴板");
  }
  const msg =
    next === "full"
      ? "防窥盾已激活：高敏值全隐藏 · 卡片回正 · 复制已锁定"
      : "已恢复分级露头尾模式";
  mobileState.liveAnnouncement = msg;
  triggerHaptic("click");
  showMobileToast(msg);
}

export function setActiveProfile(profileId: string | null): void {
  mobileState.activeProfileId = profileId;
  appState.activeProfileId = profileId ?? "all";
  triggerHaptic("tick");
}

export function setActiveTab(tab: MobileTab): void {
  mobileState.activeTab = tab;
  mobileState.actionFanOpen = false;
  triggerHaptic("tick");
}

export function setVaultSubTab(sub: VaultSubTab): void {
  mobileState.vaultSubTab = sub;
  triggerHaptic("tick");
}

export function jumpToVaultByCard(cardId: string): void {
  mobileState.activeTab = "vault";
  mobileState.vaultSubTab = "directory";
  mobileState.vaultBaseSection = "none";
  mobileState.vaultFilterDomain = null;
  mobileState.vaultFilterSubcategory = null;
  mobileState.vaultFilterCardId = cardId;
  triggerHaptic("tick");
}

export function openSheet(id: MobileSheetId): void {
  if (mobileState.locked || mobileState.coldStartActive) return;
  mobileState.actionFanOpen = false;
  mobileState.sheetStack = [...mobileState.sheetStack.filter((x) => x !== id), id];
  if (id === "r6_capabilities") mobileState.r6CapabilitiesSheetOpen = true;
  triggerHaptic("tick");
}

export function openRebindSheet(accountId: string): void {
  mobileState.rebindAccountId = accountId;
  openSheet("rebind_account");
}

export function openRecoveryKitSheet(accountId: string): void {
  mobileState.recoveryAccountId = accountId;
  openSheet("recovery_kit");
}

export function openMailReaderSheet(mailId: string): void {
  mobileState.selectedMailId = mailId;
  openSheet("mail_reader");
}

/** 写入扫码摘要（仅非高敏摘要，调用方须先丢弃原始 secret / Wi-Fi 密码） */
export function setPendingQrScan(scan: PendingQrScanResult): void {
  mobileState.pendingQrScan = scan;
}

export function clearPendingQrScan(): void {
  mobileState.pendingQrScan = null;
}

export function openRegisterSheet(prefill?: RegisterPrefillContext): void {
  mobileState.registerPrefill = prefill ?? null;
  openSheet("register_sheet");
}

export function closeTopSheet(): boolean {
  if (mobileState.actionFanOpen) {
    mobileState.actionFanOpen = false;
    return true;
  }
  if (mobileState.sheetStack.length > 0) {
    const popped = mobileState.sheetStack.at(-1);
    mobileState.sheetStack = mobileState.sheetStack.slice(0, -1);
    if (popped === "register_sheet") {
      mobileState.registerOtpDockActive = false;
    }
    if (popped === "quick_add") {
      mobileState.pendingQrScan = null;
    }
    if (popped === "r6_capabilities") {
      mobileState.r6CapabilitiesSheetOpen = false;
    }
    return true;
  }
  return false;
}

export function closeAllSheets(): void {
  mobileState.sheetStack = [];
  mobileState.actionFanOpen = false;
  mobileState.pendingQrScan = null;
  mobileState.registerOtpDockActive = false;
  mobileState.r6CapabilitiesSheetOpen = false;
  sharedOverlayCoordinator.clearAllOverlays();
}

export function showMobileToast(
  message: string,
  tone: MobileToastState["tone"] = "default",
  durationMs = 2600,
  undoFn?: () => void,
  undoConfirmMsg = "已撤销上一步操作",
): void {
  if (mobileState.locked) return;
  if (toastTimer) clearTimeout(toastTimer);
  pendingUndoFn = undoFn ?? null;
  pendingUndoLabel = undoConfirmMsg;
  mobileState.toast = {
    visible: true,
    message,
    tone,
    seq: mobileState.toast.seq + 1,
    hasUndo: Boolean(undoFn),
  };
  toastTimer = setTimeout(() => {
    mobileState.toast.visible = false;
    mobileState.toast.hasUndo = false;
    pendingUndoFn = null;
    toastTimer = null;
  }, durationMs);
}

export function triggerToastUndo(): void {
  const fn = pendingUndoFn;
  const msg = pendingUndoLabel;
  dismissMobileToast();
  if (fn) {
    fn();
    triggerHaptic("click");
    showMobileToast(msg, "default", 2000);
  }
}

export function dismissMobileToast(): void {
  if (toastTimer) {
    clearTimeout(toastTimer);
    toastTimer = null;
  }
  pendingUndoFn = null;
  mobileState.toast.visible = false;
  mobileState.toast.hasUndo = false;
}

export function requestMobileLock(): void {
  mobileState.privacyResetSeq += 1;
  closeAllSheets();
  dismissMobileToast();
  wipeSensitiveClipboard("锁屏已立即清空剪贴板与内存");
  resetVaultStore();
  wipeMobileAssets();
  resetAllMobileAuditDispositions();
  mobileState.selectedAccountId = null;
  mobileState.rebindAccountId = null;
  mobileState.recoveryAccountId = null;
  mobileState.selectedMailId = null;
  mobileState.selectedWifiId = null;
  mobileState.quickAddPresetPlatform = null;
  mobileState.quickAddPresetEmail = null;
  mobileState.registerPrefill = null;
  mobileState.pendingQrScan = null;
  mobileState.registerOtpDockActive = false;
  mobileState.r6CapabilitiesSheetOpen = false;
  mobileState.graphFocusBarActive = false;
  mobileState.privacyCurtainActive = false;
  mobileState.locked = true;
  appState.locked = true;
  persistSecurityLockState();
  triggerHaptic("heavy");
}

export function unlockMobileVault(): void {
  restorePreviewSeedsIfNeeded();
  restoreMobileAssetsIfNeeded();
  mobileState.locked = false;
  mobileState.failedAttempts = 0;
  mobileState.lockoutUntilMs = 0;
  appState.locked = false;
  persistSecurityLockState();
  triggerHaptic("click");
  showMobileToast("金库已解锁", "success");
}

export function initMobileEnvironment(): void {
  initMobilePhysicsBridge();
  mobileState.soundEnabled = isMobileSoundEnabled();
  syncThemeDom();
  setFlagSecure(mobileState.flagSecureEnabled);
  getSystemVpnStatus(mobileState.systemVpnActive);
  appState.maskingMode = mobileState.maskMode;
  appState.activeProfileId = mobileState.activeProfileId ?? "all";
  registerBlockedCopyNotifier((msg) => showMobileToast(msg, "warn", 2200));
  hydrateSecurityLockState();
}
