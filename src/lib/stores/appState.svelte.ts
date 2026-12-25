/**
 * Anchor Vault v0.8 · 全局共享状态（Svelte 5 Runes）
 *
 * 严禁在此文件写入任何加密逻辑或调用浏览器本地明文存储。
 * 所有持久化走 Tauri IPC → Rust 层。
 */

import type { MaskingMode, VaultSecurityStatus } from "../types";
import type {
  AuditIntegrityAlertDto,
  EmergencyKitStatusDto,
} from "../ipc/r5TrustBridge";
import { isMac } from "../platform";
import { setSoundEnabled } from "../shared-ux/shared-ui";

export type Page = "overview" | "vault" | "register" | "mail" | "graph";
export type Theme = "dark" | "light";
export type Lang = "zh" | "en";
export type ConsoleTab = "cmd" | "tools" | "mcp";
export type CloseAction = "tray" | "lock_quit";

export interface AppNotice {
  id: number;
  tone: "error" | "warn";
  title: string;
  message: string;
  retry?: boolean;
  switchProxy?: boolean;
}

export interface QuickAddContextState {
  open: boolean;
  prefillProfileId?: string;
  prefillPlatformId?: string;
  prefillEmail?: string;
}

export interface RegisterContextState {
  prefillPlatformId?: string;
  prefillEmail?: string;
  prefillProfileId?: string;
  focusPulseSeq: number;
}

/** 浏览器预览哨兵：桌面 Tauri 宿主内永远 false，纯浏览器为 true。 */
export function detectPreviewMode(): boolean {
  if (typeof window === "undefined") return true;
  return !("__TAURI_INTERNALS__" in window);
}

/** 应用全局状态 */
const appState = $state({
  // ---- 全局 UI 状态 ----
  page: "overview" as Page,
  theme: "dark" as Theme,
  lang: "zh" as Lang,
  mask: false,

  // ---- R6.2 全局档案作用域、分级掩码与速录/体检浮层 ----
  activeProfileId: "all" as "all" | string,
  maskingMode: "head_tail" as MaskingMode,
  quickAddContext: {
    open: false,
    prefillProfileId: undefined,
    prefillPlatformId: undefined,
    prefillEmail: undefined,
  } as QuickAddContextState,
  registerContext: {
    prefillPlatformId: undefined,
    prefillEmail: undefined,
    prefillProfileId: undefined,
    focusPulseSeq: 0,
  } as RegisterContextState,
  securityAuditOpen: false,
  sshWorkshopOpen: false,
  syncChannelDrawerOpen: false,
  onboardingHintDismissed: true,
  emptyStageSkipped: false,
  starterChecklistCollapsed: false,
  starterChecklistDismissed: false,
  starterAuditOpened: false,

  // ---- R6.6 生命周期安全偏好与切后台防窥幕布 ----
  closeAction: "tray" as CloseAction,
  backgroundBlurShield: true,
  lockOnMinimize: false,
  privacyCurtainActive: false,
  soundEnabled: false,
  privacyAnnouncement: "",

  // ---- 底部 IDE 控制台（P1-02：默认收起为 28px 底条，按需展开） ----
  consoleOpen: false,
  consoleH: 204,       // px，可拖拽范围 120~60vh
  consoleTab: "cmd" as ConsoleTab,
  consoleDraft: "",    // 外部视图送入指令台的草案
  consoleDraftSeq: 0,
  consoleUndoSeq: 0,   // 全局 ⌘Z 请求撤销注入

  // ---- P2-02 仪式感微动效触发器 ----
  unlockAnimSeq: 0,
  maskPulseSeq: 0,
  copyPulseSeq: 0,
  copyPulseTtlSecs: 30,

  // ---- S6 浮层 / 状态预览 ----
  settingsOpen: false,
  importWizardOpen: false,
  keymapOpen: false,
  paletteOpen: false,
  coldStartOpen: false,
  locked: false,
  demoEmpty: false,
  demoFieldError: false,
  focusVaultId: null as string | null,
  notice: null as AppNotice | null,

  // ---- 待审变更计数（由 Rust staging_list 填充） ----
  pendingCount: 0,

  // ---- Toast ----
  toastText: "",
  toastVisible: false,

  // ---- P1A-FE-STORE：预览哨兵与安全态（批 2 接线只读消费） ----
  isPreviewMode: detectPreviewMode(),
  securityStatus: null as VaultSecurityStatus | null,

  // ---- R5-1：防篡改审计预警与急救卡灾备状态（纯内存会话态） ----
  auditIntegrityAlert: null as AuditIntegrityAlertDto | null,
  auditAlertMinimized: false,
  emergencyKitStatus: null as EmergencyKitStatusDto | null,
});

/** R6.6 全局唯一锁定总线（由 App.svelte 注册 triggerManualLock，供 TopBar/SettingsPanel/lifecycleGuard 统一调用） */
let _vaultLockHandler: (() => Promise<void> | void) | null = null;

function registerVaultLockHandler(fn: (() => Promise<void> | void) | null) {
  _vaultLockHandler = fn;
}

async function requestVaultLock(): Promise<void> {
  if (_vaultLockHandler) {
    await _vaultLockHandler();
  }
}

/** 便捷函数：切换主题并同步到 html[data-theme] */
function setTheme(t: Theme) {
  appState.theme = t;
  document.documentElement.setAttribute("data-theme", t);
}

/** 2026 UX 声学偏好开关（默认关闭） */
function setSoundPreference(enabled: boolean) {
  appState.soundEnabled = Boolean(enabled);
  setSoundEnabled(appState.soundEnabled);
}

let _maskingModeSyncHandler: ((mode: MaskingMode) => void) | null = null;

function registerMaskingModeSyncHandler(fn: ((mode: MaskingMode) => void) | null) {
  _maskingModeSyncHandler = fn;
}

/** 切换分级掩码模式：进入 full 公共防窥态瞬间同步 appState.mask = true 触发全站翻转卡回正，并通知 Rust 硬阻断槽 */
function setMaskingMode(mode: MaskingMode, options?: { skipIpc?: boolean }) {
  appState.maskingMode = mode;
  const isFull = mode === "full";
  appState.mask = isFull;
  if (typeof document !== "undefined") {
    document.body.classList.toggle("masked", isFull);
  }
  if (isFull) {
    appState.maskPulseSeq += 1;
    appState.privacyAnnouncement =
      appState.lang === "zh"
        ? "已开启公共全防窥态，敏感字段与翻转卡已收拢锁定"
        : "Full privacy shield enabled; sensitive fields and cards locked";
  } else {
    appState.privacyAnnouncement =
      appState.lang === "zh"
        ? "已切回私人分级掩码态"
        : "Switched back to private head-tail masking";
  }
  if (!options?.skipIpc && _maskingModeSyncHandler) {
    _maskingModeSyncHandler(mode);
  }
}

/** 一键在私人露头尾态（head_tail）与公共全防窥态（full）间切换 */
function togglePrivacyMask() {
  setMaskingMode(appState.maskingMode === "full" ? "head_tail" : "full");
}

function setActiveProfileScope(profileId: "all" | string) {
  appState.activeProfileId = profileId || "all";
}

function openQuickAdd(options?: {
  prefillProfileId?: string;
  prefillPlatformId?: string;
  prefillEmail?: string;
}) {
  appState.quickAddContext = {
    open: true,
    prefillProfileId: options?.prefillProfileId,
    prefillPlatformId: options?.prefillPlatformId,
    prefillEmail: options?.prefillEmail,
  };
}

function openRegisterWithPrefill(options?: {
  prefillPlatformId?: string;
  prefillEmail?: string;
  prefillProfileId?: string;
}) {
  appState.registerContext = {
    prefillPlatformId: options?.prefillPlatformId,
    prefillEmail: options?.prefillEmail,
    prefillProfileId: options?.prefillProfileId,
    focusPulseSeq: appState.registerContext.focusPulseSeq + 1,
  };
  appState.page = "register";
}

function closeQuickAdd() {
  appState.quickAddContext = {
    open: false,
    prefillProfileId: undefined,
    prefillPlatformId: undefined,
    prefillEmail: undefined,
  };
}

function openSecurityAudit() {
  appState.starterAuditOpened = true;
  appState.securityAuditOpen = true;
}

function skipEmptyStage() {
  appState.demoEmpty = false;
  appState.emptyStageSkipped = true;
}

function dismissStarterChecklist() {
  appState.starterChecklistDismissed = true;
}

function closeSecurityAudit() {
  appState.securityAuditOpen = false;
}

function openSshWorkshop() {
  appState.sshWorkshopOpen = true;
}

function closeSshWorkshop() {
  appState.sshWorkshopOpen = false;
}

function openSyncChannelDrawer() {
  appState.syncChannelDrawerOpen = true;
}

function closeSyncChannelDrawer() {
  appState.syncChannelDrawerOpen = false;
}

/** 便捷函数：Toast 轻提示（默认 1.9s 自动消失） */
let _toastTimer: ReturnType<typeof setTimeout> | null = null;
function showToast(text: string, durationMs = 1900) {
  appState.toastText = text;
  appState.toastVisible = true;
  if (_toastTimer) clearTimeout(_toastTimer);
  _toastTimer = setTimeout(() => { appState.toastVisible = false; }, Math.max(800, durationMs));
}

/** 统一公共防窥拦截引导 Toast（附 1 秒直达「解除防窥」动作条，零内部错误码） */
function showPrivacyMaskBlockedToast(actionZh?: string, actionEn?: string) {
  const zh = appState.lang === "zh";
  const shortcut = isMac ? "⌘." : "Ctrl+Alt+L";
  const msg = zh
    ? `公共防窥保护中，已暂停${actionZh || "该敏感操作"}（按 ${shortcut} 可解开）`
    : `Public privacy mask is on; ${actionEn || "this sensitive action"} is paused (${shortcut})`;
  showToast(msg, 4200);
  if (typeof window !== "undefined") {
    window.dispatchEvent(
      new CustomEvent("vault://toast-action", {
        detail: {
          toastText: msg,
          label: zh ? "解除防窥" : "Unmask",
          onClick: () => setMaskingMode("head_tail"),
        },
      }),
    );
  }
}

/** 顶沿 38px 通知条（通道异常 / 受控连接失败等） */
let _noticeId = 0;
function showNotice(notice: Omit<AppNotice, "id">) {
  appState.notice = { ...notice, id: ++_noticeId };
}
function clearNotice() {
  appState.notice = null;
}

/** 同步待审变更计数（由 vaultStore.staging 聚合回填） */
function setPendingCount(n: number) {
  appState.pendingCount = n;
}

/** 显式覆盖预览哨兵（仅测试/Storybook 使用，桌面端保持 false） */
function setPreviewMode(v: boolean) {
  appState.isPreviewMode = v;
}

function setAuditIntegrityAlert(alert: AuditIntegrityAlertDto | null) {
  appState.auditIntegrityAlert = alert;
  if (alert?.status === "broken") {
    appState.auditAlertMinimized = false;
  }
}

function minimizeAuditIntegrityAlert() {
  appState.auditAlertMinimized = true;
}

function setEmergencyKitStatus(status: EmergencyKitStatusDto | null) {
  appState.emergencyKitStatus = status;
}

let lockStateCleanupHandler: (() => void) | null = null;
let runningLockStateCleanup = false;

/** 注册锁屏态全量内存清理回调（解耦循环引用，确保 setSecurityStatus(locked=true) 同步清零 5 路敏感态）。 */
function registerLockStateCleanupHandler(fn: (() => void) | null) {
  lockStateCleanupHandler = fn;
}

/** 同步保险库安全态（含 locked 镜像，锁屏分支同步清理浮层与 5 路敏感暂存） */
function setSecurityStatus(s: VaultSecurityStatus | null) {
  appState.securityStatus = s;
  if (s) {
    appState.locked = s.locked;
    if (s.locked) {
      appState.settingsOpen = false;
      appState.importWizardOpen = false;
      appState.paletteOpen = false;
      appState.keymapOpen = false;
      appState.securityAuditOpen = false;
      appState.sshWorkshopOpen = false;
      appState.syncChannelDrawerOpen = false;
      appState.quickAddContext = { open: false };
      appState.consoleOpen = false;
      appState.toastVisible = false;
      appState.privacyCurtainActive = false;
      appState.focusVaultId = null;
      appState.consoleDraft = "";
      appState.auditIntegrityAlert = null;
      appState.auditAlertMinimized = false;
      appState.emergencyKitStatus = null;
      if (lockStateCleanupHandler && !runningLockStateCleanup) {
        runningLockStateCleanup = true;
        try {
          lockStateCleanupHandler();
        } finally {
          runningLockStateCleanup = false;
        }
      }
    }
  }
}

export {
  appState,
  registerVaultLockHandler,
  registerLockStateCleanupHandler,
  requestVaultLock,
  setTheme,
  setSoundPreference,
  registerMaskingModeSyncHandler,
  setMaskingMode,
  togglePrivacyMask,
  setActiveProfileScope,
  openQuickAdd,
  openRegisterWithPrefill,
  closeQuickAdd,
  openSecurityAudit,
  closeSecurityAudit,
  skipEmptyStage,
  dismissStarterChecklist,
  openSshWorkshop,
  closeSshWorkshop,
  openSyncChannelDrawer,
  closeSyncChannelDrawer,
  showToast,
  showPrivacyMaskBlockedToast,
  showNotice,
  clearNotice,
  setPendingCount,
  setPreviewMode,
  setSecurityStatus,
  setAuditIntegrityAlert,
  minimizeAuditIntegrityAlert,
  setEmergencyKitStatus,
};
