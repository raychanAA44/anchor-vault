/**
 * Anchor Vault v4.4 · 全局共享状态（Svelte 5 Runes）
 *
 * 严禁在此文件写入任何加密逻辑或调用浏览器本地明文存储。
 * 所有持久化走 Tauri IPC → Rust 层。
 */

import type { VaultSecurityStatus } from "../types";

export type Page = "overview" | "vault" | "register" | "mail" | "graph";
export type Theme = "dark" | "light";
export type Lang = "zh" | "en";
export type ConsoleTab = "cmd" | "tools" | "mcp";

export interface AppNotice {
  id: number;
  tone: "error" | "warn";
  title: string;
  message: string;
  retry?: boolean;
  switchProxy?: boolean;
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
});

/** 便捷函数：切换主题并同步到 html[data-theme] */
function setTheme(t: Theme) {
  appState.theme = t;
  document.documentElement.setAttribute("data-theme", t);
}

/** 便捷函数：Toast 轻提示（1.9s 自动消失） */
let _toastTimer: ReturnType<typeof setTimeout> | null = null;
function showToast(text: string) {
  appState.toastText = text;
  appState.toastVisible = true;
  if (_toastTimer) clearTimeout(_toastTimer);
  _toastTimer = setTimeout(() => { appState.toastVisible = false; }, 1900);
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

/** 同步保险库安全态（含 locked 镜像，锁屏分支同步清理浮层暂存） */
function setSecurityStatus(s: VaultSecurityStatus | null) {
  appState.securityStatus = s;
  if (s) {
    appState.locked = s.locked;
    if (s.locked) {
      appState.settingsOpen = false;
      appState.importWizardOpen = false;
      appState.paletteOpen = false;
      appState.keymapOpen = false;
      appState.focusVaultId = null;
      appState.consoleDraft = "";
    }
  }
}

export {
  appState,
  setTheme,
  showToast,
  showNotice,
  clearNotice,
  setPendingCount,
  setPreviewMode,
  setSecurityStatus,
};
