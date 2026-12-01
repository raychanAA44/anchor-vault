/**
 * Anchor Vault v4.4 · 全局共享状态（Svelte 5 Runes）
 *
 * 严禁在此文件写入任何加密逻辑或调用 localStorage。
 * 所有持久化走 Tauri IPC → Rust 层。
 */

export type Page = "overview" | "vault" | "register" | "graph";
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

/** 应用全局状态 */
const appState = $state({
  // ---- 全局 UI 状态 ----
  page: "overview" as Page,
  theme: "dark" as Theme,
  lang: "zh" as Lang,
  mask: false,

  // ---- 底部 IDE 控制台 ----
  consoleOpen: true,
  consoleH: 196,       // px，可拖拽范围 120~60vh
  consoleTab: "cmd" as ConsoleTab,
  consoleDraft: "",    // 外部视图送入指令台的草案
  consoleDraftSeq: 0,
  consoleUndoSeq: 0,   // 全局 ⌘Z 请求撤销注入

  // ---- S6 浮层 / 状态预览 ----
  settingsOpen: false,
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

export { appState, setTheme, showToast, showNotice, clearNotice };
