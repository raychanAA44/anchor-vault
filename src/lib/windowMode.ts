/**
 * Anchor Vault v0.8 · R6.6 单窗口形态变身与生命周期窗口控制器
 *
 * 负责在 680×420 透明无边框悬浮启动器与 1440×900 原生主金库之间执行有序、
 * 防闪烁、防竞态的单窗口形态切换；同时提供最小化、退至托盘、彻底销毁、
 * 关闭拦截与失焦/隐藏监听，并在非 Tauri 预览模式下安全降级且可观测。
 */

import { LogicalSize } from "@tauri-apps/api/dpi";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { hasTauriRuntime } from "./stores/vaultStore.svelte";

export const LAUNCHER_WIDTH = 680;
export const LAUNCHER_HEIGHT = 420;
export const MAIN_WIDTH = 1440;
export const MAIN_HEIGHT = 900;
export const MAIN_MIN_WIDTH = 1080;
export const MAIN_MIN_HEIGHT = 680;

type WindowMode = "lock" | "main";

let currentMode: WindowMode = "lock";
let transitionQueue: Promise<void> = Promise.resolve();

/** 非 Tauri 预览态下可观测的窗口动作轨迹（供生命周期测试与诊断核验） */
export interface WindowLifecycleTelemetry {
  minimizeCount: number;
  trayHideCount: number;
  destroyCount: number;
  lastAction: "none" | "minimize" | "tray" | "destroy" | "main" | "lock";
}

const telemetry: WindowLifecycleTelemetry = {
  minimizeCount: 0,
  trayHideCount: 0,
  destroyCount: 0,
  lastAction: "none",
};

function syncPreviewDomAttrs(): void {
  if (typeof document === "undefined") return;
  const el = document.documentElement;
  el.setAttribute("data-window-mode", currentMode);
  el.setAttribute("data-window-last-action", telemetry.lastAction);
  el.setAttribute("data-window-minimize-count", String(telemetry.minimizeCount));
  el.setAttribute("data-window-tray-count", String(telemetry.trayHideCount));
  el.setAttribute("data-window-destroy-count", String(telemetry.destroyCount));
}

function prefersReducedMotion(): boolean {
  return (
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches
  );
}

function sleep(ms: number): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function enqueue(task: () => Promise<void>): Promise<void> {
  transitionQueue = transitionQueue.then(task, task);
  return transitionQueue;
}

/**
 * 切入 1440×900 带边框主金库形态。
 * 时序：等待 HUD 退场淡出 → 恢复原生边框与缩放 → 设置最小尺寸 → 展开主窗尺寸 → 居中 → 取消置顶。
 */
export function enterMainMode(options?: { waitFadeMs?: number }): Promise<void> {
  return enqueue(async () => {
    const waitMs = prefersReducedMotion() ? 0 : (options?.waitFadeMs ?? 0);
    if (waitMs > 0) await sleep(waitMs);

    document.documentElement.classList.remove("av-launcher");
    currentMode = "main";
    telemetry.lastAction = "main";
    syncPreviewDomAttrs();

    if (!hasTauriRuntime()) return;

    const win = getCurrentWindow();
    // ARCHITECTURE v1.2 DWM 残影兜底：切换 decorations/size/center 期间短暂隐藏，提交一帧后再显示
    await win.hide().catch(() => {});
    await win.setDecorations(true).catch(() => {});
    await win.setShadow(true).catch(() => {});
    await win.setResizable(true).catch(() => {});
    await win.setMinSize(new LogicalSize(MAIN_MIN_WIDTH, MAIN_MIN_HEIGHT)).catch(() => {});
    await win.setSize(new LogicalSize(MAIN_WIDTH, MAIN_HEIGHT)).catch(() => {});
    await win.center().catch(() => {});
    await win.setAlwaysOnTop(false).catch(() => {});
    await sleep(16);
    await win.show().catch(() => {});
    await win.setFocus().catch(() => {});
  });
}

/**
 * 切回 680×420 透明无边框置顶启动器形态。
 * 时序：先解除最大化并清空 minSize（防止最大化锁屏时尺寸卡死）→ 切透明无边框 → 缩回居中置顶。
 */
export function enterLockMode(): Promise<void> {
  return enqueue(async () => {
    document.documentElement.classList.add("av-launcher");
    currentMode = "lock";
    telemetry.lastAction = "lock";
    syncPreviewDomAttrs();

    if (!hasTauriRuntime()) return;

    const win = getCurrentWindow();
    // ARCHITECTURE v1.2 DWM 残影兜底：先检测最大化，再隐藏并解除最大化/去边框缩回 680x420，避免透明合成器残影与缩窗卡死
    const maximized = await win.isMaximized().catch(() => false);
    await win.hide().catch(() => {});
    if (maximized) {
      await win.unmaximize().catch(() => {});
    }
    await win.setMinSize(null).catch(() => {});
    await win.setDecorations(false).catch(() => {});
    await win.setShadow(false).catch(() => {});
    await win.setResizable(false).catch(() => {});
    await win.setSize(new LogicalSize(LAUNCHER_WIDTH, LAUNCHER_HEIGHT)).catch(() => {});
    await win.center().catch(() => {});
    await win.setAlwaysOnTop(true).catch(() => {});
    await sleep(16);
    await win.show().catch(() => {});
    await win.setFocus().catch(() => {});
  });
}

/** 安全最小化当前窗口（不关闭进程、不绕过锁屏）。 */
export async function minimizeWindow(): Promise<void> {
  telemetry.minimizeCount += 1;
  telemetry.lastAction = "minimize";
  syncPreviewDomAttrs();
  if (!hasTauriRuntime()) return;
  await getCurrentWindow().minimize().catch(() => {});
}

/** 隐藏窗口至后台托盘（保留常驻安全上下文）。 */
export async function hideWindowToTray(): Promise<void> {
  telemetry.trayHideCount += 1;
  telemetry.lastAction = "tray";
  syncPreviewDomAttrs();
  if (!hasTauriRuntime()) return;
  await getCurrentWindow().hide().catch(() => {});
}

/** 彻底销毁当前窗口（由退出管线在擦除内存与剪贴板后调用）。 */
export async function destroyWindow(): Promise<void> {
  telemetry.destroyCount += 1;
  telemetry.lastAction = "destroy";
  syncPreviewDomAttrs();
  if (!hasTauriRuntime()) return;
  await getCurrentWindow().destroy().catch(() => {
    void getCurrentWindow().close().catch(() => {});
  });
}

/** 查询当前窗口是否处于系统最小化状态。 */
export async function isWindowMinimized(): Promise<boolean> {
  if (!hasTauriRuntime()) return false;
  return await getCurrentWindow().isMinimized().catch(() => false);
}

/** 安全关闭当前启动器窗口（右上角 × 按钮使用）。 */
export async function closeLauncherWindow(): Promise<void> {
  if (!hasTauriRuntime()) {
    telemetry.destroyCount += 1;
    telemetry.lastAction = "destroy";
    syncPreviewDomAttrs();
    return;
  }
  await getCurrentWindow().close().catch(() => {});
}

/** 监听窗口关闭请求（Tauri onCloseRequested + 预览态自定义事件 vault://request-window-close）。 */
export function subscribeCloseRequested(onRequest: () => Promise<void> | void): () => void {
  let unlistenNative: (() => void) | null = null;
  let disposed = false;

  const handleCustomClose = () => {
    if (!disposed) void onRequest();
  };

  if (typeof window !== "undefined") {
    window.addEventListener("vault://request-window-close", handleCustomClose);
  }

  if (hasTauriRuntime()) {
    void getCurrentWindow()
      .onCloseRequested((event) => {
        event.preventDefault();
        if (!disposed) void onRequest();
      })
      .then((fn) => {
        if (disposed) fn();
        else unlistenNative = fn;
      })
      .catch(() => {});
  }

  return () => {
    disposed = true;
    if (typeof window !== "undefined") {
      window.removeEventListener("vault://request-window-close", handleCustomClose);
    }
    unlistenNative?.();
    unlistenNative = null;
  };
}

/** 监听切后台/失焦事件（兼容 document visibilitychange、window blur/focus 与 Tauri onFocusChanged）。 */
export function subscribeVisibilityBlur(
  onHiddenOrBlurred: (hidden: boolean) => void,
): () => void {
  let disposed = false;
  let unlistenNative: (() => void) | null = null;

  const onVis = () => {
    if (disposed) return;
    onHiddenOrBlurred(document.hidden);
  };
  const onBlur = () => {
    if (disposed) return;
    onHiddenOrBlurred(true);
  };
  const onFocus = () => {
    if (disposed) return;
    if (!document.hidden) onHiddenOrBlurred(false);
  };

  if (typeof document !== "undefined") {
    document.addEventListener("visibilitychange", onVis);
  }
  if (typeof window !== "undefined") {
    window.addEventListener("blur", onBlur);
    window.addEventListener("focus", onFocus);
  }

  if (hasTauriRuntime()) {
    void getCurrentWindow()
      .onFocusChanged(({ payload: focused }) => {
        if (!disposed) onHiddenOrBlurred(!focused);
      })
      .then((fn) => {
        if (disposed) fn();
        else unlistenNative = fn;
      })
      .catch(() => {});
  }

  return () => {
    disposed = true;
    if (typeof document !== "undefined") {
      document.removeEventListener("visibilitychange", onVis);
    }
    if (typeof window !== "undefined") {
      window.removeEventListener("blur", onBlur);
      window.removeEventListener("focus", onFocus);
    }
    unlistenNative?.();
    unlistenNative = null;
  };
}

/** 监听窗口获焦事件（同时兼容 Tauri 原生焦点事件与 WebView focus），用于唤起即盲打。 */
export function subscribeWindowFocus(onFocus: () => void): () => void {
  const handleDomFocus = () => onFocus();
  if (typeof window !== "undefined") {
    window.addEventListener("focus", handleDomFocus);
  }

  let unlistenNative: (() => void) | null = null;
  let disposed = false;

  if (hasTauriRuntime()) {
    void getCurrentWindow()
      .onFocusChanged(({ payload: focused }) => {
        if (focused && !disposed) onFocus();
      })
      .then((fn) => {
        if (disposed) fn();
        else unlistenNative = fn;
      })
      .catch(() => {});
  }

  return () => {
    disposed = true;
    if (typeof window !== "undefined") {
      window.removeEventListener("focus", handleDomFocus);
    }
    unlistenNative?.();
    unlistenNative = null;
  };
}

export function getWindowMode(): WindowMode {
  return currentMode;
}

export function getWindowTelemetry(): WindowLifecycleTelemetry {
  return { ...telemetry };
}
