/**
 * Anchor Vault v0.7 · R4.1 单窗口形态变身控制器
 *
 * 负责在 680×420 透明无边框悬浮启动器与 1440×900 原生主金库之间执行有序、
 * 防闪烁、防竞态的单窗口形态切换，并在非 Tauri 预览模式下安全降级为空操作。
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

    if (!hasTauriRuntime()) return;

    const win = getCurrentWindow();
    await win.setDecorations(true).catch(() => {});
    await win.setShadow(true).catch(() => {});
    await win.setResizable(true).catch(() => {});
    await win.setMinSize(new LogicalSize(MAIN_MIN_WIDTH, MAIN_MIN_HEIGHT)).catch(() => {});
    await win.setSize(new LogicalSize(MAIN_WIDTH, MAIN_HEIGHT)).catch(() => {});
    await win.center().catch(() => {});
    await win.setAlwaysOnTop(false).catch(() => {});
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

    if (!hasTauriRuntime()) return;

    const win = getCurrentWindow();
    const maximized = await win.isMaximized().catch(() => false);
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
    await win.setFocus().catch(() => {});
  });
}

/** 安全关闭当前启动器窗口（右上角 × 按钮使用）。 */
export async function closeLauncherWindow(): Promise<void> {
  if (!hasTauriRuntime()) return;
  await getCurrentWindow().close().catch(() => {});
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
