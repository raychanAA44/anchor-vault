/**
 * Anchor Vault v0.8 · R6.6 全生命周期安全守卫薄控制器 (lifecycleGuard.ts)
 *
 * 统一承载：
 * 1. 未保存编辑/草稿脏态登记（registerDirtyGuard / getActiveDirtyGuards）
 * 2. 切后台/失焦防窥幕布与最小化自动锁定控制
 * 3. 窗口关闭前拦截（未保存草稿保护 + 强制清剪贴板 + 托盘隐藏或落锁退出）
 */

import { clearClipboardLease, clearNativeClipboardNow } from "../stores/clipboardLease.svelte";
import { appState, requestVaultLock } from "../stores/appState.svelte";
import {
  destroyWindow,
  hideWindowToTray,
  isWindowMinimized,
} from "../windowMode";

export interface DirtyGuardEntry {
  id: string;
  label: string;
  isDirty: () => boolean;
}

const dirtyRegistry = new Map<string, DirtyGuardEntry>();

/** 登记一个未保存草稿守卫，返回注销函数。 */
export function registerDirtyGuard(
  id: string,
  label: string,
  isDirty: () => boolean,
): () => void {
  dirtyRegistry.set(id, { id, label, isDirty });
  return () => {
    dirtyRegistry.delete(id);
  };
}

/** 查询当前全部处于脏态（有未保存输入）的表单标签列表。 */
export function getActiveDirtyGuards(): { id: string; label: string }[] {
  const active: { id: string; label: string }[] = [];
  for (const entry of dirtyRegistry.values()) {
    try {
      if (entry.isDirty()) {
        active.push({ id: entry.id, label: entry.label });
      }
    } catch {
      // 忽略单个回调异常，防止阻断退出管线
    }
  }
  return active;
}

export interface CloseGuardPromptState {
  open: boolean;
  dirtyLabels: string[];
}

export interface LifecycleHandlers {
  onLockAndErase: (morphWindow: boolean) => Promise<boolean | void> | boolean | void;
  onPromptCloseConfirm: (dirtyLabels: string[]) => void;
  onTouchActivity?: () => void;
}

let minimizeTimer: ReturnType<typeof setTimeout> | null = null;

function clearMinimizeTimer(): void {
  if (minimizeTimer) {
    clearTimeout(minimizeTimer);
    minimizeTimer = null;
  }
}

/**
 * 处理窗口失焦/隐藏（visibilitychange / onFocusChanged）：
 * - 失焦且开启 backgroundBlurShield 时立即激活纯色防窥幕布并触发全站翻卡回正；
 * - 若开启 lockOnMinimize 且窗口处于最小化或隐藏超过短阈值，触发统一落锁。
 */
export async function handleVisibilityOrBlurChange(
  hiddenOrBlurred: boolean,
  handlers: LifecycleHandlers,
): Promise<void> {
  if (!hiddenOrBlurred) {
    clearMinimizeTimer();
    if (appState.privacyCurtainActive) {
      appState.privacyCurtainActive = false;
    }
    if (!appState.locked) {
      handlers.onTouchActivity?.();
    }
    return;
  }

  if (appState.locked) {
    appState.privacyCurtainActive = false;
    return;
  }

  if (appState.backgroundBlurShield) {
    appState.privacyCurtainActive = true;
    // 递增 maskPulseSeq 通知全站翻开卡片立即回正
    appState.maskPulseSeq += 1;
  }

  if (appState.lockOnMinimize) {
    const minimized = await isWindowMinimized().catch(() => false);
    if (minimized) {
      await requestVaultLock();
      return;
    }
    if (typeof document !== "undefined" && document.hidden) {
      clearMinimizeTimer();
      minimizeTimer = setTimeout(() => {
        if (typeof document !== "undefined" && document.hidden && !appState.locked && appState.lockOnMinimize) {
          void requestVaultLock();
        }
      }, 450);
    }
  }
}

/**
 * 执行窗口关闭拦截与退出前彻底清理管线：
 * - 若存在未保存草稿且未 forceDiscard，拦截关闭并拉起原位确认浮卡；
 * - 否则先清空剪贴板租约，再依据 closeAction 执行「最小化至托盘」或「落锁擦除并退出」。
 */
export async function handleBeforeWindowClose(
  handlers: LifecycleHandlers,
  options?: { forceDiscard?: boolean },
): Promise<"prompted" | "tray" | "quit" | "lock_failed"> {
  const forceDiscard = Boolean(options?.forceDiscard);
  if (!forceDiscard && !appState.locked) {
    const dirty = getActiveDirtyGuards();
    if (dirty.length > 0) {
      handlers.onPromptCloseConfirm(dirty.map((d) => d.label));
      return "prompted";
    }
  }

  // 退出或隐藏前强制清零剪贴板租约并等待宿主 vault_clear_clipboard_now 擦除
  clearClipboardLease();
  await clearNativeClipboardNow().catch(() => {});

  if (appState.closeAction === "tray") {
    if (appState.lockOnMinimize && !appState.locked) {
      const lockedOk = await handlers.onLockAndErase(false);
      // 后端未确认落锁时绝不假锁屏或隐藏常驻窗口，让用户看到失败告警
      if (lockedOk === false || !appState.locked) {
        return "lock_failed";
      }
    }
    await hideWindowToTray();
    return "tray";
  }

  // closeAction === "lock_quit"：强制落锁擦除内存并彻底销毁窗口（落锁未确认则中止销毁）
  if (!appState.locked) {
    const lockedOk = await handlers.onLockAndErase(false);
    if (lockedOk === false || !appState.locked) {
      return "lock_failed";
    }
  }
  await destroyWindow();
  return "quit";
}

export function disposeLifecycleGuard(): void {
  clearMinimizeTimer();
}
