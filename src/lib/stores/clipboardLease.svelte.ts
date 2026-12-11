/**
 * Anchor Vault v0.7 · R5.1.1 全局单一剪贴板租约仲裁器
 *
 * 操作系统剪贴板全机唯一：全站任意时刻最多允许 1 枚按钮/条目处于 COPIED 倒计时态。
 * 新复制动作立即抢占并复位前序持有者，搭配 1Hz tabular-nums 剩余秒数与 30s 自动到期清零。
 */

export interface ClipboardLeaseState {
  /** 当前持有剪贴板租约的唯一键（例如 "ov:acct:1:pwd"、"ov:card:c1:c_num"、"pill:api_key"） */
  activeId: string | null;
  /** 单调递增序号，供 Svelte {#key} 重置纯 CSS scaleX(1 -> 0) 进度条动画 */
  seq: number;
  /** 剩余秒数（1Hz 递减，用于 tabular-nums 紧凑展示 ✓ 28s） */
  remainingSec: number;
  /** 本次租约总时长（毫秒） */
  durationMs: number;
}

export const clipboardLease = $state<ClipboardLeaseState>({
  activeId: null,
  seq: 0,
  remainingSec: 0,
  durationMs: 30_000,
});

let expiryTimer: ReturnType<typeof setTimeout> | null = null;
let tickInterval: ReturnType<typeof setInterval> | null = null;
let expiresAt = 0;

function stopTimers(): void {
  if (expiryTimer !== null) {
    clearTimeout(expiryTimer);
    expiryTimer = null;
  }
  if (tickInterval !== null) {
    clearInterval(tickInterval);
    tickInterval = null;
  }
}

/**
 * 抢占全局唯一剪贴板租约：
 * - 立即挤掉此前任意页面/组件上的旧倒计时态
 * - 启动 1Hz 剩余秒数递减与到期自动复位
 */
export function claimClipboardLease(id: string, durationMs = 30_000): number {
  stopTimers();
  const safeMs = Math.max(1000, durationMs);
  expiresAt = Date.now() + safeMs;

  clipboardLease.activeId = id;
  clipboardLease.durationMs = safeMs;
  clipboardLease.remainingSec = Math.ceil(safeMs / 1000);
  clipboardLease.seq += 1;

  tickInterval = setInterval(() => {
    const left = Math.max(0, Math.ceil((expiresAt - Date.now()) / 1000));
    clipboardLease.remainingSec = left;
    if (left <= 0) {
      clearClipboardLease(id);
    }
  }, 1000);

  expiryTimer = setTimeout(() => {
    clearClipboardLease(id);
  }, safeMs);

  return clipboardLease.seq;
}

let _nativeClipboardClearHandler: (() => Promise<void> | void) | null = null;

/** 注册宿主原生剪贴板清空处理器（由 vaultStore 绑定 vault_clear_clipboard_now） */
export function registerNativeClipboardClearHandler(
  fn: (() => Promise<void> | void) | null,
): void {
  _nativeClipboardClearHandler = fn;
}

/** 显式等待原生剪贴板立即擦除（关闭/退至托盘前调用） */
export async function clearNativeClipboardNow(): Promise<void> {
  if (_nativeClipboardClearHandler) {
    await _nativeClipboardClearHandler();
  }
}

/**
 * 释放剪贴板租约。若传入 id，则仅当该 id 为当前持有者时释放；省略则无条件清空（如锁屏）。
 * 同步触发宿主 vault_clear_clipboard_now（浏览器预览态安全降级为空操作）。
 */
export function clearClipboardLease(id?: string): void {
  if (id !== undefined && clipboardLease.activeId !== id) return;
  const hadActive = clipboardLease.activeId !== null || id === undefined;
  stopTimers();
  expiresAt = 0;
  clipboardLease.activeId = null;
  clipboardLease.remainingSec = 0;
  if (hadActive && _nativeClipboardClearHandler) {
    void _nativeClipboardClearHandler();
  }
}
