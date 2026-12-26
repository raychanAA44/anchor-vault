/**
 * Anchor Vault v0.8 · R7-A 全局单一剪贴板租约仲裁器
 *
 * 100% 统一至 shared-ux/shared-ui 的 sharedClipboardLease 唯一事实源，
 * 同时保留桌面端原生剪贴板清空处理器（vault_clear_clipboard_now）同步擦除闭环：
 * - 全站任意时刻最多允许 1 枚按钮/条目处于 leased 倒计时态
 * - 新复制动作立即抢占并将前序持有者跳闸至 revoked（1400ms 自动复位回 idle）
 * - 自然到期 / release / wipeAll 或锁屏 / 防窥 / 关窗调用 clearClipboardLease() 时同步触发原生剪贴板擦除
 */

import {
  sharedClipboardLease,
  sharedClipboardLeaseState,
} from "../shared-ux/shared-ui";

export interface ClipboardLeaseState {
  activeId: string | null;
  lastRevokedId: string | null;
  lastWipedId: string | null;
  seq: number;
  remainingSec: number;
  durationMs: number;
  liveAnnouncement: string;
}

export const clipboardLease = $state<ClipboardLeaseState>({
  activeId: sharedClipboardLeaseState.activeId,
  lastRevokedId: sharedClipboardLeaseState.lastRevokedId,
  lastWipedId: sharedClipboardLeaseState.lastWipedId,
  seq: sharedClipboardLeaseState.seq,
  remainingSec: sharedClipboardLeaseState.remainingSec,
  durationMs: sharedClipboardLeaseState.durationMs,
  liveAnnouncement: sharedClipboardLeaseState.liveAnnouncement,
});

let _nativeClipboardClearHandler: (() => Promise<void> | void) | null = null;
let _prevActiveId: string | null = sharedClipboardLeaseState.activeId;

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

/** 将 sharedClipboardLease 的唯一快照同步写入桌面端镜像状态，杜绝双状态失步。 */
function syncClipboardLeaseMirror(): void {
  const snap = sharedClipboardLease.getSnapshot();
  clipboardLease.activeId = snap.activeId;
  clipboardLease.lastRevokedId = snap.lastRevokedId;
  clipboardLease.lastWipedId = snap.lastWipedId;
  clipboardLease.seq = snap.seq;
  clipboardLease.remainingSec = snap.remainingSec;
  clipboardLease.durationMs = snap.durationMs;
  clipboardLease.liveAnnouncement = snap.liveAnnouncement;
}

sharedClipboardLease.subscribe((snap) => {
  const transitionedToCleared = _prevActiveId !== null && snap.activeId === null;
  _prevActiveId = snap.activeId;

  clipboardLease.activeId = snap.activeId;
  clipboardLease.lastRevokedId = snap.lastRevokedId;
  clipboardLease.lastWipedId = snap.lastWipedId;
  clipboardLease.seq = snap.seq;
  clipboardLease.remainingSec = snap.remainingSec;
  clipboardLease.durationMs = snap.durationMs;
  clipboardLease.liveAnnouncement = snap.liveAnnouncement;

  if (transitionedToCleared && _nativeClipboardClearHandler) {
    void _nativeClipboardClearHandler();
  }
});

/**
 * 抢占全局唯一剪贴板租约（透传至 sharedClipboardLease 唯一事实源）。
 */
export function claimClipboardLease(
  id: string,
  durationMs = 30_000,
  label = "",
): number {
  sharedClipboardLease.claim(id, durationMs, label);
  syncClipboardLeaseMirror();
  return clipboardLease.seq;
}

/**
 * 释放或安全清空剪贴板租约：
 * - 传入 id：仅当该 id 为当前持有者时释放（经 subscribe 过渡触发原生擦除）
 * - 省略 id（锁屏 / 防窥 / 退场）：立即触发 wipeAll()；仅在确有活跃租约时由
 *   subscribe 过渡触发一次原生擦除，避免 cleared:true 事件回环。
 */
export function clearClipboardLease(id?: string): void {
  if (id !== undefined) {
    sharedClipboardLease.release(id);
  } else {
    sharedClipboardLease.wipeAll();
  }
  syncClipboardLeaseMirror();
}

export { sharedClipboardLease, sharedClipboardLeaseState };
