/**
 * Anchor Vault · 5-State Sole-Owner Clipboard Lease Core (M00 v1.3 · S1)
 *
 * States per pill:
 *   idle -> arming -> leased -> (revoked | wiped | idle)
 *
 * Guarantees:
 * - At most 1 holder is in `leased` state across the entire app at any time.
 * - New lease immediately trips previous holder into `revoked`.
 * - Lock / privacy shield immediately transitions active holder into `wiped` and stops timers.
 * - `sessionToken` prevents stale expiry timers from mutating a newer lease session.
 */

import { PHYSICS_TIMING_MS } from "../shared-tokens/physics";

export type SecretPillState = "idle" | "arming" | "leased" | "revoked" | "wiped";

export interface LeaseSnapshot {
  activeId: string | null;
  lastRevokedId: string | null;
  lastWipedId: string | null;
  sessionToken: number;
  seq: number;
  remainingSec: number;
  durationMs: number;
  liveAnnouncement: string;
}

export type LeaseListener = (snapshot: LeaseSnapshot) => void;

export class ClipboardLeaseController {
  private activeId: string | null = null;
  private lastRevokedId: string | null = null;
  private lastWipedId: string | null = null;
  private armingIds = new Set<string>();
  private sessionToken = 0;
  private seq = 0;
  private remainingSec = 0;
  private durationMs: number = PHYSICS_TIMING_MS.clipboardLeaseDefault;
  private expiresAt = 0;
  private liveAnnouncement = "";
  private expiryTimer: ReturnType<typeof setTimeout> | null = null;
  private tickInterval: ReturnType<typeof setInterval> | null = null;
  private listeners = new Set<LeaseListener>();

  subscribe(listener: LeaseListener): () => void {
    this.listeners.add(listener);
    listener(this.getSnapshot());
    return () => {
      this.listeners.delete(listener);
    };
  }

  getSnapshot(): LeaseSnapshot {
    return {
      activeId: this.activeId,
      lastRevokedId: this.lastRevokedId,
      lastWipedId: this.lastWipedId,
      sessionToken: this.sessionToken,
      seq: this.seq,
      remainingSec: this.remainingSec,
      durationMs: this.durationMs,
      liveAnnouncement: this.liveAnnouncement,
    };
  }

  getStateFor(id: string): SecretPillState {
    if (this.activeId === id && this.remainingSec > 0) return "leased";
    if (this.armingIds.has(id)) return "arming";
    if (this.lastWipedId === id) return "wiped";
    if (this.lastRevokedId === id) return "revoked";
    return "idle";
  }

  setArming(id: string, arming: boolean): void {
    if (arming) {
      this.armingIds.add(id);
      if (this.lastRevokedId === id) this.lastRevokedId = null;
      if (this.lastWipedId === id) this.lastWipedId = null;
    } else {
      this.armingIds.delete(id);
    }
    this.emit();
  }

  claim(
    id: string,
    durationMs: number = PHYSICS_TIMING_MS.clipboardLeaseDefault,
    label = "",
    nowMs = Date.now(),
  ): number {
    this.stopTimers();
    this.armingIds.delete(id);

    const prevId = this.activeId;
    if (prevId && prevId !== id) {
      this.lastRevokedId = prevId;
    } else if (this.lastRevokedId === id) {
      this.lastRevokedId = null;
    }
    if (this.lastWipedId === id) {
      this.lastWipedId = null;
    }

    const safeMs = Math.max(1000, durationMs);
    this.sessionToken += 1;
    const token = this.sessionToken;
    this.seq += 1;
    this.activeId = id;
    this.durationMs = safeMs;
    this.expiresAt = nowMs + safeMs;
    this.remainingSec = Math.ceil(safeMs / 1000);
    this.liveAnnouncement = label
      ? `已复制 ${label}，将在 ${this.remainingSec} 秒后自动清空剪贴板`
      : `已复制到剪贴板，将在 ${this.remainingSec} 秒后自动清空`;

    this.tickInterval = setInterval(() => {
      if (this.sessionToken !== token) return;
      const left = Math.max(0, Math.ceil((this.expiresAt - Date.now()) / 1000));
      this.remainingSec = left;
      if (left <= 0) {
        this.expireIfTokenMatches(token);
      } else {
        this.emit();
      }
    }, 1000);

    this.expiryTimer = setTimeout(() => {
      this.expireIfTokenMatches(token);
    }, safeMs);

    this.emit();
    return token;
  }

  /**
   * Session-token guarded expiration: ignores stale timers from superseded leases.
   */
  expireIfTokenMatches(token: number): boolean {
    if (token !== this.sessionToken) return false;
    this.stopTimers();
    const expiredId = this.activeId;
    this.activeId = null;
    this.remainingSec = 0;
    this.expiresAt = 0;
    if (expiredId) {
      this.liveAnnouncement = "剪贴板租约已到期并清空";
    }
    this.emit();
    return true;
  }

  /**
   * Immediate security wipe (lock screen / privacy shield / visibilitychange).
   */
  wipeAll(reason = "锁屏或防窥已清空剪贴板"): void {
    this.stopTimers();
    this.sessionToken += 1;
    this.armingIds.clear();
    if (this.activeId) {
      this.lastWipedId = this.activeId;
    }
    this.activeId = null;
    this.lastRevokedId = null;
    this.remainingSec = 0;
    this.expiresAt = 0;
    this.liveAnnouncement = reason;
    this.emit();
  }

  release(id?: string): void {
    if (id !== undefined && this.activeId !== id) return;
    this.stopTimers();
    this.sessionToken += 1;
    this.activeId = null;
    this.remainingSec = 0;
    this.expiresAt = 0;
    this.emit();
  }

  resetTransientStatus(id: string): void {
    let changed = false;
    if (this.lastRevokedId === id) {
      this.lastRevokedId = null;
      changed = true;
    }
    if (this.lastWipedId === id) {
      this.lastWipedId = null;
      changed = true;
    }
    if (changed) this.emit();
  }

  private stopTimers(): void {
    if (this.expiryTimer !== null) {
      clearTimeout(this.expiryTimer);
      this.expiryTimer = null;
    }
    if (this.tickInterval !== null) {
      clearInterval(this.tickInterval);
      this.tickInterval = null;
    }
  }

  private emit(): void {
    const snap = this.getSnapshot();
    for (const listener of this.listeners) {
      listener(snap);
    }
  }
}

export const sharedClipboardLease = new ClipboardLeaseController();
