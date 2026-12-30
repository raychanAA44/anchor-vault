/** 流式输出吸底状态机：用户上滚锁存优先于距底阈值，仅显式回底或滚动触底时恢复自动跟随。 */
export type StreamScrollMode = "pinned" | "user_reading";

export interface ScrollMetrics {
  scrollHeight: number;
  scrollTop: number;
  clientHeight: number;
}

export class StreamScrollLatch {
  mode: StreamScrollMode = "pinned";
  private userLocked = false;
  private lastScrollTop = 0;

  constructor(readonly thresholdPx = 24) {}

  distanceFromBottom(el: ScrollMetrics): number {
    return Math.max(0, el.scrollHeight - el.scrollTop - el.clientHeight);
  }

  onScroll(el: ScrollMetrics): StreamScrollMode {
    const dist = this.distanceFromBottom(el);
    const scrollingUp = el.scrollTop < this.lastScrollTop - 1;
    const scrollingDown = el.scrollTop > this.lastScrollTop + 1;
    this.lastScrollTop = el.scrollTop;

    if (scrollingUp) {
      this.userLocked = true;
      this.mode = "user_reading";
      return this.mode;
    }

    if (this.userLocked) {
      // 用户主动上滚后，24px 内不抢滚；仅在显式滚回最底（<= 2px 且向下意图）时解锁
      if (dist <= 2 && scrollingDown) {
        this.userLocked = false;
        this.mode = "pinned";
      } else {
        this.mode = "user_reading";
      }
      return this.mode;
    }

    this.mode = dist <= this.thresholdPx ? "pinned" : "user_reading";
    return this.mode;
  }

  onUserIntent(): StreamScrollMode {
    this.userLocked = true;
    this.mode = "user_reading";
    return this.mode;
  }

  syncOnAppend(el: ScrollMetrics): void {
    if (this.mode === "pinned" && !this.userLocked) {
      el.scrollTop = el.scrollHeight;
      this.lastScrollTop = el.scrollTop;
    }
  }

  pinToBottom(el: ScrollMetrics): void {
    this.userLocked = false;
    this.mode = "pinned";
    el.scrollTop = el.scrollHeight;
    this.lastScrollTop = el.scrollTop;
  }

  reset(): void {
    this.userLocked = false;
    this.lastScrollTop = 0;
    this.mode = "pinned";
  }
}
