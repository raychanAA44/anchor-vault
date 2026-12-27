/** 流式输出吸底状态机：距底阈值内自动跟随，用户上滑即让出滚动条。 */
export type StreamScrollMode = "pinned" | "user_reading";

export interface ScrollMetrics {
  scrollHeight: number;
  scrollTop: number;
  clientHeight: number;
}

export class StreamScrollLatch {
  mode: StreamScrollMode = "pinned";

  constructor(readonly thresholdPx = 24) {}

  distanceFromBottom(el: ScrollMetrics): number {
    return Math.max(0, el.scrollHeight - el.scrollTop - el.clientHeight);
  }

  onScroll(el: ScrollMetrics): StreamScrollMode {
    this.mode = this.distanceFromBottom(el) <= this.thresholdPx ? "pinned" : "user_reading";
    return this.mode;
  }

  onUserIntent(): StreamScrollMode {
    this.mode = "user_reading";
    return this.mode;
  }

  syncOnAppend(el: ScrollMetrics): void {
    if (this.mode === "pinned") el.scrollTop = el.scrollHeight;
  }

  pinToBottom(el: ScrollMetrics): void {
    this.mode = "pinned";
    el.scrollTop = el.scrollHeight;
  }

  reset(): void {
    this.mode = "pinned";
  }
}
