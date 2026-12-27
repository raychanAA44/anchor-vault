/**
 * Anchor Vault v0.8 · R5.0 物理咬合微交互原语与定时器托管工具
 *
 * 与 R4.1 启动器共享同源阻尼曲线（快出缓停、零弹簧过冲），
 * 仅操作 transform 与 opacity 纯合成层，完整响应 prefers-reduced-motion。
 */

import { PHYSICS_TIMING_MS } from "../shared-ux/shared-tokens/physics";

export const DETENT_TIMING = {
  fast: PHYSICS_TIMING_MS.T1,
  base: PHYSICS_TIMING_MS.T2,
  exit: PHYSICS_TIMING_MS.T2,
  pulseMs: PHYSICS_TIMING_MS.T3Desktop,
  holdRevealMs: PHYSICS_TIMING_MS.holdDesktop,
  autoRemaskMs: PHYSICS_TIMING_MS.autoRemaskDefault,
  defaultCopyTtlSecs: 30,
} as const;

export function prefersReducedMotion(): boolean {
  return (
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches
  );
}

/** 统一托管 setTimeout / setInterval / requestAnimationFrame，组件销毁或状态切出时一键清零防竞态 */
export interface TimerBag {
  setTimeout(fn: () => void, ms: number): ReturnType<typeof setTimeout>;
  clearTimeout(id: ReturnType<typeof setTimeout> | null | undefined): void;
  setInterval(fn: () => void, ms: number): ReturnType<typeof setInterval>;
  clearInterval(id: ReturnType<typeof setInterval> | null | undefined): void;
  requestAnimationFrame(fn: FrameRequestCallback): number;
  cancelAnimationFrame(id: number | null | undefined): void;
  clearAll(): void;
}

export function createTimerBag(): TimerBag {
  const timeouts = new Set<ReturnType<typeof setTimeout>>();
  const intervals = new Set<ReturnType<typeof setInterval>>();
  const rafs = new Set<number>();

  return {
    setTimeout(fn, ms) {
      const id = window.setTimeout(() => {
        timeouts.delete(id);
        fn();
      }, ms);
      timeouts.add(id);
      return id;
    },
    clearTimeout(id) {
      if (id == null) return;
      window.clearTimeout(id);
      timeouts.delete(id);
    },
    setInterval(fn, ms) {
      const id = window.setInterval(fn, ms);
      intervals.add(id);
      return id;
    },
    clearInterval(id) {
      if (id == null) return;
      window.clearInterval(id);
      intervals.delete(id);
    },
    requestAnimationFrame(fn) {
      const id = window.requestAnimationFrame((ts) => {
        rafs.delete(id);
        fn(ts);
      });
      rafs.add(id);
      return id;
    },
    cancelAnimationFrame(id) {
      if (id == null) return;
      window.cancelAnimationFrame(id);
      rafs.delete(id);
    },
    clearAll() {
      for (const id of timeouts) window.clearTimeout(id);
      timeouts.clear();
      for (const id of intervals) window.clearInterval(id);
      intervals.clear();
      for (const id of rafs) window.cancelAnimationFrame(id);
      rafs.clear();
    },
  };
}

/** 零位移内沿脉冲：仅切换纯 opacity 伪元素动画类，绝不改 border 宽度或触发重排 */
export function triggerDetentPulse(el: HTMLElement | null, durationMs = DETENT_TIMING.pulseMs): void {
  if (!el || prefersReducedMotion()) return;
  el.classList.remove("av-detent-pulsing");
  // 使用 rAF 延后一帧重加类，避免同步强制读取 offsetWidth 触发回流
  window.requestAnimationFrame(() => {
    if (!el.isConnected) return;
    el.classList.add("av-detent-pulsing");
    window.setTimeout(() => {
      el.classList.remove("av-detent-pulsing");
    }, durationMs);
  });
}
