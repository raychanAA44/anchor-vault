/**
 * Anchor Vault · OverlayCoordinator Core (M00 v1.3 · S1-Fix)
 *
 * Manages LIFO overlay stack, Focus Trap, nested background + non-top overlay `inert`,
 * layer-by-layer `Esc`, Focus Restore, stage retreat state, and `sessionToken` timer guards.
 */

export interface OverlayEntry {
  id: string;
  sessionToken: number;
  containerEl: HTMLElement | null;
  invokerEl: HTMLElement | null;
  dismissibleByEsc: boolean;
  triggersStageRetreat: boolean;
  freezeBackground: boolean;
  onRequestClose?: () => void;
}

export interface OverlayStackSnapshot {
  depth: number;
  topId: string | null;
  topSessionToken: number;
  stageRetreatActive: boolean;
  ids: string[];
}

export type OverlayListener = (snapshot: OverlayStackSnapshot) => void;

const FOCUSABLE_SELECTOR = [
  "a[href]",
  "button:not([disabled])",
  "input:not([disabled]):not([type='hidden'])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  "[tabindex]:not([tabindex='-1'])",
].join(", ");

function applyInertState(el: HTMLElement | null, isInert: boolean): void {
  if (!el) return;
  if ("inert" in el) {
    (el as HTMLElement & { inert: boolean }).inert = isInert;
  }
  if (isInert) {
    el.setAttribute?.("aria-hidden", "true");
  } else {
    el.removeAttribute?.("aria-hidden");
  }
}

export class OverlayCoordinatorCore {
  private stack: OverlayEntry[] = [];
  private sessionSeq = 0;
  private backgroundEl: HTMLElement | null = null;
  private listeners = new Set<OverlayListener>();
  private keydownAttached = false;

  attachBackgroundStage(el: HTMLElement | null): void {
    this.backgroundEl = el;
    this.syncBackgroundInert();
  }

  subscribe(listener: OverlayListener): () => void {
    this.listeners.add(listener);
    listener(this.getSnapshot());
    return () => {
      this.listeners.delete(listener);
    };
  }

  getSnapshot(): OverlayStackSnapshot {
    const top = this.stack[this.stack.length - 1] ?? null;
    return {
      depth: this.stack.length,
      topId: top ? top.id : null,
      topSessionToken: top ? top.sessionToken : 0,
      stageRetreatActive: this.stack.some((entry) => entry.triggersStageRetreat),
      ids: this.stack.map((entry) => entry.id),
    };
  }

  pushOverlay(options: {
    id: string;
    containerEl?: HTMLElement | null;
    invokerEl?: HTMLElement | null;
    dismissibleByEsc?: boolean;
    triggersStageRetreat?: boolean;
    freezeBackground?: boolean;
    onRequestClose?: () => void;
  }): number {
    this.stack = this.stack.filter((item) => item.id !== options.id);

    this.sessionSeq += 1;
    const sessionToken = this.sessionSeq;
    const activeDocEl =
      typeof document !== "undefined" && document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;

    const entry: OverlayEntry = {
      id: options.id,
      sessionToken,
      containerEl: options.containerEl ?? null,
      invokerEl: options.invokerEl ?? activeDocEl,
      dismissibleByEsc: options.dismissibleByEsc ?? true,
      triggersStageRetreat: options.triggersStageRetreat ?? true,
      freezeBackground: options.freezeBackground ?? true,
      onRequestClose: options.onRequestClose,
    };

    this.stack.push(entry);
    this.ensureKeydownListener();
    this.syncBackgroundInert();
    this.focusFirstInContainer(entry.containerEl);
    this.emit();
    return sessionToken;
  }

  /**
   * Pops an overlay by ID. If `expectedSessionToken` is provided, refuses to close
   * if the overlay was re-opened with a newer sessionToken.
   */
  popOverlay(id: string, expectedSessionToken?: number): boolean {
    const idx = this.stack.findIndex((item) => item.id === id);
    if (idx === -1) return false;
    const entry = this.stack[idx];
    if (
      expectedSessionToken !== undefined &&
      entry.sessionToken !== expectedSessionToken
    ) {
      return false;
    }

    this.stack.splice(idx, 1);
    applyInertState(entry.containerEl, false);
    this.syncBackgroundInert();
    this.restoreFocus(entry.invokerEl);
    if (this.stack.length === 0) {
      this.detachKeydownListener();
    }
    this.emit();
    return true;
  }

  /**
   * Schedules a session-scoped auto-close timer. If the overlay is closed and reopened
   * before the timer fires, the stale timer is automatically ignored.
   */
  scheduleSessionTimeout(
    id: string,
    sessionToken: number,
    delayMs: number,
    callback?: () => void,
  ): () => void {
    const timer = setTimeout(() => {
      const current = this.stack.find((item) => item.id === id);
      if (!current || current.sessionToken !== sessionToken) return;
      if (callback) {
        callback();
      } else if (current.onRequestClose) {
        current.onRequestClose();
      } else {
        this.popOverlay(id, sessionToken);
      }
    }, Math.max(0, delayMs));
    return () => clearTimeout(timer);
  }

  popTopOverlay(fromEsc = false): boolean {
    const top = this.stack[this.stack.length - 1];
    if (!top) return false;
    if (fromEsc && !top.dismissibleByEsc) return false;
    if (fromEsc && top.onRequestClose) {
      top.onRequestClose();
      return true;
    }
    return this.popOverlay(top.id, top.sessionToken);
  }

  clearAllOverlays(): void {
    if (this.stack.length === 0) return;
    const bottomInvoker = this.stack[0]?.invokerEl ?? null;
    for (const entry of this.stack) {
      applyInertState(entry.containerEl, false);
    }
    this.stack = [];
    this.syncBackgroundInert();
    this.detachKeydownListener();
    this.restoreFocus(bottomInvoker);
    this.emit();
  }

  private handleKeydown = (event: KeyboardEvent): void => {
    const top = this.stack[this.stack.length - 1];
    if (!top) return;
    if (event.isComposing) return;

    if (event.key === "Escape") {
      if (top.dismissibleByEsc) {
        event.preventDefault();
        event.stopPropagation();
        if (typeof event.stopImmediatePropagation === "function") {
          event.stopImmediatePropagation();
        }
        this.popTopOverlay(true);
      }
      return;
    }

    if (event.key === "Tab" && top.containerEl) {
      this.trapTabFocus(event, top.containerEl);
    }
  };

  private trapTabFocus(event: KeyboardEvent, container: HTMLElement): void {
    const focusables = Array.from(
      container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR),
    ).filter((el) => el.offsetParent !== null || el === document.activeElement);

    if (focusables.length === 0) {
      event.preventDefault();
      container.focus?.();
      return;
    }

    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    const active = document.activeElement as HTMLElement | null;

    if (event.shiftKey) {
      if (!active || active === first || !container.contains(active)) {
        event.preventDefault();
        last.focus();
      }
    } else if (!active || active === last || !container.contains(active)) {
      event.preventDefault();
      first.focus();
    }
  }

  private focusFirstInContainer(container: HTMLElement | null): void {
    if (!container || typeof container.querySelector !== "function") return;
    const first = container.querySelector<HTMLElement>(FOCUSABLE_SELECTOR);
    if (first && typeof first.focus === "function") {
      first.focus({ preventScroll: true });
    } else if (typeof container.focus === "function") {
      container.focus({ preventScroll: true });
    }
  }

  private restoreFocus(invoker: HTMLElement | null): void {
    if (!invoker || typeof invoker.focus !== "function") return;
    if (typeof document !== "undefined" && !document.contains(invoker)) return;
    try {
      invoker.focus({ preventScroll: true });
    } catch {
      // ignore focus restore failure on detached nodes
    }
  }

  /**
   * Synchronizes `inert` + `aria-hidden` across both the background stage
   * and every non-top overlay in a nested stack (depth >= 2).
   * Only the active top overlay remains interactive.
   */
  private syncBackgroundInert(): void {
    const shouldFreeze = this.stack.some((entry) => entry.freezeBackground !== false);
    applyInertState(this.backgroundEl, shouldFreeze);

    for (let i = 0; i < this.stack.length; i += 1) {
      const isTop = i === this.stack.length - 1;
      applyInertState(this.stack[i].containerEl, !isTop);
    }
  }

  private ensureKeydownListener(): void {
    if (this.keydownAttached || typeof window === "undefined") return;
    window.addEventListener("keydown", this.handleKeydown, true);
    this.keydownAttached = true;
  }

  private detachKeydownListener(): void {
    if (!this.keydownAttached || typeof window === "undefined") return;
    window.removeEventListener("keydown", this.handleKeydown, true);
    this.keydownAttached = false;
  }

  private emit(): void {
    const snap = this.getSnapshot();
    for (const listener of this.listeners) {
      listener(snap);
    }
  }
}

export const sharedOverlayCoordinator = new OverlayCoordinatorCore();
