/**
 * Anchor Vault · Layer 2 Behavior Semantics, +12ms TBW Sensory Scheduler,
 * Low-Fatigue Mechanical Web Audio Synth (2400Hz Lowpass + Multi-Pulse Block),
 * and Motion Budget Auditor (Primary <= 1, Secondary <= 1, Audio <= 1, Haptic <= 1, Ambient === 0).
 *
 * Strictly zero AudioContext creation when Sound Off.
 */

import { PHYSICS_ACOUSTICS, PHYSICS_TIMING_MS } from "../shared-tokens/physics";

export type BehaviorSemantic =
  | "press"
  | "settle"
  | "select"
  | "reveal"
  | "conceal"
  | "retreat"
  | "restore"
  | "lock"
  | "block"
  | "resolve"
  | "reject";

export type MechanicalSoundId = "tick" | "click" | "lock" | "block";

export type HapticPatternId =
  | "EFFECT_TICK"
  | "EFFECT_CLICK"
  | "EFFECT_HEAVY_CLICK"
  | "DOUBLE_TICK";

export type MotionChannel = "primary" | "secondary" | "audio" | "haptic" | "ambient";

export interface BehaviorPayload {
  /** Logical gesture/transaction group ID for Motion Budget auditing */
  gestureId?: string;
  /** Motion channel classification for this semantic event */
  channel?: MotionChannel;
  /** Optional target element or logical component identifier */
  target?: string;
  /** Override sound cue (or false to suppress sound for this single dispatch) */
  sound?: MechanicalSoundId | false;
  /** Override haptic cue (or false to suppress haptic for this single dispatch) */
  haptic?: HapticPatternId | false;
  /** Override +12ms TBW offset (defaults to PHYSICS_TIMING_MS.tbwOffset) */
  tbwOffsetMs?: number;
}

export interface MotionBudgetEntry {
  gestureId: string;
  timestamp: number;
  semantics: BehaviorSemantic[];
  counts: Record<MotionChannel, number>;
  passed: boolean;
  violations: string[];
}

export interface BehaviorDispatchResult {
  semantic: BehaviorSemantic;
  gestureId: string;
  channel: MotionChannel;
  soundScheduled: MechanicalSoundId | null;
  hapticScheduled: HapticPatternId | null;
  tbwOffsetMs: number;
  budgetEntry: MotionBudgetEntry;
}

const SEMANTIC_DEFAULTS: Record<
  BehaviorSemantic,
  { channel: MotionChannel; sound: MechanicalSoundId | null; haptic: HapticPatternId | null }
> = {
  press: { channel: "primary", sound: "tick", haptic: "EFFECT_TICK" },
  settle: { channel: "primary", sound: "click", haptic: "EFFECT_CLICK" },
  select: { channel: "primary", sound: "tick", haptic: "EFFECT_TICK" },
  reveal: { channel: "primary", sound: "click", haptic: "EFFECT_CLICK" },
  conceal: { channel: "secondary", sound: "tick", haptic: "EFFECT_TICK" },
  retreat: { channel: "secondary", sound: null, haptic: null },
  restore: { channel: "secondary", sound: null, haptic: null },
  lock: { channel: "primary", sound: "lock", haptic: "EFFECT_HEAVY_CLICK" },
  block: { channel: "primary", sound: "block", haptic: "DOUBLE_TICK" },
  resolve: { channel: "primary", sound: "lock", haptic: "EFFECT_HEAVY_CLICK" },
  reject: { channel: "primary", sound: "block", haptic: "DOUBLE_TICK" },
};

// ---- Sensory State (Sound Off = zero AudioContext instantiation) ----
let soundEnabled = false;
let reducedMotionOverride: boolean | null = null;
let audioCtx: AudioContext | null = null;
let audioCtxCreationCount = 0;

export type HapticAdapter = (pattern: HapticPatternId) => void;
let hapticAdapter: HapticAdapter | null = null;

export function setSoundEnabled(enabled: boolean): void {
  soundEnabled = Boolean(enabled);
}

export function isSoundEnabled(): boolean {
  return soundEnabled;
}

export function setReducedMotionOverride(value: boolean | null): void {
  reducedMotionOverride = value;
}

export function isReducedMotionActive(): boolean {
  if (reducedMotionOverride !== null) return reducedMotionOverride;
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return false;
  }
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

export function registerHapticAdapter(adapter: HapticAdapter | null): void {
  hapticAdapter = adapter;
}

/** Diagnostic helper for unit tests: verifies Sound Off allocates 0 AudioContexts. */
export function getAudioContextCreationCount(): number {
  return audioCtxCreationCount;
}

export function disposeAudioEngine(): void {
  if (audioCtx && typeof audioCtx.close === "function") {
    try {
      void audioCtx.close();
    } catch {
      // ignore close errors in non-browser environments
    }
  }
  audioCtx = null;
}

function ensureAudioContext(): AudioContext | null {
  if (!soundEnabled) return null;
  if (audioCtx) {
    if (audioCtx.state === "suspended" && typeof audioCtx.resume === "function") {
      void audioCtx.resume();
    }
    return audioCtx;
  }
  if (typeof globalThis === "undefined") return null;
  const Ctor =
    (
      globalThis as unknown as {
        AudioContext?: typeof AudioContext;
        webkitAudioContext?: typeof AudioContext;
      }
    ).AudioContext ??
    (globalThis as unknown as { webkitAudioContext?: typeof AudioContext })
      .webkitAudioContext;
  if (!Ctor) return null;
  audioCtx = new Ctor();
  audioCtxCreationCount += 1;
  return audioCtx;
}

/**
 * Plays a low-fatigue mechanical sound routed through a low-pass filter
 * (`profile.lowpassHz ?? 2400Hz`). Supports multi-pulse scheduling (e.g. `block`
 * double low-frequency thud at `now` and `now + (durationMs + gapMs) / 1000`).
 * Strictly no-ops (and never instantiates AudioContext) when Sound Off.
 */
export function playMechanicalSound(soundId: MechanicalSoundId): boolean {
  if (!soundEnabled) return false;
  const ctx = ensureAudioContext();
  if (!ctx) return false;

  const profile = PHYSICS_ACOUSTICS.profiles[soundId];
  const now = ctx.currentTime;
  const durationSec = profile.durationMs / 1000;
  const pulses = Math.max(1, profile.pulses ?? 1);
  const gapSec = Math.max(0, profile.gapMs ?? 0) / 1000;
  const cutoffHz = profile.lowpassHz ?? PHYSICS_ACOUSTICS.lowpassCutoffHz;

  try {
    for (let i = 0; i < pulses; i += 1) {
      const startAt = now + i * (durationSec + gapSec);
      const endAt = startAt + durationSec;

      const osc = ctx.createOscillator();
      const filter = ctx.createBiquadFilter();
      const gain = ctx.createGain();

      osc.type = soundId === "block" ? "triangle" : "sine";
      osc.frequency.setValueAtTime(profile.freqHz, startAt);
      if (profile.endHz !== profile.freqHz) {
        osc.frequency.exponentialRampToValueAtTime(Math.max(40, profile.endHz), endAt);
      }

      filter.type = "lowpass";
      filter.frequency.setValueAtTime(cutoffHz, startAt);
      filter.Q.setValueAtTime(0.85, startAt);

      const peakGain = Math.min(0.25, profile.gain);
      const attackSec = Math.min(0.003, durationSec * 0.3);
      gain.gain.setValueAtTime(0.0001, startAt);
      gain.gain.linearRampToValueAtTime(peakGain, startAt + attackSec);
      gain.gain.exponentialRampToValueAtTime(0.0001, endAt);

      osc.connect(filter);
      filter.connect(gain);
      gain.connect(ctx.destination);

      osc.start(startAt);
      osc.stop(endAt + 0.008);
    }
    return true;
  } catch {
    return false;
  }
}

// ---- Motion Budget Auditor (Primary <= 1, Secondary <= 1, Audio <= 1, Haptic <= 1, Ambient === 0) ----
const MAX_AUDIT_HISTORY = 24;
const activeBudgets = new Map<string, MotionBudgetEntry>();
let auditHistory: MotionBudgetEntry[] = [];
let totalViolations = 0;
let gestureSeq = 0;

function evaluateBudget(entry: MotionBudgetEntry): MotionBudgetEntry {
  const violations: string[] = [];
  if (entry.counts.primary > 1) {
    violations.push(`Primary=${entry.counts.primary} (>1)`);
  }
  if (entry.counts.secondary > 1) {
    violations.push(`Secondary=${entry.counts.secondary} (>1)`);
  }
  if (entry.counts.audio > 1) {
    violations.push(`Audio=${entry.counts.audio} (>1)`);
  }
  if (entry.counts.haptic > 1) {
    violations.push(`Haptic=${entry.counts.haptic} (>1)`);
  }
  if (entry.counts.ambient > 0) {
    violations.push(`Ambient=${entry.counts.ambient} (!==0)`);
  }
  const wasPassed = entry.passed;
  entry.violations = violations;
  entry.passed = violations.length === 0;
  if (wasPassed && !entry.passed) {
    totalViolations += 1;
  }
  return entry;
}

export function beginGestureBudget(gestureId?: string): string {
  const id = gestureId || `g:${++gestureSeq}`;
  const entry: MotionBudgetEntry = {
    gestureId: id,
    timestamp: Date.now(),
    semantics: [],
    counts: { primary: 0, secondary: 0, audio: 0, haptic: 0, ambient: 0 },
    passed: true,
    violations: [],
  };
  activeBudgets.set(id, entry);
  auditHistory = [entry, ...auditHistory.filter((item) => item.gestureId !== id)].slice(
    0,
    MAX_AUDIT_HISTORY,
  );
  return id;
}

export function recordMotionChannel(
  gestureId: string,
  channel: MotionChannel,
  semantic?: BehaviorSemantic,
): MotionBudgetEntry {
  let entry = activeBudgets.get(gestureId);
  if (!entry) {
    beginGestureBudget(gestureId);
    entry = activeBudgets.get(gestureId)!;
  }
  entry.counts[channel] += 1;
  if (semantic) {
    entry.semantics.push(semantic);
  }
  return evaluateBudget(entry);
}

export function getMotionBudgetHistory(limit = 5): MotionBudgetEntry[] {
  return auditHistory.slice(0, Math.max(1, limit));
}

export function getMotionBudgetViolationCount(): number {
  return totalViolations;
}

export function resetMotionBudgetAuditor(): void {
  activeBudgets.clear();
  auditHistory = [];
  totalViolations = 0;
  gestureSeq = 0;
}

/**
 * Schedules audio & haptic feedback after the +12ms Temporal Binding Window
 * so visual state transition leads sensory confirmation.
 */
export function scheduleSensoryAfterVisual(
  sound: MechanicalSoundId | null,
  haptic: HapticPatternId | null,
  tbwOffsetMs: number = PHYSICS_TIMING_MS.tbwOffset,
): () => void {
  if (!sound && !haptic) return () => {};
  const delay = Math.max(0, tbwOffsetMs);
  const fire = () => {
    if (sound && soundEnabled) {
      playMechanicalSound(sound);
    }
    if (haptic && hapticAdapter) {
      hapticAdapter(haptic);
    }
  };
  if (delay === 0) {
    fire();
    return () => {};
  }
  const timer = setTimeout(fire, delay);
  return () => clearTimeout(timer);
}

/**
 * Primary Layer 2 entry point: dispatches one of the 11 frozen behavior semantics,
 * updates the Motion Budget auditor, and schedules +12ms visual-first audio/haptic cues.
 */
export function dispatchBehavior(
  semantic: BehaviorSemantic,
  payload: BehaviorPayload = {},
): BehaviorDispatchResult {
  const defaults = SEMANTIC_DEFAULTS[semantic];
  const gestureId = payload.gestureId ?? beginGestureBudget();
  const channel = payload.channel ?? defaults.channel;
  const resolvedSound =
    payload.sound === false ? null : (payload.sound ?? defaults.sound);
  const resolvedHaptic =
    payload.haptic === false ? null : (payload.haptic ?? defaults.haptic);
  const tbwOffsetMs = payload.tbwOffsetMs ?? PHYSICS_TIMING_MS.tbwOffset;

  const budgetEntry = recordMotionChannel(gestureId, channel, semantic);
  if (resolvedSound) {
    recordMotionChannel(gestureId, "audio");
  }
  if (resolvedHaptic) {
    recordMotionChannel(gestureId, "haptic");
  }

  scheduleSensoryAfterVisual(resolvedSound, resolvedHaptic, tbwOffsetMs);

  return {
    semantic,
    gestureId,
    channel,
    soundScheduled: resolvedSound,
    hapticScheduled: resolvedHaptic,
    tbwOffsetMs,
    budgetEntry,
  };
}
