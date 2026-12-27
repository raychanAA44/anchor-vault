/**
 * Anchor Vault · Physics v1.0 Frozen Tokens (M00 v1.3 SSOT · S1-Fix)
 *
 * Dual-platform shared motion, optical, spatial, spring, and 30yo acoustic constants.
 * Strictly zero external dependencies, pure compositor properties (transform / opacity).
 */

export type AnchorPlatform = "desktop" | "mobile";
export type AnchorThemeMode = "dark" | "light";

export const PHYSICS_VERSION = "1.0.0" as const;

export const PHYSICS_TIMING_MS = Object.freeze({
  /** Micro press / instantaneous tactile response */
  T1: 75,
  /** Standard settle / detent snap / card slot */
  T2: 165,
  /** Desktop stage retreat & overlay entry */
  T3Desktop: 260,
  /** Mobile DetentSheet & stage retreat */
  T3Mobile: 280,
  /** Single-shot equilibrium sweep / privacy wave ceiling */
  T4: 360,
  /** Desktop destructive/exemption hold-to-charge friction */
  holdDesktop: 650,
  /** Mobile destructive/exemption hold-to-charge friction */
  holdMobile: 700,
  /** Temporal Binding Window: visual-first lead before audio/haptic cue */
  tbwOffset: 12,
  /** Default clipboard lease TTL (30 seconds) */
  clipboardLeaseDefault: 30_000,
  /** Auto-remask window for revealed secret */
  autoRemaskDefault: 5_000,
  /** Auto-reclaim window for 24-word recovery phrase after re-auth */
  recoveryReclaimDefault: 10_000,
} as const);

export const PHYSICS_EASING = Object.freeze({
  press: "cubic-bezier(0.2, 0.0, 0.0, 1.0)",
  settle: "cubic-bezier(0.22, 1.0, 0.36, 1.0)",
  detent: "cubic-bezier(0.18, 0.96, 0.28, 1.0)",
  retreat: "cubic-bezier(0.24, 0.88, 0.32, 1.0)",
  sweep: "cubic-bezier(0.25, 0.1, 0.25, 1.0)",
} as const);

/** 17 点纯 CSS linear() 真弹簧曲线（桌面临界阻尼 / 移动微咬合） */
export const PHYSICS_SPRING_LINEAR = Object.freeze({
  desktop:
    "linear(0, 0.064, 0.1979, 0.3481, 0.4886, 0.6093, 0.7076, 0.7851, 0.8447, 0.8898, 0.9233, 0.948, 0.966, 0.9791, 0.9885, 0.9952, 1)",
  mobile:
    "linear(0, 0.0693, 0.223, 0.4023, 0.5728, 0.7171, 0.8295, 0.9108, 0.9652, 0.9986, 1.0165, 1.024, 1.025, 1.0224, 1.0182, 1.0137, 1)",
} as const);

export const PHYSICS_STAGE = Object.freeze({
  desktopRetreatScale: 0.986,
  mobileRetreatScale: 0.94,
  desktopRetreatOpacity: 0.92,
  mobileRetreatOpacity: 0.86,
  /** FocusCardDeck / WalletCardFan foreground visible card ceiling */
  focusCardDeckMaxVisible: 4,
  /** Minimum exposed header peek step (px) preventing clipped titles/badges */
  focusCardDeckMinPeekPx: 40,
} as const);

export const PHYSICS_SPRING = Object.freeze({
  mobile: Object.freeze({
    stiffness: 340,
    damping: 28,
  }),
} as const);

export const PHYSICS_Z_LAYERS = Object.freeze({
  /** Base canvas & primary content */
  Z0: 0,
  /** Elevated surfaces, sticky toolbars, floating docks */
  Z1: 10,
  /** Drawers, modals, DetentSheets */
  Z2: 40,
  /** Privacy curtain, lock screen, security alerts */
  Z3: 80,
} as const);

export const PHYSICS_OPTICS = Object.freeze({
  /** Dark theme ("微光雕刻"): 1px top specular ridge + restrained radial brand glow */
  dark: Object.freeze({
    ridgeAlpha: 0.1,
    brandGlowAlpha: 0.08,
    surfaceBg: "#181512",
    surfaceElevated: "#201C18",
    canvasBg: "#0A0908",
    textPrimary: "#F2EEE5",
    textSecondary: "#AEA79A",
    accentGold: "#CAA862",
    statusHealthy: "#52B784",
    statusWarn: "#F09847",
    statusDanger: "#E06B6B",
  }),
  /** Light theme ("报纸 × 安德森丝绒暖纸"): debossed hairline + <= 4.5% glow clamp */
  light: Object.freeze({
    debossAlpha: 0.14,
    brandGlowMaxAlpha: 0.045,
    surfaceBg: "#FBF8F3",
    surfaceElevated: "#FDFBF7",
    canvasBg: "#ECE7DC",
    textPrimary: "#1A1917",
    textSecondary: "#504B43",
    accentGold: "#73500E",
    statusHealthy: "#226260",
    statusWarn: "#904300",
    statusDanger: "#A8271E",
  }),
} as const);

export interface AcousticProfile {
  readonly freqHz: number;
  readonly endHz: number;
  readonly durationMs: number;
  readonly gain: number;
  readonly lowpassHz?: number;
  readonly pulses?: number;
  readonly gapMs?: number;
}

export const PHYSICS_ACOUSTICS = Object.freeze({
  /** Low-fatigue lowpass cutoff (Hz) */
  lowpassCutoffHz: 2400,
  masterGain: 0.12,
  profiles: Object.freeze({
    /** Short damped watch-crown pulse */
    tick: Object.freeze({
      freqHz: 1350,
      endHz: 1350,
      durationMs: 10,
      lowpassHz: 2200,
      gain: 0.08,
    }) as AcousticProfile,
    /** Crisp micro-switch detent settle */
    click: Object.freeze({
      freqHz: 920,
      endHz: 620,
      durationMs: 18,
      gain: 0.1,
    }) as AcousticProfile,
    /** Downward mechanical vault lock settlement (strictly descending) */
    lock: Object.freeze({
      freqHz: 360,
      endHz: 175,
      durationMs: 45,
      gain: 0.12,
    }) as AcousticProfile,
    /** Low-frequency double-pulse thud for blocked/rejected actions */
    block: Object.freeze({
      freqHz: 210,
      endHz: 185,
      durationMs: 32,
      pulses: 2,
      gapMs: 58,
      gain: 0.14,
    }) as AcousticProfile,
  }),
} as const);

export const PHYSICS_TOKENS = Object.freeze({
  version: PHYSICS_VERSION,
  timing: PHYSICS_TIMING_MS,
  easing: PHYSICS_EASING,
  stage: PHYSICS_STAGE,
  spring: PHYSICS_SPRING,
  z: PHYSICS_Z_LAYERS,
  optics: PHYSICS_OPTICS,
  acoustics: PHYSICS_ACOUSTICS,
} as const);

export function getT3Ms(platform: AnchorPlatform): number {
  return platform === "mobile" ? PHYSICS_TIMING_MS.T3Mobile : PHYSICS_TIMING_MS.T3Desktop;
}

export function getHoldMs(platform: AnchorPlatform): number {
  return platform === "mobile" ? PHYSICS_TIMING_MS.holdMobile : PHYSICS_TIMING_MS.holdDesktop;
}

export function getStageRetreatScale(platform: AnchorPlatform): number {
  return platform === "mobile"
    ? PHYSICS_STAGE.mobileRetreatScale
    : PHYSICS_STAGE.desktopRetreatScale;
}

/**
 * Generates CSS custom properties for the active platform.
 */
export function toPhysicsCssVars(platform: AnchorPlatform = "desktop"): Record<string, string> {
  const t3 = getT3Ms(platform);
  const hold = getHoldMs(platform);
  const retreatScale = getStageRetreatScale(platform);

  return {
    "--av-t1": `${PHYSICS_TIMING_MS.T1}ms`,
    "--av-t2": `${PHYSICS_TIMING_MS.T2}ms`,
    "--av-t3": `${t3}ms`,
    "--av-t3-desktop": `${PHYSICS_TIMING_MS.T3Desktop}ms`,
    "--av-t3-mobile": `${PHYSICS_TIMING_MS.T3Mobile}ms`,
    "--av-t4": `${PHYSICS_TIMING_MS.T4}ms`,
    "--av-hold-ms": `${hold}ms`,
    "--av-tbw-offset": `${PHYSICS_TIMING_MS.tbwOffset}ms`,
    "--av-ease-press": PHYSICS_EASING.press,
    "--av-ease-settle": PHYSICS_EASING.settle,
    "--av-ease-detent": PHYSICS_EASING.detent,
    "--av-ease-retreat": PHYSICS_EASING.retreat,
    "--av-ease-sweep": PHYSICS_EASING.sweep,
    "--av-spring-desktop": PHYSICS_SPRING_LINEAR.desktop,
    "--av-spring-mobile": PHYSICS_SPRING_LINEAR.mobile,
    "--av-spring-spatial":
      platform === "mobile" ? PHYSICS_SPRING_LINEAR.mobile : PHYSICS_SPRING_LINEAR.desktop,
    "--av-stage-retreat-scale": String(retreatScale),
    "--av-deck-max-visible": String(PHYSICS_STAGE.focusCardDeckMaxVisible),
    "--av-deck-min-peek": `${PHYSICS_STAGE.focusCardDeckMinPeekPx}px`,
    "--av-z0": String(PHYSICS_Z_LAYERS.Z0),
    "--av-z1": String(PHYSICS_Z_LAYERS.Z1),
    "--av-z2": String(PHYSICS_Z_LAYERS.Z2),
    "--av-z3": String(PHYSICS_Z_LAYERS.Z3),
    "--av-dark-ridge-alpha": String(PHYSICS_OPTICS.dark.ridgeAlpha),
    "--av-dark-glow-alpha": String(PHYSICS_OPTICS.dark.brandGlowAlpha),
    "--av-light-deboss-alpha": String(PHYSICS_OPTICS.light.debossAlpha),
    "--av-light-glow-max-alpha": String(PHYSICS_OPTICS.light.brandGlowMaxAlpha),
  };
}

/**
 * Builds an inline `:root { ... }` stylesheet block for static injection or SSR.
 */
export function buildPhysicsCssString(platform: AnchorPlatform = "desktop"): string {
  const vars = toPhysicsCssVars(platform);
  const lines = Object.entries(vars).map(([k, v]) => `  ${k}: ${v};`);
  return `:root {\n${lines.join("\n")}\n}`;
}

/**
 * Applies frozen Physics v1.0 CSS custom properties to a target root element.
 */
export function applyPhysicsCssVars(
  root: HTMLElement | null | undefined,
  platform: AnchorPlatform = "desktop",
): void {
  if (!root || typeof root.style?.setProperty !== "function") return;
  const vars = toPhysicsCssVars(platform);
  for (const [key, value] of Object.entries(vars)) {
    root.style.setProperty(key, value);
  }
}
