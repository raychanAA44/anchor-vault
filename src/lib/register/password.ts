import { getPlatformSpec } from "../registry/platformRegistry";
import type { PlatformPasswordPolicy } from "../types";

function nextInt(max: number): number {
  if (max <= 0) return 0;
  try {
    const g = globalThis as unknown as { crypto?: { getRandomValues?: (a: Uint32Array) => void } };
    const fn = g.crypto?.getRandomValues;
    if (typeof fn === "function") {
      const buf = new Uint32Array(1);
      fn.call(g.crypto, buf);
      return Number(buf[0] % max);
    }
  } catch {
    /* fall through to Math.random */
  }
  return Math.floor(Math.random() * max);
}

function cleanTag(platform: string): string {
  const ascii = (platform ?? "").replace(/[^A-Za-z0-9]/g, "");
  if (ascii.length >= 4) return ascii.slice(0, 4);
  if (ascii.length > 0) return ascii.padEnd(4, "x");
  return "Plat";
}

export function randomDigits(n: number): string {
  let out = "";
  for (let i = 0; i < n; i += 1) out += String(nextInt(10));
  return out;
}

export function generateHabitPassword(platform: string): string {
  const tag = cleanTag(platform);
  return `Anchor_${tag}#2026-${randomDigits(4)}`;
}

const PHRASE_A = ["Cedar", "Harbor", "Maple", "Willow", "Juniper", "Alder"];
const PHRASE_B = ["Harbor", "Meadow", "Summit", "Grove", "Beacon", "Field"];

export function generatePhrasePassword(): string {
  const a = PHRASE_A[nextInt(PHRASE_A.length)] ?? "Cedar";
  const b = PHRASE_B[nextInt(PHRASE_B.length)] ?? "Harbor";
  return `${a}-${b.slice(0, 5)}${randomDigits(2)}`;
}

const RANDOM_SET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%&*";

export function generateRandomPassword(len = 16): string {
  const n = len >= 12 && len <= 64 ? len : 16;
  let out = "";
  for (let i = 0; i < n; i += 1) out += RANDOM_SET[nextInt(RANDOM_SET.length)] ?? "x";
  return out;
}

export function digitsOnly(input: string): string {
  return (input ?? "").replace(/[^0-9]/g, "");
}

export function maskMiddle(value: string, head = 2, tail = 2): string {
  const v = value ?? "";
  if (!v) return "—";
  if (v.length <= head + tail) return "••••••";
  return `${v.slice(0, head)}••••${v.slice(-tail)}`;
}

const DEFAULT_PLATFORM_POLICY: PlatformPasswordPolicy = {
  min_length: 12,
  max_length: 64,
  require_upper: true,
  require_lower: true,
  require_digit: true,
  require_symbol: true,
  allowed_symbols: "!@#$%^&*-_",
  forbid_spaces: true,
};

const UPPER_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const LOWER_CHARS = "abcdefghijkmnopqrstuvwxyz";
const DIGIT_CHARS = "23456789";

function pickChar(pool: string): string {
  return pool[nextInt(pool.length)] ?? pool[0] ?? "a";
}

function shuffleChars(chars: string[]): string[] {
  const arr = [...chars];
  for (let i = arr.length - 1; i > 0; i -= 1) {
    const j = nextInt(i + 1);
    const tmp = arr[i];
    arr[i] = arr[j];
    arr[j] = tmp;
  }
  return arr;
}

/** 按 PlatformPasswordPolicy 生成 100% 合规强密码 */
export function generatePasswordForPlatform(
  platformId: string,
  overridePolicy?: PlatformPasswordPolicy,
): string {
  const policy = overridePolicy ?? getPlatformSpec(platformId)?.password_policy ?? DEFAULT_PLATFORM_POLICY;
  const minLen = Math.max(8, policy.min_length);
  const maxLen = policy.max_length && policy.max_length >= minLen ? policy.max_length : 64;
  const targetLen = Math.min(maxLen, Math.max(minLen + 4, 16));
  const symbols = policy.allowed_symbols && policy.allowed_symbols.length > 0 ? policy.allowed_symbols : "!@#$%*-_";

  const required: string[] = [];
  let pool = "";
  if (policy.require_upper) {
    required.push(pickChar(UPPER_CHARS));
    pool += UPPER_CHARS;
  }
  if (policy.require_lower) {
    required.push(pickChar(LOWER_CHARS));
    pool += LOWER_CHARS;
  }
  if (policy.require_digit) {
    required.push(pickChar(DIGIT_CHARS));
    pool += DIGIT_CHARS;
  }
  if (policy.require_symbol) {
    required.push(pickChar(symbols));
    pool += symbols;
  }
  if (!pool) pool = LOWER_CHARS + DIGIT_CHARS;

  while (required.length < targetLen) {
    required.push(pickChar(pool));
  }
  return shuffleChars(required).join("");
}

export interface PlatformPasswordValidationResult {
  valid: boolean;
  optional?: boolean;
  platform_id: string;
  missing: string[];
}

/** 2026 无密码/短信优先/SSO 优先平台判定：允许留空密码而不误报缺项 */
export function isPasswordOptionalForPlatform(platformId: string): boolean {
  const paradigm = getPlatformSpec(platformId)?.primary_auth_paradigm;
  return (
    paradigm === "passwordless_code" ||
    paradigm === "phone_sms_first" ||
    paradigm === "sso_preferred"
  );
}

/** 确定性校验密码是否满足指定平台规则，返回人类可读缺项说明（零 snake_case） */
export function validatePasswordForPlatform(
  password: string,
  platformId: string,
  lang: "zh" | "en" = "zh",
  overridePolicy?: PlatformPasswordPolicy,
): PlatformPasswordValidationResult {
  const policy = overridePolicy ?? getPlatformSpec(platformId)?.password_policy ?? DEFAULT_PLATFORM_POLICY;
  const pwd = password ?? "";
  const zh = lang === "zh";
  if (pwd.length === 0 && isPasswordOptionalForPlatform(platformId)) {
    return {
      valid: true,
      optional: true,
      platform_id: platformId,
      missing: [],
    };
  }
  const missing: string[] = [];

  if (pwd.length < policy.min_length) {
    missing.push(
      zh ? `长度至少需要 ${policy.min_length} 位` : `At least ${policy.min_length} characters required`,
    );
  }
  if (policy.max_length && pwd.length > policy.max_length) {
    missing.push(
      zh ? `长度不可超过 ${policy.max_length} 位` : `Must be at most ${policy.max_length} characters`,
    );
  }
  if (policy.forbid_spaces && /\s/.test(pwd)) {
    missing.push(zh ? "不能包含空格" : "Spaces are not allowed");
  }
  if (policy.require_upper && !/[A-Z]/.test(pwd)) {
    missing.push(zh ? "需包含大写字母" : "Must include an uppercase letter");
  }
  if (policy.require_lower && !/[a-z]/.test(pwd)) {
    missing.push(zh ? "需包含小写字母" : "Must include a lowercase letter");
  }
  if (policy.require_digit && !/[0-9]/.test(pwd)) {
    missing.push(zh ? "需包含数字" : "Must include a digit");
  }
  if (policy.require_symbol && !/[^A-Za-z0-9\s]/.test(pwd)) {
    missing.push(zh ? "需包含特殊符号" : "Must include a special symbol");
  }

  return {
    valid: missing.length === 0,
    platform_id: platformId,
    missing,
  };
}
