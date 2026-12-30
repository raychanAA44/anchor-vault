/**
 * 纯离线口令强度结构分析（与 Rust `core/password_strength.rs` 同构）。
 *
 * 约束：零依赖、零外联、零 localStorage；弱密 Bloom Filter 与 Rust 同构（64 KiB = 524,288 bits），字符类与 Rust 统一采用 ASCII 口径。
 */

export type WeakPatternKey =
  | "bloom_weak_hit"
  | "keyboard_walk"
  | "sequence"
  | "repeat"
  | "date_pattern"
  | "l33t_common"
  | "context_overlap";

export interface PasswordStrengthResult {
  score: 0 | 1 | 2 | 3 | 4;
  log10_guesses: number;
  patterns: WeakPatternKey[];
  is_weak: boolean;
  warnings_zh: string[];
  suggestions_zh: string[];
  suggestions_en: string[];
}

const BLOOM_BITS = 64 * 1024 * 8; // 64 KiB = 524,288 bits (aligned with Rust password_strength.rs)
const BLOOM_HASHES = 7;
const MASK64 = (1n << 64n) - 1n;

const WEAK_BASE_WORDS: string[] = [
  "password", "passwd", "passw0rd", "pass", "pass123", "password1", "password123",
  "password1234", "password12345", "password123456", "123456", "1234567", "12345678",
  "123456789", "1234567890", "12345", "1234", "123123", "111111", "000000", "888888",
  "666666", "112233", "121212", "654321", "qwerty", "qwertyuiop", "qwerty123", "qwe123",
  "qweasd", "qweasdzxc", "asdfgh", "asdfghjkl", "zxcvbn", "zxcvbnm", "qazwsx", "qazwsxedc",
  "1qaz2wsx", "1q2w3e4r", "q1w2e3r4", "abc123", "abc123456", "a123456", "aa123456",
  "qq123456", "123456a", "123456q", "123qwe", "letmein", "admin", "admin123", "admin888",
  "administrator", "root", "root123", "toor", "guest", "guest123", "test", "test123",
  "changeme", "default", "welcome", "welcome123", "iloveyou", "iloveyou1", "monkey",
  "dragon", "sunshine", "princess", "football", "baseball", "superman", "batman", "shadow",
  "michael", "jennifer", "jordan", "hunter", "trustno1", "whatever", "freedom", "secret",
  "master", "login", "login123", "system", "server", "database", "mysql", "oracle",
  "postgres", "redis", "docker", "kubernetes", "devops", "ops123", "woaini", "woaini1314",
  "woaini520", "5201314", "1314520", "520520", "1314", "7758521", "7758258", "584520",
  "147258369", "159753", "258456", "abcabc", "aaaaaa", "aaaa", "qwer1234", "asd123",
  "zxc123", "qwe123456", "a1b2c3", "1a2b3c", "passw0rd1",
];

const WEAK_SUFFIXES: string[] = [
  "", "1", "12", "123", "1234", "12345", "123456", "2024", "2025", "2026", "2027",
  "!", "@", "#", "@123", "!@#", "2024!", "2025!", "2026!", "2027!", "520", "1314", "1314!",
];

const L33T_TARGETS: string[] = [
  "password", "passwd", "pass", "admin", "administrator", "welcome", "letmein", "iloveyou",
  "monkey", "dragon", "secret", "master", "root", "login", "guest", "default", "sunshine",
  "princess", "football", "baseball", "superman", "batman", "shadow", "michael", "jennifer",
  "jordan", "hunter", "trustno1", "whatever", "freedom", "changeme", "test", "qwerty",
  "qweasd", "qazwsx", "abc123", "woaini", "admin123",
];

const PATTERN_LABELS_ZH: Record<WeakPatternKey, string> = {
  bloom_weak_hit: "命中常见弱密码库",
  keyboard_walk: "键盘走位模式",
  sequence: "连续数字/字母序列",
  repeat: "重复字符/子串模式",
  date_pattern: "日期/年份模式",
  l33t_common: "l33t 常见弱词替换",
  context_overlap: "与账号或平台信息重叠",
};

const PATTERN_LABELS_EN: Record<WeakPatternKey, string> = {
  bloom_weak_hit: "known weak password list hit",
  keyboard_walk: "keyboard walk pattern",
  sequence: "sequential digits/letters",
  repeat: "repeated character/substring",
  date_pattern: "date/year pattern",
  l33t_common: "l33t common-word substitution",
  context_overlap: "overlaps account/platform context",
};

const PATTERN_SUGGESTIONS_ZH: Record<WeakPatternKey, string> = {
  bloom_weak_hit: "请更换为未出现在泄露库中的独立随机口令",
  keyboard_walk: "避免键盘相邻按键走位，改用随机短语或密码管理器生成",
  sequence: "避免连续数字或字母序列，混入随机字符",
  repeat: "避免单字符或短子串重复，使用无规律随机串",
  date_pattern: "避免生日/年份等可猜测日期信息",
  l33t_common: "简单字符替换（@/0/1/3/5/$/7）无法提升强度，请整体更换",
  context_overlap: "不要复用账号名、邮箱前缀、平台名或标题片段",
};

const PATTERN_SUGGESTIONS_EN: Record<WeakPatternKey, string> = {
  bloom_weak_hit: "Replace with a unique random passphrase not found in breach lists",
  keyboard_walk: "Avoid adjacent-key walks; use a random phrase or password manager",
  sequence: "Avoid sequential digits or letters; mix in random characters",
  repeat: "Avoid repeated characters or short repeated substrings",
  date_pattern: "Avoid guessable dates such as birthdays or years",
  l33t_common: "Simple l33t substitutions do not add strength; replace the whole password",
  context_overlap: "Do not reuse account, email prefix, platform, or title fragments",
};

function fnv1a64(bytes: Uint8Array): bigint {
  let hash = 0xcbf29ce484222325n;
  for (let i = 0; i < bytes.length; i += 1) {
    hash ^= BigInt(bytes[i]);
    hash = (hash * 0x00000100000001b3n) & MASK64;
  }
  return hash;
}

function splitmix64(value: bigint): bigint {
  let z = (value + 0x9e3779b97f4a7c15n) & MASK64;
  z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & MASK64;
  z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & MASK64;
  return (z ^ (z >> 31n)) & MASK64;
}

function bloomIndices(value: string): number[] {
  const bytes = new TextEncoder().encode(value);
  const h1 = fnv1a64(bytes);
  const h2 = splitmix64(h1 ^ 0x9e3779b97f4a7c15n) | 1n;
  const out: number[] = [];
  for (let i = 0; i < BLOOM_HASHES; i += 1) {
    const mixed = (h1 + BigInt(i) * h2) & MASK64;
    out.push(Number(mixed % BigInt(BLOOM_BITS)));
  }
  return out;
}

let bloomBits: Uint8Array | null = null;

function getBloom(): Uint8Array {
  if (bloomBits) return bloomBits;
  const bits = new Uint8Array(BLOOM_BITS / 8);
  const insert = (value: string): void => {
    for (const index of bloomIndices(value)) {
      bits[index >> 3] |= 1 << (index & 7);
    }
  };
  for (const base of WEAK_BASE_WORDS) {
    for (const suffix of WEAK_SUFFIXES) {
      insert(`${base}${suffix}`);
    }
  }
  bloomBits = bits;
  return bits;
}

function bloomContains(value: string): boolean {
  const bits = getBloom();
  for (const index of bloomIndices(value)) {
    if ((bits[index >> 3] & (1 << (index & 7))) === 0) return false;
  }
  return true;
}

function l33tRestore(input: string, one: string): string {
  let out = "";
  for (const ch of input) {
    if (ch === "@") out += "a";
    else if (ch === "0") out += "o";
    else if (ch === "1") out += one;
    else if (ch === "3") out += "e";
    else if (ch === "5" || ch === "$") out += "s";
    else if (ch === "7") out += "t";
    else out += ch;
  }
  return out;
}

function trimTail(input: string): string {
  return input.replace(/[0-9!@#$%^&*._\-+]+$/u, "");
}

function l33tVariants(input: string): string[] {
  const out: string[] = [];
  const bases = [input, trimTail(input)];
  for (const base of bases) {
    if (!base) continue;
    if (!out.includes(base)) out.push(base);
    for (const one of ["i", "l"]) {
      const restored = l33tRestore(base, one);
      const trimmed = trimTail(restored);
      if (!out.includes(restored)) out.push(restored);
      if (trimmed && !out.includes(trimmed)) out.push(trimmed);
    }
  }
  return out;
}

/** 弱密 Bloom 查询（小写归一化 + l33t 还原）。 */
export function isKnownWeakPassword(candidate: string): boolean {
  const trimmed = candidate.trim();
  if (!trimmed) return false;
  const lower = trimmed.toLowerCase();
  return l33tVariants(lower).some((variant) => bloomContains(variant));
}

function hasKeyboardWalk(lower: string): boolean {
  const rows = ["qwertyuiop", "asdfghjkl", "zxcvbnm"];
  for (const row of rows) {
    const reversed = Array.from(row).reverse().join("");
    for (const source of [row, reversed]) {
      const chars = Array.from(source);
      for (let start = 0; start <= chars.length - 4; start += 1) {
        if (lower.includes(chars.slice(start, start + 4).join(""))) return true;
      }
    }
  }
  const diagonals = [
    "1qaz", "2wsx", "3edc", "4rfv", "5tgb", "6yhn", "7ujm", "qazwsx", "zaq12wsx",
    "qweasd", "asdzxc", "qwe123", "asd123", "zxc123", "q1w2e3", "a1s2d3", "qweasdzxc",
    "!qaz", "@wsx",
  ];
  if (diagonals.some((pattern) => lower.includes(pattern))) return true;
  for (const prefix of ["qwe", "asd", "zxc"]) {
    const pos = lower.indexOf(prefix);
    if (pos >= 0) {
      const rest = lower.slice(pos + prefix.length);
      const digits = (rest.match(/^[0-9]+/) ?? [""])[0].length;
      if (digits >= 2) return true;
    }
  }
  return false;
}

function hasSequence(lower: string): boolean {
  const sources = ["0123456789", "abcdefghijklmnopqrstuvwxyz"];
  for (const source of sources) {
    const reversed = Array.from(source).reverse().join("");
    for (const candidate of [source, reversed]) {
      const chars = Array.from(candidate);
      for (let start = 0; start <= chars.length - 4; start += 1) {
        if (lower.includes(chars.slice(start, start + 4).join(""))) return true;
      }
    }
  }
  return false;
}

function hasRepeat(lower: string): boolean {
  const chars = Array.from(lower);
  if (chars.length < 4) return false;
  let run = 1;
  for (let i = 1; i < chars.length; i += 1) {
    if (chars[i] === chars[i - 1]) {
      run += 1;
      if (run >= 4) return true;
    } else {
      run = 1;
    }
  }
  for (let unit = 2; unit <= 4; unit += 1) {
    if (chars.length < unit * 2) continue;
    for (let start = 0; start <= chars.length - unit * 2; start += 1) {
      let same = true;
      for (let offset = 0; offset < unit; offset += 1) {
        if (chars[start + offset] !== chars[start + unit + offset]) {
          same = false;
          break;
        }
      }
      if (same) return true;
    }
  }
  return false;
}

function isDatePattern(lower: string): boolean {
  const stripped = lower.replace(/^[^a-z0-9]+|[^a-z0-9]+$/giu, "");
  const compact = stripped.replace(/[-/._]/g, "");
  if (/^[0-9]+$/.test(compact)) {
    if (compact.length === 4) {
      const year = Number(compact);
      if (year >= 1980 && year <= 2029) return true;
    }
    if (compact.length === 8) {
      const year = Number(compact.slice(0, 4));
      const month = Number(compact.slice(4, 6));
      const day = Number(compact.slice(6, 8));
      if (year >= 1900 && year <= 2099 && month >= 1 && month <= 12 && day >= 1 && day <= 31) {
        return true;
      }
    }
    if (compact.length === 6) {
      const year = Number(compact.slice(0, 2));
      const month = Number(compact.slice(2, 4));
      const day = Number(compact.slice(4, 6));
      if ((year <= 29 || (year >= 80 && year <= 99)) && month >= 1 && month <= 12 && day >= 1 && day <= 31) {
        return true;
      }
    }
  }
  const chars = Array.from(lower);
  if (chars.length <= 12 && chars.length >= 8) {
    for (let start = 0; start <= chars.length - 8; start += 1) {
      const slice = chars.slice(start, start + 8).join("");
      if (/^[0-9]{8}$/.test(slice)) {
        const year = Number(slice.slice(0, 4));
        const month = Number(slice.slice(4, 6));
        const day = Number(slice.slice(6, 8));
        if (year >= 1900 && year <= 2099 && month >= 1 && month <= 12 && day >= 1 && day <= 31) {
          return true;
        }
      }
    }
  }
  return false;
}

function hasL33tCommon(lower: string): boolean {
  const trimmedLower = trimTail(lower);
  for (const one of ["i", "l"]) {
    const restored = l33tRestore(lower, one);
    const trimmedRestored = trimTail(restored);
    const restoredTrimmedLower = l33tRestore(trimmedLower, one);
    for (const candidate of [restored, trimmedRestored, restoredTrimmedLower]) {
      if (candidate !== lower && candidate !== trimmedLower && L33T_TARGETS.includes(candidate)) {
        return true;
      }
      const compact = candidate.replace(/[^a-z]/g, "");
      if (
        compact !== lower &&
        L33T_TARGETS.includes(compact) &&
        compact.length >= 4 &&
        /[^a-z]/.test(lower)
      ) {
        return true;
      }
    }
  }
  return false;
}

function hasContextOverlap(lower: string, userInputs: string[]): boolean {
  if (userInputs.length === 0) return false;
  const restored = ["i", "l"].map((one) => l33tRestore(lower, one));
  for (const raw of userInputs) {
    const input = (raw ?? "").trim().toLowerCase();
    if (!input) continue;
    const tokens: string[] = [input];
    const at = input.indexOf("@");
    if (at > 0) tokens.push(input.slice(0, at));
    for (const token of input.split(/[^a-z0-9\u4e00-\u9fff]+/u)) {
      if (token) tokens.push(token);
    }
    for (const token of tokens) {
      const length = Array.from(token).length;
      if (length < 3 && /^[\x00-\x7f]*$/.test(token)) continue;
      if (length < 2) continue;
      if (lower.includes(token) || restored.some((value) => value.includes(token))) return true;
    }
  }
  return false;
}

/** 离线结构分析：识别 7 类弱模式并给出 0..=4 综合评分与双语建议。 */
export function evaluatePasswordStrength(
  pwd: string,
  userInputs: string[] = [],
): PasswordStrengthResult {
  const chars = Array.from(pwd);
  const length = chars.length;
  const lower = pwd.toLowerCase();
  const patterns: WeakPatternKey[] = [];
  const push = (pattern: WeakPatternKey): void => {
    if (!patterns.includes(pattern)) patterns.push(pattern);
  };

  let severe = false;
  const bloomHit = isKnownWeakPassword(pwd);
  if (bloomHit) {
    push("bloom_weak_hit");
    severe = true;
  }
  const l33tHit = hasL33tCommon(lower);
  if (l33tHit) {
    push("l33t_common");
    severe = true;
  }
  const keyboardHit = hasKeyboardWalk(lower);
  if (keyboardHit) {
    push("keyboard_walk");
    severe = true;
  }
  const sequenceHit = hasSequence(lower);
  if (sequenceHit) {
    push("sequence");
    if (length <= 20) severe = true;
  }
  const repeatHit = hasRepeat(lower);
  if (repeatHit) {
    push("repeat");
    if (length <= 16) severe = true;
  }
  const dateHit = isDatePattern(lower);
  if (dateHit) {
    push("date_pattern");
    severe = true;
  }
  const contextHit = hasContextOverlap(lower, userInputs);
  if (contextHit) {
    push("context_overlap");
    severe = true;
  }

  const hasLower = /[a-z]/.test(pwd);
  const hasUpper = /[A-Z]/.test(pwd);
  const hasDigit = /[0-9]/.test(pwd);
  const hasSymbol = /[^A-Za-z0-9]/.test(pwd);
  let pool = 0;
  if (hasLower) pool += 26;
  if (hasUpper) pool += 26;
  if (hasDigit) pool += 10;
  if (hasSymbol) pool += 33;
  if (pool === 0) pool = 10;
  let log10Guesses = length * Math.log10(pool);
  if (bloomHit) log10Guesses = Math.min(log10Guesses, 2.0);
  if (l33tHit) log10Guesses = Math.min(log10Guesses, 3.0);
  if (keyboardHit) log10Guesses = Math.min(log10Guesses, 3.5);
  if (sequenceHit) log10Guesses = Math.min(log10Guesses, 3.8);
  if (repeatHit) log10Guesses = Math.min(log10Guesses, 3.2);
  if (dateHit) log10Guesses = Math.min(log10Guesses, 4.0);
  if (contextHit) log10Guesses = Math.min(log10Guesses, 2.5);

  let score: 0 | 1 | 2 | 3 | 4 = 4;
  if (log10Guesses < 3.0) score = 0;
  else if (log10Guesses < 6.0) score = 1;
  else if (log10Guesses < 9.0) score = 2;
  else if (log10Guesses < 12.0) score = 3;

  const charClasses = [hasLower, hasUpper, hasDigit, hasSymbol].filter(Boolean).length;
  if (length < 8) score = Math.min(score, 1) as 0 | 1 | 2 | 3 | 4;
  else if (length < 10) score = Math.min(score, 2) as 0 | 1 | 2 | 3 | 4;
  if (charClasses < 3) score = Math.min(score, 2) as 0 | 1 | 2 | 3 | 4;

  const warnings_zh = patterns.map((pattern) => `检测到${PATTERN_LABELS_ZH[pattern]}（${pattern}）`);
  const suggestions_zh = patterns.map((pattern) => PATTERN_SUGGESTIONS_ZH[pattern]);
  const suggestions_en = patterns.map((pattern) => PATTERN_SUGGESTIONS_EN[pattern]);
  if (length < 12) {
    suggestions_zh.push("长度至少 12 位（推荐 16 位以上）");
    suggestions_en.push("Use at least 12 characters (16+ recommended)");
  }
  if (charClasses < 3) {
    suggestions_zh.push("至少混用三类字符（小写 / 大写 / 数字 / 符号）");
    suggestions_en.push("Mix at least three character classes (lower/upper/digit/symbol)");
  }
  const is_weak = severe || score <= 1 || length < 8;
  return {
    score,
    log10_guesses: log10Guesses,
    patterns,
    is_weak,
    warnings_zh,
    suggestions_zh,
    suggestions_en,
  };
}

export function weakPatternLabelZh(pattern: WeakPatternKey): string {
  return PATTERN_LABELS_ZH[pattern];
}

export function weakPatternLabelEn(pattern: WeakPatternKey): string {
  return PATTERN_LABELS_EN[pattern];
}
