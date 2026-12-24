// Anchor Vault · 资产库纯函数校验（零持久化、零网络）。
// 仅做输入归一化与格式校验，绝不触碰密文与存储。

const REGION_RE = /^[A-Z]{2}(-[A-Z0-9]{1,3})?$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const HOST_RE = /^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$|^\d{1,3}(\.\d{1,3}){3}$/;

export function normalizeRegionCode(input: string): string | undefined {
  const v = (input ?? "").trim().toUpperCase();
  if (!v) return undefined;
  if (!REGION_RE.test(v)) return v;
  return v;
}

export function isValidRegionCode(input: string): boolean {
  const v = (input ?? "").trim();
  if (!v) return true;
  return REGION_RE.test(v.trim().toUpperCase());
}

export function regionError(input: string, lang: string): string {
  const v = (input ?? "").trim();
  if (!v) return "";
  if (REGION_RE.test(v.toUpperCase())) return "";
  return lang === "zh" ? "地区码格式应为 US 或 US-CA（2 字母，可选 -1~3 位）" : "Region must be like US or US-CA";
}

export function isValidEmail(input: string): boolean {
  const v = (input ?? "").trim();
  if (!v) return false;
  return EMAIL_RE.test(v);
}

export function emailError(input: string, lang: string): string {
  if (!input.trim()) return lang === "zh" ? "请填写邮箱地址" : "Email required";
  if (!EMAIL_RE.test(input.trim())) return lang === "zh" ? "邮箱格式不正确" : "Invalid email";
  return "";
}

export function digitsOnly(input: string): string {
  return (input ?? "").replace(/\D/g, "");
}

export function extractLast4(panInput: string): string {
  return digitsOnly(panInput).slice(-4);
}

/** 本地 Luhn 校验（纯计算，零依赖）：12~19 位数字且 Luhn 和 % 10 === 0。 */
export function isValidLuhn(input: string): boolean {
  const d = digitsOnly(input);
  if (d.length < 12 || d.length > 19) return false;
  let sum = 0;
  let alternate = false;
  for (let i = d.length - 1; i >= 0; i -= 1) {
    let n = Number(d[i]);
    if (alternate) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alternate = !alternate;
  }
  return sum % 10 === 0;
}

export function isValidCardNumber(input: string): boolean {
  const d = digitsOnly(input);
  return d.length >= 12 && d.length <= 19 && /^[0-9]+$/.test(d);
}

/** 严格版卡号校验：长度/纯数字 + Luhn。旧签名保持零回归，支付录入走 Strict。 */
export function isValidCardNumberStrict(input: string): boolean {
  return isValidCardNumber(input) && isValidLuhn(input);
}

export function cardError(input: string, lang: string): string {
  if (!input.trim()) return lang === "zh" ? "请填写卡号" : "Card number required";
  const d = digitsOnly(input);
  if (!/^[0-9]+$/.test(d) || d.length < 12 || d.length > 19)
    return lang === "zh" ? "卡号应为 12~19 位纯数字" : "Card must be 12-19 digits";
  return "";
}

/** 严格版卡号错误：长度/纯数字 + Luhn（与 cardError 同签名兼容）。 */
export function cardErrorStrict(input: string, lang: string): string {
  const base = cardError(input, lang);
  if (base) return base;
  if (!isValidLuhn(input))
    return lang === "zh" ? "卡号未通过本地 Luhn 校验" : "Card failed local Luhn check";
  return "";
}

export function parseExpiry(input: string): { month: number; year: number } | null {
  const m = (input ?? "").trim().match(/^(0[1-9]|1[0-2])\/(\d{2}|\d{4})$/);
  if (!m) return null;
  const month = Number(m[1]);
  let year = Number(m[2]);
  if (m[2].length === 2) year += 2000;
  if (year < 2000 || year > 2100) return null;
  return { month, year };
}

export function expiryError(input: string, lang: string): string {
  if (!input.trim()) return "";
  if (!parseExpiry(input.trim())) return lang === "zh" ? "有效期格式应为 MM/YY 或 MM/YYYY，如 08/27" : "Use MM/YY or MM/YYYY";
  return "";
}

/**
 * 卡效期是否已过期（纯本地计算）：卡有效至到期月月末，故同月不算过期。
 * 无法解析的输入返回 false（格式错误由 expiryError 负责）。
 */
export function isExpiryExpired(input: string, now: Date = new Date()): boolean {
  const parsed = parseExpiry((input ?? "").trim());
  if (!parsed) return false;
  const nowYear = now.getFullYear();
  const nowMonth = now.getMonth() + 1;
  return parsed.year < nowYear || (parsed.year === nowYear && parsed.month < nowMonth);
}

/** 严格版效期错误：格式 + 过期（与 expiryError 同签名兼容）。 */
export function expiryErrorStrict(input: string, lang: string, now: Date = new Date()): string {
  const base = expiryError(input, lang);
  if (base) return base;
  if (isExpiryExpired(input, now)) return lang === "zh" ? "该卡已过期" : "Card expired";
  return "";
}

export function isValidCvv(input: string): boolean {
  if (!input) return true;
  return /^[0-9]{3,4}$/.test(input.trim());
}

export function cvvError(input: string, lang: string): string {
  if (!input.trim()) return "";
  if (!/^[0-9]{3,4}$/.test(input.trim())) return lang === "zh" ? "安全码应为 3~4 位数字" : "CVV must be 3-4 digits";
  return "";
}

export function isValidHost(input: string): boolean {
  const v = (input ?? "").trim();
  if (!v) return true;
  if (v.length > 253) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) {
    return v.split(".").every((p) => {
      const n = Number(p);
      return p !== "" && Number.isInteger(n) && n >= 0 && n <= 255;
    });
  }
  return HOST_RE.test(v);
}

export function hostError(input: string, lang: string): string {
  if (!input.trim()) return "";
  if (!isValidHost(input)) return lang === "zh" ? "主机地址格式不正确" : "Invalid host";
  return "";
}

export function isValidPortNum(n: unknown): boolean {
  if (n === undefined || n === null || n === "") return true;
  const v = Number(n);
  return Number.isInteger(v) && v >= 1 && v <= 65535;
}

export function portError(input: string, lang: string): string {
  if (!String(input ?? "").trim()) return "";
  if (!isValidPortNum(input.trim())) return lang === "zh" ? "端口应为 1~65535" : "Port must be 1-65535";
  return "";
}

export function maskCardTail(last4: string): string {
  const t = (last4 ?? "").slice(-4);
  if (!t) return "····";
  return "···· " + t;
}

export function isAsciiDigits4(s: string): boolean {
  return /^[0-9]{4}$/.test(s);
}
