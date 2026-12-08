export type TempSlotKind = "email" | "phone" | "proxy" | "id" | "card" | "addr";

export function isValidEmail(v: string): boolean {
  const s = (v ?? "").trim();
  if (!s || s.length > 254) return false;
  const at = s.indexOf("@");
  if (at < 1 || at !== s.lastIndexOf("@")) return false;
  const domain = s.slice(at + 1);
  return domain.includes(".") && domain.length >= 3 && !s.includes(" ");
}

export function isValidPhone(v: string): boolean {
  const d = (v ?? "").replace(/[^0-9]/g, "");
  return d.length >= 4 && d.length <= 20;
}

export function isValidProxy(v: string): boolean {
  const s = (v ?? "").trim().replace(/^(socks5h?|https?):\/\//i, "");
  if (!s) return false;
  return /^([a-zA-Z0-9.-]+|\d{1,3}(\.\d{1,3}){3})(:\d{1,5})?$/.test(s);
}

export function isValidCardNumber(v: string): boolean {
  const d = (v ?? "").replace(/[^0-9]/g, "");
  return d.length >= 13 && d.length <= 19;
}

export function isValidExpiry(v: string): boolean {
  const s = (v ?? "").trim();
  if (!s) return false;
  const m = s.match(/^(0[1-9]|1[0-2])\/(\d{2}|\d{4})$/);
  if (!m) return false;
  const mm = Number(m[1]);
  let yy = Number(m[2]);
  if (m[2].length === 2) yy += 2000;
  return mm >= 1 && mm <= 12 && yy >= 2024 && yy <= 2045;
}

export function isValidZip(v: string): boolean {
  const s = (v ?? "").trim();
  return s.length >= 3 && s.length <= 16;
}

export function tempSlotError(kind: TempSlotKind, payload: string, lang: string): string | null {
  const en = lang !== "zh";
  const v = (payload ?? "").trim();
  if (!v) return null;
  if (kind === "email" && !isValidEmail(v)) return en ? "Invalid email (need @ and domain)" : "邮箱格式无效（需包含 @ 与域名）";
  if (kind === "phone" && !isValidPhone(v)) return en ? "Invalid phone (4-20 digits)" : "手机号格式无效（需 4–20 位数字）";
  if (kind === "proxy" && !isValidProxy(v)) return en ? "Invalid proxy (e.g. 198.51.100.1:1080)" : "代理 / IP 格式无效（例：198.51.100.1:1080）";
  if (kind === "card" && !isValidCardNumber(v)) return en ? "Card number must be 13-19 digits" : "银行卡号需为 13–19 位数字";
  return null;
}
