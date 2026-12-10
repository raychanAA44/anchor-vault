import type { MaskFieldKind, MaskFormatter, MaskingMode } from "../types";

const customFormatters = new Map<string, MaskFormatter>();

/** 横向拓展插槽：注册自定义敏感字段掩码策略 */
export function registerMaskingFormatter(fieldKind: string, fn: MaskFormatter): void {
  const key = String(fieldKind ?? "").trim().toLowerCase();
  if (!key || typeof fn !== "function") return;
  customFormatters.set(key, fn);
}

export function unregisterMaskingFormatter(fieldKind: string): boolean {
  return customFormatters.delete(String(fieldKind ?? "").trim().toLowerCase());
}

function maskPassword(value: string, mode: MaskingMode): string {
  const v = value ?? "";
  if (!v) return "—";
  // 长度 <= 6 强制全掩码（任何模式下均不露头尾）
  if (v.length <= 6) return "•".repeat(Math.max(4, v.length));
  if (mode === "full") return "••••••••";
  // 长度 7–9：仅露首位
  if (v.length <= 9 || mode === "head_only") {
    return `${v.slice(0, 1)}${"•".repeat(Math.min(8, v.length - 1))}`;
  }
  // 长度 >= 10：自然露首 1 位 + 尾 2 位，中段严格隐藏
  return `${v.slice(0, 1)}••••••••${v.slice(-2)}`;
}

function maskEmail(value: string, mode: MaskingMode): string {
  const v = (value ?? "").trim();
  if (!v) return "—";
  if (mode === "full") return "••••@••••";
  const at = v.indexOf("@");
  if (at <= 0) return v.length <= 6 ? "••••••" : `${v.slice(0, 2)}•••`;
  const local = v.slice(0, at);
  const domain = v.slice(at + 1);
  if (mode === "head_only") {
    return `${local.slice(0, 1)}•••@${domain}`;
  }
  const head = local.slice(0, Math.min(2, local.length));
  return `${head}•••@${domain}`;
}

function maskPhone(value: string, mode: MaskingMode): string {
  const v = (value ?? "").trim();
  if (!v) return "—";
  if (mode === "full") return "••••••••••";
  const digits = v.replace(/[^0-9]/g, "");
  if (digits.length <= 6) return "••••••";
  const tail4 = digits.slice(-4);
  if (v.startsWith("+")) {
    const parts = v.split(/\s+/);
    if (parts.length >= 2) {
      const cc = parts[0];
      const restDigits = parts.slice(1).join("").replace(/[^0-9]/g, "");
      const prefix3 = restDigits.slice(0, 3);
      return `${cc} ${prefix3}••••${tail4}`;
    }
    return `${v.slice(0, 4)}••••${tail4}`;
  }
  return `${digits.slice(0, 3)}••••${tail4}`;
}

function maskCard(value: string, mode: MaskingMode): string {
  const v = (value ?? "").trim();
  if (!v) return "—";
  if (mode === "full") return "•••• ••••";
  const digits = v.replace(/[^0-9]/g, "");
  const tail4 = digits.slice(-4);
  if (tail4.length < 4) return "•••• ••••";
  return `•••• ${tail4}`;
}

/**
 * 确定性分级露头尾掩码引擎：
 * - CVV / PIN / 长度 <= 6：任何模式下均强制全掩码
 * - 密码 7–9 位：仅露首位
 * - 密码 >= 10 位：head_tail 露首 1 + 尾 2；head_only 仅露首位；full 全圆点
 * - 邮箱 / 手机 / 银行卡：按私人记忆态 vs 公共防窥态分级输出
 */
export function formatMaskedValue(
  value: string | null | undefined,
  fieldKind: MaskFieldKind = "password",
  mode: MaskingMode = "head_tail",
): string {
  const v = value ?? "";
  if (!v) return "—";

  const kind = String(fieldKind ?? "password").trim().toLowerCase();
  const custom = customFormatters.get(kind);
  if (custom) return custom(v, mode);

  if (kind === "cvv") return "•••";
  if (kind === "pin") return "•".repeat(Math.max(4, Math.min(8, v.length)));
  if (kind === "email") return maskEmail(v, mode);
  if (kind === "phone") return maskPhone(v, mode);
  if (kind === "card") return maskCard(v, mode);
  return maskPassword(v, mode);
}
