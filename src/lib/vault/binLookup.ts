/**
 * Anchor Vault v0.7 · Phase 1 · 本地离线银行卡 BIN 前 6 位脱敏识别与 4 位分段工具
 * 红线：纯离线查表，仅读取前 6 位 BIN，绝不联网、绝不记录完整卡号。
 */

import type { CardBrand } from "../types";

export interface BinInfo {
  bin: string;
  issuer: string;
  brand: CardBrand;
  tier: string;
  country: string;
  currency: string;
}

const LOCAL_BIN_TABLE: Record<string, Omit<BinInfo, "bin">> = {
  // 常见国际与跨境金融卡（仅公开前 6 位 BIN）
  "453288": { issuer: "Wise", brand: "visa", tier: "Debit", country: "US", currency: "USD" },
  "485953": { issuer: "Wise", brand: "visa", tier: "Debit", country: "GB", currency: "GBP" },
  "414720": { issuer: "Chase", brand: "visa", tier: "Credit", country: "US", currency: "USD" },
  "424631": { issuer: "Chase", brand: "visa", tier: "Debit", country: "US", currency: "USD" },
  "471625": { issuer: "Bank of America", brand: "visa", tier: "Credit", country: "US", currency: "USD" },
  "440066": { issuer: "Bank of America", brand: "visa", tier: "Debit", country: "US", currency: "USD" },
  "438857": { issuer: "Capital One", brand: "visa", tier: "Credit", country: "US", currency: "USD" },
  "411111": { issuer: "Visa Sandbox", brand: "visa", tier: "Credit", country: "US", currency: "USD" },
  "424242": { issuer: "Stripe Test", brand: "visa", tier: "Credit", country: "US", currency: "USD" },
  "402658": { issuer: "HSBC HK", brand: "visa", tier: "Credit", country: "HK", currency: "HKD" },
  "451416": { issuer: "HSBC", brand: "visa", tier: "Debit", country: "GB", currency: "GBP" },
  "486512": { issuer: "Mercury", brand: "visa", tier: "Debit", country: "US", currency: "USD" },
  "552433": { issuer: "Revolut", brand: "mastercard", tier: "Debit", country: "GB", currency: "GBP" },
  "535522": { issuer: "Revolut", brand: "mastercard", tier: "Debit", country: "US", currency: "USD" },
  "517805": { issuer: "Capital One", brand: "mastercard", tier: "Credit", country: "US", currency: "USD" },
  "542418": { issuer: "Citibank", brand: "mastercard", tier: "Credit", country: "US", currency: "USD" },
  "525363": { issuer: "Mercury", brand: "mastercard", tier: "Credit", country: "US", currency: "USD" },
  "556766": { issuer: "Brex", brand: "mastercard", tier: "Corporate", country: "US", currency: "USD" },
  "518123": { issuer: "招商银行", brand: "mastercard", tier: "Credit", country: "CN", currency: "CNY" },
  "524094": { issuer: "招商银行", brand: "mastercard", tier: "Credit", country: "CN", currency: "CNY" },
  "439225": { issuer: "招商银行", brand: "visa", tier: "Credit", country: "CN", currency: "CNY" },
  "427020": { issuer: "中国工商银行", brand: "visa", tier: "Credit", country: "CN", currency: "CNY" },
  "409666": { issuer: "中国银行", brand: "visa", tier: "Credit", country: "CN", currency: "CNY" },
  "436742": { issuer: "中国建设银行", brand: "visa", tier: "Credit", country: "CN", currency: "CNY" },
  "622588": { issuer: "招商银行", brand: "unionpay", tier: "Debit", country: "CN", currency: "CNY" },
  "622202": { issuer: "中国工商银行", brand: "unionpay", tier: "Debit", country: "CN", currency: "CNY" },
  "621700": { issuer: "中国建设银行", brand: "unionpay", tier: "Debit", country: "CN", currency: "CNY" },
  "621661": { issuer: "中国银行", brand: "unionpay", tier: "Debit", country: "CN", currency: "CNY" },
  "371449": { issuer: "American Express", brand: "amex", tier: "Credit", country: "US", currency: "USD" },
  "378282": { issuer: "American Express", brand: "amex", tier: "Credit", country: "US", currency: "USD" },
  "353011": { issuer: "JCB", brand: "jcb", tier: "Credit", country: "JP", currency: "JPY" },
  "601111": { issuer: "Discover", brand: "discover", tier: "Credit", country: "US", currency: "USD" },
};

/** 仅保留数字并按 4 位自动分段（Amex 15 位按 4-6-5，其余 4-4-4-4） */
export function formatCardNumber4(raw: string): string {
  const digits = raw.replace(/\D/g, "").slice(0, 19);
  if (!digits) return "";
  if (/^3[47]/.test(digits) && digits.length <= 15) {
    const p1 = digits.slice(0, 4);
    const p2 = digits.slice(4, 10);
    const p3 = digits.slice(10, 15);
    return [p1, p2, p3].filter(Boolean).join(" ");
  }
  return digits.replace(/(.{4})/g, "$1 ").trim();
}

/** 根据前几位号段推断卡组织（离线规则） */
export function detectBrandFromDigits(digits: string): CardBrand {
  if (!digits) return "other";
  if (/^4/.test(digits)) return "visa";
  if (/^(5[1-5]|222[1-9]|22[3-9]|2[3-6]|27[01]|2720)/.test(digits)) return "mastercard";
  if (/^3[47]/.test(digits)) return "amex";
  if (/^62/.test(digits)) return "unionpay";
  if (/^35(2[89]|[3-8])/.test(digits)) return "jcb";
  if (/^(6011|65|64[4-9])/.test(digits)) return "discover";
  return "other";
}

/** 仅提取前 6 位 BIN 进行本地脱敏匹配，永不读取第 7 位及之后 */
export function lookupBinOffline(rawPan: string): BinInfo | null {
  const digits = rawPan.replace(/\D/g, "");
  if (digits.length < 6) return null;
  const bin = digits.slice(0, 6);
  const exact = LOCAL_BIN_TABLE[bin];
  if (exact) return { bin, ...exact };

  const brand = detectBrandFromDigits(bin);
  if (brand === "other") return null;
  const fallbackIssuer: Record<CardBrand, string> = {
    visa: "Visa",
    mastercard: "Mastercard",
    amex: "American Express",
    unionpay: "银联 UnionPay",
    jcb: "JCB",
    discover: "Discover",
    other: "",
  };
  const fallbackCurrency: Record<CardBrand, string> = {
    visa: "USD",
    mastercard: "USD",
    amex: "USD",
    unionpay: "CNY",
    jcb: "JPY",
    discover: "USD",
    other: "USD",
  };
  const fallbackCountry: Record<CardBrand, string> = {
    visa: "US",
    mastercard: "US",
    amex: "US",
    unionpay: "CN",
    jcb: "JP",
    discover: "US",
    other: "",
  };
  return {
    bin,
    issuer: fallbackIssuer[brand],
    brand,
    tier: "Standard",
    country: fallbackCountry[brand],
    currency: fallbackCurrency[brand],
  };
}
