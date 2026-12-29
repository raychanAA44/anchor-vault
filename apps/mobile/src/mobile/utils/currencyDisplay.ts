import type { CurrencyCode } from "@shared/types";
import { getCurrencyMinorDigits, minorToMajor } from "@shared/vault/billingLedger";

const DISAMBIGUATED_SYMBOLS: Record<CurrencyCode, string> = {
  CNY: "¥",
  USD: "$",
  JPY: "JP¥",
  EUR: "€",
  HKD: "HK$",
  GBP: "£",
  SGD: "S$",
  AUD: "A$",
  CAD: "C$",
  CHF: "CHF ",
  KRW: "₩",
  TWD: "NT$",
};

/**
 * UI-layer currency formatting with unambiguous symbols:
 * - JPY / KRW -> 0 decimals, thousands grouped (e.g. JP¥1,280 / ₩15,000)
 * - other 10 currencies -> 2 decimals (e.g. HK$78.00 / S$18.90)
 */
export function formatDisambiguatedCurrency(
  amountMinor: number,
  currency: CurrencyCode,
): string {
  const sym = DISAMBIGUATED_SYMBOLS[currency] ?? "¥";
  const major = minorToMajor(amountMinor, currency);
  const digits = getCurrencyMinorDigits(currency);
  if (digits === 0) {
    return `${sym}${Math.round(major).toLocaleString("en-US")}`;
  }
  return `${sym}${major.toFixed(digits)}`;
}
