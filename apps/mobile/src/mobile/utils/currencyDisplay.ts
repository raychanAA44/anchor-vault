import type { CurrencyCode } from "@shared/types";
import { minorToMajor } from "@shared/vault/billingLedger";

const DISAMBIGUATED_SYMBOLS: Record<CurrencyCode, string> = {
  CNY: "¥",
  USD: "$",
  JPY: "JP¥",
  EUR: "€",
  HKD: "HK$",
};

/**
 * UI-layer currency formatting with unambiguous symbols:
 * - JPY -> JP¥ (0 decimals, thousands grouped, e.g. JP¥1,280)
 * - HKD -> HK$ (2 decimals, e.g. HK$78.00)
 * - CNY -> ¥, USD -> $, EUR -> €
 */
export function formatDisambiguatedCurrency(
  amountMinor: number,
  currency: CurrencyCode,
): string {
  const sym = DISAMBIGUATED_SYMBOLS[currency] ?? "¥";
  const major = minorToMajor(amountMinor, currency);
  if (currency === "JPY") {
    return `${sym}${Math.round(major).toLocaleString("en-US")}`;
  }
  return `${sym}${major.toFixed(2)}`;
}
