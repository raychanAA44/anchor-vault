import {
  SERVICE_DOMAINS,
  getServiceDomainLabel,
  getSubcategoryLabel,
  mapLegacyCategoryToDomain,
} from "../registry/categoryTaxonomy";
import type {
  BillingCycle,
  BillingLedgerReport,
  CardMonthlyLoad,
  CurrencyCode,
  DomainSpendSummary,
  ServiceDomain,
  ServiceSubcategory,
  SubcategorySpendSummary,
  SubscriptionBilling,
  UpcomingRenewalItem,
} from "../types";

/** 12 个受支持 ISO-4217 币种（订阅 / 账本 / 邮件提取 / 对账单统一口径）。 */
export const SUPPORTED_CURRENCIES: readonly CurrencyCode[] = [
  "CNY",
  "USD",
  "JPY",
  "EUR",
  "HKD",
  "GBP",
  "SGD",
  "AUD",
  "CAD",
  "CHF",
  "KRW",
  "TWD",
];

/** 基准汇率表：1 单位外币折合 CNY（整数分/厘计算前统一换算为 CNY 再折目标币种） */
const BASE_RATES_TO_CNY: Record<CurrencyCode, number> = {
  CNY: 1,
  USD: 7.25,
  JPY: 0.048,
  EUR: 7.85,
  HKD: 0.93,
  GBP: 9.15,
  SGD: 5.4,
  AUD: 4.75,
  CAD: 5.25,
  CHF: 8.2,
  KRW: 0.0052,
  TWD: 0.225,
};

let activeRatesToCny: Record<CurrencyCode, number> = { ...BASE_RATES_TO_CNY };

/** 横向拓展插槽：按需覆写静态基准汇率 */
export function setCustomExchangeRates(rates: Partial<Record<CurrencyCode, number>>): void {
  const next: Record<CurrencyCode, number> = { ...activeRatesToCny };
  for (const [k, v] of Object.entries(rates) as Array<[CurrencyCode, number | undefined]>) {
    if (typeof v === "number" && Number.isFinite(v) && v > 0) {
      next[k] = v;
    }
  }
  activeRatesToCny = next;
}

export function resetExchangeRates(): void {
  activeRatesToCny = { ...BASE_RATES_TO_CNY };
}

export function getExchangeRates(): Record<CurrencyCode, number> {
  return { ...activeRatesToCny };
}

/** ISO-4217 最小货币单位小数位（与 Rust `spend_guard::currency_minor_unit_digits` 同构） */
export function getCurrencyMinorDigits(currency: string): number {
  const code = (currency || "").trim().toUpperCase();
  if (code === "JPY" || code === "KRW" || code === "VND" || code === "CLP" || code === "ISK") {
    return 0;
  }
  if (
    code === "CNY" ||
    code === "USD" ||
    code === "EUR" ||
    code === "HKD" ||
    code === "GBP" ||
    code === "SGD" ||
    code === "AUD" ||
    code === "CAD" ||
    code === "CHF" ||
    code === "TWD"
  ) {
    return 2;
  }
  if (code === "KWD" || code === "BHD" || code === "OMR") return 3;
  return 2;
}

export function minorUnitScale(currency: string): number {
  return 10 ** getCurrencyMinorDigits(currency);
}

export function majorToMinor(major: number, currency: string): number {
  if (!Number.isFinite(major)) return 0;
  return Math.round(major * minorUnitScale(currency));
}

export function minorToMajor(minor: number, currency: string): number {
  if (!Number.isFinite(minor)) return 0;
  return minor / minorUnitScale(currency);
}

export function formatMajorInput(minor: number, currency: string): string {
  return minorToMajor(minor, currency).toFixed(getCurrencyMinorDigits(currency));
}

/** 将整数 minor unit 金额按双端 ISO-4217 小数位精确换算为目标币种整数 minor unit */
export function convertMinorAmount(
  amountMinor: number,
  from: CurrencyCode,
  to: CurrencyCode,
): number {
  if (!Number.isFinite(amountMinor) || amountMinor <= 0) return 0;
  if (from === to) return Math.round(amountMinor);
  const fromRate = activeRatesToCny[from] ?? 1;
  const toRate = activeRatesToCny[to] ?? 1;
  const fromMajor = minorToMajor(amountMinor, from);
  const toMajor = (fromMajor * fromRate) / toRate;
  return Math.round(toMajor * minorUnitScale(to));
}

/** 按周期折算月度 minor unit（one_time 归零，不计入周期性月支出） */
export function toMonthlyMinor(amountMinor: number, cycle: BillingCycle): number {
  if (!Number.isFinite(amountMinor) || amountMinor <= 0) return 0;
  if (cycle === "monthly") return Math.round(amountMinor);
  if (cycle === "quarterly") return Math.round(amountMinor / 3);
  if (cycle === "yearly") return Math.round(amountMinor / 12);
  return 0;
}

/** 按周期折算年度 minor unit */
export function toYearlyMinor(amountMinor: number, cycle: BillingCycle): number {
  if (!Number.isFinite(amountMinor) || amountMinor <= 0) return 0;
  if (cycle === "monthly") return Math.round(amountMinor * 12);
  if (cycle === "quarterly") return Math.round(amountMinor * 4);
  if (cycle === "yearly") return Math.round(amountMinor);
  return 0;
}

export function formatMinorCurrency(amountMinor: number, currency: CurrencyCode): string {
  const sym: Record<CurrencyCode, string> = {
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
  const digits = getCurrencyMinorDigits(currency);
  const major = minorToMajor(amountMinor, currency);
  if (digits === 0) {
    return `${sym[currency]}${Math.round(major).toLocaleString("en-US")}`;
  }
  return `${sym[currency]}${major.toLocaleString("en-US", { minimumFractionDigits: digits, maximumFractionDigits: digits })}`;
}

export interface BillingAccountMeta {
  display_name?: string;
  platform_id?: string;
  service_domain?: ServiceDomain;
  service_subcategory?: ServiceSubcategory;
}

/** 账单聚合引擎：6 大一级域汇总 + 二级子类下钻 + 未来 30 天续费 + 单卡月度负荷 */
export function buildBillingLedger(
  subscriptions: readonly SubscriptionBilling[],
  options: {
    targetCurrency?: CurrencyCode;
    now?: Date;
    accountMetaById?: Record<string, BillingAccountMeta>;
  } = {},
): BillingLedgerReport {
  const targetCurrency: CurrencyCode = options.targetCurrency ?? "CNY";
  const now = options.now ?? new Date();
  const nowMs = now.getTime();
  const accountMetaById = options.accountMetaById ?? {};

  const domainMap = new Map<
    ServiceDomain,
    {
      monthly_minor: number;
      yearly_minor: number;
      subscription_count: number;
      subs: Map<
        ServiceSubcategory,
        { monthly_minor: number; yearly_minor: number; subscription_count: number }
      >;
    }
  >();

  for (const d of SERVICE_DOMAINS) {
    domainMap.set(d.id, {
      monthly_minor: 0,
      yearly_minor: 0,
      subscription_count: 0,
      subs: new Map(),
    });
  }

  const cardMap = new Map<
    string,
    { subscription_count: number; monthly_minor: number; yearly_minor: number; ids: string[] }
  >();
  const upcoming_30d: UpcomingRenewalItem[] = [];

  let monthly_total_minor = 0;
  let yearly_total_minor = 0;
  let active_count = 0;

  for (const sub of subscriptions) {
    if (sub.status !== "active" && sub.status !== "trial") continue;
    active_count += 1;

    const meta = accountMetaById[sub.account_id];
    const bridged = mapLegacyCategoryToDomain(
      undefined,
      sub.platform_id ?? meta?.platform_id ?? sub.label ?? meta?.display_name,
    );
    const domain: ServiceDomain = sub.service_domain ?? meta?.service_domain ?? bridged.service_domain;
    const subcategory: ServiceSubcategory =
      sub.service_subcategory ?? meta?.service_subcategory ?? bridged.service_subcategory;

    const convertedOrig = convertMinorAmount(sub.amount_minor, sub.currency, targetCurrency);
    const mMinor = toMonthlyMinor(convertedOrig, sub.cycle);
    const yMinor = toYearlyMinor(convertedOrig, sub.cycle);

    monthly_total_minor += mMinor;
    yearly_total_minor += yMinor;

    const dBucket = domainMap.get(domain);
    if (dBucket) {
      dBucket.monthly_minor += mMinor;
      dBucket.yearly_minor += yMinor;
      dBucket.subscription_count += 1;
      const sBucket = dBucket.subs.get(subcategory) ?? {
        monthly_minor: 0,
        yearly_minor: 0,
        subscription_count: 0,
      };
      sBucket.monthly_minor += mMinor;
      sBucket.yearly_minor += yMinor;
      sBucket.subscription_count += 1;
      dBucket.subs.set(subcategory, sBucket);
    }

    if (sub.payment_method_id) {
      const cBucket = cardMap.get(sub.payment_method_id) ?? {
        subscription_count: 0,
        monthly_minor: 0,
        yearly_minor: 0,
        ids: [],
      };
      cBucket.subscription_count += 1;
      cBucket.monthly_minor += mMinor;
      cBucket.yearly_minor += yMinor;
      cBucket.ids.push(sub.id);
      cardMap.set(sub.payment_method_id, cBucket);
    }

    if (sub.next_renewal_at) {
      const renMs = Date.parse(sub.next_renewal_at);
      if (Number.isFinite(renMs)) {
        const daysUntil = Math.ceil((renMs - nowMs) / 86_400_000);
        if (daysUntil >= 0 && daysUntil <= 30) {
          upcoming_30d.push({
            subscription_id: sub.id,
            account_id: sub.account_id,
            label: sub.label ?? meta?.display_name ?? sub.account_id,
            platform_id: sub.platform_id ?? meta?.platform_id,
            domain,
            subcategory,
            payment_method_id: sub.payment_method_id,
            next_renewal_at: sub.next_renewal_at,
            days_until: daysUntil,
            original_amount_minor: sub.amount_minor,
            original_currency: sub.currency,
            converted_amount_minor: convertedOrig,
            target_currency: targetCurrency,
            auto_renew: sub.auto_renew,
          });
        }
      }
    }
  }

  upcoming_30d.sort((a, b) => a.days_until - b.days_until);

  const domains: DomainSpendSummary[] = SERVICE_DOMAINS.map((d) => {
    const b = domainMap.get(d.id)!;
    const subcategories: SubcategorySpendSummary[] = Array.from(b.subs.entries())
      .map(([subId, sb]) => ({
        domain: d.id,
        subcategory: subId,
        label_zh: getSubcategoryLabel(subId, "zh", d.id),
        label_en: getSubcategoryLabel(subId, "en", d.id),
        monthly_minor: sb.monthly_minor,
        yearly_minor: sb.yearly_minor,
        subscription_count: sb.subscription_count,
        share_ratio: b.monthly_minor > 0 ? sb.monthly_minor / b.monthly_minor : 0,
      }))
      .sort((a, b2) => b2.monthly_minor - a.monthly_minor);

    return {
      domain: d.id,
      label_zh: getServiceDomainLabel(d.id, "zh"),
      label_en: getServiceDomainLabel(d.id, "en"),
      monthly_minor: b.monthly_minor,
      yearly_minor: b.yearly_minor,
      subscription_count: b.subscription_count,
      share_ratio: monthly_total_minor > 0 ? b.monthly_minor / monthly_total_minor : 0,
      subcategories,
    };
  });

  const card_loads: CardMonthlyLoad[] = Array.from(cardMap.entries())
    .map(([payment_method_id, cb]) => ({
      payment_method_id,
      subscription_count: cb.subscription_count,
      monthly_minor: cb.monthly_minor,
      yearly_minor: cb.yearly_minor,
      currency: targetCurrency,
      subscription_ids: cb.ids,
    }))
    .sort((a, b) => b.monthly_minor - a.monthly_minor);

  return {
    target_currency: targetCurrency,
    monthly_total_minor,
    yearly_total_minor,
    active_count,
    domains,
    upcoming_30d,
    card_loads,
  };
}
