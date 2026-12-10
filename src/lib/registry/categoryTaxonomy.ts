import type {
  AccountDomainBridge,
  BaseAssetCategory,
  BaseAssetCategoryMeta,
  EssentialCredential,
  ServiceDomain,
  ServiceDomainMeta,
  ServiceSubcategory,
  SubcategoryMeta,
} from "../types";

export const BASE_ASSET_CATEGORIES: readonly BaseAssetCategoryMeta[] = [
  { id: "profiles", label_zh: "个人档案", label_en: "Profiles", order: 1 },
  { id: "payments", label_zh: "支付方式", label_en: "Payments", order: 2 },
  { id: "contacts", label_zh: "通讯方式", label_en: "Contacts", order: 3 },
  { id: "essentials", label_zh: "日用凭据", label_en: "Essentials", order: 4 },
] as const;

export const SERVICE_DOMAINS: readonly ServiceDomainMeta[] = [
  { id: "workspace", label_zh: "数字办公", label_en: "Workspace", order: 1 },
  { id: "commerce", label_zh: "消费生活", label_en: "Commerce", order: 2 },
  { id: "media", label_zh: "影音娱乐", label_en: "Media", order: 3 },
  { id: "finance", label_zh: "金融支付", label_en: "Finance", order: 4 },
  { id: "social", label_zh: "社交通讯", label_en: "Social", order: 5 },
  { id: "infrastructure", label_zh: "开发运维", label_en: "Infrastructure", order: 6 },
] as const;

const BUILTIN_SUBCATEGORIES: readonly SubcategoryMeta[] = [
  // workspace
  { id: "ai", domain: "workspace", label_zh: "AI", label_en: "AI" },
  { id: "productivity", domain: "workspace", label_zh: "效率", label_en: "Productivity" },
  { id: "learning", domain: "workspace", label_zh: "学习", label_en: "Learning" },
  { id: "docs", domain: "workspace", label_zh: "文档", label_en: "Docs" },
  // commerce
  { id: "shopping", domain: "commerce", label_zh: "电商", label_en: "Shopping" },
  { id: "local_life", domain: "commerce", label_zh: "本地生活", label_en: "Local Life" },
  { id: "travel", domain: "commerce", label_zh: "出行", label_en: "Travel" },
  { id: "ticketing", domain: "commerce", label_zh: "票务", label_en: "Ticketing" },
  // media
  { id: "video", domain: "media", label_zh: "视频", label_en: "Video" },
  { id: "music", domain: "media", label_zh: "音乐", label_en: "Music" },
  { id: "games", domain: "media", label_zh: "游戏", label_en: "Games" },
  { id: "reading", domain: "media", label_zh: "阅读", label_en: "Reading" },
  // finance
  { id: "banking", domain: "finance", label_zh: "银行", label_en: "Banking" },
  { id: "payments_app", domain: "finance", label_zh: "支付", label_en: "Payments" },
  { id: "investing", domain: "finance", label_zh: "理财", label_en: "Investing" },
  { id: "billing", domain: "finance", label_zh: "账单", label_en: "Billing" },
  // social
  { id: "messaging", domain: "social", label_zh: "即时通讯", label_en: "Messaging" },
  { id: "social_network", domain: "social", label_zh: "社交网络", label_en: "Social Network" },
  { id: "community", domain: "social", label_zh: "社区", label_en: "Community" },
  // infrastructure
  { id: "code", domain: "infrastructure", label_zh: "代码", label_en: "Code" },
  { id: "cloud_host", domain: "infrastructure", label_zh: "云主机", label_en: "Cloud Host" },
  { id: "network_domain", domain: "infrastructure", label_zh: "域名网络", label_en: "Network & Domain" },
  { id: "tools", domain: "infrastructure", label_zh: "工具", label_en: "Tools" },
];

const customSubcategories = new Map<string, SubcategoryMeta>();

function customKey(domain: ServiceDomain, id: string): string {
  return `${domain}:${id}`;
}

/** 横向拓展插槽：在一级 6 大域下按需挂载自定义二级子类 */
export function registerCustomSubcategory(domain: ServiceDomain, sub: SubcategoryMeta): void {
  const cleanId = String(sub.id ?? "").trim();
  if (!cleanId) return;
  customSubcategories.set(customKey(domain, cleanId), {
    ...sub,
    id: cleanId,
    domain,
    custom: true,
  });
}

export function unregisterCustomSubcategory(domain: ServiceDomain, id: string): boolean {
  return customSubcategories.delete(customKey(domain, String(id ?? "").trim()));
}

export function getAllSubcategories(): SubcategoryMeta[] {
  const merged = new Map<string, SubcategoryMeta>();
  for (const s of BUILTIN_SUBCATEGORIES) {
    merged.set(customKey(s.domain, s.id), s);
  }
  for (const [k, s] of customSubcategories.entries()) {
    merged.set(k, s);
  }
  return Array.from(merged.values());
}

export function getSubcategoriesForDomain(domain: ServiceDomain): SubcategoryMeta[] {
  return getAllSubcategories().filter((s) => s.domain === domain);
}

export function getBaseCategoryLabel(category: BaseAssetCategory, lang: "zh" | "en" = "zh"): string {
  const found = BASE_ASSET_CATEGORIES.find((c) => c.id === category);
  if (!found) return lang === "zh" ? "基础资料" : "Base Assets";
  return lang === "zh" ? found.label_zh : found.label_en;
}

export function getServiceDomainLabel(domain: ServiceDomain, lang: "zh" | "en" = "zh"): string {
  const found = SERVICE_DOMAINS.find((d) => d.id === domain);
  if (!found) return lang === "zh" ? "数字办公" : "Workspace";
  return lang === "zh" ? found.label_zh : found.label_en;
}

export function getSubcategoryLabel(
  subcategory: ServiceSubcategory,
  lang: "zh" | "en" = "zh",
  domain?: ServiceDomain,
): string {
  const all = domain ? getSubcategoriesForDomain(domain) : getAllSubcategories();
  const found = all.find((s) => s.id === subcategory);
  if (found) return lang === "zh" ? found.label_zh : found.label_en;
  return lang === "zh" ? "通用" : "General";
}

const PLATFORM_HINT_TO_DOMAIN: Record<string, { domain: ServiceDomain; subcategory: ServiceSubcategory }> = {
  openai: { domain: "workspace", subcategory: "ai" },
  chatgpt: { domain: "workspace", subcategory: "ai" },
  claude: { domain: "workspace", subcategory: "ai" },
  anthropic: { domain: "workspace", subcategory: "ai" },
  gemini: { domain: "workspace", subcategory: "ai" },
  notion: { domain: "workspace", subcategory: "docs" },
  figma: { domain: "workspace", subcategory: "productivity" },
  microsoft365: { domain: "workspace", subcategory: "productivity" },
  amazon: { domain: "commerce", subcategory: "shopping" },
  apple: { domain: "commerce", subcategory: "shopping" },
  taobao: { domain: "commerce", subcategory: "shopping" },
  jd: { domain: "commerce", subcategory: "shopping" },
  meituan: { domain: "commerce", subcategory: "local_life" },
  ctrip: { domain: "commerce", subcategory: "travel" },
  youtube: { domain: "media", subcategory: "video" },
  netflix: { domain: "media", subcategory: "video" },
  spotify: { domain: "media", subcategory: "music" },
  bilibili: { domain: "media", subcategory: "video" },
  steam: { domain: "media", subcategory: "games" },
  playstation: { domain: "media", subcategory: "games" },
  stripe: { domain: "finance", subcategory: "billing" },
  wise: { domain: "finance", subcategory: "payments_app" },
  paypal: { domain: "finance", subcategory: "payments_app" },
  alipay: { domain: "finance", subcategory: "payments_app" },
  cmb: { domain: "finance", subcategory: "banking" },
  futu: { domain: "finance", subcategory: "investing" },
  wechat: { domain: "social", subcategory: "messaging" },
  telegram: { domain: "social", subcategory: "messaging" },
  discord: { domain: "social", subcategory: "community" },
  x: { domain: "social", subcategory: "social_network" },
  xiaohongshu: { domain: "social", subcategory: "social_network" },
  reddit: { domain: "social", subcategory: "community" },
  github: { domain: "infrastructure", subcategory: "code" },
  cursor: { domain: "infrastructure", subcategory: "code" },
  vercel: { domain: "infrastructure", subcategory: "cloud_host" },
  cloudflare: { domain: "infrastructure", subcategory: "network_domain" },
  aws: { domain: "infrastructure", subcategory: "cloud_host" },
  tailscale: { domain: "infrastructure", subcategory: "network_domain" },
};

/** 旧分类与平台提示无损迁移至 v6.0 两级聚合域（零 undefined） */
export function mapLegacyCategoryToDomain(
  legacyType: string | null | undefined,
  platformIdOrName?: string | null,
): AccountDomainBridge {
  const hintRaw = (platformIdOrName ?? "").trim().toLowerCase();
  if (hintRaw) {
    if (PLATFORM_HINT_TO_DOMAIN[hintRaw]) {
      const m = PLATFORM_HINT_TO_DOMAIN[hintRaw];
      return { platform_id: hintRaw, service_domain: m.domain, service_subcategory: m.subcategory };
    }
    for (const [key, m] of Object.entries(PLATFORM_HINT_TO_DOMAIN)) {
      if (key.length >= 2 && hintRaw.includes(key)) {
        return { platform_id: key, service_domain: m.domain, service_subcategory: m.subcategory };
      }
    }
  }

  const lt = (legacyType ?? "").trim().toLowerCase();
  if (lt === "card" || lt === "payment" || lt === "bank" || lt === "billing") {
    return { service_domain: "finance", service_subcategory: "payments_app" };
  }
  if (lt === "proxy" || lt === "proxy_node" || lt === "ssh_key" || lt === "server" || lt === "browser_container") {
    return { service_domain: "infrastructure", service_subcategory: "network_domain" };
  }
  if (lt === "email" || lt === "phone" || lt === "contact") {
    return { service_domain: "social", service_subcategory: "messaging" };
  }
  if (lt === "media" || lt === "video" || lt === "game" || lt === "music") {
    return { service_domain: "media", service_subcategory: "video" };
  }
  if (lt === "commerce" || lt === "shopping" || lt === "travel") {
    return { service_domain: "commerce", service_subcategory: "shopping" };
  }
  return { service_domain: "workspace", service_subcategory: "productivity" };
}

function escapeWifiField(raw: string): string {
  return raw.replace(/([\\;,:"])/g, "\\$1");
}

/** 标准 Wi-Fi 二维码载荷纯函数：WIFI:T:WPA;S:...;P:...;; */
export function buildWifiQrPayload(cred: EssentialCredential): string {
  const ssid = escapeWifiField((cred.ssid ?? cred.label ?? "").trim());
  const sec = cred.wifi_security ?? "WPA";
  const pass = sec === "nopass" ? "" : escapeWifiField(cred.secret_value ?? "");
  const hiddenPart = cred.hidden ? "H:true;" : "";
  return `WIFI:T:${sec};S:${ssid};P:${pass};${hiddenPart};`;
}
