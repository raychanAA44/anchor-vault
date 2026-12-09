/**
 * Anchor Vault v0.7 · 精细化平台服务分类目录
 * 对标 Google 软件榜一级分类与主流支付平台商户服务分类，
 * 按账号管理场景预置推荐隔离底座组合（而非仅密码存储）。
 */

export type PlatformCategoryKey =
  | "social"
  | "messaging"
  | "ai_prod"
  | "dev_cloud"
  | "finance"
  | "commerce"
  | "media_subs"
  | "tools_travel";

export type RecommendedSlot = "email" | "phone" | "proxy" | "id" | "card" | "addr";

export interface PlatformCategoryDef {
  key: PlatformCategoryKey;
  zh: string;
  en: string;
  serviceType: string;
  recommendedSlots: RecommendedSlot[];
}

export interface PlatformPreset {
  id: string;
  name: string;
  url: string;
  serviceType: string;
  category: PlatformCategoryKey;
}

export const PLATFORM_CATEGORIES: PlatformCategoryDef[] = [
  {
    key: "social",
    zh: "社交媒体",
    en: "Social Media",
    serviceType: "social_custom",
    recommendedSlots: ["email", "phone", "proxy", "id"],
  },
  {
    key: "messaging",
    zh: "即时通讯",
    en: "Messaging",
    serviceType: "social_custom",
    recommendedSlots: ["email", "phone", "proxy"],
  },
  {
    key: "ai_prod",
    zh: "AI 与效率",
    en: "AI & Productivity",
    serviceType: "ai_compute",
    recommendedSlots: ["email", "phone", "proxy", "card", "addr"],
  },
  {
    key: "dev_cloud",
    zh: "开发与云服务",
    en: "Dev & Cloud",
    serviceType: "cloud_servers",
    recommendedSlots: ["email", "phone", "proxy", "id", "card", "addr"],
  },
  {
    key: "finance",
    zh: "金融与支付",
    en: "Finance & Pay",
    serviceType: "finance_payments",
    recommendedSlots: ["email", "phone", "proxy", "id", "card", "addr"],
  },
  {
    key: "commerce",
    zh: "电商与购物",
    en: "Shopping & Commerce",
    serviceType: "subscriptions",
    recommendedSlots: ["email", "phone", "id", "card", "addr"],
  },
  {
    key: "media_subs",
    zh: "影音与订阅",
    en: "Media & Subscriptions",
    serviceType: "subscriptions",
    recommendedSlots: ["email", "card", "addr"],
  },
  {
    key: "tools_travel",
    zh: "工具与出行",
    en: "Tools & Travel",
    serviceType: "social_custom",
    recommendedSlots: ["email", "phone", "card"],
  },
];

export const PLATFORM_PRESETS: PlatformPreset[] = [
  // 社交媒体
  { id: "facebook", name: "Facebook", url: "https://www.facebook.com/login/", serviceType: "social_custom", category: "social" },
  { id: "x", name: "X", url: "https://x.com/i/flow/login", serviceType: "social_custom", category: "social" },
  { id: "instagram", name: "Instagram", url: "https://www.instagram.com/accounts/login/", serviceType: "social_custom", category: "social" },
  { id: "tiktok", name: "TikTok", url: "https://www.tiktok.com/login", serviceType: "social_custom", category: "social" },
  { id: "reddit", name: "Reddit", url: "https://www.reddit.com/login/", serviceType: "social_custom", category: "social" },
  { id: "linkedin", name: "LinkedIn", url: "https://www.linkedin.com/login", serviceType: "social_custom", category: "social" },
  // 即时通讯
  { id: "telegram", name: "Telegram", url: "https://web.telegram.org/", serviceType: "social_custom", category: "messaging" },
  { id: "discord", name: "Discord", url: "https://discord.com/login", serviceType: "social_custom", category: "messaging" },
  { id: "whatsapp", name: "WhatsApp", url: "https://web.whatsapp.com/", serviceType: "social_custom", category: "messaging" },
  { id: "slack", name: "Slack", url: "https://slack.com/signin", serviceType: "social_custom", category: "messaging" },
  { id: "line", name: "LINE", url: "https://access.line.me/", serviceType: "social_custom", category: "messaging" },
  // AI 与效率
  { id: "openai", name: "OpenAI", url: "https://platform.openai.com/login", serviceType: "ai_compute", category: "ai_prod" },
  { id: "anthropic", name: "Anthropic", url: "https://console.anthropic.com/login", serviceType: "ai_compute", category: "ai_prod" },
  { id: "google_ai", name: "Google AI Studio", url: "https://aistudio.google.com/", serviceType: "ai_compute", category: "ai_prod" },
  { id: "cursor", name: "Cursor", url: "https://www.cursor.com/", serviceType: "ai_compute", category: "ai_prod" },
  { id: "notion", name: "Notion", url: "https://www.notion.so/login", serviceType: "subscriptions", category: "ai_prod" },
  { id: "figma", name: "Figma", url: "https://www.figma.com/login", serviceType: "dev_ops", category: "ai_prod" },
  // 开发与云服务
  { id: "github", name: "GitHub", url: "https://github.com/login", serviceType: "dev_ops", category: "dev_cloud" },
  { id: "cloudflare", name: "Cloudflare", url: "https://dash.cloudflare.com/login", serviceType: "cloud_servers", category: "dev_cloud" },
  { id: "aws", name: "AWS", url: "https://console.aws.amazon.com/", serviceType: "cloud_servers", category: "dev_cloud" },
  { id: "gcp", name: "Google Cloud", url: "https://console.cloud.google.com/", serviceType: "cloud_servers", category: "dev_cloud" },
  { id: "vercel", name: "Vercel", url: "https://vercel.com/login", serviceType: "dev_ops", category: "dev_cloud" },
  { id: "hetzner", name: "Hetzner", url: "https://accounts.hetzner.com/login", serviceType: "cloud_servers", category: "dev_cloud" },
  // 金融与支付
  { id: "stripe", name: "Stripe", url: "https://dashboard.stripe.com/login", serviceType: "finance_payments", category: "finance" },
  { id: "wise", name: "Wise", url: "https://wise.com/login", serviceType: "finance_payments", category: "finance" },
  { id: "paypal", name: "PayPal", url: "https://www.paypal.com/signin", serviceType: "finance_payments", category: "finance" },
  { id: "mercury", name: "Mercury", url: "https://app.mercury.com/login", serviceType: "finance_payments", category: "finance" },
  { id: "revolut", name: "Revolut", url: "https://app.revolut.com/start", serviceType: "finance_payments", category: "finance" },
  // 电商与购物
  { id: "amazon", name: "Amazon", url: "https://www.amazon.com/ap/signin", serviceType: "subscriptions", category: "commerce" },
  { id: "shopify", name: "Shopify", url: "https://accounts.shopify.com/lookup", serviceType: "subscriptions", category: "commerce" },
  { id: "ebay", name: "eBay", url: "https://signin.ebay.com/", serviceType: "subscriptions", category: "commerce" },
  { id: "etsy", name: "Etsy", url: "https://www.etsy.com/signin", serviceType: "subscriptions", category: "commerce" },
  // 影音与订阅
  { id: "youtube", name: "YouTube", url: "https://accounts.google.com/", serviceType: "subscriptions", category: "media_subs" },
  { id: "netflix", name: "Netflix", url: "https://www.netflix.com/login", serviceType: "subscriptions", category: "media_subs" },
  { id: "spotify", name: "Spotify", url: "https://accounts.spotify.com/login", serviceType: "subscriptions", category: "media_subs" },
  { id: "apple", name: "Apple Account", url: "https://account.apple.com/", serviceType: "subscriptions", category: "media_subs" },
  { id: "steam", name: "Steam", url: "https://store.steampowered.com/login/", serviceType: "subscriptions", category: "media_subs" },
  // 工具与出行
  { id: "booking", name: "Booking", url: "https://account.booking.com/sign-in", serviceType: "social_custom", category: "tools_travel" },
  { id: "airbnb", name: "Airbnb", url: "https://www.airbnb.com/login", serviceType: "social_custom", category: "tools_travel" },
  { id: "proton", name: "Proton", url: "https://account.proton.me/login", serviceType: "social_custom", category: "tools_travel" },
];

export function findCategoryForPlatform(name: string): PlatformCategoryDef | undefined {
  const low = name.trim().toLowerCase();
  const preset = PLATFORM_PRESETS.find((p) => p.name.toLowerCase() === low || p.id === low);
  if (!preset) return undefined;
  return PLATFORM_CATEGORIES.find((c) => c.key === preset.category);
}
