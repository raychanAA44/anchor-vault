export interface PlatformPreset {
  name: string;
  loginUrl: string;
  serviceType: string;
  hint: { zh: string; en: string };
}

export const PLATFORM_PRESETS: PlatformPreset[] = [
  { name: "GitHub", loginUrl: "https://github.com/login", serviceType: "dev_ops", hint: { zh: "代码托管", en: "Code hosting" } },
  { name: "AWS", loginUrl: "https://console.aws.amazon.com", serviceType: "cloud_servers", hint: { zh: "云主机", en: "Cloud" } },
  { name: "Oracle Cloud", loginUrl: "https://cloud.oracle.com", serviceType: "cloud_servers", hint: { zh: "云主机", en: "Cloud" } },
  { name: "Cloudflare", loginUrl: "https://dash.cloudflare.com/login", serviceType: "network_proxies", hint: { zh: "网络", en: "Network" } },
  { name: "Stripe", loginUrl: "https://dashboard.stripe.com/login", serviceType: "finance_payments", hint: { zh: "支付", en: "Payments" } },
  { name: "OpenAI", loginUrl: "https://platform.openai.com/login", serviceType: "ai_compute", hint: { zh: "模型", en: "Models" } },
  { name: "Google Cloud", loginUrl: "https://console.cloud.google.com", serviceType: "cloud_servers", hint: { zh: "云主机", en: "Cloud" } },
  { name: "Vercel", loginUrl: "https://vercel.com/login", serviceType: "dev_ops", hint: { zh: "部署", en: "Deploy" } },
  { name: "Apple", loginUrl: "https://appleid.apple.com/sign-in", serviceType: "subscriptions", hint: { zh: "订阅", en: "Subscription" } },
  { name: "X", loginUrl: "https://x.com/i/flow/login", serviceType: "social_custom", hint: { zh: "社交", en: "Social" } },
];

export function matchPreset(name: string): PlatformPreset | null {
  const needle = (name ?? "").trim().toLowerCase();
  if (!needle) return null;
  for (const p of PLATFORM_PRESETS) {
    if (p.name.toLowerCase() === needle) return p;
  }
  for (const p of PLATFORM_PRESETS) {
    if (needle.includes(p.name.toLowerCase()) || p.name.toLowerCase().includes(needle)) return p;
  }
  return null;
}

export function presetLoginUrl(name: string): string {
  return matchPreset(name)?.loginUrl ?? "";
}

export function suggestedArchiveName(platform: string, lang: string): string {
  const base = (platform ?? "").trim().slice(0, 40) || (lang === "en" ? "Platform" : "平台");
  return lang === "en" ? `${base} primary` : `${base} 主账号`;
}
