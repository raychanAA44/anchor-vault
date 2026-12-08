export interface PlatformPreset {
  name: string;
  loginUrl: string;
  serviceType: string;
  hint: string;
}

export const PLATFORM_PRESETS: PlatformPreset[] = [
  { name: "GitHub", loginUrl: "https://github.com/login", serviceType: "dev_ops", hint: "代码托管" },
  { name: "AWS", loginUrl: "https://console.aws.amazon.com", serviceType: "cloud_servers", hint: "云主机" },
  { name: "Oracle Cloud", loginUrl: "https://cloud.oracle.com", serviceType: "cloud_servers", hint: "云主机" },
  { name: "Cloudflare", loginUrl: "https://dash.cloudflare.com/login", serviceType: "network_proxies", hint: "网络" },
  { name: "Stripe", loginUrl: "https://dashboard.stripe.com/login", serviceType: "finance_payments", hint: "支付" },
  { name: "OpenAI", loginUrl: "https://platform.openai.com/login", serviceType: "ai_compute", hint: "模型" },
  { name: "Google Cloud", loginUrl: "https://console.cloud.google.com", serviceType: "cloud_servers", hint: "云主机" },
  { name: "Vercel", loginUrl: "https://vercel.com/login", serviceType: "dev_ops", hint: "部署" },
  { name: "Apple", loginUrl: "https://appleid.apple.com/sign-in", serviceType: "subscriptions", hint: "订阅" },
  { name: "X", loginUrl: "https://x.com/i/flow/login", serviceType: "social_custom", hint: "社交" },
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
