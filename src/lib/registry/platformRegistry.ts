import type {
  PlatformPasswordPolicy,
  PlatformSpec,
  ResolvedPlatformSpec,
  ServiceDomain,
  ServiceSubcategory,
} from "../types";
import {
  BUILTIN_PLATFORM_POLICIES,
  resolvePlatformPolicyDefaults,
} from "./platformPolicies";

const STD_STRONG: PlatformPasswordPolicy = {
  min_length: 12,
  max_length: 64,
  require_upper: true,
  require_lower: true,
  require_digit: true,
  require_symbol: true,
  allowed_symbols: "!@#$%^&*-_",
  forbid_spaces: true,
};

const STD_STANDARD: PlatformPasswordPolicy = {
  min_length: 10,
  max_length: 48,
  require_upper: true,
  require_lower: true,
  require_digit: true,
  require_symbol: false,
  allowed_symbols: "!@#%&*-_",
  forbid_spaces: true,
};

const CN_CONSUMER: PlatformPasswordPolicy = {
  min_length: 8,
  max_length: 32,
  require_upper: false,
  require_lower: true,
  require_digit: true,
  require_symbol: false,
  allowed_symbols: "!@#_-",
  forbid_spaces: true,
};

const FINANCE_STRICT: PlatformPasswordPolicy = {
  min_length: 12,
  max_length: 32,
  require_upper: true,
  require_lower: true,
  require_digit: true,
  require_symbol: true,
  allowed_symbols: "!@#$%*-_",
  forbid_spaces: true,
};

/**
 * 36 个内置主流平台（6 大一级聚合域 × 每域 6 平台）
 * 全部采用纯本地 24×24 内联矢量路径（严禁任何外链图片 URL）
 */
const RAW_BUILTIN_PLATFORMS: readonly PlatformSpec[] = [
  // ===================== 1. WORKSPACE (6) =====================
  {
    id: "openai",
    display_name: "OpenAI",
    aliases: ["chatgpt", "gpt", "openai api", "chat"],
    domain: "workspace",
    subcategory: "ai",
    brand_color: "#10A37F",
    logo_svg_path: "M12 3.2a4.1 4.1 0 0 1 3.6 2.1 4.1 4.1 0 0 1 4.6 5.2 4.1 4.1 0 0 1-1.9 5.5 4.1 4.1 0 0 1-6.3 4.8 4.1 4.1 0 0 1-5.6-2.1 4.1 4.1 0 0 1-2.6-5.2 4.1 4.1 0 0 1 1.9-5.5A4.1 4.1 0 0 1 12 3.2Zm0 4.6-3.6 2.1v4.2L12 16.2l3.6-2.1V9.9L12 7.8Z",
    popularity_rank: 99,
    domains: ["openai.com", "chatgpt.com"],
    signup_url: "https://chatgpt.com/",
    auth_methods: ["password", "oauth", "passkey"],
    identifier_type: "email",
    password_policy: STD_STRONG,
    default_fields: ["email", "password", "card", "billing"],
    optional_fields: ["proxy", "phone", "totp", "backup_email"],
  },
  {
    id: "claude",
    display_name: "Claude",
    aliases: ["anthropic", "claude ai", "claude code"],
    domain: "workspace",
    subcategory: "ai",
    brand_color: "#D97757",
    logo_svg_path: "M12 3v18M4.2 7.5l15.6 9M19.8 7.5l-15.6 9M6.5 4.5l11 15M17.5 4.5l-11 15",
    popularity_rank: 97,
    domains: ["claude.ai", "anthropic.com"],
    signup_url: "https://claude.ai/",
    auth_methods: ["email_otp", "oauth"],
    identifier_type: "email",
    password_policy: STD_STRONG,
    default_fields: ["email", "phone", "card", "billing"],
    optional_fields: ["proxy", "address", "backup_email"],
  },
  {
    id: "gemini",
    display_name: "Gemini",
    aliases: ["google ai", "ai studio", "google gemini"],
    domain: "workspace",
    subcategory: "ai",
    brand_color: "#4285F4",
    logo_svg_path: "M12 2.5C12.8 7.6 16.4 11.2 21.5 12c-5.1.8-8.7 4.4-9.5 9.5-.8-5.1-4.4-8.7-9.5-9.5 5.1-.8 8.7-4.4 9.5-9.5Z",
    popularity_rank: 95,
    domains: ["gemini.google.com", "aistudio.google.com"],
    signup_url: "https://gemini.google.com/",
    auth_methods: ["oauth", "passkey", "password"],
    identifier_type: "email",
    password_policy: STD_STRONG,
    default_fields: ["email", "password", "card", "billing"],
    optional_fields: ["phone", "proxy", "totp", "backup_email"],
  },
  {
    id: "notion",
    display_name: "Notion",
    aliases: ["笔记", "notion workspace"],
    domain: "workspace",
    subcategory: "docs",
    brand_color: "#191919",
    logo_svg_path: "M5 4.5 15.8 3.5 19.5 6.2V19.6L8.2 20.5 4.5 17.8V4.5Zm3.5 3.6v9.1h1.9v-5.7l4.3 5.7h1.9V8.1h-1.9v5.4l-4.1-5.4H8.5Z",
    popularity_rank: 91,
    domains: ["notion.so", "notion.site"],
    signup_url: "https://www.notion.so/signup",
    auth_methods: ["email_otp", "password", "oauth", "passkey"],
    identifier_type: "email",
    password_policy: STD_STANDARD,
    default_fields: ["email", "password"],
    optional_fields: ["card", "billing", "totp", "backup_email"],
  },
  {
    id: "figma",
    display_name: "Figma",
    aliases: ["设计", "figma design"],
    domain: "workspace",
    subcategory: "productivity",
    brand_color: "#A259FF",
    logo_svg_path: "M9 3h6a3 3 0 0 1 0 6h-3v3a3 3 0 1 1 3 3 3 3 0 1 1-3 3v3a3 3 0 0 1-6-3 3 3 0 0 1 0-6 3 3 0 0 1 0-6 3 3 0 0 1 3-3Z",
    popularity_rank: 88,
    domains: ["figma.com"],
    signup_url: "https://www.figma.com/signup",
    auth_methods: ["password", "oauth"],
    identifier_type: "email",
    password_policy: STD_STANDARD,
    default_fields: ["email", "password"],
    optional_fields: ["card", "billing", "totp"],
  },
  {
    id: "microsoft365",
    display_name: "Microsoft 365",
    aliases: ["microsoft", "office", "outlook", "微软", "onedrive"],
    domain: "workspace",
    subcategory: "productivity",
    brand_color: "#0078D4",
    logo_svg_path: "M3.5 3.5h7.8v7.8H3.5V3.5Zm9.2 0h7.8v7.8h-7.8V3.5ZM3.5 12.7h7.8v7.8H3.5v-7.8Zm9.2 0h7.8v7.8h-7.8v-7.8Z",
    popularity_rank: 90,
    domains: ["microsoft.com", "office.com", "outlook.com"],
    signup_url: "https://signup.live.com/",
    auth_methods: ["password", "passkey", "email_otp"],
    identifier_type: "email_or_phone",
    password_policy: STD_STRONG,
    default_fields: ["email", "password", "billing"],
    optional_fields: ["phone", "card", "totp", "backup_email"],
  },

  {
    id: "google",
    display_name: "Google",
    aliases: ["gmail", "谷歌", "google account", "google sso"],
    domain: "workspace",
    subcategory: "productivity",
    brand_color: "#4285F4",
    logo_svg_path: "M20.6 12.2c0-.6-.1-1.2-.2-1.8H12v3.5h4.8a4.1 4.1 0 0 1-1.8 2.7v2.3h2.9c1.7-1.6 2.7-3.9 2.7-6.7ZM12 21c2.4 0 4.5-.8 6-2.2l-2.9-2.3c-.8.5-1.9.9-3.1.9-2.4 0-4.4-1.6-5.1-3.8H3.9v2.4A9 9 0 0 0 12 21ZM6.9 13.6a5.4 5.4 0 0 1 0-3.2V8H3.9a9 9 0 0 0 0 8l3-2.4ZM12 6.6c1.3 0 2.5.5 3.4 1.3l2.6-2.6A9 9 0 0 0 3.9 8l3 2.4c.7-2.2 2.7-3.8 5.1-3.8Z",
    popularity_rank: 99,
    domains: ["google.com", "accounts.google.com", "gmail.com"],
    signup_url: "https://accounts.google.com/signup",
    auth_methods: ["passkey", "password", "oauth"],
    identifier_type: "email",
    password_policy: STD_STRONG,
    default_fields: ["email", "password", "phone", "totp"],
    optional_fields: ["backup_email", "card", "notes"],
  },
  {
    id: "lark",
    display_name: "飞书",
    aliases: ["feishu", "lark", "字节办公", "larksuite"],
    domain: "workspace",
    subcategory: "productivity",
    brand_color: "#00D6B9",
    logo_svg_path: "M4.5 6.2 13.2 4l6.3 5.4-7.1 3.8L4.5 6.2Zm0 4.8 7.9 3.6 7.1-3.2-6.8 8.6-8.2-4.2V11Z",
    popularity_rank: 86,
    domains: ["feishu.cn", "larksuite.com"],
    signup_url: "https://www.feishu.cn/",
    auth_methods: ["phone_otp", "email_otp", "password"],
    identifier_type: "phone",
    password_policy: CN_CONSUMER,
    default_fields: ["phone"],
    optional_fields: ["email", "notes"],
  },

  // ===================== 2. COMMERCE (8) =====================
  {
    id: "amazon",
    display_name: "Amazon",
    aliases: ["亚马逊", "prime", "amzn"],
    domain: "commerce",
    subcategory: "shopping",
    brand_color: "#FF9900",
    logo_svg_path: "M4 15.2c4.8 3.2 11.2 3.2 15.8.2M17.2 14.3l3.1.8-.9 3.1M8.2 11.8c0-2.5 1.8-4.3 4.3-4.3 1.7 0 2.9.8 3.4 2.1v4.4h-2v-1.2c-.6.9-1.6 1.4-2.8 1.4-1.7 0-2.9-1-2.9-2.4Z",
    popularity_rank: 94,
    domains: ["amazon.com", "amazon.co.jp", "amazon.co.uk"],
    signup_url: "https://www.amazon.com/ap/register",
    auth_methods: ["password", "passkey", "phone_otp"],
    identifier_type: "email_or_phone",
    password_policy: STD_STANDARD,
    default_fields: ["email", "password", "card", "address"],
    optional_fields: ["phone", "totp", "proxy", "billing"],
  },
  {
    id: "apple",
    display_name: "Apple",
    aliases: ["icloud", "apple id", "app store", "苹果"],
    domain: "commerce",
    subcategory: "shopping",
    brand_color: "#1D1D1F",
    logo_svg_path: "M15.4 3.2c.2 1.5-.8 3-2.2 3.4-.2-1.5.9-3 2.2-3.4ZM18.7 13.4c0-2.3 1.8-3.4 1.9-3.5-1-1.5-2.6-1.7-3.2-1.8-1.4-.1-2.7.8-3.4.8-.7 0-1.8-.8-2.9-.8-1.5 0-2.9.9-3.7 2.2-1.6 2.8-.4 6.9 1.1 9.1.7 1.1 1.6 2.3 2.8 2.2 1.1 0 1.6-.7 2.9-.7 1.3 0 1.7.7 2.9.7 1.2 0 2-1.1 2.7-2.2.8-1.2 1.2-2.4 1.2-2.5-.1 0-2.3-.9-2.3-3.5Z",
    popularity_rank: 96,
    domains: ["apple.com", "icloud.com"],
    signup_url: "https://account.apple.com/",
    auth_methods: ["password", "passkey", "phone_otp"],
    identifier_type: "email",
    password_policy: STD_STRONG,
    default_fields: ["email", "password", "phone", "card"],
    optional_fields: ["address", "billing", "backup_email"],
  },
  {
    id: "taobao",
    display_name: "淘宝",
    aliases: ["taobao", "tmall", "天猫", "阿里"],
    domain: "commerce",
    subcategory: "shopping",
    brand_color: "#FF5000",
    logo_svg_path: "M4.5 7.5h15l-1.4 11.2a2 2 0 0 1-2 1.8H7.9a2 2 0 0 1-2-1.8L4.5 7.5Zm4.2 0a3.3 3.3 0 0 1 6.6 0M9 12.5h6M12 10.5v5",
    popularity_rank: 93,
    domains: ["taobao.com", "tmall.com"],
    signup_url: "https://reg.taobao.com/",
    auth_methods: ["phone_otp", "password"],
    identifier_type: "phone",
    password_policy: CN_CONSUMER,
    default_fields: ["phone", "password"],
    optional_fields: ["address", "notes"],
  },
  {
    id: "jd",
    display_name: "京东",
    aliases: ["jd", "jingdong", "plus"],
    domain: "commerce",
    subcategory: "shopping",
    brand_color: "#E1251B",
    logo_svg_path: "M6 5h5v9.5a4.5 4.5 0 0 1-4.5 4.5H5v-2.4h1.3A2.1 2.1 0 0 0 8.4 14.5V7.4H6V5Zm7.2 0H17a4.5 4.5 0 0 1 0 9h-3.8V5Zm2.4 2.4v4.2H17a2.1 2.1 0 0 0 0-4.2h-1.4Z",
    popularity_rank: 89,
    domains: ["jd.com"],
    signup_url: "https://reg.jd.com/",
    auth_methods: ["phone_otp", "password"],
    identifier_type: "phone",
    password_policy: CN_CONSUMER,
    default_fields: ["phone", "password"],
    optional_fields: ["address", "billing"],
  },
  {
    id: "meituan",
    display_name: "美团",
    aliases: ["meituan", "外卖", "点评"],
    domain: "commerce",
    subcategory: "local_life",
    brand_color: "#FFC300",
    logo_svg_path: "M4.5 8.5A3.5 3.5 0 0 1 8 5h8a3.5 3.5 0 0 1 3.5 3.5v7A3.5 3.5 0 0 1 16 19H8a3.5 3.5 0 0 1-3.5-3.5v-7Zm3.5 6.8V9.2l4 3.4 4-3.4v6.1",
    popularity_rank: 87,
    domains: ["meituan.com"],
    signup_url: "https://passport.meituan.com/",
    auth_methods: ["phone_otp", "password"],
    identifier_type: "phone",
    password_policy: CN_CONSUMER,
    default_fields: ["phone", "password"],
    optional_fields: ["address"],
  },
  {
    id: "ctrip",
    display_name: "携程",
    aliases: ["ctrip", "trip", "机票", "酒店"],
    domain: "commerce",
    subcategory: "travel",
    brand_color: "#2577E3",
    logo_svg_path: "M12 3.5a8.5 8.5 0 1 0 8.5 8.5A8.5 8.5 0 0 0 12 3.5Zm-4.2 8.9 9.2-3.6-3.6 9.2-1.7-3.9-3.9-1.7Z",
    popularity_rank: 82,
    domains: ["ctrip.com", "trip.com"],
    signup_url: "https://passport.ctrip.com/",
    auth_methods: ["phone_otp", "password"],
    identifier_type: "phone",
    password_policy: CN_CONSUMER,
    default_fields: ["phone", "password"],
    optional_fields: ["email", "card", "notes"],
  },

  {
    id: "pinduoduo",
    display_name: "拼多多",
    aliases: ["pdd", "拼多多", "temu"],
    domain: "commerce",
    subcategory: "shopping",
    brand_color: "#E02E24",
    logo_svg_path: "M5 7.5A3.5 3.5 0 0 1 8.5 4h7A3.5 3.5 0 0 1 19 7.5v9a3.5 3.5 0 0 1-3.5 3.5h-7A3.5 3.5 0 0 1 5 16.5v-9Zm4 1.5v7m0-4.2h3.4a2 2 0 1 0 0-4H9",
    popularity_rank: 88,
    domains: ["pinduoduo.com", "yangkeduo.com"],
    signup_url: "https://www.pinduoduo.com/",
    auth_methods: ["phone_otp", "oauth"],
    identifier_type: "phone",
    password_policy: CN_CONSUMER,
    default_fields: ["phone"],
    optional_fields: ["address", "notes"],
  },
  {
    id: "uber",
    display_name: "Uber",
    aliases: ["优步", "uber eats", "打车"],
    domain: "commerce",
    subcategory: "travel",
    brand_color: "#111111",
    logo_svg_path: "M4 5.5A1.5 1.5 0 0 1 5.5 4h13A1.5 1.5 0 0 1 20 5.5v13a1.5 1.5 0 0 1-1.5 1.5h-13A1.5 1.5 0 0 1 4 18.5v-13Zm4.2 3v5.1a3.8 3.8 0 0 0 7.6 0V8.5h-2.1v5a1.7 1.7 0 0 1-3.4 0v-5H8.2Z",
    popularity_rank: 85,
    domains: ["uber.com", "ubereats.com"],
    signup_url: "https://auth.uber.com/",
    auth_methods: ["passkey", "phone_otp", "email_otp", "oauth"],
    identifier_type: "email_or_phone",
    password_policy: STD_STANDARD,
    default_fields: ["phone", "email", "card"],
    optional_fields: ["address", "billing"],
  },

  // ===================== 3. MEDIA (8) =====================
  {
    id: "youtube",
    display_name: "YouTube",
    aliases: ["yt", "ytb", "油管", "youtube premium"],
    domain: "media",
    subcategory: "video",
    brand_color: "#FF0000",
    logo_svg_path: "M21.2 7.6a2.6 2.6 0 0 0-1.8-1.8C17.8 5.3 12 5.3 12 5.3s-5.8 0-7.4.5a2.6 2.6 0 0 0-1.8 1.8C2.3 9.2 2.3 12 2.3 12s0 2.8.5 4.4a2.6 2.6 0 0 0 1.8 1.8c1.6.5 7.4.5 7.4.5s5.8 0 7.4-.5a2.6 2.6 0 0 0 1.8-1.8c.5-1.6.5-4.4.5-4.4s0-2.8-.5-4.4ZM10.1 14.9V9.1l5 2.9-5 2.9Z",
    popularity_rank: 96,
    domains: ["youtube.com", "youtu.be"],
    signup_url: "https://www.youtube.com/",
    auth_methods: ["oauth", "passkey", "password"],
    identifier_type: "email",
    password_policy: STD_STRONG,
    default_fields: ["email", "password", "billing"],
    optional_fields: ["card", "proxy", "totp"],
  },
  {
    id: "netflix",
    display_name: "Netflix",
    aliases: ["奈飞", "网飞", "nf"],
    domain: "media",
    subcategory: "video",
    brand_color: "#E50914",
    logo_svg_path: "M6.5 3.5h3.2l4.6 11.4V3.5h3.2v17h-3.2L9.7 9.1v11.4H6.5v-17Z",
    popularity_rank: 92,
    domains: ["netflix.com"],
    signup_url: "https://www.netflix.com/signup",
    auth_methods: ["password", "email_otp"],
    identifier_type: "email",
    password_policy: STD_STANDARD,
    default_fields: ["email", "password", "card", "billing"],
    optional_fields: ["proxy", "phone"],
  },
  {
    id: "spotify",
    display_name: "Spotify",
    aliases: ["声田", "音乐"],
    domain: "media",
    subcategory: "music",
    brand_color: "#1DB954",
    logo_svg_path: "M12 2.8a9.2 9.2 0 1 0 0 18.4 9.2 9.2 0 0 0 0-18.4Zm4.2 13.2c-.2.3-.6.4-.9.2-2.4-1.5-5.4-1.8-8.9-1-.3.1-.7-.1-.8-.5-.1-.3.1-.7.5-.8 3.9-.9 7.2-.5 9.9 1.2.3.2.4.6.2.9Zm1.1-2.5c-.2.4-.7.5-1.1.3-2.7-1.7-6.9-2.2-10.1-1.2-.4.1-.9-.1-1-.5-.1-.4.1-.9.5-1 3.7-1.1 8.3-.6 11.4 1.3.4.2.5.7.3 1.1Zm.1-2.6C14.1 9 8.7 8.8 5.6 9.8c-.5.1-1-.1-1.2-.6-.1-.5.1-1 .6-1.2 3.6-1.1 9.6-.9 13.4 1.4.4.3.6.9.3 1.3-.3.5-.8.6-1.3.2Z",
    popularity_rank: 90,
    domains: ["spotify.com"],
    signup_url: "https://www.spotify.com/signup",
    auth_methods: ["password", "oauth", "email_otp"],
    identifier_type: "email",
    password_policy: STD_STANDARD,
    default_fields: ["email", "password", "card", "billing"],
    optional_fields: ["proxy", "address"],
  },
  {
    id: "bilibili",
    display_name: "Bilibili",
    aliases: ["b站", "哔哩哔哩", "大会员"],
    domain: "media",
    subcategory: "video",
    brand_color: "#FB7299",
    logo_svg_path: "M7.5 4.2 10 6.8h4l2.5-2.6M5.2 6.8h13.6a2.2 2.2 0 0 1 2.2 2.2v8.2a2.2 2.2 0 0 1-2.2 2.2H5.2A2.2 2.2 0 0 1 3 17.2V9a2.2 2.2 0 0 1 2.2-2.2Zm3.8 5v2.6m6-2.6v2.6",
    popularity_rank: 91,
    domains: ["bilibili.com"],
    signup_url: "https://passport.bilibili.com/",
    auth_methods: ["phone_otp", "password"],
    identifier_type: "phone",
    password_policy: CN_CONSUMER,
    default_fields: ["phone", "password", "billing"],
    optional_fields: ["email"],
  },
  {
    id: "steam",
    display_name: "Steam",
    aliases: ["valve", "游戏", "steam deck"],
    domain: "media",
    subcategory: "games",
    brand_color: "#1B2838",
    logo_svg_path: "M12 3a9 9 0 1 0 9 9 9 9 0 0 0-9-9Zm2.6 5.2a2.8 2.8 0 1 1-2.8 2.8 2.8 2.8 0 0 1 2.8-2.8Zm-6.8 6.4 3.4 1.4a2.2 2.2 0 1 0 2.7-1.6l-3.8-1.6a1.8 1.8 0 0 0-2.3 1.8Z",
    popularity_rank: 89,
    domains: ["steampowered.com", "steamcommunity.com"],
    signup_url: "https://store.steampowered.com/join/",
    auth_methods: ["password", "email_otp"],
    identifier_type: "username",
    password_policy: STD_STRONG,
    default_fields: ["username", "email", "password"],
    optional_fields: ["card", "totp", "phone"],
  },
  {
    id: "playstation",
    display_name: "PlayStation",
    aliases: ["psn", "ps5", "sony", "索尼"],
    domain: "media",
    subcategory: "games",
    brand_color: "#003791",
    logo_svg_path: "M10.4 4.2v15.6l2.5.8V8.1c0-.9.4-1.3 1-1.1.7.2.9.8.9 1.7v4.7c2.1 1 3.9.1 3.9-2.4 0-2.3-1.1-3.8-3.8-4.8L10.4 4.2ZM4.2 15.8c-1.1.4-1.3 1.3-.3 1.9 1 .6 2.7.7 4.4.3l1.1-.4v-2l-1.9.6c-1.1.3-2.2.1-3.3-.4Zm15.4 1.6c1.1-.4 1.3-1.2.3-1.8-1-.6-2.8-.7-4.5-.2l-1.6.5v2l2.6-.9c1.2-.4 2.2-.1 3.2.4Z",
    popularity_rank: 81,
    domains: ["playstation.com", "sonyentertainmentnetwork.com"],
    signup_url: "https://www.playstation.com/",
    auth_methods: ["password", "passkey"],
    identifier_type: "email",
    password_policy: STD_STANDARD,
    default_fields: ["email", "password", "billing"],
    optional_fields: ["card", "totp", "address"],
  },

  {
    id: "nintendo",
    display_name: "Nintendo",
    aliases: ["任天堂", "switch", "eshop"],
    domain: "media",
    subcategory: "games",
    brand_color: "#E60012",
    logo_svg_path: "M5.5 4.5h4.2l4.6 9.8V4.5h4.2v15h-4.2L9.7 9.7v9.8H5.5v-15Z",
    popularity_rank: 84,
    domains: ["nintendo.com", "accounts.nintendo.com"],
    signup_url: "https://accounts.nintendo.com/",
    auth_methods: ["passkey", "password", "oauth"],
    identifier_type: "email",
    password_policy: STD_STANDARD,
    default_fields: ["email", "password"],
    optional_fields: ["card", "billing", "totp"],
  },
  {
    id: "netease_music",
    display_name: "网易云音乐",
    aliases: ["网易云", "cloudmusic", "163 music"],
    domain: "media",
    subcategory: "music",
    brand_color: "#C20C0C",
    logo_svg_path: "M14.2 4.2a4.8 4.8 0 0 0-3.1 4.5v5.6a2.3 2.3 0 1 1-2.3-2.3c.4 0 .8.1 1.1.3V8.7a6 6 0 1 0 5.9 6.1 4.2 4.2 0 0 0-4.2-4.2h-.4V8.5a2.7 2.7 0 0 1 3-2.6V4.2Z",
    popularity_rank: 85,
    domains: ["music.163.com", "163.com"],
    signup_url: "https://music.163.com/",
    auth_methods: ["phone_otp", "password", "oauth"],
    identifier_type: "phone",
    password_policy: CN_CONSUMER,
    default_fields: ["phone"],
    optional_fields: ["billing", "notes"],
  },

  // ===================== 4. FINANCE (8) =====================
  {
    id: "stripe",
    display_name: "Stripe",
    aliases: ["收单", "stripe billing", "支付网关"],
    domain: "finance",
    subcategory: "billing",
    brand_color: "#635BFF",
    logo_svg_path: "M15.8 9.2c0-1.1-.9-1.6-2.5-1.6-1.5 0-2.9.4-4 1l-.5-2.7c1.3-.6 2.9-1 4.8-1 3.4 0 5.4 1.6 5.4 4.4 0 4.5-6.2 3.8-6.2 5.6 0 .7.6 1.1 1.8 1.1 1.6 0 3.2-.5 4.4-1.2l.5 2.7c-1.4.8-3.2 1.2-5 1.2-3.5 0-5.5-1.6-5.5-4.3 0-4.7 6.8-3.9 6.8-5.2Z",
    popularity_rank: 92,
    domains: ["stripe.com"],
    signup_url: "https://dashboard.stripe.com/register",
    auth_methods: ["password", "passkey", "email_otp"],
    identifier_type: "email",
    password_policy: FINANCE_STRICT,
    default_fields: ["email", "password", "totp"],
    optional_fields: ["phone", "card", "address", "proxy"],
  },
  {
    id: "wise",
    display_name: "Wise",
    aliases: ["transferwise", "跨境汇款", "多币种"],
    domain: "finance",
    subcategory: "payments_app",
    brand_color: "#9FE870",
    logo_svg_path: "M7.8 4.5h11.4l-4.6 15h-3.1l3.6-11.8h-4.5l1.4 3.6H6.2l2.8-3.4-1.2-3.4Z",
    popularity_rank: 88,
    domains: ["wise.com"],
    signup_url: "https://wise.com/register",
    auth_methods: ["password", "phone_otp", "passkey"],
    identifier_type: "email",
    password_policy: FINANCE_STRICT,
    default_fields: ["email", "password", "phone", "address"],
    optional_fields: ["card", "totp", "proxy"],
  },
  {
    id: "paypal",
    display_name: "PayPal",
    aliases: ["贝宝", "pp"],
    domain: "finance",
    subcategory: "payments_app",
    brand_color: "#003087",
    logo_svg_path: "M7.5 4.2h6.8c2.9 0 4.5 1.5 4 4.2-.5 2.8-2.6 4.4-5.6 4.4h-2.1l-.9 5.5H6.5L8.7 4.2h-1.2Zm3.1 6h1.9c1.5 0 2.4-.7 2.6-1.9.2-1.1-.5-1.7-1.9-1.7h-1.8l-.8 3.6Z",
    popularity_rank: 90,
    domains: ["paypal.com"],
    signup_url: "https://www.paypal.com/welcome/signup",
    auth_methods: ["password", "passkey", "phone_otp"],
    identifier_type: "email_or_phone",
    password_policy: FINANCE_STRICT,
    default_fields: ["email", "password", "phone", "card"],
    optional_fields: ["address", "totp", "proxy"],
  },
  {
    id: "alipay",
    display_name: "支付宝",
    aliases: ["alipay", "蚂蚁", "花呗"],
    domain: "finance",
    subcategory: "payments_app",
    brand_color: "#1677FF",
    logo_svg_path: "M4.5 6.5h15M12 4.2v5.4M6.5 9.6h11M15.8 9.6c-.8 3.5-3.2 6.8-7.4 8.2-1.8.6-3.4-.3-3.4-1.8 0-1.6 1.5-2.6 3.5-2.6 2.8 0 6.2 1.8 10.7 3.8",
    popularity_rank: 95,
    domains: ["alipay.com"],
    signup_url: "https://www.alipay.com/",
    auth_methods: ["phone_otp", "password"],
    identifier_type: "phone",
    password_policy: FINANCE_STRICT,
    default_fields: ["phone", "password"],
    optional_fields: ["card", "notes"],
  },
  {
    id: "cmb",
    display_name: "招商银行",
    aliases: ["cmb", "招行", "掌上生活"],
    domain: "finance",
    subcategory: "banking",
    brand_color: "#C41230",
    logo_svg_path: "M12 3.2a8.8 8.8 0 1 0 0 17.6 8.8 8.8 0 0 0 0-17.6Zm0 3.6a5.2 5.2 0 1 1-4.8 3.3h3.2a2 2 0 1 0 1.6-.8V6.8Z",
    popularity_rank: 84,
    domains: ["cmbchina.com"],
    signup_url: "https://www.cmbchina.com/",
    auth_methods: ["phone_otp", "password"],
    identifier_type: "phone",
    password_policy: FINANCE_STRICT,
    default_fields: ["phone", "password", "card"],
    optional_fields: ["notes"],
  },
  {
    id: "futu",
    display_name: "富途",
    aliases: ["futu", "moomoo", "富途牛牛", "港美股"],
    domain: "finance",
    subcategory: "investing",
    brand_color: "#FF6B00",
    logo_svg_path: "M5 8.5c1.8-2.4 4.2-3.5 7-3.5s5.2 1.1 7 3.5l-2.2 2.4c-1.1 2.9-2.8 5.6-4.8 7.6-2-2-3.7-4.7-4.8-7.6L5 8.5Z",
    popularity_rank: 83,
    domains: ["futunn.com", "moomoo.com"],
    signup_url: "https://www.futunn.com/",
    auth_methods: ["phone_otp", "password"],
    identifier_type: "phone",
    password_policy: FINANCE_STRICT,
    default_fields: ["phone", "password", "totp"],
    optional_fields: ["email", "card"],
  },

  {
    id: "mercury",
    display_name: "Mercury",
    aliases: ["mercury bank", "水星银行", "us business bank"],
    domain: "finance",
    subcategory: "banking",
    brand_color: "#5264FF",
    logo_svg_path: "M4.5 18.5V6.2l4.2 4.8 3.3-5.2 3.3 5.2 4.2-4.8v12.3h-2.4v-7.6l-2.8 3.6-2.3-3.5-2.3 3.5-2.8-3.6v7.6H4.5Z",
    popularity_rank: 87,
    domains: ["mercury.com"],
    signup_url: "https://app.mercury.com/signup",
    auth_methods: ["passkey", "password"],
    identifier_type: "email",
    password_policy: FINANCE_STRICT,
    default_fields: ["email", "password", "totp"],
    optional_fields: ["phone", "address", "notes"],
  },
  {
    id: "ibkr",
    display_name: "盈透证券",
    aliases: ["ibkr", "interactive brokers", "盈透"],
    domain: "finance",
    subcategory: "investing",
    brand_color: "#D81222",
    logo_svg_path: "M6 19.5V8.5l6-4.5v15.5H6Zm8.5-7a3.2 3.2 0 1 1 0-6.4 3.2 3.2 0 0 1 0 6.4Zm-1.8 7 5.8-6.2v6.2h-5.8Z",
    popularity_rank: 83,
    domains: ["interactivebrokers.com", "ibkr.com"],
    signup_url: "https://www.interactivebrokers.com/",
    auth_methods: ["password", "phone_otp"],
    identifier_type: "username",
    password_policy: FINANCE_STRICT,
    default_fields: ["username", "password", "phone", "totp"],
    optional_fields: ["email", "address", "notes"],
  },

  // ===================== 5. SOCIAL (8) =====================
  {
    id: "wechat",
    display_name: "微信",
    aliases: ["wechat", "weixin", "wx"],
    domain: "social",
    subcategory: "messaging",
    brand_color: "#07C160",
    logo_svg_path: "M9.5 5.2C5.9 5.2 3 7.6 3 10.6c0 1.7 1 3.3 2.5 4.3l-.6 2.2 2.3-1.2c.7.2 1.5.3 2.3.3.3 0 .6 0 .9-.1a5.4 5.4 0 0 1-.4-2c0-2.9 2.7-5.2 6-5.2.2 0 .5 0 .7.1C15.9 6.7 13 5.2 9.5 5.2Zm6.5 5.1c-2.8 0-5 1.8-5 4.1 0 2.3 2.2 4.1 5 4.1.6 0 1.2-.1 1.8-.3l1.9 1-.5-1.8c1.1-.8 1.8-1.8 1.8-3 0-2.3-2.2-4.1-5-4.1Z",
    popularity_rank: 98,
    domains: ["wechat.com", "weixin.qq.com"],
    signup_url: "https://weixin.qq.com/",
    auth_methods: ["phone_otp", "password"],
    identifier_type: "phone",
    password_policy: CN_CONSUMER,
    default_fields: ["phone", "password"],
    optional_fields: ["notes"],
  },
  {
    id: "telegram",
    display_name: "Telegram",
    aliases: ["tg", "电报", "纸飞机"],
    domain: "social",
    subcategory: "messaging",
    brand_color: "#26A5E4",
    logo_svg_path: "M20.6 4.6 3.5 11.2c-1.1.4-1.1 1.1-.2 1.4l4.4 1.4 10.1-6.4c.5-.3.9-.1.6.2l-8.2 7.4-.3 4.4c.4 0 .6-.2.9-.4l2.1-2 4.3 3.2c.8.4 1.4.2 1.6-.7l2.9-13.6c.3-1.2-.4-1.7-1.1-1.5Z",
    popularity_rank: 95,
    domains: ["telegram.org", "t.me"],
    signup_url: "https://telegram.org/",
    auth_methods: ["phone_otp", "password"],
    identifier_type: "phone",
    password_policy: STD_STANDARD,
    default_fields: ["phone", "username", "password"],
    optional_fields: ["email", "proxy", "billing"],
  },
  {
    id: "discord",
    display_name: "Discord",
    aliases: ["dc", "语音社区", "nitro"],
    domain: "social",
    subcategory: "community",
    brand_color: "#5865F2",
    logo_svg_path: "M18.9 6.2A15.4 15.4 0 0 0 15.1 5l-.5 1a14 14 0 0 0-5.2 0l-.5-1a15.4 15.4 0 0 0-3.8 1.2C2.7 9.8 2 13.3 2.3 16.8a15.6 15.6 0 0 0 4.7 2.4l1-1.6a10 10 0 0 1-1.6-.8l.4-.3a11 11 0 0 0 10.4 0l.4.3a10 10 0 0 1-1.6.8l1 1.6a15.6 15.6 0 0 0 4.7-2.4c.4-4-.7-7.5-2.8-10.6ZM9.2 14.7c-.9 0-1.6-.8-1.6-1.8s.7-1.8 1.6-1.8 1.6.8 1.6 1.8-.7 1.8-1.6 1.8Zm5.6 0c-.9 0-1.6-.8-1.6-1.8s.7-1.8 1.6-1.8 1.6.8 1.6 1.8-.7 1.8-1.6 1.8Z",
    popularity_rank: 92,
    domains: ["discord.com", "discord.gg"],
    signup_url: "https://discord.com/register",
    auth_methods: ["password", "passkey"],
    identifier_type: "email",
    password_policy: STD_STANDARD,
    default_fields: ["email", "username", "password"],
    optional_fields: ["phone", "totp", "card", "billing"],
  },
  {
    id: "x",
    display_name: "X",
    aliases: ["twitter", "推特", "x.com"],
    domain: "social",
    subcategory: "social_network",
    brand_color: "#111111",
    logo_svg_path: "M4.2 3.8h4.5l4.1 5.8 5-5.8h2.1l-6.1 7.1 6.5 9.3h-4.5l-4.4-6.3-5.5 6.3H3.8l6.5-7.5-6.1-8.9Z",
    popularity_rank: 93,
    domains: ["x.com", "twitter.com"],
    signup_url: "https://x.com/i/flow/signup",
    auth_methods: ["password", "oauth", "passkey"],
    identifier_type: "email_or_phone",
    password_policy: STD_STANDARD,
    default_fields: ["email", "username", "password"],
    optional_fields: ["phone", "proxy", "totp", "billing"],
  },
  {
    id: "xiaohongshu",
    display_name: "小红书",
    aliases: ["red", "xhs", "rednote"],
    domain: "social",
    subcategory: "social_network",
    brand_color: "#FF2442",
    logo_svg_path: "M5 5.2h14a1.8 1.8 0 0 1 1.8 1.8v10a1.8 1.8 0 0 1-1.8 1.8H5A1.8 1.8 0 0 1 3.2 17V7A1.8 1.8 0 0 1 5 5.2Zm3 4.6h8M8 12.6h5.6M8 15.4h8",
    popularity_rank: 90,
    domains: ["xiaohongshu.com"],
    signup_url: "https://www.xiaohongshu.com/",
    auth_methods: ["phone_otp", "password"],
    identifier_type: "phone",
    password_policy: CN_CONSUMER,
    default_fields: ["phone", "password"],
    optional_fields: ["username"],
  },
  {
    id: "reddit",
    display_name: "Reddit",
    aliases: ["红迪", "社区", "r/"],
    domain: "social",
    subcategory: "community",
    brand_color: "#FF4500",
    logo_svg_path: "M12 3a9 9 0 1 0 9 9 9 9 0 0 0-9-9Zm4.8 10.2c0 2.2-2.2 3.9-4.8 3.9s-4.8-1.7-4.8-3.9c0-1.9 1.6-3.5 3.8-3.8l.9-3.6 2.9.6a1.1 1.1 0 1 1-.2.9l-2-.4-.6 2.6c2.2.3 3.8 1.9 3.8 3.7Zm-6.6-.4a1 1 0 1 0 1 1 1 1 0 0 0-1-1Zm3.6 0a1 1 0 1 0 1 1 1 1 0 0 0-1-1Z",
    popularity_rank: 86,
    domains: ["reddit.com"],
    signup_url: "https://www.reddit.com/register/",
    auth_methods: ["password", "oauth"],
    identifier_type: "email",
    password_policy: STD_STANDARD,
    default_fields: ["email", "username", "password"],
    optional_fields: ["proxy", "totp"],
  },

  {
    id: "whatsapp",
    display_name: "WhatsApp",
    aliases: ["wa", "whatsapp", "meta chat"],
    domain: "social",
    subcategory: "messaging",
    brand_color: "#25D366",
    logo_svg_path: "M12 3.5a8.4 8.4 0 0 0-7.2 12.7L3.6 20.5l4.4-1.2A8.4 8.4 0 1 0 12 3.5Zm-2.6 5.2c.3-.4.6-.4.9-.4h.6c.2 0 .4.1.5.4l.7 1.7c.1.2.1.4-.1.6l-.5.6c.5.9 1.3 1.7 2.2 2.2l.6-.5c.2-.2.4-.2.6-.1l1.7.7c.3.1.4.3.4.5v.6c0 .5-.4 1-1.1 1.2-.9.2-2.7-.2-4.6-2.1-1.9-1.9-2.3-3.7-2.1-4.6.1-.4.3-.6.6-.8Z",
    popularity_rank: 90,
    domains: ["whatsapp.com", "web.whatsapp.com"],
    signup_url: "https://www.whatsapp.com/",
    auth_methods: ["phone_otp", "passkey"],
    identifier_type: "phone",
    password_policy: CN_CONSUMER,
    default_fields: ["phone"],
    optional_fields: ["backup_email", "notes"],
  },
  {
    id: "linkedin",
    display_name: "LinkedIn",
    aliases: ["领英", "in", "career"],
    domain: "social",
    subcategory: "social_network",
    brand_color: "#0A66C2",
    logo_svg_path: "M4.5 4.5h15v15h-15v-15Zm3 5.2v6.8h2.2V9.7H7.5Zm1.1-3.3a1.3 1.3 0 1 0 0 2.6 1.3 1.3 0 0 0 0-2.6Zm3.1 3.3v6.8h2.1v-3.6c0-1 .5-1.6 1.3-1.6s1.2.6 1.2 1.6v3.6h2.2v-4.2c0-2-1.1-2.9-2.6-2.9-1.1 0-1.8.6-2.1 1.2V9.7h-2.1Z",
    popularity_rank: 86,
    domains: ["linkedin.com"],
    signup_url: "https://www.linkedin.com/signup",
    auth_methods: ["passkey", "password", "oauth"],
    identifier_type: "email",
    password_policy: STD_STRONG,
    default_fields: ["email", "password"],
    optional_fields: ["phone", "totp", "notes"],
  },

  // ===================== 6. INFRASTRUCTURE (8) =====================
  {
    id: "github",
    display_name: "GitHub",
    aliases: ["gh", "git", "代码托管", "copilot"],
    domain: "infrastructure",
    subcategory: "code",
    brand_color: "#24292F",
    logo_svg_path: "M12 2.8a9.2 9.2 0 0 0-2.9 17.9c.5.1.6-.2.6-.5v-1.8c-2.6.6-3.1-1.1-3.1-1.1-.4-1.1-1-1.4-1-1.4-.9-.6.1-.6.1-.6 1 .1 1.5 1 1.5 1 .9 1.5 2.3 1.1 2.8.8.1-.6.3-1.1.6-1.3-2.1-.2-4.3-1-4.3-4.6 0-1 .4-1.9 1-2.5-.1-.2-.4-1.2.1-2.5 0 0 .8-.3 2.6 1a9 9 0 0 1 4.7 0c1.8-1.3 2.6-1 2.6-1 .5 1.3.2 2.3.1 2.5.6.6 1 1.5 1 2.5 0 3.6-2.2 4.4-4.3 4.6.4.3.7.9.7 1.8v2.7c0 .3.2.6.7.5A9.2 9.2 0 0 0 12 2.8Z",
    popularity_rank: 99,
    domains: ["github.com"],
    signup_url: "https://github.com/signup",
    auth_methods: ["password", "passkey", "email_otp"],
    identifier_type: "email",
    password_policy: STD_STRONG,
    default_fields: ["email", "username", "password", "totp"],
    optional_fields: ["card", "billing", "backup_email", "proxy"],
  },
  {
    id: "cursor",
    display_name: "Cursor",
    aliases: ["cursor ide", "ai ide", "编程"],
    domain: "infrastructure",
    subcategory: "code",
    brand_color: "#1F2328",
    logo_svg_path: "M12 2.8 20 7.4v9.2L12 21.2 4 16.6V7.4L12 2.8Zm0 3.4L7.2 9l4.8 2.8L16.8 9 12 6.2Zm-1.2 7.2v4.6l5.6-3.2-5.6-1.4Z",
    popularity_rank: 95,
    domains: ["cursor.com", "cursor.sh"],
    signup_url: "https://www.cursor.com/",
    auth_methods: ["oauth", "email_otp", "password"],
    identifier_type: "email",
    password_policy: STD_STRONG,
    default_fields: ["email", "password", "card", "billing"],
    optional_fields: ["proxy", "backup_email"],
  },
  {
    id: "vercel",
    display_name: "Vercel",
    aliases: ["zeit", "nextjs", "前端托管"],
    domain: "infrastructure",
    subcategory: "cloud_host",
    brand_color: "#111111",
    logo_svg_path: "M12 4 21 19.5H3L12 4Z",
    popularity_rank: 90,
    domains: ["vercel.com", "vercel.app"],
    signup_url: "https://vercel.com/signup",
    auth_methods: ["oauth", "email_otp", "passkey"],
    identifier_type: "email",
    password_policy: STD_STRONG,
    default_fields: ["email", "password"],
    optional_fields: ["card", "billing", "totp"],
  },
  {
    id: "cloudflare",
    display_name: "Cloudflare",
    aliases: ["cf", "cdn", "dns", "workers"],
    domain: "infrastructure",
    subcategory: "network_domain",
    brand_color: "#F38020",
    logo_svg_path: "M16.8 17.5H6.5a3.7 3.7 0 0 1-.4-7.4A5.2 5.2 0 0 1 16 8.4a3.9 3.9 0 0 1 4.2 3.9 3.8 3.8 0 0 1-3.4 5.2Z",
    popularity_rank: 94,
    domains: ["cloudflare.com", "dash.cloudflare.com"],
    signup_url: "https://dash.cloudflare.com/sign-up",
    auth_methods: ["password", "passkey"],
    identifier_type: "email",
    password_policy: STD_STRONG,
    default_fields: ["email", "password", "totp"],
    optional_fields: ["card", "billing", "backup_email"],
  },
  {
    id: "aws",
    display_name: "AWS",
    aliases: ["amazon web services", "ec2", "s3", "亚马逊云"],
    domain: "infrastructure",
    subcategory: "cloud_host",
    brand_color: "#FF9900",
    logo_svg_path: "M4.5 16.2c4.7 3 10.6 3 15 0M17.2 15.2l2.9.8-.8 2.8M6.2 12.6l2-6.2h1.6l2 6.2h-1.4l-.4-1.4H8l-.4 1.4H6.2Zm6.4-6.2h1.4l1.1 4.1 1.2-4.1h1.3l1.2 4.1 1.1-4.1h1.3l-1.8 6.2h-1.4l-1.1-3.8-1.1 3.8h-1.4l-1.8-6.2Z",
    popularity_rank: 92,
    domains: ["aws.amazon.com", "console.aws.amazon.com"],
    signup_url: "https://portal.aws.amazon.com/billing/signup",
    auth_methods: ["password", "passkey"],
    identifier_type: "email",
    password_policy: FINANCE_STRICT,
    default_fields: ["email", "password", "card", "totp"],
    optional_fields: ["phone", "address", "billing", "proxy"],
  },
  {
    id: "tailscale",
    display_name: "Tailscale",
    aliases: ["ts", "wireguard", "mesh", "内网穿透"],
    domain: "infrastructure",
    subcategory: "network_domain",
    brand_color: "#3B82F6",
    logo_svg_path: "M6.5 6.5a1.6 1.6 0 1 1 0 3.2 1.6 1.6 0 0 1 0-3.2Zm5.5 0a1.6 1.6 0 1 1 0 3.2 1.6 1.6 0 0 1 0-3.2Zm5.5 0a1.6 1.6 0 1 1 0 3.2 1.6 1.6 0 0 1 0-3.2ZM6.5 11.4a1.6 1.6 0 1 1 0 3.2 1.6 1.6 0 0 1 0-3.2Zm5.5 0a1.6 1.6 0 1 1 0 3.2 1.6 1.6 0 0 1 0-3.2Zm5.5 0a1.6 1.6 0 1 1 0 3.2 1.6 1.6 0 0 1 0-3.2ZM12 16.3a1.6 1.6 0 1 1 0 3.2 1.6 1.6 0 0 1 0-3.2Z",
    popularity_rank: 87,
    domains: ["tailscale.com"],
    signup_url: "https://login.tailscale.com/start",
    auth_methods: ["oauth", "passkey"],
    identifier_type: "email",
    password_policy: STD_STRONG,
    default_fields: ["email", "password"],
    optional_fields: ["totp", "billing", "card"],
  },
  {
    id: "huggingface",
    display_name: "Hugging Face",
    aliases: ["hf", "huggingface", "抱抱脸", "models"],
    domain: "infrastructure",
    subcategory: "code",
    brand_color: "#FFD21E",
    logo_svg_path: "M12 3.5a8.5 8.5 0 1 0 0 17 8.5 8.5 0 0 0 0-17ZM9.2 10.2a1.1 1.1 0 1 1 0 2.2 1.1 1.1 0 0 1 0-2.2Zm5.6 0a1.1 1.1 0 1 1 0 2.2 1.1 1.1 0 0 1 0-2.2Zm-5.4 4.2c.8 1.2 2 1.8 2.6 1.8s1.8-.6 2.6-1.8",
    popularity_rank: 89,
    domains: ["huggingface.co", "hf.co"],
    signup_url: "https://huggingface.co/join",
    auth_methods: ["password", "passkey", "oauth"],
    identifier_type: "email",
    password_policy: STD_STRONG,
    default_fields: ["email", "username", "password"],
    optional_fields: ["totp", "billing", "notes"],
  },
  {
    id: "oracle_cloud",
    display_name: "Oracle Cloud",
    aliases: ["oci", "甲骨文", "oracle", "甲骨文云"],
    domain: "infrastructure",
    subcategory: "cloud_host",
    brand_color: "#F80000",
    logo_svg_path: "M8.5 7h7a5 5 0 0 1 0 10h-7a5 5 0 0 1 0-10Zm0 2.4a2.6 2.6 0 0 0 0 5.2h7a2.6 2.6 0 0 0 0-5.2h-7Z",
    popularity_rank: 84,
    domains: ["oracle.com", "cloud.oracle.com"],
    signup_url: "https://signup.cloud.oracle.com/",
    auth_methods: ["password", "passkey"],
    identifier_type: "email",
    password_policy: STD_STRONG,
    default_fields: ["email", "password", "card", "address", "phone"],
    optional_fields: ["proxy", "totp", "notes"],
  },
];

/** 48 个内置平台（6 域 × 8）全量挂载 2026 政策属性，编译期保证零缺失 */
const BUILTIN_PLATFORMS: readonly ResolvedPlatformSpec[] = RAW_BUILTIN_PLATFORMS.map((spec) => {
  const policy = BUILTIN_PLATFORM_POLICIES[spec.id] ?? resolvePlatformPolicyDefaults(spec);
  return {
    ...spec,
    ...policy,
  };
});

const customPlatforms = new Map<string, ResolvedPlatformSpec>();

/** 横向拓展插槽：运行时注册自定义/企业内网/自建服务平台 */
export function registerCustomPlatform(spec: PlatformSpec): void {
  const id = String(spec.id ?? "").trim().toLowerCase();
  if (!id) return;
  const policy = resolvePlatformPolicyDefaults(spec);
  customPlatforms.set(id, {
    ...spec,
    ...policy,
    id,
    custom: true,
  });
}

export function unregisterCustomPlatform(id: string): boolean {
  return customPlatforms.delete(String(id ?? "").trim().toLowerCase());
}

export function listAllPlatforms(): ResolvedPlatformSpec[] {
  const map = new Map<string, ResolvedPlatformSpec>();
  for (const p of BUILTIN_PLATFORMS) map.set(p.id, p);
  for (const [id, p] of customPlatforms.entries()) map.set(id, p);
  return Array.from(map.values());
}

export function getPlatformSpec(id: string | null | undefined): ResolvedPlatformSpec | undefined {
  const key = (id ?? "").trim().toLowerCase();
  if (!key) return undefined;
  return customPlatforms.get(key) ?? BUILTIN_PLATFORMS.find((p) => p.id === key);
}

/** 按域名、ID、名称或别名反查平台规格 */
export function resolvePlatformByDomainOrName(input: string | null | undefined): ResolvedPlatformSpec | undefined {
  const raw = (input ?? "").trim().toLowerCase();
  if (!raw) return undefined;
  const host = raw.replace(/^https?:\/\//, "").replace(/^www\./, "").split("/")[0] ?? raw;
  const all = listAllPlatforms();

  const exactId = all.find((p) => p.id === raw || p.id === host);
  if (exactId) return exactId;

  const byDomain = all.find((p) =>
    p.domains.some((d) => host === d || host.endsWith(`.${d}`)),
  );
  if (byDomain) return byDomain;

  const byNameOrAlias = all.find(
    (p) =>
      p.display_name.toLowerCase() === raw ||
      p.aliases.some((a) => a.toLowerCase() === raw),
  );
  if (byNameOrAlias) return byNameOrAlias;

  return all.find(
    (p) =>
      p.display_name.toLowerCase().includes(raw) ||
      p.aliases.some((a) => a.toLowerCase().includes(raw)) ||
      p.domains.some((d) => d.includes(host)),
  );
}

export interface PlatformUsageSignal {
  platform_id: string;
  occurred_at: string;
  weight?: number;
}

export interface RankPlatformsOptions {
  domain?: ServiceDomain;
  subcategory?: ServiceSubcategory;
  query?: string;
  localAccountCounts?: Record<string, number>;
  usageEvents?: readonly PlatformUsageSignal[];
  now?: Date;
}

export interface RankedPlatformItem {
  spec: ResolvedPlatformSpec;
  score: number;
  local_accounts: number;
  activity_score: number;
}

/**
 * 活跃度优先混合排序引擎：
 * score = popularity_rank * 0.45 + localAccountCount * 22 + 近期指数衰减活跃分 * 18
 */
export function rankPlatformsByActivity(options: RankPlatformsOptions = {}): RankedPlatformItem[] {
  const nowMs = (options.now ?? new Date()).getTime();
  const counts = options.localAccountCounts ?? {};
  const q = (options.query ?? "").trim().toLowerCase();

  // 聚合按天指数衰减的使用活跃分（半衰期 14 天）
  const activityMap = new Map<string, number>();
  for (const ev of options.usageEvents ?? []) {
    const pid = (ev.platform_id ?? "").trim().toLowerCase();
    if (!pid) continue;
    const t = Date.parse(ev.occurred_at);
    const daysAgo = Number.isFinite(t) ? Math.max(0, (nowMs - t) / 86_400_000) : 0;
    const decay = Math.pow(0.5, daysAgo / 14);
    const w = typeof ev.weight === "number" && ev.weight > 0 ? ev.weight : 1;
    activityMap.set(pid, (activityMap.get(pid) ?? 0) + decay * w);
  }

  let pool = listAllPlatforms();
  if (options.domain) {
    pool = pool.filter((p) => p.domain === options.domain);
  }
  if (options.subcategory) {
    pool = pool.filter((p) => p.subcategory === options.subcategory);
  }
  if (q) {
    pool = pool.filter(
      (p) =>
        p.id.includes(q) ||
        p.display_name.toLowerCase().includes(q) ||
        p.aliases.some((a) => a.toLowerCase().includes(q)) ||
        p.domains.some((d) => d.toLowerCase().includes(q)),
    );
  }

  return pool
    .map((spec) => {
      const local_accounts = counts[spec.id] ?? 0;
      const activity_score = Number((activityMap.get(spec.id) ?? 0).toFixed(3));
      const score = Number(
        (spec.popularity_rank * 0.45 + local_accounts * 22 + activity_score * 18).toFixed(3),
      );
      return { spec, score, local_accounts, activity_score };
    })
    .sort((a, b) => b.score - a.score || b.spec.popularity_rank - a.spec.popularity_rank);
}

export function searchPlatforms(
  query: string,
  domain?: ServiceDomain,
  subcategory?: ServiceSubcategory,
): ResolvedPlatformSpec[] {
  return rankPlatformsByActivity({ query, domain, subcategory }).map((r) => r.spec);
}
