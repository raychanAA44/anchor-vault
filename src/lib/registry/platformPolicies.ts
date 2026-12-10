/**
 * Anchor Vault v0.8 R6.5a · 2026 平台认证与风控政策模型
 *
 * 抽离 5 项正交政策维度预设、恢复物形态元数据、风控短词条与 48 平台政策校准表，
 * 避免 platformRegistry.ts 单文件膨胀并保证 registerCustomPlatform 向后兼容。
 */

import type {
  AuthParadigm,
  DomainExtraFieldKey,
  MfaPolicy,
  PlatformSpec,
  RecoveryArtifactType,
  VerificationConstraints,
} from "../types";

export interface PlatformPolicyProfile {
  primary_auth_paradigm: AuthParadigm;
  mfa_policy: MfaPolicy;
  recovery_artifact: RecoveryArtifactType;
  verification_constraints: VerificationConstraints;
  domain_extra_fields: DomainExtraFieldKey[];
  policy_redline: string;
}

export const AUTH_PARADIGM_META: Record<
  AuthParadigm,
  { zh: string; en: string; passwordOptional: boolean }
> = {
  password_first: { zh: "账密优先", en: "Password First", passwordOptional: false },
  passwordless_code: { zh: "无密码验证码", en: "Passwordless Code", passwordOptional: true },
  phone_sms_first: { zh: "手机短信优先", en: "Phone SMS First", passwordOptional: true },
  passkey_default: { zh: "通行密钥默认", en: "Passkey Default", passwordOptional: false },
  sso_preferred: { zh: "第三方授权优先", en: "SSO Preferred", passwordOptional: true },
};

export const MFA_POLICY_META: Record<MfaPolicy, { zh: string; en: string }> = {
  none: { zh: "无 MFA", en: "No MFA" },
  optional: { zh: "可选 MFA", en: "Optional MFA" },
  mandatory: { zh: "强制 MFA", en: "Mandatory MFA" },
};

export const RECOVERY_ARTIFACT_META: Record<
  RecoveryArtifactType,
  { zh: string; en: string; isSingleKey: boolean }
> = {
  backup_codes_16: { zh: "16 组恢复码", en: "16 Backup Codes", isSingleKey: false },
  backup_codes_8: { zh: "8 组恢复码", en: "8 Backup Codes", isSingleKey: false },
  recovery_key_28: { zh: "28 位恢复密钥", en: "28-Char Recovery Key", isSingleKey: true },
  steam_r_code: { zh: "Steam R 恢复码", en: "Steam R-Code", isSingleKey: true },
  recovery_contact: { zh: "备用邮箱/手机", en: "Recovery Contact", isSingleKey: false },
  kyc_appeal: { zh: "实名证件申诉", en: "KYC Appeal", isSingleKey: false },
};

export const VERIFICATION_CONSTRAINT_META: Record<
  keyof VerificationConstraints,
  { zh: string; en: string }
> = {
  non_voip_phone: { zh: "禁 VoIP 虚拟号", en: "No VoIP Phone" },
  real_name_kyc: { zh: "实名 KYC 核验", en: "Real-Name KYC" },
  immutable_login_id: { zh: "登录名不可改", en: "Immutable Login ID" },
  region_locked: { zh: "账号锁区", en: "Region Locked" },
  biometric_id_risk: { zh: "风控触发证件验", en: "Biometric/ID Risk" },
  separate_payment_pin: { zh: "独立支付密码", en: "Separate Pay PIN" },
};

export const DOMAIN_EXTRA_FIELD_META: Record<
  DomainExtraFieldKey,
  { zh: string; en: string }
> = {
  account_region: { zh: "账号所属区服", en: "Account Region" },
  kyc_identity_id: { zh: "实名身份档案", en: "KYC Identity" },
  platform_uid: { zh: "平台数字 UID", en: "Platform UID" },
  org_workspace_id: { zh: "组织/工作区 ID", en: "Org / Workspace ID" },
  passkey_device: { zh: "Passkey 绑定设备", en: "Passkey Device" },
  payment_pin: { zh: "独立支付密码", en: "Payment PIN" },
};

/** 运行时自定义平台缺省政策补齐（确保旧调用零破坏） */
export function resolvePlatformPolicyDefaults(spec: PlatformSpec): PlatformPolicyProfile {
  const methods = spec.auth_methods ?? [];
  let defaultParadigm: AuthParadigm = "password_first";
  if (methods.includes("passkey") && !methods.includes("password")) {
    defaultParadigm = "passkey_default";
  } else if (methods.includes("email_otp") && !methods.includes("password")) {
    defaultParadigm = "passwordless_code";
  } else if (methods.includes("phone_otp") && !methods.includes("password")) {
    defaultParadigm = "phone_sms_first";
  }

  return {
    primary_auth_paradigm: spec.primary_auth_paradigm ?? defaultParadigm,
    mfa_policy: spec.mfa_policy ?? "optional",
    recovery_artifact: spec.recovery_artifact ?? "recovery_contact",
    verification_constraints: spec.verification_constraints ?? {},
    domain_extra_fields: spec.domain_extra_fields ?? [],
    policy_redline: spec.policy_redline ?? "建议开启两步验证并备份恢复凭证",
  };
}

/** 48 个内置主流平台 2026 政策硬校准表（按平台 ID 索引） */
export const BUILTIN_PLATFORM_POLICIES: Record<string, PlatformPolicyProfile> = {
  // ===================== 1. WORKSPACE (8) =====================
  openai: {
    primary_auth_paradigm: "passkey_default",
    mfa_policy: "optional",
    recovery_artifact: "backup_codes_8",
    verification_constraints: { non_voip_phone: true },
    domain_extra_fields: ["org_workspace_id", "passkey_device"],
    policy_redline: "API 计费与 ChatGPT 独立；建议绑定通行密钥",
  },
  claude: {
    primary_auth_paradigm: "passwordless_code",
    mfa_policy: "optional",
    recovery_artifact: "recovery_contact",
    verification_constraints: { non_voip_phone: true, biometric_id_risk: true },
    domain_extra_fields: ["org_workspace_id"],
    policy_redline: "无密码登录；禁 VoIP 号且绑后难改，风控可触发证件核验",
  },
  gemini: {
    primary_auth_paradigm: "sso_preferred",
    mfa_policy: "mandatory",
    recovery_artifact: "backup_codes_8",
    verification_constraints: { region_locked: true },
    domain_extra_fields: ["org_workspace_id", "account_region"],
    policy_redline: "依托 Google 主账号；API 免费额度与区域强绑定",
  },
  notion: {
    primary_auth_paradigm: "passwordless_code",
    mfa_policy: "optional",
    recovery_artifact: "backup_codes_8",
    verification_constraints: {},
    domain_extra_fields: ["org_workspace_id"],
    policy_redline: "默认邮箱验证码登录；工作区导出需主邮箱确认",
  },
  figma: {
    primary_auth_paradigm: "sso_preferred",
    mfa_policy: "optional",
    recovery_artifact: "backup_codes_8",
    verification_constraints: {},
    domain_extra_fields: ["org_workspace_id"],
    policy_redline: "团队席位按月自动扩容；SSO 与独立密码可并存",
  },
  microsoft365: {
    primary_auth_paradigm: "passkey_default",
    mfa_policy: "mandatory",
    recovery_artifact: "recovery_key_28",
    verification_constraints: { region_locked: true },
    domain_extra_fields: ["passkey_device", "org_workspace_id"],
    policy_redline: "默认推动无密码/Passkey；25 位恢复码须离线留存",
  },
  google: {
    primary_auth_paradigm: "passkey_default",
    mfa_policy: "mandatory",
    recovery_artifact: "backup_codes_8",
    verification_constraints: { non_voip_phone: true },
    domain_extra_fields: ["passkey_device"],
    policy_redline: "核心 SSO 根枢纽；强制 2SV 且主备邮箱须常保可用",
  },
  lark: {
    primary_auth_paradigm: "phone_sms_first",
    mfa_policy: "optional",
    recovery_artifact: "recovery_contact",
    verification_constraints: { real_name_kyc: true },
    domain_extra_fields: ["org_workspace_id"],
    policy_redline: "飞书与 Lark 海外版数据隔离；换绑手机须原号核验",
  },

  // ===================== 2. COMMERCE (8) =====================
  amazon: {
    primary_auth_paradigm: "passkey_default",
    mfa_policy: "optional",
    recovery_artifact: "recovery_contact",
    verification_constraints: { region_locked: true, biometric_id_risk: true },
    domain_extra_fields: ["account_region", "passkey_device"],
    policy_redline: "美/日/欧站点独立；新号异地换卡易触发账单冻结",
  },
  apple: {
    primary_auth_paradigm: "passkey_default",
    mfa_policy: "mandatory",
    recovery_artifact: "recovery_key_28",
    verification_constraints: { region_locked: true },
    domain_extra_fields: ["account_region", "passkey_device"],
    policy_redline: "启用 28 位恢复密钥将关闭官方标准账户找回",
  },
  taobao: {
    primary_auth_paradigm: "phone_sms_first",
    mfa_policy: "optional",
    recovery_artifact: "kyc_appeal",
    verification_constraints: { real_name_kyc: true, immutable_login_id: true },
    domain_extra_fields: ["kyc_identity_id"],
    policy_redline: "会员名基本不可改；实名与支付宝账户强关联",
  },
  jd: {
    primary_auth_paradigm: "phone_sms_first",
    mfa_policy: "optional",
    recovery_artifact: "kyc_appeal",
    verification_constraints: { real_name_kyc: true },
    domain_extra_fields: ["kyc_identity_id"],
    policy_redline: "短信验证码为主；实名认证与白条/金条强绑定",
  },
  meituan: {
    primary_auth_paradigm: "phone_sms_first",
    mfa_policy: "none",
    recovery_artifact: "recovery_contact",
    verification_constraints: { real_name_kyc: true },
    domain_extra_fields: ["kyc_identity_id"],
    policy_redline: "手机号即主凭证，密码可选；换号需原号短信验证",
  },
  ctrip: {
    primary_auth_paradigm: "phone_sms_first",
    mfa_policy: "none",
    recovery_artifact: "kyc_appeal",
    verification_constraints: { real_name_kyc: true },
    domain_extra_fields: ["kyc_identity_id"],
    policy_redline: "机酒实名乘机人绑定；异常登录常触发人脸核验",
  },
  pinduoduo: {
    primary_auth_paradigm: "phone_sms_first",
    mfa_policy: "none",
    recovery_artifact: "recovery_contact",
    verification_constraints: { real_name_kyc: true },
    domain_extra_fields: ["kyc_identity_id"],
    policy_redline: "微信快捷或手机号免密为主；先用后付关联实名",
  },
  uber: {
    primary_auth_paradigm: "passkey_default",
    mfa_policy: "optional",
    recovery_artifact: "backup_codes_8",
    verification_constraints: { non_voip_phone: true },
    domain_extra_fields: ["account_region", "passkey_device"],
    policy_redline: "跨国出行常用；拒收多数 VoIP 虚拟号验证",
  },

  // ===================== 3. MEDIA (8) =====================
  youtube: {
    primary_auth_paradigm: "sso_preferred",
    mfa_policy: "mandatory",
    recovery_artifact: "backup_codes_8",
    verification_constraints: { region_locked: true },
    domain_extra_fields: ["account_region"],
    policy_redline: "跨区家庭组与低价区订阅持续清退；依赖 Google 账号",
  },
  netflix: {
    primary_auth_paradigm: "password_first",
    mfa_policy: "none",
    recovery_artifact: "recovery_contact",
    verification_constraints: { region_locked: true },
    domain_extra_fields: ["account_region"],
    policy_redline: "同户设备强校验；换区订阅常须当地发卡行验证",
  },
  spotify: {
    primary_auth_paradigm: "password_first",
    mfa_policy: "none",
    recovery_artifact: "recovery_contact",
    verification_constraints: { region_locked: true },
    domain_extra_fields: ["account_region"],
    policy_redline: "发卡国家须与账号区服一致；无原生 2FA 须用独立强密",
  },
  bilibili: {
    primary_auth_paradigm: "phone_sms_first",
    mfa_policy: "optional",
    recovery_artifact: "kyc_appeal",
    verification_constraints: { real_name_kyc: true },
    domain_extra_fields: ["platform_uid", "kyc_identity_id"],
    policy_redline: "手机短信/扫码为主；UID 与实名认证不可解绑",
  },
  steam: {
    primary_auth_paradigm: "password_first",
    mfa_policy: "mandatory",
    recovery_artifact: "steam_r_code",
    verification_constraints: { immutable_login_id: true, region_locked: true },
    domain_extra_fields: ["platform_uid", "account_region"],
    policy_redline: "初始登录名终身不可改；R 恢复码与首单凭证为找回关键",
  },
  playstation: {
    primary_auth_paradigm: "passkey_default",
    mfa_policy: "optional",
    recovery_artifact: "backup_codes_8",
    verification_constraints: { region_locked: true },
    domain_extra_fields: ["account_region", "passkey_device"],
    policy_redline: "PSN 账号区服创建后不可变更；推荐启用 Passkey",
  },
  nintendo: {
    primary_auth_paradigm: "passkey_default",
    mfa_policy: "optional",
    recovery_artifact: "backup_codes_8",
    verification_constraints: { region_locked: false },
    domain_extra_fields: ["account_region", "passkey_device"],
    policy_redline: "余额清零后可切区；支持 Passkey 与 10 组备用码",
  },
  netease_music: {
    primary_auth_paradigm: "phone_sms_first",
    mfa_policy: "none",
    recovery_artifact: "recovery_contact",
    verification_constraints: { real_name_kyc: true },
    domain_extra_fields: ["platform_uid"],
    policy_redline: "手机号免密为主；黑胶 VIP 跨端自动续费留意渠道",
  },

  // ===================== 4. FINANCE (8) =====================
  stripe: {
    primary_auth_paradigm: "password_first",
    mfa_policy: "mandatory",
    recovery_artifact: "backup_codes_8",
    verification_constraints: { real_name_kyc: true, biometric_id_risk: true },
    domain_extra_fields: ["kyc_identity_id", "org_workspace_id"],
    policy_redline: "商户主体 KYC 强校验；强制硬件密钥或 TOTP 两步验证",
  },
  wise: {
    primary_auth_paradigm: "password_first",
    mfa_policy: "mandatory",
    recovery_artifact: "kyc_appeal",
    verification_constraints: { real_name_kyc: true, non_voip_phone: true, biometric_id_risk: true },
    domain_extra_fields: ["kyc_identity_id", "account_region"],
    policy_redline: "跨境多币种须实名 KYC；禁虚拟号且大额触发活体核验",
  },
  paypal: {
    primary_auth_paradigm: "passkey_default",
    mfa_policy: "mandatory",
    recovery_artifact: "kyc_appeal",
    verification_constraints: { real_name_kyc: true, non_voip_phone: true, region_locked: true },
    domain_extra_fields: ["kyc_identity_id", "account_region", "passkey_device"],
    policy_redline: "严格锁区且禁 VoIP 号；跨区登录易触发 180 天风控",
  },
  alipay: {
    primary_auth_paradigm: "phone_sms_first",
    mfa_policy: "mandatory",
    recovery_artifact: "kyc_appeal",
    verification_constraints: { real_name_kyc: true, separate_payment_pin: true },
    domain_extra_fields: ["kyc_identity_id", "payment_pin"],
    policy_redline: "强实名与 6 位独立支付密码；换设备需人脸核验",
  },
  cmb: {
    primary_auth_paradigm: "phone_sms_first",
    mfa_policy: "mandatory",
    recovery_artifact: "kyc_appeal",
    verification_constraints: { real_name_kyc: true, separate_payment_pin: true },
    domain_extra_fields: ["kyc_identity_id", "payment_pin"],
    policy_redline: "一卡通取款密码与登录凭证分离；须预留实体手机号",
  },
  futu: {
    primary_auth_paradigm: "phone_sms_first",
    mfa_policy: "mandatory",
    recovery_artifact: "kyc_appeal",
    verification_constraints: { real_name_kyc: true, separate_payment_pin: true },
    domain_extra_fields: ["kyc_identity_id", "platform_uid", "payment_pin"],
    policy_redline: "券商强 KYC；登录密码与 6 位交易密码独立保管",
  },
  mercury: {
    primary_auth_paradigm: "passkey_default",
    mfa_policy: "mandatory",
    recovery_artifact: "backup_codes_8",
    verification_constraints: { real_name_kyc: true, biometric_id_risk: true },
    domain_extra_fields: ["kyc_identity_id", "org_workspace_id", "passkey_device"],
    policy_redline: "美国企业银行账户须 EIN 与实名 KYC；强制硬件/TOTP",
  },
  ibkr: {
    primary_auth_paradigm: "password_first",
    mfa_policy: "mandatory",
    recovery_artifact: "kyc_appeal",
    verification_constraints: { real_name_kyc: true, non_voip_phone: true, immutable_login_id: true },
    domain_extra_fields: ["kyc_identity_id", "platform_uid"],
    policy_redline: "强绑定 IB Key 移动令牌；用户名不可改且须实体号",
  },

  // ===================== 5. SOCIAL (8) =====================
  wechat: {
    primary_auth_paradigm: "phone_sms_first",
    mfa_policy: "optional",
    recovery_artifact: "kyc_appeal",
    verification_constraints: { real_name_kyc: true, separate_payment_pin: true },
    domain_extra_fields: ["platform_uid", "kyc_identity_id", "payment_pin"],
    policy_redline: "手机号为主凭证；微信支付 6 位密码与实名强绑定",
  },
  telegram: {
    primary_auth_paradigm: "phone_sms_first",
    mfa_policy: "optional",
    recovery_artifact: "recovery_contact",
    verification_constraints: { non_voip_phone: true },
    domain_extra_fields: ["platform_uid"],
    policy_redline: "强烈建议开启两步云密码；回收号易被二次注册接管",
  },
  discord: {
    primary_auth_paradigm: "password_first",
    mfa_policy: "optional",
    recovery_artifact: "backup_codes_8",
    verification_constraints: { non_voip_phone: true },
    domain_extra_fields: ["platform_uid", "passkey_device"],
    policy_redline: "风控核验拒收 VoIP 虚拟号；务必离线保存 8 组备份码",
  },
  x: {
    primary_auth_paradigm: "password_first",
    mfa_policy: "optional",
    recovery_artifact: "backup_codes_8",
    verification_constraints: { non_voip_phone: true },
    domain_extra_fields: ["platform_uid", "passkey_device"],
    policy_redline: "免费用户仅支持 App/Passkey 2FA（不再支持短信 2FA）",
  },
  xiaohongshu: {
    primary_auth_paradigm: "phone_sms_first",
    mfa_policy: "none",
    recovery_artifact: "kyc_appeal",
    verification_constraints: { real_name_kyc: true },
    domain_extra_fields: ["platform_uid", "kyc_identity_id"],
    policy_redline: "手机短信免密为主；一机多号易触发实名复核",
  },
  reddit: {
    primary_auth_paradigm: "password_first",
    mfa_policy: "optional",
    recovery_artifact: "backup_codes_8",
    verification_constraints: { immutable_login_id: true },
    domain_extra_fields: ["platform_uid"],
    policy_redline: "用户名注册后终身不可修改；支持 TOTP 2FA",
  },
  whatsapp: {
    primary_auth_paradigm: "phone_sms_first",
    mfa_policy: "optional",
    recovery_artifact: "recovery_contact",
    verification_constraints: { non_voip_phone: true, separate_payment_pin: false },
    domain_extra_fields: ["passkey_device"],
    policy_redline: "强绑实体手机号且拒多数 VoIP；务必设 6 位注册 PIN",
  },
  linkedin: {
    primary_auth_paradigm: "passkey_default",
    mfa_policy: "optional",
    recovery_artifact: "kyc_appeal",
    verification_constraints: { biometric_id_risk: true },
    domain_extra_fields: ["passkey_device", "kyc_identity_id"],
    policy_redline: "异地或新号频繁触达易触发 Persona 证件实名核验",
  },

  // ===================== 6. INFRASTRUCTURE (8) =====================
  github: {
    primary_auth_paradigm: "passkey_default",
    mfa_policy: "mandatory",
    recovery_artifact: "backup_codes_16",
    verification_constraints: { immutable_login_id: false },
    domain_extra_fields: ["passkey_device", "org_workspace_id"],
    policy_redline: "代码贡献者强制 2FA；务必离线留存 16 组恢复码",
  },
  cursor: {
    primary_auth_paradigm: "sso_preferred",
    mfa_policy: "optional",
    recovery_artifact: "recovery_contact",
    verification_constraints: {},
    domain_extra_fields: ["org_workspace_id"],
    policy_redline: "推荐 GitHub/Google SSO；Pro 订阅按月扣款",
  },
  vercel: {
    primary_auth_paradigm: "sso_preferred",
    mfa_policy: "optional",
    recovery_artifact: "backup_codes_8",
    verification_constraints: {},
    domain_extra_fields: ["org_workspace_id"],
    policy_redline: "与 GitHub 仓库强关联；团队版按席位与流量计费",
  },
  cloudflare: {
    primary_auth_paradigm: "password_first",
    mfa_policy: "mandatory",
    recovery_artifact: "backup_codes_8",
    verification_constraints: {},
    domain_extra_fields: ["org_workspace_id", "passkey_device"],
    policy_redline: "核心域名与 DNS 命脉；推荐双硬件密钥 + 备用码",
  },
  aws: {
    primary_auth_paradigm: "password_first",
    mfa_policy: "mandatory",
    recovery_artifact: "backup_codes_8",
    verification_constraints: { non_voip_phone: true },
    domain_extra_fields: ["platform_uid", "passkey_device"],
    policy_redline: "Root 账号 14 天内强制开启 MFA（支持 FIDO2/TOTP）",
  },
  tailscale: {
    primary_auth_paradigm: "sso_preferred",
    mfa_policy: "mandatory",
    recovery_artifact: "recovery_contact",
    verification_constraints: {},
    domain_extra_fields: ["org_workspace_id"],
    policy_redline: "纯身份提供商 SSO 登录；须守护上游主账号安全",
  },
  huggingface: {
    primary_auth_paradigm: "password_first",
    mfa_policy: "optional",
    recovery_artifact: "backup_codes_8",
    verification_constraints: {},
    domain_extra_fields: ["org_workspace_id", "passkey_device"],
    policy_redline: "模型与 Access Token 托管；写权限令牌建议定期轮换",
  },
  oracle_cloud: {
    primary_auth_paradigm: "password_first",
    mfa_policy: "mandatory",
    recovery_artifact: "backup_codes_8",
    verification_constraints: { real_name_kyc: true, non_voip_phone: true, region_locked: true },
    domain_extra_fields: ["org_workspace_id", "account_region"],
    policy_redline: "注册严审真实信用卡与住宅 IP；主区域创建后不可改",
  },
};
