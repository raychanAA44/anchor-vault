/**
 * Anchor Vault v4.4 · 中英双语专业术语词典
 * 权威源：资料库 01_architecture_ux_terminology.md § 1.5
 *
 * 用法：
 *   import { t } from "../i18n";
 *   t("nav_ov") // 返回当前语言对应词
 */
import { appState } from "./stores/appState.svelte";
import { VISUAL_ZH, VISUAL_EN } from "./i18nVisual";

type Dict = Record<string, string>;

const ZH: Dict = {
  // 导航
  nav_ov: "总览",
  nav_va: "资产库",
  nav_re: "注册台",
  nav_ma: "邮箱中枢",
  nav_gr: "关联图谱",
  // 主题 / 遮蔽
  theme_dark:  "深渊墨金",
  theme_light: "宣纸亮色",
  mask_off: "隐私遮蔽",
  mask_on:  "遮蔽已开",
  // 控制台
  console_btn: "数字助手",
  tab_cmd:   "数字助手",
  tab_tools: "本地工具",
  tab_mcp:   "外部协议",
  collapse:  "收起",
  // 底栏
  pending:  "待审变更",
  settings: "设置",
  keymap:   "快捷键",
  // 操作
  masked_copy:  "隐私复制",
  hold_reveal:  "按住显露",
  reveal:       "显露",
  copied:       "已隐私复制",
  mask_blocked: "隐私遮蔽已开，禁止明文复制",
  // 总览
  qa_title:   "快捷访问",
  qa_sub:     "隐私复制实时计入行为遥测",
  all_cards:  "全部卡包",
  copy_pwd:   "密码",
  copy_key:   "密钥",
  // 资产库 & 实体类型
  c_num: "卡号", c_exp: "效期", c_cvv: "CVV", c_zip: "邮编",
  risk_ok: "隔离合规",
  tel_pulse: "60 日取用脉冲标尺",
  tel_quad:  "频次 × 关联象限仪",
  tel_hub:   "枢纽承重弦流",
  // 资产库
  va_dirs:    "资产目录",
  va_list:    "档案清单",
  va_detail:  "凭据本体与历史",
  va_history: "历史版本栈",
  trash_title: "最近删除",
  addr_book:   "独立地址簿",
  dense_table: "高密表",
  va_std_card: "标准卡",
  restore:    "还原",
  restored:   "已还原",
  // 星阵热图（业务 × 地区）
  mx_title:   "业务 × 地区星阵热图",
  mx_service: "业务",
  mx_region:  "地区",
  // 注册台
  reg_plat:    "目标平台",
  reg_grp:     "归属分组",
  reg_basic:   "基础注册",
  reg_full:    "完整档案",
  reg_source:  "注册来源",
  // 入库前核对摘要卡
  cf_title:   "入库前核对",
  cf_temp:    "临时资产",
  cf_promote: "随草稿转入正式资产",
  cf_archive: "归档其余临时资产",
  cf_billing: "账单地址",
  // 原子分段速拷
  atom_first:  "名 First",
  atom_last:   "姓 Last",
  atom_street: "街道",
  atom_city:   "城市",
  atom_state:  "州",
  atom_zip:    "邮编",
  src_manual:  "手动",
  src_rule:    "规则",
  src_ai:      "助手",
  auth_pwd:    "账密",
  pwd_habit:   "习惯公式",
  pwd_phrase:  "易记词组",
  pwd_rand:    "随机强密",
  card_bill:   "随卡账单",
  custom_addr: "独立地址",
  commit_reg:  "确认入库",
  otp_passive: "被动验证码",
  otp_copy_now: "隐私复制",
  otp_expired: "已过期",
  link_badge:  "联",   // "联 N" 中的"联"
  // 注册台 6 类资产标签
  slot_email:  "注册邮箱",
  slot_phone:  "验证手机",
  slot_proxy:  "注册 IP",
  slot_entity: "主体身份",
  slot_card:   "支付银行卡",
  slot_addr:   "账单地址",
  // 风险层级
  risk_isolated: "隔离合规",
  risk_watch:    "新户观察期",
  risk_dormant:  "长期闲置风险",
  risk_banned:   "封禁风险源",
  // 关联图谱
  gr_all:    "全部脉络",
  gr_taint:  "风险传导",
  gr_shadow: "隐性关联",
  gr_conf:   "跨组冲突",
  gr_force:  "物理星图",
  gr_layer:  "分层拓扑",
  gr_adv:    "隔离整改建议",
  // 邮箱中枢
  mail_channels: "邮箱与通道",
  mail_all: "全部收件",
  mail_pending_leak: "待审漏录",
  mail_otp24: "近 24h 验证码",
  mail_filter_all: "全部",
  mail_filter_otp: "OTP",
  mail_filter_receipt: "通知",
  mail_filter_bill: "账单",
  mail_filter_ban: "申诉",
  mail_search_ph: "检索邮件…",
  mail_scan_leaks: "扫漏",
  mail_add_channel: "+ 接入邮箱通道",
  mail_add_title: "接入邮箱通道",
  mail_proto_imap: "通用只读 IMAP（需绑定独立代理）",
  mail_proto_bridge: "本地 Proton Bridge",
  mail_proto_eml: "导入 .eml 离线文件",
  mail_proto_locked: "待配置",
  mail_otp_copy: "复制",
  mail_no_otp: "无可用验证码",
  mail_marketing_fold: "营销邮件已折叠",
  mail_tracking_title: "追踪拦截",
  mail_tracking_blocked: "默认全部拦截 · 未加载任何远程资源",
  mail_rules_title: "规则信号",
  mail_confirm_links: "确认链接（已脱敏）",
  mail_never_open: "永不在此打开 · 仅可复制比对",
  mail_to_appeal: "写入申诉日志",
  mail_to_staging: "入待审",
  mail_asset_lookup: "关联资产",
  mail_jump_vault: "资产库",
  mail_proxy_missing: "未绑定代理",
  mail_proxy_ok: "独立代理",
  mail_bound: "绑定",
  back_to_mail_retry: "返回邮件重试",
  configure_proxy: "配置此代理",
  shred_failed_msg: "粉碎失败",
  shred_invalid_reason: "回执已失效",
  paste_target_new: "作为新资产送审",
  paste_target_update: "绑定更新已有资产",
  cookie_ttl_expiring: "Cookie 临期提醒",
  conflicts_clean: "无跨组冲突",
  // 语言切换按钮
  lang_btn: "EN",
};

const EN: Dict = {
  nav_ov: "Overview",
  nav_va: "Vault",
  nav_re: "Registration",
  nav_ma: "Mail Hub",
  nav_gr: "Relation Graph",
  theme_dark:  "Obsidian Dark",
  theme_light: "Paper Light",
  mask_off: "Privacy Mask",
  mask_on:  "Masked",
  console_btn: "Assistant",
  tab_cmd:   "Assistant",
  tab_tools: "Local Tools",
  tab_mcp:   "External MCP",
  collapse:  "Hide",
  pending:  "Pending Changes",
  settings: "Settings",
  keymap:   "Shortcuts",
  masked_copy:  "Masked Copy",
  hold_reveal:  "Hold to Reveal",
  reveal:       "Reveal",
  copied:       "Masked Copied",
  mask_blocked: "Privacy Mask active — copy blocked",
  qa_title:   "Quick Access",
  qa_sub:     "Masked copy updates local telemetry live",
  all_cards:  "All Cards",
  copy_pwd:   "Pass",
  copy_key:   "Key",
  c_num: "Number", c_exp: "Expiry", c_cvv: "CVV", c_zip: "ZIP",
  risk_ok: "Isolated",
  tel_pulse: "60D Usage Pulse",
  tel_quad:  "Usage × Degree",
  tel_hub:   "Hub Load Threads",
  va_dirs:    "Categories",
  va_list:    "Records",
  va_detail:  "Record & Version History",
  va_history: "Field History",
  trash_title: "Recently Deleted",
  addr_book:   "Address Book",
  dense_table: "Dense Table",
  va_std_card: "Standard Cards",
  restore:    "Restore",
  restored:   "Restored",
  mx_title:   "Service × Region Star-Matrix",
  mx_service: "Service",
  mx_region:  "Region",
  reg_plat:    "Platform",
  reg_grp:     "Group",
  reg_basic:   "Basic",
  reg_full:    "Full Profile",
  reg_source:  "Source",
  cf_title:   "Pre-Commit Review",
  cf_temp:    "Temp Assets",
  cf_promote: "Promote with draft",
  cf_archive: "Archive remaining temp assets",
  cf_billing: "Billing Address",
  atom_first:  "First",
  atom_last:   "Last",
  atom_street: "Street",
  atom_city:   "City",
  atom_state:  "State",
  atom_zip:    "ZIP",
  src_manual:  "Manual",
  src_rule:    "Rule-Based",
  src_ai:      "Assisted",
  auth_pwd:    "Password",
  pwd_habit:   "Pattern",
  pwd_phrase:  "Passphrase",
  pwd_rand:    "Random",
  card_bill:   "Card Billing",
  custom_addr: "Custom Address",
  commit_reg:  "Commit to Vault",
  otp_passive: "Passive OTP",
  otp_copy_now: "Masked Copy",
  otp_expired: "Expired",
  link_badge:  "Lnk",
  slot_email:  "Email",
  slot_phone:  "Phone",
  slot_proxy:  "Registration IP",
  slot_entity: "Identity",
  slot_card:   "Bank Card",
  slot_addr:   "Billing Address",
  risk_isolated: "Isolated",
  risk_watch:    "New Account Watch",
  risk_dormant:  "Dormant Risk",
  risk_banned:   "Ban Source",
  gr_all:    "All Relations",
  gr_taint:  "Risk Propagation",
  gr_shadow: "Implicit Linkage",
  gr_conf:   "Cross-Group Conflict",
  gr_force:  "Force Graph",
  gr_layer:  "Layered",
  gr_adv:    "Isolation Advisory",
  mail_channels: "Mailboxes & Channels",
  mail_all: "All Mail",
  mail_pending_leak: "Pending Leaks",
  mail_otp24: "OTP in 24h",
  mail_filter_all: "All",
  mail_filter_otp: "OTP",
  mail_filter_receipt: "Notice",
  mail_filter_bill: "Bill",
  mail_filter_ban: "Appeal",
  mail_search_ph: "Search mail…",
  mail_scan_leaks: "Scan",
  mail_add_channel: "+ Add Mail Channel",
  mail_add_title: "Add Mail Channel",
  mail_proto_imap: "Generic read-only IMAP (proxy required)",
  mail_proto_bridge: "Local Proton Bridge",
  mail_proto_eml: "Import .eml offline file",
  mail_proto_locked: "Setup required",
  mail_otp_copy: "Copy",
  mail_no_otp: "No verification code available",
  mail_marketing_fold: "Marketing mail folded",
  mail_tracking_title: "Blocked",
  mail_tracking_blocked: "Blocked by default · no remote resource loaded",
  mail_rules_title: "Signals",
  mail_confirm_links: "Confirm links (redacted)",
  mail_never_open: "Never open here · copy to compare only",
  mail_to_appeal: "Write to Appeal Log",
  mail_to_staging: "Stage",
  mail_asset_lookup: "Linked",
  mail_jump_vault: "Vault",
  mail_proxy_missing: "No proxy bound",
  mail_proxy_ok: "Isolated proxy",
  mail_bound: "bound",
  back_to_mail_retry: "Back to mail retry",
  configure_proxy: "Configure this proxy",
  shred_failed_msg: "Shred failed",
  shred_invalid_reason: "Receipt expired",
  paste_target_new: "Submit as new asset",
  paste_target_update: "Bind to existing asset",
  cookie_ttl_expiring: "Cookie expiring soon",
  conflicts_clean: "No cross-group conflicts",
  lang_btn: "ZH",
};

/** 翻译函数（响应式：依赖 appState.lang）；支持 {name} 占位符替换 */
export function t(key: string, vars?: Record<string, string | number>): string {
  const dict = appState.lang === "zh" ? ZH : EN;
  const visual = appState.lang === "zh" ? VISUAL_ZH : VISUAL_EN;
  const raw = dict[key] ?? visual[key] ?? key;
  if (!vars) return raw;
  return raw.replace(/\{(\w+)\}/g, (_m, name: string) => String(vars[name] ?? `{${name}}`));
}

/** 统一规范实体类型枚举（容错归一历史别名，确保跨页计数与筛选一致） */
export type CanonicalEntityType =
  | "platform_account"
  | "cloud_account"
  | "email"
  | "card"
  | "identity"
  | "phone"
  | "address"
  | "proxy_node"
  | "ssh_key"
  | "browser_container";

export function normalizeEntityType(raw: string | null | undefined): CanonicalEntityType {
  const k = (raw ?? "").trim().toLowerCase();
  if (k === "mailbox" || k === "mail" || k === "email") return "email";
  if (k === "payment_card" || k === "bank_card" || k === "card") return "card";
  if (k === "proxy" || k === "proxy_node" || k === "ip") return "proxy_node";
  if (k === "platform_account" || k === "account") return "platform_account";
  if (k === "cloud_account") return "cloud_account";
  if (k === "identity" || k === "id") return "identity";
  if (k === "phone") return "phone";
  if (k === "address" || k === "addr") return "address";
  if (k === "ssh_key" || k === "key") return "ssh_key";
  if (k === "browser_container" || k === "container") return "browser_container";
  return "platform_account";
}

export type VaultCategory = "all" | "account" | "core" | "network";

/** 将 10 类规范实体收口为 4 大业务维度：全部 / 平台账号 / 核心底座 / 网络与密钥 */
export function entityCategory(raw: string | null | undefined): Exclude<VaultCategory, "all"> {
  const t0 = normalizeEntityType(raw);
  if (t0 === "platform_account" || t0 === "cloud_account") return "account";
  if (t0 === "proxy_node" || t0 === "browser_container" || t0 === "ssh_key") return "network";
  return "core";
}

const ENTITY_LABELS_ZH: Record<CanonicalEntityType, string> = {
  platform_account: "平台账号",
  cloud_account: "云服务账号",
  email: "电子邮箱",
  card: "支付银行卡",
  identity: "主体身份",
  phone: "验证手机",
  address: "账单地址",
  proxy_node: "代理节点",
  browser_container: "浏览器容器",
  ssh_key: "SSH 密钥",
};

const ENTITY_LABELS_EN: Record<CanonicalEntityType, string> = {
  platform_account: "Account",
  cloud_account: "Cloud Account",
  email: "Email",
  card: "Bank Card",
  identity: "Identity",
  phone: "Phone",
  address: "Address",
  proxy_node: "Proxy Node",
  browser_container: "Browser Container",
  ssh_key: "SSH Key",
};

/** 实体类型业务名称（100% 经词典映射，杜绝英文表名直出） */
export function entityTypeLabel(raw: string | null | undefined, lang: "zh" | "en" = appState.lang): string {
  const norm = normalizeEntityType(raw);
  return lang === "zh" ? ENTITY_LABELS_ZH[norm] : ENTITY_LABELS_EN[norm];
}

/** 实体风险态业务名称 */
export function entityStatusLabel(status: string | null | undefined, lang: "zh" | "en" = appState.lang): string {
  const s = (status ?? "").trim().toLowerCase();
  if (lang === "zh") {
    if (s === "isolated") return "隔离合规";
    if (s === "watch") return "新户观察";
    if (s === "dormant") return "长期闲置";
    if (s === "banned") return "封禁风险";
    if (s === "archived") return "已归档";
    return "正常";
  }
  if (s === "isolated") return "Isolated";
  if (s === "watch") return "Watch";
  if (s === "dormant") return "Dormant";
  if (s === "banned") return "Banned";
  if (s === "archived") return "Archived";
  return "Active";
}

/** 清理路径双反斜杠显示转义 */
export function formatDisplayPath(raw: string | null | undefined): string {
  if (!raw) return "";
  return raw.replace(/\\\\+/g, "\\");
}


// === Anchor Vault v0.8 R6.1 Bilingual Taxonomy & Engine Terms ===
import {
  getBaseCategoryLabel,
  getServiceDomainLabel,
  getSubcategoryLabel,
} from "./registry/categoryTaxonomy";
import type {
  BaseAssetCategory,
  BillingCycle,
  EssentialCredentialKind,
  SecurityAuditLevel,
  ServiceDomain,
  ServiceSubcategory,
} from "./types";

export function baseAssetCategoryLabel(
  category: BaseAssetCategory,
  lang: "zh" | "en" = appState.lang,
): string {
  return getBaseCategoryLabel(category, lang);
}

export function serviceDomainLabel(
  domain: ServiceDomain,
  lang: "zh" | "en" = appState.lang,
): string {
  return getServiceDomainLabel(domain, lang);
}

export function serviceSubcategoryLabel(
  subcategory: ServiceSubcategory,
  lang: "zh" | "en" = appState.lang,
  domain?: ServiceDomain,
): string {
  return getSubcategoryLabel(subcategory, lang, domain);
}

export function essentialKindLabel(
  kind: EssentialCredentialKind,
  lang: "zh" | "en" = appState.lang,
): string {
  const zh = lang === "zh";
  if (kind === "wifi") return zh ? "Wi-Fi 网络" : "Wi-Fi";
  if (kind === "device") return zh ? "设备登录" : "Device Login";
  if (kind === "pin") return zh ? "门禁 PIN" : "Access PIN";
  return zh ? "路由器 / NAS" : "Router / NAS";
}

export function billingCycleLabel(
  cycle: BillingCycle,
  lang: "zh" | "en" = appState.lang,
): string {
  const zh = lang === "zh";
  if (cycle === "monthly") return zh ? "按月" : "Monthly";
  if (cycle === "quarterly") return zh ? "按季" : "Quarterly";
  if (cycle === "yearly") return zh ? "按年" : "Yearly";
  return zh ? "买断" : "One-time";
}

export function securityAuditLevelLabel(
  level: SecurityAuditLevel,
  lang: "zh" | "en" = appState.lang,
): string {
  const zh = lang === "zh";
  if (level === "critical") return zh ? "需立即处理" : "Action Needed";
  if (level === "attention") return zh ? "建议关注" : "Attention";
  return zh ? "安全良好" : "Healthy";
}
