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
  console_btn: "指令台",
  tab_cmd:   "指令台",
  tab_tools: "本地工具",
  tab_mcp:   "外部协议",
  collapse:  "收起",
  // 底栏
  pending:  "待审变更",
  settings: "设置",
  keymap:   "按键图谱",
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
  c_num: "1 · 卡号", c_exp: "2 · 效期", c_cvv: "3 · CVV", c_zip: "4 · 邮编",
  tel_pulse: "60 日取用脉冲标尺",
  tel_quad:  "频次 × 关联象限仪",
  tel_hub:   "枢纽承重弦流",
  // 资产库
  va_dirs:    "资产目录",
  va_list:    "档案清单",
  va_detail:  "凭据本体与历史",
  va_history: "历史版本栈",
  // 注册台
  reg_plat:    "目标平台",
  reg_grp:     "归属分组",
  reg_basic:   "基础注册",
  reg_full:    "完整档案",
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
  link_badge:  "联",   // "联 N" 中的"联"
  // 注册台 6 类资产标签
  slot_email:  "01 邮箱",
  slot_phone:  "02 手机",
  slot_proxy:  "03 出口 IP 与容器",
  slot_entity: "04 主体",
  slot_card:   "05 银行卡",
  slot_addr:   "06 账单地址",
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
  console_btn: "Console",
  tab_cmd:   "Command Console",
  tab_tools: "Local Tools",
  tab_mcp:   "External MCP",
  collapse:  "Hide",
  pending:  "Pending Changes",
  settings: "Settings",
  keymap:   "Keymap",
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
  c_num: "1 · Number", c_exp: "2 · Expiry", c_cvv: "3 · CVV", c_zip: "4 · ZIP",
  tel_pulse: "60D Usage Pulse",
  tel_quad:  "Usage × Degree",
  tel_hub:   "Hub Load Threads",
  va_dirs:    "Categories",
  va_list:    "Records",
  va_detail:  "Record & Version History",
  va_history: "Field History",
  reg_plat:    "Platform",
  reg_grp:     "Group",
  reg_basic:   "Basic",
  reg_full:    "Full Profile",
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
  link_badge:  "Lnk",
  slot_email:  "01 Email",
  slot_phone:  "02 Phone",
  slot_proxy:  "03 Exit IP & Container",
  slot_entity: "04 Entity",
  slot_card:   "05 Bank Card",
  slot_addr:   "06 Billing Address",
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
  lang_btn: "中文",
};

/** 翻译函数（响应式：依赖 appState.lang）；支持 {name} 占位符替换 */
export function t(key: string, vars?: Record<string, string | number>): string {
  const dict = appState.lang === "zh" ? ZH : EN;
  const visual = appState.lang === "zh" ? VISUAL_ZH : VISUAL_EN;
  const raw = dict[key] ?? visual[key] ?? key;
  if (!vars) return raw;
  return raw.replace(/\{(\w+)\}/g, (_m, name: string) => String(vars[name] ?? `{${name}}`));
}
