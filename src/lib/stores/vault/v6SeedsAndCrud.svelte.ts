/** Anchor Vault · R6.1–R6.3 种子与 Profiles/Essentials/Subscriptions/Templates CRUD、QuickAdd 与账本聚合。 */
import { hasTauriRuntime, reportV6WriteFailure, sessionEpoch, vaultStore } from "./coreState.svelte";
import { normalizeEntityType } from "../../i18n";
import { mapLegacyCategoryToDomain } from "../../registry/categoryTaxonomy";
import { getPlatformSpec, resolvePlatformByDomainOrName } from "../../registry/platformRegistry";
import { runSecurityAudit } from "../../vault/securityAudit";
import { buildBillingLedger } from "../../vault/billingLedger";
import { completeQuickSetupV6, deleteEssentialV6, deleteRegistrationTemplateV6, deleteSubscriptionV6, mapLifecycleToRiskStatus, quickAddAccountV6, saveRegistrationTemplateV6, setLifecycleStatusV6, toggleBackupCodeUsedV6, updateEntityFieldV6, updateRecoveryKeySingleV6, upsertEssentialV6, upsertProfileV6, upsertSubscriptionV6 } from "../../ipc/v6Bridge";
import type { AccountDomainBridge, AccountLifecycleStatus, BillingLedgerReport, CurrencyCode, ServiceDomain, ServiceSubcategory, EssentialCredential, ProfileMeta, RegistrationTemplate, QuickAddAccountInput, QuickAddAccountRecord, QuickSetupPayload, SecurityAuditReport, SubscriptionBilling } from "../../types";
function isoDaysFromNow(days: number): string {
  const d = new Date(Date.now() + days * 86_400_000);
  return d.toISOString();
}
export function createSeedProfiles(): ProfileMeta[] {
  return [
    {
      id: "prof_main",
      name: "主档案",
      is_default: true,
      default_currency: "CNY",
      accent_color: "#D4B476",
      ext_fields: { region: "CN" },
    },
    {
      id: "prof_biz",
      name: "独立业务档案",
      is_default: false,
      default_currency: "USD",
      accent_color: "#226260",
      ext_fields: { region: "US" },
    },
  ];
}
export function createSeedEssentials(): EssentialCredential[] {
  const now = new Date().toISOString();
  return [
    {
      id: "ess_wifi_home",
      profile_id: "prof_main",
      kind: "wifi",
      label: "家庭 5G Wi-Fi",
      ssid: "Anchor-Home-5G",
      wifi_security: "WPA",
      secret_value: "Cedar#Harbor2026",
      pinned_home: true,
      updated_at: now,
    },
    {
      id: "ess_mac_login",
      profile_id: "prof_main",
      kind: "device",
      label: "MacBook Pro 开机密码",
      secret_value: "Vault@Studio88",
      pinned_home: true,
      updated_at: now,
    },
    {
      id: "ess_nas_admin",
      profile_id: "prof_biz",
      kind: "router",
      label: "Synology NAS 管理员",
      secret_value: "Nas!Core9410",
      pinned_home: false,
      updated_at: now,
      ext_fields: { lan_ip: "192.168.10.20" },
    },
    {
      id: "ess_door_pin",
      profile_id: "prof_main",
      kind: "pin",
      label: "工作室门禁 PIN",
      secret_value: "482916",
      pinned_home: false,
      updated_at: now,
    },
  ];
}
export function createSeedSubscriptions(): SubscriptionBilling[] {
  return [
    {
      id: "sub_openai_plus",
      account_id: "acc_openai",
      payment_method_id: "card_1",
      platform_id: "openai",
      service_domain: "workspace",
      service_subcategory: "ai",
      label: "OpenAI Plus",
      cycle: "monthly",
      amount_minor: 2000,
      currency: "USD",
      next_renewal_at: isoDaysFromNow(6),
      auto_renew: true,
      status: "active",
    },
    {
      id: "sub_claude_pro",
      account_id: "acc_claude",
      payment_method_id: "card_1",
      platform_id: "claude",
      service_domain: "workspace",
      service_subcategory: "ai",
      label: "Claude Pro",
      cycle: "monthly",
      amount_minor: 2000,
      currency: "USD",
      next_renewal_at: isoDaysFromNow(14),
      auto_renew: true,
      status: "active",
    },
    {
      id: "sub_cursor_pro",
      account_id: "acc_cursor",
      payment_method_id: "card_1",
      platform_id: "cursor",
      service_domain: "infrastructure",
      service_subcategory: "code",
      label: "Cursor Pro",
      cycle: "yearly",
      amount_minor: 19200,
      currency: "USD",
      next_renewal_at: isoDaysFromNow(21),
      auto_renew: true,
      status: "active",
    },
    {
      id: "sub_cf_pro",
      account_id: "acc_cf",
      payment_method_id: "card_2",
      platform_id: "cloudflare",
      service_domain: "infrastructure",
      service_subcategory: "network_domain",
      label: "Cloudflare Pro",
      cycle: "monthly",
      amount_minor: 2000,
      currency: "USD",
      next_renewal_at: isoDaysFromNow(28),
      auto_renew: true,
      status: "active",
    },
    {
      id: "sub_bili_vip",
      account_id: "acc_bili",
      payment_method_id: "card_2",
      platform_id: "bilibili",
      service_domain: "media",
      service_subcategory: "video",
      label: "Bilibili 大会员",
      cycle: "yearly",
      amount_minor: 14800,
      currency: "CNY",
      next_renewal_at: isoDaysFromNow(19),
      auto_renew: true,
      status: "active",
    },
    {
      id: "sub_yt_jp",
      account_id: "acc_yt_jp",
      payment_method_id: "card_2",
      platform_id: "youtube",
      service_domain: "media",
      service_subcategory: "video",
      label: "YouTube Premium JP",
      cycle: "monthly",
      amount_minor: 1280,
      currency: "JPY",
      next_renewal_at: isoDaysFromNow(9),
      auto_renew: true,
      status: "active",
    },
  ];
}
export function createSeedRegistrationTemplates(): RegistrationTemplate[] {
  const now = new Date().toISOString();
  return [
    {
      id: "tpl_cn_life",
      name: "国内生活标准",
      profile_id: "prof_main",
      enabled_fields: ["phone", "password"],
      preset_bindings: {},
      created_at: now,
      updated_at: now,
    },
    {
      id: "tpl_global_sub",
      name: "海外订阅标准",
      profile_id: "prof_biz",
      enabled_fields: ["email", "password", "card", "billing"],
      preset_bindings: { card_id: "card_1" },
      created_at: now,
      updated_at: now,
    },
    {
      id: "tpl_dev_iso",
      name: "开发隔离配置",
      profile_id: "prof_biz",
      enabled_fields: ["email", "username", "password", "totp", "proxy"],
      preset_bindings: { proxy_id: "px_1" },
      created_at: now,
      updated_at: now,
    },
  ];
}
export function setActiveProfile(profileId: string): void {
  if (vaultStore.profiles.some((p) => p.id === profileId)) {
    vaultStore.activeProfileId = profileId;
  }
}
export function upsertProfile(profile: ProfileMeta): ProfileMeta {
  const prevProfiles = [...vaultStore.profiles];
  const list = [...vaultStore.profiles];
  const idx = list.findIndex((p) => p.id === profile.id);
  const next = profile.is_default
    ? list.map((p) => ({ ...p, is_default: p.id === profile.id }))
    : list;
  if (idx >= 0) next[idx] = { ...profile };
  else next.push({ ...profile });
  vaultStore.profiles = next;
  if (hasTauriRuntime()) {
    const epoch = sessionEpoch;
    void upsertProfileV6({
      id: profile.id,
      display_name: profile.name,
      default_currency: profile.default_currency,
      accent_color: profile.accent_color,
      is_default: profile.is_default,
      note: typeof profile.ext_fields?.note === "string" ? profile.ext_fields.note : undefined,
    }).then((ack) => {
      if (epoch === sessionEpoch && ack?.entity_id && ack.entity_id !== profile.id) {
        vaultStore.profiles = vaultStore.profiles.map((p) => (p.id === profile.id ? { ...p, id: ack.entity_id } : p));
      }
    }).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) vaultStore.profiles = prevProfiles;
      });
    });
  }
  return profile;
}
export function deleteProfile(profileId: string): boolean {
  if (vaultStore.profiles.length <= 1) return false;
  const prevProfiles = [...vaultStore.profiles];
  const prevActive = vaultStore.activeProfileId;
  const target = vaultStore.profiles.find((p) => p.id === profileId);
  if (!target) return false;
  const next = vaultStore.profiles.filter((p) => p.id !== profileId);
  if (!next.some((p) => p.is_default) && next[0]) {
    next[0] = { ...next[0], is_default: true };
  }
  vaultStore.profiles = next;
  if (vaultStore.activeProfileId === profileId && next[0]) {
    vaultStore.activeProfileId = next[0].id;
  }
  if (hasTauriRuntime()) {
    const epoch = sessionEpoch;
    void upsertProfileV6({
      id: profileId,
      display_name: target.name,
      archived: true,
    }).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) {
          vaultStore.profiles = prevProfiles;
          vaultStore.activeProfileId = prevActive;
        }
      });
    });
  }
  return true;
}
function applyEssentialToStore(stamped: EssentialCredential): void {
  const idx = vaultStore.essentials.findIndex((e) => e.id === stamped.id);
  if (idx >= 0) {
    vaultStore.essentials = vaultStore.essentials.map((e, i) => (i === idx ? stamped : e));
  } else {
    vaultStore.essentials = [stamped, ...vaultStore.essentials];
  }
}
function essentialV6Payload(stamped: EssentialCredential) {
  const noteParts = [
    typeof stamped.ext_fields?.note === "string" ? stamped.ext_fields.note : "",
    typeof stamped.ext_fields?.location === "string" ? stamped.ext_fields.location : "",
  ].filter((s) => s.trim().length > 0);
  return {
    id: stamped.id,
    profile_id: stamped.profile_id,
    kind: stamped.kind,
    display_name: stamped.label,
    pinned_home: stamped.pinned_home,
    ssid: stamped.ssid,
    wifi_security: stamped.wifi_security,
    wifi_hidden: stamped.hidden,
    secret_value: stamped.secret_value || undefined,
    note: noteParts.length > 0 ? noteParts.join(" · ") : undefined,
  };
}
function applyEssentialAck(
  stamped: EssentialCredential,
  ack: { entity_id?: string; cold_blob_id?: string } | null | undefined,
): EssentialCredential {
  const coldBlobId = ack?.cold_blob_id ?? stamped.secret_cold_blob_id;
  return {
    ...stamped,
    id: ack?.entity_id || stamped.id,
    ...(coldBlobId
      ? {
          secret_cold_blob_id: coldBlobId,
          has_secret: true,
          // Tauri 生产态：明文已封入冷块，前端 JS 堆立即清零（G-08 零残留）
          secret_value: "",
        }
      : {}),
  };
}
export function upsertEssential(cred: EssentialCredential): EssentialCredential {
  const prevEssentials = [...vaultStore.essentials];
  const stamped: EssentialCredential = { ...cred, updated_at: cred.updated_at || new Date().toISOString() };
  applyEssentialToStore(stamped);
  if (hasTauriRuntime()) {
    const epoch = sessionEpoch;
    void upsertEssentialV6(essentialV6Payload(stamped)).then((ack) => {
      if (epoch !== sessionEpoch) return;
      const persisted = applyEssentialAck(stamped, ack);
      vaultStore.essentials = vaultStore.essentials.map((e) => (e.id === stamped.id ? persisted : e));
    }).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) vaultStore.essentials = prevEssentials;
      });
    });
  }
  return stamped;
}
/** 等待 SQLCipher 真实持久化回执；失败时回滚并返回 null（供表单显式等待与报错）。 */
export async function upsertEssentialAsync(cred: EssentialCredential): Promise<EssentialCredential | null> {
  const prevEssentials = [...vaultStore.essentials];
  const stamped: EssentialCredential = { ...cred, updated_at: cred.updated_at || new Date().toISOString() };
  applyEssentialToStore(stamped);
  if (!hasTauriRuntime()) return stamped;
  const epoch = sessionEpoch;
  try {
    const ack = await upsertEssentialV6(essentialV6Payload(stamped));
    if (epoch !== sessionEpoch) return null;
    const persisted = applyEssentialAck(stamped, ack);
    vaultStore.essentials = vaultStore.essentials.map((e) => (e.id === stamped.id ? persisted : e));
    return persisted;
  } catch (err) {
    reportV6WriteFailure(err, () => {
      if (epoch === sessionEpoch) vaultStore.essentials = prevEssentials;
    });
    return null;
  }
}
export function deleteEssential(id: string): boolean {
  const prevEssentials = [...vaultStore.essentials];
  const before = vaultStore.essentials.length;
  vaultStore.essentials = vaultStore.essentials.filter((e) => e.id !== id);
  if (hasTauriRuntime() && vaultStore.essentials.length < before) {
    const epoch = sessionEpoch;
    void deleteEssentialV6(id).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) vaultStore.essentials = prevEssentials;
      });
    });
  }
  return vaultStore.essentials.length < before;
}
/** 纯本地内存投影：供原子 RPC / 批量回执路径刷新订阅列表，严禁触发二次 IPC。 */
export function projectSubscriptionLocal(sub: SubscriptionBilling): SubscriptionBilling {
  const idx = vaultStore.subscriptions.findIndex((s) => s.id === sub.id);
  if (idx >= 0) {
    vaultStore.subscriptions = vaultStore.subscriptions.map((s, i) => (i === idx ? { ...sub } : s));
  } else {
    vaultStore.subscriptions = [{ ...sub }, ...vaultStore.subscriptions];
  }
  return sub;
}
export function upsertSubscription(sub: SubscriptionBilling): SubscriptionBilling {
  const prevSubs = [...vaultStore.subscriptions];
  projectSubscriptionLocal(sub);
  if (hasTauriRuntime()) {
    const epoch = sessionEpoch;
    void upsertSubscriptionV6({
      id: sub.id,
      account_id: sub.account_id,
      display_name: sub.label || sub.platform_id || sub.account_id,
      payment_method_id: sub.payment_method_id,
      card_ref: sub.payment_method_id,
      cycle: sub.cycle,
      amount_minor: sub.amount_minor,
      currency: sub.currency,
      next_renewal_at: sub.next_renewal_at,
      auto_renew: sub.auto_renew,
      status: sub.status,
    }).then((ack) => {
      if (epoch === sessionEpoch && ack?.entity_id && ack.entity_id !== sub.id) {
        vaultStore.subscriptions = vaultStore.subscriptions.map((s) => (s.id === sub.id ? { ...s, id: ack.entity_id } : s));
      }
    }).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) vaultStore.subscriptions = prevSubs;
      });
    });
  }
  return sub;
}
export function deleteSubscription(id: string): boolean {
  const prevSubs = [...vaultStore.subscriptions];
  const before = vaultStore.subscriptions.length;
  vaultStore.subscriptions = vaultStore.subscriptions.filter((s) => s.id !== id);
  if (hasTauriRuntime() && vaultStore.subscriptions.length < before) {
    const epoch = sessionEpoch;
    void deleteSubscriptionV6(id).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) vaultStore.subscriptions = prevSubs;
      });
    });
  }
  return vaultStore.subscriptions.length < before;
}
export function upsertRegistrationTemplate(tpl: RegistrationTemplate): RegistrationTemplate {
  const prevTemplates = [...vaultStore.registrationTemplates];
  const now = new Date().toISOString();
  const stamped: RegistrationTemplate = {
    ...tpl,
    created_at: tpl.created_at ?? now,
    updated_at: now,
  };
  const idx = vaultStore.registrationTemplates.findIndex((t) => t.id === stamped.id);
  if (idx >= 0) {
    vaultStore.registrationTemplates = vaultStore.registrationTemplates.map((t, i) =>
      i === idx ? stamped : t,
    );
  } else {
    vaultStore.registrationTemplates = [stamped, ...vaultStore.registrationTemplates];
  }
  if (hasTauriRuntime()) {
    const epoch = sessionEpoch;
    void saveRegistrationTemplateV6({
      template_name: stamped.name,
    }).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) vaultStore.registrationTemplates = prevTemplates;
      });
    });
  }
  return stamped;
}
export function deleteRegistrationTemplate(id: string): boolean {
  const prevTemplates = [...vaultStore.registrationTemplates];
  const before = vaultStore.registrationTemplates.length;
  vaultStore.registrationTemplates = vaultStore.registrationTemplates.filter((t) => t.id !== id);
  if (hasTauriRuntime() && vaultStore.registrationTemplates.length < before) {
    const epoch = sessionEpoch;
    void deleteRegistrationTemplateV6(id).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) vaultStore.registrationTemplates = prevTemplates;
      });
    });
  }
  return vaultStore.registrationTemplates.length < before;
}
/** 既有账号向后兼容桥接：无损补全 platform_id / service_domain / service_subcategory */
export function resolveAccountDomainBridge(input: {
  entity_type?: string | null;
  display_name?: string | null;
  platform_id?: string | null;
  domain?: string | null;
}): AccountDomainBridge {
  const spec =
    resolvePlatformByDomainOrName(input.platform_id) ??
    resolvePlatformByDomainOrName(input.domain) ??
    resolvePlatformByDomainOrName(input.display_name);
  if (spec) {
    return {
      platform_id: spec.id,
      service_domain: spec.domain,
      service_subcategory: spec.subcategory,
    };
  }
  return mapLegacyCategoryToDomain(input.entity_type, input.platform_id ?? input.display_name);
}
export function createSeedQuickAccounts(): QuickAddAccountRecord[] {
  const now = Date.now();
  const ago = (hours: number) => new Date(now - hours * 3_600_000).toISOString();
  return [
    {
      id: "acc_gh",
      profile_id: "prof_biz",
      platform_id: "github",
      display_name: "GitHub Enterprise",
      domain: "github.com",
      service_domain: "infrastructure",
      service_subcategory: "code",
      auth_method: "password",
      login_identifier: "ops@us-core.io",
      original_login_id: "alex_gh_root",
      password_value: "K9x#AnchorVault!82",
      backup_codes: [
        { code: "GH9A-4K2M", used: true, used_at: "2026-08-12T10:20:00.000Z" },
        { code: "GH7P-8N3Q", used: true, used_at: "2026-10-04T16:45:00.000Z" },
        { code: "GH2W-5X9V", used: false },
        { code: "GH6T-1R4B", used: false },
        { code: "GH8C-3Z7L", used: false },
        { code: "GH4D-9F2H", used: false },
        { code: "GH5J-6M8K", used: false },
        { code: "GH3S-7V1N", used: false },
      ],
      password_hmac: "hmac_gh_unique_1",
      lifecycle_status: "active",
      payment_method_id: "card_1",
      linked_payment_profile_id: "prof_biz",
      totp_code: "482 910",
      last_used_at: ago(1),
      use_count: 42,
      created_at: ago(720),
    },
    {
      id: "acc_gh_oss",
      profile_id: "prof_main",
      platform_id: "github",
      display_name: "GitHub Personal OSS",
      domain: "github.com",
      service_domain: "infrastructure",
      service_subcategory: "code",
      auth_method: "passkey",
      login_identifier: "alex@personal.dev",
      original_login_id: "alex_oss",
      password_value: "P4ss#OssKey!99",
      password_hmac: "hmac_gh_oss_unique",
      lifecycle_status: "active",
      last_used_at: ago(5),
      use_count: 19,
      created_at: ago(540),
    },
    {
      id: "acc_gh_archived",
      profile_id: "prof_biz",
      platform_id: "github",
      display_name: "GitHub Legacy Archive",
      domain: "github.com",
      service_domain: "infrastructure",
      service_subcategory: "code",
      auth_method: "password",
      login_identifier: "legacy@us-core.io",
      original_login_id: "legacy_root_2023",
      password_value: "Old#Legacy!77",
      password_hmac: "hmac_gh_legacy",
      lifecycle_status: "archived",
      last_used_at: ago(4800),
      use_count: 4,
      created_at: ago(9000),
    },
    {
      id: "acc_openai_api",
      profile_id: "prof_biz",
      platform_id: "openai",
      display_name: "OpenAI API Sandbox",
      domain: "platform.openai.com",
      service_domain: "workspace",
      service_subcategory: "ai",
      auth_method: "password",
      login_identifier: "api@us-core.io",
      password_value: "Sk#OpenAiLab!44",
      password_hmac: "hmac_oai_api_unique",
      lifecycle_status: "active",
      payment_method_id: "card_3",
      linked_payment_profile_id: "prof_biz",
      last_used_at: ago(8),
      use_count: 14,
      created_at: ago(300),
    },
    {
      id: "acc_openai",
      profile_id: "prof_biz",
      platform_id: "openai",
      display_name: "OpenAI Plus",
      domain: "openai.com",
      service_domain: "workspace",
      service_subcategory: "ai",
      auth_method: "password",
      login_identifier: "lab-relay@sandbox-node.dev",
      password_value: "Oai$Studio2026#9Q",
      password_hmac: "hmac_shared_demo",
      lifecycle_status: "active",
      payment_method_id: "card_1",
      linked_payment_profile_id: "prof_biz",
      totp_code: "731 044",
      last_used_at: ago(2),
      use_count: 37,
      created_at: ago(600),
    },
    {
      id: "acc_notion_sso",
      profile_id: "prof_biz",
      platform_id: "notion",
      display_name: "Notion Workspace",
      domain: "notion.so",
      service_domain: "workspace",
      service_subcategory: "docs",
      auth_method: "sso",
      auth_provider_account_id: "acc_gh",
      login_identifier: "ops@us-core.io",
      lifecycle_status: "active",
      last_used_at: ago(3),
      use_count: 29,
      created_at: ago(500),
    },
    {
      id: "acc_cf",
      profile_id: "prof_biz",
      platform_id: "cloudflare",
      display_name: "Cloudflare Edge",
      domain: "cloudflare.com",
      service_domain: "infrastructure",
      service_subcategory: "network_domain",
      auth_method: "password",
      login_identifier: "ops@us-core.io",
      password_value: "Cf!Edge9410#Zero",
      password_hmac: "hmac_cf_unique_2",
      lifecycle_status: "active",
      payment_method_id: "card_2",
      linked_payment_profile_id: "prof_biz",
      totp_code: "190 628",
      last_used_at: ago(5),
      use_count: 24,
      created_at: ago(480),
    },
    {
      id: "acc_stripe",
      profile_id: "prof_biz",
      platform_id: "stripe",
      display_name: "Stripe Billing",
      domain: "stripe.com",
      service_domain: "finance",
      service_subcategory: "billing",
      auth_method: "password",
      login_identifier: "billing-alert@acme-infra.io",
      password_value: "Oai$Studio2026#9Q",
      password_hmac: "hmac_shared_demo",
      lifecycle_status: "active",
      payment_method_id: "card_2",
      linked_payment_profile_id: "prof_main",
      totp_code: "854 219",
      last_used_at: ago(8),
      use_count: 19,
      created_at: ago(420),
    },
    {
      id: "acc_wechat",
      profile_id: "prof_main",
      platform_id: "wechat",
      display_name: "微信主号",
      domain: "wechat.com",
      service_domain: "social",
      service_subcategory: "messaging",
      auth_method: "phone_otp",
      login_identifier: "+86 13800138000",
      password_value: "Wx#Home8821!",
      password_hmac: "hmac_wx_unique_3",
      lifecycle_status: "active",
      last_used_at: ago(4),
      use_count: 34,
      created_at: ago(900),
    },
    {
      id: "acc_bili",
      profile_id: "prof_main",
      platform_id: "bilibili",
      display_name: "Bilibili 大会员",
      domain: "bilibili.com",
      service_domain: "media",
      service_subcategory: "video",
      auth_method: "password",
      login_identifier: "+86 13800138000",
      password_value: "Bili2026@9",
      password_hmac: "hmac_bili_unique_4",
      lifecycle_status: "active",
      payment_method_id: "card_2",
      linked_payment_profile_id: "prof_main",
      last_used_at: ago(12),
      use_count: 16,
      created_at: ago(360),
    },
    {
      id: "acc_claude",
      profile_id: "prof_biz",
      platform_id: "claude",
      display_name: "Claude Pro",
      domain: "claude.ai",
      service_domain: "workspace",
      service_subcategory: "ai",
      auth_method: "email_otp",
      login_identifier: "ops@us-core.io",
      lifecycle_status: "active",
      payment_method_id: "card_1",
      linked_payment_profile_id: "prof_biz",
      last_used_at: ago(6),
      use_count: 22,
      created_at: ago(300),
    },
    {
      id: "acc_taobao",
      profile_id: "prof_main",
      platform_id: "taobao",
      display_name: "淘宝 88VIP",
      domain: "taobao.com",
      service_domain: "commerce",
      service_subcategory: "shopping",
      auth_method: "phone_otp",
      login_identifier: "+86 13800138000",
      original_login_id: "tb_alex_2018",
      lifecycle_status: "active",
      payment_method_id: "card_1",
      linked_payment_profile_id: "prof_main",
      last_used_at: ago(7),
      use_count: 14,
      created_at: ago(820),
    },
  ];
}
export function quickAddAccount(input: QuickAddAccountInput): QuickAddAccountRecord {
  const now = new Date().toISOString();
  const spec = getPlatformSpec(input.platform_id) ?? resolvePlatformByDomainOrName(input.display_name);
  const bridged = mapLegacyCategoryToDomain("platform_account", input.platform_id || input.display_name);
  const id = `acc_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
  const pwd = input.auth_method === "sso" ? undefined : input.password_value?.trim() || undefined;

  const rec: QuickAddAccountRecord = {
    id,
    profile_id: input.profile_id || vaultStore.profiles[0]?.id || "prof_main",
    platform_id: spec?.id ?? (input.platform_id || input.display_name.toLowerCase().replace(/[^a-z0-9]+/g, "-")),
    display_name: input.display_name.trim() || spec?.display_name || "New Account",
    domain: input.domain?.trim() || spec?.domains[0] || "",
    service_domain: input.service_domain ?? spec?.domain ?? bridged.service_domain,
    service_subcategory: input.service_subcategory ?? spec?.subcategory ?? bridged.service_subcategory,
    auth_method: input.auth_method,
    auth_provider_account_id: input.auth_method === "sso" ? input.auth_provider_account_id : undefined,
    login_identifier: input.login_identifier?.trim() || undefined,
    password_value: hasTauriRuntime() ? undefined : pwd,
    password_hmac: pwd ? (hasTauriRuntime() ? `sealed:${id}` : `preview_${id}`) : undefined,
    original_login_id: input.original_login_id?.trim() || undefined,
    lifecycle_status: "active",
    backup_codes: input.backup_codes,
    payment_method_id: input.payment_method_id || undefined,
    linked_payment_profile_id: input.profile_id || "prof_main",
    account_region: input.account_region?.trim() || undefined,
    kyc_identity_id: input.kyc_identity_id?.trim() || undefined,
    platform_uid: input.platform_uid?.trim() || undefined,
    org_workspace_id: input.org_workspace_id?.trim() || undefined,
    passkey_device: input.passkey_device?.trim() || undefined,
    recovery_key_single: input.recovery_key_single?.trim() || undefined,
    needs_credentials: input.needs_credentials,
    last_used_at: now,
    use_count: 1,
    created_at: now,
  };

  const prevAccounts = [...vaultStore.quickAccounts];
  const prevSubs = [...vaultStore.subscriptions];
  vaultStore.quickAccounts = [rec, ...vaultStore.quickAccounts];

  const pendingBilling =
    input.billing && input.billing.amount_minor > 0
      ? {
          id: `sub_${id}`,
          account_id: id,
          payment_method_id: input.payment_method_id,
          platform_id: rec.platform_id,
          service_domain: rec.service_domain,
          service_subcategory: rec.service_subcategory,
          label: rec.display_name,
          cycle: input.billing.cycle,
          amount_minor: input.billing.amount_minor,
          currency: input.billing.currency,
          next_renewal_at: isoDaysFromNow(input.billing.cycle === "yearly" ? 365 : 30),
          auto_renew: input.billing.auto_renew ?? true,
          status: "active" as const,
        }
      : null;

  if (hasTauriRuntime()) {
    const epoch = sessionEpoch;
    void quickAddAccountV6({
      display_name: rec.display_name,
      profile_id: rec.profile_id,
      platform_id: rec.platform_id,
      domain: rec.domain || undefined,
      service_domain: rec.service_domain,
      service_subcategory: rec.service_subcategory,
      auth_method: rec.auth_method,
      auth_provider_account_id: rec.auth_provider_account_id,
      login_identifier: rec.login_identifier,
      original_login_id: rec.original_login_id,
      password_value: pwd,
      totp_seed_input: input.totp_seed_input?.trim() || undefined,
      backup_codes: rec.backup_codes?.map((c) => c.code),
      recovery_key_single: rec.recovery_key_single,
      payment_method_id: rec.payment_method_id,
      account_region: rec.account_region,
      kyc_identity_id: rec.kyc_identity_id,
      platform_uid: rec.platform_uid,
      org_workspace_id: rec.org_workspace_id,
      passkey_device: rec.passkey_device,
      needs_credentials: rec.needs_credentials,
    })
      .then((ack) => {
        if (epoch !== sessionEpoch) return;
        const realId = ack?.entity_id || id;
        if (realId !== id) {
          vaultStore.quickAccounts = vaultStore.quickAccounts.map((a) =>
            a.id === id ? { ...a, id: realId, password_hmac: pwd ? `sealed:${realId}` : a.password_hmac } : a,
          );
        }
        if (pendingBilling) {
          upsertSubscription({ ...pendingBilling, id: `sub_${realId}`, account_id: realId });
        }
      })
      .catch((err) => {
        reportV6WriteFailure(err, () => {
          if (epoch === sessionEpoch) {
            vaultStore.quickAccounts = prevAccounts;
            vaultStore.subscriptions = prevSubs;
          }
        });
      });
  } else if (pendingBilling) {
    upsertSubscription(pendingBilling);
  }
  return rec;
}
export async function quickAddAccountAsync(input: QuickAddAccountInput): Promise<QuickAddAccountRecord> {
  const now = new Date().toISOString();
  const spec = getPlatformSpec(input.platform_id) ?? resolvePlatformByDomainOrName(input.display_name);
  const bridged = mapLegacyCategoryToDomain("platform_account", input.platform_id || input.display_name);
  const id = `acc_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
  const pwd = input.auth_method === "sso" ? undefined : input.password_value?.trim() || undefined;

  const rec: QuickAddAccountRecord = {
    id,
    profile_id: input.profile_id || vaultStore.profiles[0]?.id || "prof_main",
    platform_id: spec?.id ?? (input.platform_id || input.display_name.toLowerCase().replace(/[^a-z0-9]+/g, "-")),
    display_name: input.display_name.trim() || spec?.display_name || "New Account",
    domain: input.domain?.trim() || spec?.domains[0] || "",
    service_domain: input.service_domain ?? spec?.domain ?? bridged.service_domain,
    service_subcategory: input.service_subcategory ?? spec?.subcategory ?? bridged.service_subcategory,
    auth_method: input.auth_method,
    auth_provider_account_id: input.auth_method === "sso" ? input.auth_provider_account_id : undefined,
    login_identifier: input.login_identifier?.trim() || undefined,
    password_value: hasTauriRuntime() ? undefined : pwd,
    password_hmac: pwd ? (hasTauriRuntime() ? `sealed:${id}` : `preview_${id}`) : undefined,
    original_login_id: input.original_login_id?.trim() || undefined,
    lifecycle_status: "active",
    backup_codes: input.backup_codes,
    payment_method_id: input.payment_method_id || undefined,
    linked_payment_profile_id: input.profile_id || "prof_main",
    last_used_at: now,
    use_count: 1,
    created_at: now,
  };

  const pendingBilling: SubscriptionBilling | null =
    input.billing && input.billing.amount_minor > 0
      ? {
          id: `sub_${id}`,
          account_id: id,
          platform_id: rec.platform_id,
          label: `${rec.display_name} 订阅`,
          cycle: input.billing.cycle,
          amount_minor: input.billing.amount_minor,
          currency: input.billing.currency,
          auto_renew: input.billing.auto_renew ?? true,
          next_renewal_at: new Date(Date.now() + 30 * 86_400_000).toISOString().slice(0, 10),
          payment_method_id: input.payment_method_id,
          service_domain: rec.service_domain,
          service_subcategory: rec.service_subcategory,
          status: "active",
        }
      : null;

  const prevAccounts = vaultStore.quickAccounts;
  const prevSubs = vaultStore.subscriptions;
  const epoch = sessionEpoch;

  if (hasTauriRuntime()) {
    try {
      const ack = await quickAddAccountV6({
      display_name: rec.display_name,
      profile_id: rec.profile_id,
      platform_id: rec.platform_id,
      domain: rec.domain || undefined,
      service_domain: rec.service_domain,
      service_subcategory: rec.service_subcategory,
      auth_method: rec.auth_method,
      auth_provider_account_id: rec.auth_provider_account_id,
      login_identifier: rec.login_identifier,
      original_login_id: rec.original_login_id,
      password_value: pwd,
      totp_seed_input: input.totp_seed_input?.trim() || undefined,
      backup_codes: rec.backup_codes?.map((c) => c.code),
      recovery_key_single: rec.recovery_key_single,
      payment_method_id: rec.payment_method_id,
      account_region: rec.account_region,
      kyc_identity_id: rec.kyc_identity_id,
      platform_uid: rec.platform_uid,
      org_workspace_id: rec.org_workspace_id,
      passkey_device: rec.passkey_device,
      needs_credentials: rec.needs_credentials,
    });
      if (epoch !== sessionEpoch) return rec;
      const committedId = ack?.entity_id || rec.id;
      const committedRec: QuickAddAccountRecord = { ...rec, id: committedId };
      vaultStore.quickAccounts = [committedRec, ...vaultStore.quickAccounts.filter((x) => x.id !== committedId)];
      if (pendingBilling) {
        upsertSubscription({ ...pendingBilling, id: `sub_${committedId}`, account_id: committedId });
      }
      return committedRec;
    } catch (err) {
      if (epoch === sessionEpoch) {
        vaultStore.quickAccounts = prevAccounts;
        vaultStore.subscriptions = prevSubs;
      }
      throw err;
    }
  }

  vaultStore.quickAccounts = [rec, ...vaultStore.quickAccounts];
  if (pendingBilling) {
    upsertSubscription(pendingBilling);
  }
  return rec;
}

export async function completeQuickSetup(payload: QuickSetupPayload): Promise<void> {
  const main = vaultStore.profiles.find((p) => p.is_default) ?? vaultStore.profiles[0];
  const name = payload.profile_name.trim() || "主档案";
  let profileId = main?.id ?? "prof_main";

  if (hasTauriRuntime()) {
    const ack = await completeQuickSetupV6({
      display_name: name,
      profile_id: profileId,
      default_currency: payload.default_currency,
      primary_contact: payload.primary_contact?.trim() || undefined,
      masking_mode: payload.masking_mode,
    });
    if (ack?.capability) profileId = ack.capability;
  }

  const nextProf = {
    id: profileId,
    name,
    is_default: true,
    default_currency: payload.default_currency,
    accent_color: main?.accent_color ?? "#D4B476",
    ext_fields: {
      ...(main?.ext_fields ?? {}),
      ...(payload.primary_contact ? { primary_contact: payload.primary_contact.trim() } : {}),
    },
  };
  if (hasTauriRuntime()) {
    const rest = vaultStore.profiles.filter((p) => p.id !== profileId).map((p) => ({ ...p, is_default: false }));
    vaultStore.profiles = [nextProf, ...rest];
  } else {
    upsertProfile(nextProf);
  }

  for (const pid of payload.selected_platform_ids) {
    const exists = vaultStore.quickAccounts.some(
      (a) => a.platform_id === pid && a.profile_id === profileId,
    );
    if (exists) continue;
    const spec = getPlatformSpec(pid);
    if (!spec) continue;
    await quickAddAccountAsync({
      profile_id: profileId,
      platform_id: spec.id,
      display_name: spec.display_name,
      domain: spec.domains[0],
      auth_method: spec.auth_methods.includes("phone_otp") && spec.identifier_type === "phone" ? "phone_otp" : "password",
      login_identifier: payload.primary_contact?.trim() || undefined,
    });
  }
  vaultStore.initialized = true;
}
export function getScopedQuickAccounts(profileId: "all" | string): QuickAddAccountRecord[] {
  const nowMs = Date.now();
  return vaultStore.quickAccounts
    .filter((a) => a.lifecycle_status !== "archived" && a.lifecycle_status !== "deleted_upstream")
    .filter((a) => profileId === "all" || a.profile_id === profileId)
    .sort((a, b) => {
      const da = Math.max(0, (nowMs - Date.parse(a.last_used_at)) / 86_400_000);
      const db = Math.max(0, (nowMs - Date.parse(b.last_used_at)) / 86_400_000);
      const sa = a.use_count * Math.pow(0.5, da / 14);
      const sb = b.use_count * Math.pow(0.5, db / 14);
      return sb - sa;
    });
}
export function getScopedEssentials(profileId: "all" | string): EssentialCredential[] {
  return vaultStore.essentials.filter((e) => profileId === "all" || e.profile_id === profileId);
}
export function computeVaultSecurityAudit(
  profileId: "all" | string = "all",
  lang: "zh" | "en" = "zh",
): SecurityAuditReport {
  const scopedAccounts = vaultStore.quickAccounts.filter(
    (a) =>
      a.lifecycle_status !== "archived" &&
      a.lifecycle_status !== "deleted_upstream" &&
      (profileId === "all" || a.profile_id === profileId),
  );
  const cardEntities = vaultStore.entities.filter(
    (e) => normalizeEntityType(e.entity_type) === "card",
  );
  const cards =
    cardEntities.length > 0
      ? cardEntities.map((c) => ({
          id: c.id,
          display_name: c.display_name,
          status: c.status === "archived" || c.status === "banned" ? "expired" : c.status,
        }))
      : hasTauriRuntime()
        ? []
        : [
            { id: "card_1", display_name: "Mercury Visa •••• 4821", exp_year: 2028, exp_month: 8, status: "active" },
            { id: "card_2", display_name: "Brex MC •••• 9104", exp_year: 2025, exp_month: 8, status: "expired" },
          ];

  return runSecurityAudit({
    accounts: scopedAccounts.map((a) => ({
      id: a.id,
      display_name: a.display_name,
      platform_id: a.platform_id,
      profile_id: a.profile_id,
      password_value: a.password_value,
      password_hmac: a.password_hmac,
      linked_payment_profile_id: a.linked_payment_profile_id,
      linked_contact_profile_id: a.linked_contact_profile_id,
    })),
    cards,
    lang,
  });
}
export interface QuickFieldHistoryRecord {
  id: string;
  account_id: string;
  field_label: string;
  old_value: string;
  new_value: string;
  changed_at: string;
  kind: "password" | "rebind" | "lifecycle" | "note";
}
export function createSeedQuickFieldHistory(): QuickFieldHistoryRecord[] {
  return [
    {
      id: "qfh_1",
      account_id: "acc_gh",
      field_label: "登录密码",
      old_value: "Gh#Legacy2025!41",
      new_value: "K9x#Vault2026!82",
      changed_at: "2026-09-18T08:30:00Z",
      kind: "password",
    },
    {
      id: "qfh_2",
      account_id: "acc_gh",
      field_label: "登录密码",
      old_value: "Root@2024Git99",
      new_value: "Gh#Legacy2025!41",
      changed_at: "2025-11-04T14:12:00Z",
      kind: "password",
    },
    {
      id: "qfh_3",
      account_id: "acc_openai",
      field_label: "扣款支付卡",
      old_value: "Brex MC •••• 9104",
      new_value: "Mercury Visa •••• 4821",
      changed_at: "2026-11-01T09:00:00Z",
      kind: "rebind",
    },
  ];
}
export function createSeedRecoveryNotes(): Record<string, string> {
  return {
    acc_gh: "2024-03 企业席位首单尾号 4821 · 原始绑定邮箱 ops@us-core.io · 启用硬件 YubiKey 备援",
    acc_openai: "2025-01 首笔 Plus 账单尾号 4821 · 账单邮编 94107",
  };
}
export function setVaultSubView(view: "directory" | "ledger" | "graph"): void {
  vaultStore.vaultSubView = view;
}
export function getAccountFieldHistory(accountId: string): QuickFieldHistoryRecord[] {
  return vaultStore.quickFieldHistory
    .filter((h) => h.account_id === accountId)
    .sort((a, b) => Date.parse(b.changed_at) - Date.parse(a.changed_at));
}
export function updateRecoveryNote(accountId: string, note: string): void {
  vaultStore.recoveryNotes = {
    ...vaultStore.recoveryNotes,
    [accountId]: note,
  };
}
export function rebindQuickAccount(
  accountId: string,
  target: { profileId?: string; paymentMethodId?: string },
): { undo: () => void; summary: string } | null {
  const idx = vaultStore.quickAccounts.findIndex((a) => a.id === accountId);
  if (idx < 0) return null;
  const prev = vaultStore.quickAccounts[idx];
  const next: QuickAddAccountRecord = { ...prev };
  const changes: string[] = [];
  const histEntries: QuickFieldHistoryRecord[] = [];
  const now = new Date().toISOString();

  if (target.profileId && target.profileId !== prev.profile_id) {
    const oldProf = vaultStore.profiles.find((p) => p.id === prev.profile_id)?.name ?? prev.profile_id;
    const newProf = vaultStore.profiles.find((p) => p.id === target.profileId)?.name ?? target.profileId;
    next.profile_id = target.profileId;
    changes.push(`档案 → ${newProf}`);
    histEntries.push({
      id: `qfh_${Date.now().toString(36)}_p`,
      account_id: accountId,
      field_label: "归属档案",
      old_value: oldProf,
      new_value: newProf,
      changed_at: now,
      kind: "rebind",
    });
  }

  if (target.paymentMethodId && target.paymentMethodId !== prev.payment_method_id) {
    const oldCard = prev.payment_method_id || "未绑定";
    next.payment_method_id = target.paymentMethodId;
    changes.push(`扣款卡 → ${target.paymentMethodId}`);
    histEntries.push({
      id: `qfh_${Date.now().toString(36)}_c`,
      account_id: accountId,
      field_label: "扣款支付卡",
      old_value: oldCard,
      new_value: target.paymentMethodId,
      changed_at: now,
      kind: "rebind",
    });
  }

  if (changes.length === 0) return null;

  const updatedList = [...vaultStore.quickAccounts];
  updatedList[idx] = next;
  vaultStore.quickAccounts = updatedList;
  vaultStore.quickFieldHistory = [...histEntries, ...vaultStore.quickFieldHistory];

  // Sync subscription payment_method_id if present
  const prevSubs = vaultStore.subscriptions.map((s) => ({ ...s }));
  if (target.paymentMethodId) {
    vaultStore.subscriptions = vaultStore.subscriptions.map((s) =>
      s.account_id === accountId ? { ...s, payment_method_id: target.paymentMethodId } : s,
    );
  }

  const histIds = new Set(histEntries.map((h) => h.id));
  const rollbackLocal = () => {
    vaultStore.quickAccounts = vaultStore.quickAccounts.map((a) => (a.id === accountId ? prev : a));
    vaultStore.quickFieldHistory = vaultStore.quickFieldHistory.filter((h) => !histIds.has(h.id));
    vaultStore.subscriptions = prevSubs;
  };
  if (hasTauriRuntime()) {
    const epoch = sessionEpoch;
    const ops: Promise<unknown>[] = [];
    if (target.profileId && target.profileId !== prev.profile_id) {
      ops.push(
        updateEntityFieldV6({
          entity_id: accountId,
          field_path: "profile_id",
          new_value: target.profileId,
        }),
      );
    }
    if (target.paymentMethodId && target.paymentMethodId !== prev.payment_method_id) {
      ops.push(
        updateEntityFieldV6({
          entity_id: accountId,
          field_path: "payment_method_id",
          new_value: target.paymentMethodId,
        }),
      );
    }
    if (ops.length > 0) {
      void Promise.all(ops).catch((err) => {
        reportV6WriteFailure(err, () => {
          if (epoch === sessionEpoch) rollbackLocal();
        });
      });
    }
  }
  const undo = () => {
    rollbackLocal();
    if (hasTauriRuntime()) {
      if (target.profileId && target.profileId !== prev.profile_id) {
        void updateEntityFieldV6({ entity_id: accountId, field_path: "profile_id", new_value: prev.profile_id }).catch(() => {});
      }
      if (target.paymentMethodId && target.paymentMethodId !== prev.payment_method_id) {
        void updateEntityFieldV6({ entity_id: accountId, field_path: "payment_method_id", new_value: prev.payment_method_id ?? "" }).catch(() => {});
      }
    }
  };

  return {
    undo,
    summary: `${prev.display_name} · ${changes.join(" / ")}`,
  };
}
export function toggleBackupCodeUsed(
  accountId: string,
  codeIndex: number,
): { remaining: number; total: number } | null {
  const idx = vaultStore.quickAccounts.findIndex((a) => a.id === accountId);
  if (idx < 0) return null;
  const acc = vaultStore.quickAccounts[idx];
  const codes = [...(acc.backup_codes ?? [])];
  if (codeIndex < 0 || codeIndex >= codes.length) return null;
  const cur = codes[codeIndex];
  codes[codeIndex] = {
    ...cur,
    used: !cur.used,
    used_at: !cur.used ? new Date().toISOString() : undefined,
  };
  const prevAccounts = [...vaultStore.quickAccounts];
  const updated = [...vaultStore.quickAccounts];
  updated[idx] = { ...acc, backup_codes: codes };
  vaultStore.quickAccounts = updated;
  const remaining = codes.filter((c) => !c.used).length;
  if (hasTauriRuntime()) {
    const epoch = sessionEpoch;
    void toggleBackupCodeUsedV6({
      backup_code_ref: `${accountId}:${codeIndex}`,
      used: codes[codeIndex].used,
    }).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) vaultStore.quickAccounts = prevAccounts;
      });
    });
  }
  return { remaining, total: codes.length };
}
export function addBackupCodes(accountId: string, rawText: string): number {
  const idx = vaultStore.quickAccounts.findIndex((a) => a.id === accountId);
  if (idx < 0) return 0;
  const lines = rawText
    .split(/[\r\n,;]+/)
    .map((s) => s.trim())
    .filter((s) => s.length >= 4);
  if (lines.length === 0) return 0;
  const acc = vaultStore.quickAccounts[idx];
  const existing = acc.backup_codes ?? [];
  const existingSet = new Set(existing.map((c) => c.code));
  const added = lines
    .filter((code) => !existingSet.has(code))
    .map((code) => ({ code, used: false }));
  if (added.length === 0) return 0;
  const prevAccounts = [...vaultStore.quickAccounts];
  const merged = [...existing, ...added];
  const updated = [...vaultStore.quickAccounts];
  updated[idx] = { ...acc, backup_codes: merged };
  vaultStore.quickAccounts = updated;
  if (hasTauriRuntime()) {
    const epoch = sessionEpoch;
    void updateEntityFieldV6({
      entity_id: accountId,
      field_path: "backup_codes",
      new_value: JSON.stringify(merged.map((c) => c.code)),
    }).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) vaultStore.quickAccounts = prevAccounts;
      });
    });
  }
  return added.length;
}
export function setLifecycleStatus(
  accountId: string,
  status: AccountLifecycleStatus,
  appealCooldownUntil?: string,
): void {
  const idx = vaultStore.quickAccounts.findIndex((a) => a.id === accountId);
  if (idx < 0) return;
  const prevAccounts = [...vaultStore.quickAccounts];
  const prevHistory = [...vaultStore.quickFieldHistory];
  const prev = vaultStore.quickAccounts[idx];
  const updated = [...vaultStore.quickAccounts];
  updated[idx] = {
    ...prev,
    lifecycle_status: status,
    appeal_cooldown_until: status === "appealing" ? (appealCooldownUntil ?? prev.appeal_cooldown_until) : undefined,
  };
  vaultStore.quickAccounts = updated;
  vaultStore.quickFieldHistory = [
    {
      id: `qfh_${Date.now().toString(36)}_lc`,
      account_id: accountId,
      field_label: "生命周期状态",
      old_value: prev.lifecycle_status,
      new_value: status,
      changed_at: new Date().toISOString(),
      kind: "lifecycle",
    },
    ...vaultStore.quickFieldHistory,
  ];
  if (hasTauriRuntime()) {
    const epoch = sessionEpoch;
    void setLifecycleStatusV6({
      entity_id: accountId,
      status: mapLifecycleToRiskStatus(status),
    }).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) {
          vaultStore.quickAccounts = prevAccounts;
          vaultStore.quickFieldHistory = prevHistory;
        }
      });
    });
  }
}
export function getArchivedOrTrashedAccounts(
  profileId: "all" | string,
  bucket: "archived" | "trash",
): QuickAddAccountRecord[] {
  return vaultStore.quickAccounts
    .filter((a) => profileId === "all" || a.profile_id === profileId)
    .filter((a) =>
      bucket === "archived"
        ? a.lifecycle_status === "archived"
        : a.lifecycle_status === "deleted_upstream",
    );
}
export function getAccountSubscription(accountId: string): SubscriptionBilling | undefined {
  return vaultStore.subscriptions.find((s) => s.account_id === accountId);
}
export function getScopedLedgerReport(
  profileId: "all" | string = "all",
  targetCurrency: CurrencyCode = "CNY",
): BillingLedgerReport {
  const scopedIds = new Set(
    vaultStore.quickAccounts
      .filter((a) => profileId === "all" || a.profile_id === profileId)
      .map((a) => a.id),
  );
  const subs =
    profileId === "all"
      ? vaultStore.subscriptions
      : vaultStore.subscriptions.filter((s) => scopedIds.has(s.account_id));

  const accountMetaById: Record<string, { display_name?: string; platform_id?: string; service_domain?: ServiceDomain; service_subcategory?: ServiceSubcategory }> = {};
  for (const a of vaultStore.quickAccounts) {
    accountMetaById[a.id] = {
      display_name: a.display_name,
      platform_id: a.platform_id,
      service_domain: a.service_domain,
      service_subcategory: a.service_subcategory,
    };
  }
  return buildBillingLedger(subs, { targetCurrency, accountMetaById });
}
export type EditableAccountField =
  | "display_name"
  | "login_identifier"
  | "password_value"
  | "original_login_id"
  | "recovery_key_single"
  | "account_region"
  | "kyc_identity_id"
  | "platform_uid"
  | "org_workspace_id"
  | "passkey_device"
  | "note";
export function getSiblingAccounts(
  accountId: string,
  profileId: "all" | string = "all",
): QuickAddAccountRecord[] {
  const target = vaultStore.quickAccounts.find((a) => a.id === accountId);
  if (!target) return [];
  const key = (target.platform_id || target.domain || "").toLowerCase();
  return vaultStore.quickAccounts.filter((a) => {
    if (a.lifecycle_status === "archived" || a.lifecycle_status === "deleted_upstream") return false;
    if (profileId !== "all" && a.profile_id !== profileId) return false;
    const k = (a.platform_id || a.domain || "").toLowerCase();
    return Boolean(key) && k === key;
  });
}
export function updateEntityField(
  accountId: string,
  field: EditableAccountField,
  nextValue: string,
): boolean {
  const idx = vaultStore.quickAccounts.findIndex((a) => a.id === accountId);
  if (idx < 0) return false;
  const prev = vaultStore.quickAccounts[idx];

  if (field === "note") {
    const oldNote = vaultStore.recoveryNotes[accountId] ?? "";
    if (oldNote === nextValue) return false;
    const prevNotes = { ...vaultStore.recoveryNotes };
    const prevHist = [...vaultStore.quickFieldHistory];
    vaultStore.recoveryNotes = { ...vaultStore.recoveryNotes, [accountId]: nextValue };
    vaultStore.quickFieldHistory = [
      {
        id: `qfh_${Date.now().toString(36)}_note`,
        account_id: accountId,
        field_label: "备注",
        old_value: oldNote,
        new_value: nextValue,
        changed_at: new Date().toISOString(),
        kind: "note",
      },
      ...vaultStore.quickFieldHistory,
    ];
    if (hasTauriRuntime()) {
      const epoch = sessionEpoch;
      void updateEntityFieldV6({
        entity_id: accountId,
        field_path: "note",
        new_value: nextValue,
      }).catch((err) => {
        reportV6WriteFailure(err, () => {
          if (epoch === sessionEpoch) {
            vaultStore.recoveryNotes = prevNotes;
            vaultStore.quickFieldHistory = prevHist;
          }
        });
      });
    }
    return true;
  }

  const oldVal = String(prev[field] ?? "");
  if (oldVal === nextValue) return false;

  const prevAccounts = [...vaultStore.quickAccounts];
  const prevHistory = [...vaultStore.quickFieldHistory];
  const updated = [...vaultStore.quickAccounts];
  updated[idx] = { ...prev, [field]: nextValue };
  vaultStore.quickAccounts = updated;

  const labelMap: Record<Exclude<EditableAccountField, "note">, string> = {
    display_name: "账号称呼",
    login_identifier: "登录标识",
    password_value: "主密码",
    original_login_id: "原始登录名",
    recovery_key_single: "恢复密钥",
    account_region: "账号地区",
    kyc_identity_id: "实名档案",
    platform_uid: "平台 UID",
    org_workspace_id: "组织 ID",
    passkey_device: "Passkey 设备",
  };
  vaultStore.quickFieldHistory = [
    {
      id: `qfh_${Date.now().toString(36)}_${field}`,
      account_id: accountId,
      field_label: labelMap[field],
      old_value: oldVal,
      new_value: nextValue,
      changed_at: new Date().toISOString(),
      kind: field === "password_value" ? "password" : "note",
    },
    ...vaultStore.quickFieldHistory,
  ];
  if (hasTauriRuntime() && field !== "recovery_key_single") {
    const epoch = sessionEpoch;
    void updateEntityFieldV6({
      entity_id: accountId,
      field_path: field,
      new_value: nextValue,
    }).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) {
          vaultStore.quickAccounts = prevAccounts;
          vaultStore.quickFieldHistory = prevHistory;
        }
      });
    });
  }
  return true;
}
export function updateRecoveryKeySingle(accountId: string, nextKey: string): boolean {
  const prevAccounts = [...vaultStore.quickAccounts];
  const prevHistory = [...vaultStore.quickFieldHistory];
  const trimmed = nextKey.trim();
  const ok = updateEntityField(accountId, "recovery_key_single", trimmed);
  if (ok && hasTauriRuntime() && trimmed.length > 0) {
    const epoch = sessionEpoch;
    void updateRecoveryKeySingleV6({
      entity_id: accountId,
      recovery_key: trimmed,
    }).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) {
          vaultStore.quickAccounts = prevAccounts;
          vaultStore.quickFieldHistory = prevHistory;
        }
      });
    });
  }
  return ok;
}

/** 纯浏览器预览态卡片选项（仅 `!hasTauriRuntime()` 使用；Tauri 桌面生产态 100% 消费 `vaultStore.hydratedCards`）。 */
export function createPreviewCardOptions(): Array<{ id: string; label: string; profileId: string; expired: boolean }> {
  return [
    { id: "card_1", label: "Mercury Visa •••• 4821", profileId: "prof_main", expired: false },
    { id: "card_2", label: "Brex Corporate MC •••• 9104", profileId: "prof_main", expired: true },
    { id: "card_3", label: "Wise Business •••• 3309", profileId: "prof_biz", expired: false },
  ];
}

export function createPreviewIdentityOptions(): Array<{ id: string; labelZh: string; labelEn: string }> {
  return [
    { id: "id_cn_main", labelZh: "居民身份证 · 主档案", labelEn: "National ID · Primary" },
    { id: "id_passport_main", labelZh: "护照 · 跨境实名", labelEn: "Passport · Global KYC" },
    { id: "id_us_llc", labelZh: "美国公司 EIN · 独立业务", labelEn: "US LLC EIN · Business" },
  ];
}

export function createPreviewVaultCards(): Array<{
  id: string;
  profileId: string;
  bank: string;
  last4: string;
  expiry: string;
  cvv: string;
  holder: string;
  physicalState: "normal" | "expired";
}> {
  return [
    { id: "card_1", profileId: "prof_main", bank: "Mercury Visa", last4: "4821", expiry: "09/28", cvv: "842", holder: "ALEX CHEN", physicalState: "normal" },
    { id: "card_2", profileId: "prof_main", bank: "Brex Corporate MC", last4: "9104", expiry: "04/26", cvv: "319", holder: "ALEX CHEN", physicalState: "expired" },
    { id: "card_3", profileId: "prof_biz", bank: "Wise Business", last4: "3309", expiry: "11/29", cvv: "507", holder: "US CORE LLC", physicalState: "normal" },
  ];
}

export function createPreviewOverviewStripCards(): Array<{
  id: string;
  profileId: string;
  bankName: string;
  tail4: string;
  exp: string;
  cvv: string;
  zip: string;
  holder: string;
  network: "VISA" | "MC" | "AMEX" | "UNIONPAY" | "CARD";
  material: "obsidian" | "champagne" | "sapphire";
  physicalState: "normal" | "expired";
}> {
  return [
    { id: "card_1", profileId: "prof_main", bankName: "Mercury Visa", tail4: "4821", exp: "08/28", cvv: "739", zip: "94107", holder: "ALEX CHEN", network: "VISA", material: "obsidian", physicalState: "normal" },
    { id: "card_2", profileId: "prof_main", bankName: "Brex Corporate MC", tail4: "9104", exp: "08/25", cvv: "412", zip: "10013", holder: "ALEX CHEN", network: "MC", material: "champagne", physicalState: "expired" },
    { id: "card_3", profileId: "prof_biz", bankName: "Wise Business Visa", tail4: "3309", exp: "11/27", cvv: "865", zip: "94105", holder: "US CORE OPS", network: "VISA", material: "sapphire", physicalState: "normal" },
  ];
}
