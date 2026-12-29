/** Anchor Vault · 注册防撞车/模板/落库、邮箱账单原子同步与 V6 IPC 列表桥接。 */
import { hasTauriRuntime, reportV6WriteFailure, sessionEpoch, vaultStore, bootstrap, invokeCommand, doResetStore } from "./coreState.svelte";
import { createPreviewMailMessages } from "./mailActions.svelte";
import { projectSubscriptionLocal, upsertSubscription, upsertRegistrationTemplate } from "./v6SeedsAndCrud.svelte";
import { getPlatformSpec, resolvePlatformByDomainOrName } from "../../registry/platformRegistry";
import { registerNativeClipboardClearHandler } from "../clipboardLease.svelte";
import { appState, registerMaskingModeSyncHandler, setMaskingMode, setSecurityStatus } from "../appState.svelte";
import { quickAddAccountV6, clearClipboardNowV6, mapV6EssentialItem, mapV6ProfileItem, mapV6SubscriptionItem, mapV6TemplateItem, registerV6CryptoLockedHook, syncMailBillingAndCreateAccountV6, toRustV6MaskingMode, v6ListEssentials, v6ListProfiles, v6ListRegistrationTemplates, v6ListSubscriptions, v6RunSecurityAudit, v6SetCustomFxRates, v6SetMaskingMode, v6UpdateLifecyclePrefs, deriveMailBillingMetadataFromMessage } from "../../ipc/v6Bridge";
import type { AccountLifecycleStatus, CurrencyCode, ServiceDomain, ServiceSubcategory, PhoneLineType, RegisterFieldKey, RegistrationTemplate, QuickAddAccountRecord, SubscriptionBilling, MailMessage, VaultSecurityStatus, ImportRollbackBatchResponse } from "../../types";
import type { MailBillingMetadata, V6CapabilityAck, V6EssentialListResponse, V6LifecyclePrefsRequest, V6LifecyclePrefsResponse, V6MaskingModeResponse, V6ProfileListResponse, V6RustMaskingMode, V6SubscriptionListResponse, V6TemplateListResponse } from "../../ipc/v6Bridge";
import { formatDisambiguatedCurrency } from "../../vault/currencyDisplay";
export interface RegistrationDraftInput {
  platformId: string;
  platformName: string;
  domain: string;
  serviceDomain: ServiceDomain;
  serviceSubcategory: ServiceSubcategory;
  profileId: string;
  authMethod: "password" | "sso" | "phone_otp" | "email_otp" | "passkey";
  authProviderAccountId?: string;
  loginIdentifier: string;
  originalLoginId?: string;
  passwordValue: string;
  paymentMethodId?: string;
  billingCycle?: "monthly" | "quarterly" | "yearly" | "one_time";
  billingAmountMinor?: number;
  billingCurrency?: CurrencyCode;
  nextRenewalAt?: string;
  proxyNodeLabel?: string;
  billingAddress?: string;
  backupCodesRaw?: string;
  note?: string;
  clonedFromAccountId?: string;
  phoneLineType?: PhoneLineType;
  phoneEntityId?: string;
  kycIdentityId?: string;
  accountRegion?: string;
  platformUid?: string;
  orgWorkspaceId?: string;
  passkeyDevice?: string;
  recoveryKeySingle?: string;
  paymentPin?: string;
}
export interface RegistrationCollisionItem {
  id: string;
  level: "block" | "warn";
  kind:
    | "same_platform_duplicate"
    | "cross_profile"
    | "expired_card"
    | "password_reuse"
    | "voip_phone_blocked"
    | "kyc_identity_missing";
  title_zh: string;
  title_en: string;
  detail_zh: string;
  detail_en: string;
  sourceEntityId?: string;
  sourceLifecycle?: AccountLifecycleStatus;
}
const PREVIEW_CARD_PROFILE_MAP: Record<string, { profileId: string; label: string; expired?: boolean; platformId?: string }> = {
  card_1: { profileId: "prof_main", label: "Mercury Visa •••• 4821", platformId: "mercury" },
  card_2: { profileId: "prof_main", label: "Brex Corporate MC •••• 9104", expired: true },
  card_3: { profileId: "prof_biz", label: "Wise Business •••• 3309" },
};

function resolveCardMeta(cardId: string): { profileId: string; label: string; expired?: boolean } | undefined {
  const real = vaultStore.hydratedCards.find((c) => c.id === cardId);
  if (real) {
    return { profileId: real.profile_id, label: `${real.bank_name} •••• ${real.last4}`, expired: real.expired };
  }
  if (hasTauriRuntime()) return undefined;
  return PREVIEW_CARD_PROFILE_MAP[cardId];
}
export function checkRegistrationCollisions(
  draft: RegistrationDraftInput,
): RegistrationCollisionItem[] {
  const issues: RegistrationCollisionItem[] = [];
  const login = draft.loginIdentifier.trim().toLowerCase();
  const pKey = (draft.platformId || draft.domain || "").toLowerCase();

  if (login && pKey) {
    const dup = vaultStore.quickAccounts.find((a) => {
      const ak = (a.platform_id || a.domain || "").toLowerCase();
      return ak === pKey && (a.login_identifier ?? "").trim().toLowerCase() === login;
    });
    if (dup) {
      const stateZh =
        dup.lifecycle_status === "archived"
          ? "已归档"
          : dup.lifecycle_status === "deleted_upstream"
            ? "已注销"
            : dup.lifecycle_status === "appealing"
              ? "申诉中"
              : "活跃";
      issues.push({
        id: `col_dup_${dup.id}`,
        level: "block",
        kind: "same_platform_duplicate",
        title_zh: `同平台${stateZh} · ${dup.display_name.slice(0, 10)}`,
        title_en: `Duplicate (${dup.lifecycle_status}) · ${dup.display_name.slice(0, 12)}`,
        detail_zh: `同平台${stateZh} · ${dup.display_name}`,
        detail_en: `Duplicate on platform (${dup.display_name}).`,
        sourceEntityId: dup.id,
        sourceLifecycle: dup.lifecycle_status,
      });
    }
  }

  if (draft.paymentMethodId) {
    const card = resolveCardMeta(draft.paymentMethodId);
    if (card?.expired) {
      issues.push({
        id: `col_exp_${draft.paymentMethodId}`,
        level: "block",
        kind: "expired_card",
        title_zh: `扣款卡已过期 · ${card.label.slice(-9)}`,
        title_en: `Card expired · ${card.label.slice(-9)}`,
        detail_zh: `扣款卡已过期 · ${card.label}`,
        detail_en: `${card.label} expired.`,
        sourceEntityId: draft.paymentMethodId,
      });
    }
    if (card && draft.profileId && card.profileId !== draft.profileId) {
      issues.push({
        id: `col_xprof_${draft.paymentMethodId}`,
        level: "block",
        kind: "cross_profile",
        title_zh: `跨档案冲突 · 归属「${(vaultStore.profiles.find((p) => p.id === card.profileId)?.name ?? "主档案").slice(0, 6)}」`,
        title_en: `Cross-profile card conflict`,
        detail_zh: `${card.label} 归属其他档案`,
        detail_en: `${card.label} belongs to another profile.`,
        sourceEntityId: draft.paymentMethodId,
      });
    }
  }

  if (draft.authMethod === "password" && draft.passwordValue.trim().length >= 6) {
    const pwdMatch = vaultStore.quickAccounts.find(
      (a) => a.password_value && a.password_value === draft.passwordValue.trim(),
    );
    if (pwdMatch) {
      issues.push({
        id: `col_pwd_${pwdMatch.id}`,
        level: "warn",
        kind: "password_reuse",
        title_zh: `密码跨站复用 · ${pwdMatch.display_name.slice(0, 8)}`,
        title_en: `Reused password · ${pwdMatch.display_name.slice(0, 10)}`,
        detail_zh: `与「${pwdMatch.display_name}」同密`,
        detail_en: `Matches ${pwdMatch.display_name}.`,
        sourceEntityId: pwdMatch.id,
      });
    }
  }

  const spec = getPlatformSpec(draft.platformId) ?? resolvePlatformByDomainOrName(draft.domain);
  const constraints = spec?.verification_constraints;
  if (constraints?.non_voip_phone) {
    let resolvedLineType: PhoneLineType | undefined = draft.phoneLineType;
    if (!resolvedLineType && draft.phoneEntityId) {
      const hitSeed = vaultStore.seedPhones.find((ph) => ph.id === draft.phoneEntityId);
      if (hitSeed) resolvedLineType = hitSeed.phone_line_type;
    }
    if (resolvedLineType === "voip") {
      issues.push({
        id: `col_voip_${draft.platformId || "plat"}`,
        level: "block",
        kind: "voip_phone_blocked",
        title_zh: "禁止虚拟号 · 须换实体 SIM",
        title_en: "VoIP blocked · use SIM",
        detail_zh: "该平台拒收 VoIP 号，请改用实体 SIM",
        detail_en: "Platform rejects VoIP numbers; use physical SIM.",
      });
    }
  }

  if (constraints?.real_name_kyc && !draft.kycIdentityId) {
    issues.push({
      id: `col_kyc_${draft.platformId || "plat"}`,
      level: "warn",
      kind: "kyc_identity_missing",
      title_zh: "建议关联实名身份档案",
      title_en: "Link KYC identity profile",
      detail_zh: "该平台涉及实名核验，建议绑定身份档案",
      detail_en: "Platform requires real-name KYC; link an identity.",
    });
  }

  return issues;
}
export function deriveDraftFromAccount(accountId: string): Partial<RegistrationDraftInput> | null {
  const src = vaultStore.quickAccounts.find((a) => a.id === accountId);
  if (!src) return null;
  return {
    profileId: src.profile_id,
    loginIdentifier: src.login_identifier,
    paymentMethodId: src.payment_method_id,
    authMethod: src.auth_method === "sso" ? "password" : src.auth_method,
    passwordValue: "",
    clonedFromAccountId: src.id,
  };
}
export function saveRegistrationTemplate(input: {
  name: string;
  profile_id: string;
  enabled_fields?: RegisterFieldKey[];
  card_id?: string;
  proxy_id?: string;
}): RegistrationTemplate {
  const now = new Date().toISOString();
  return upsertRegistrationTemplate({
    id: `tpl_${Date.now().toString(36)}`,
    name: input.name.trim(),
    profile_id: input.profile_id,
    enabled_fields: input.enabled_fields ?? ["email", "password"],
    preset_bindings: {
      card_id: input.card_id,
      proxy_id: input.proxy_id,
    },
    created_at: now,
    updated_at: now,
  });
}
export function commitQuickRegistration(draft: RegistrationDraftInput): QuickAddAccountRecord {
  const now = new Date().toISOString();
  const id = `acc_reg_${Date.now().toString(36)}`;
  const backupCodes = (draft.backupCodesRaw ?? "")
    .split(/[\r\n,;]+/)
    .map((x) => x.trim())
    .filter((x) => x.length >= 4)
    .map((code) => ({ code, used: false }));

  const record: QuickAddAccountRecord = {
    id,
    profile_id: draft.profileId || vaultStore.profiles.find((p) => p.is_default)?.id || vaultStore.profiles[0]?.id || (hasTauriRuntime() ? "" : "prof_main"),
    platform_id: draft.platformId || "custom",
    display_name: draft.platformName.trim() || draft.domain || "New Account",
    domain: draft.domain.trim(),
    service_domain: draft.serviceDomain,
    service_subcategory: draft.serviceSubcategory,
    auth_method: draft.authMethod,
    auth_provider_account_id: draft.authMethod === "sso" ? draft.authProviderAccountId : undefined,
    login_identifier: draft.loginIdentifier.trim(),
    original_login_id: draft.originalLoginId?.trim() || undefined,
    password_value: hasTauriRuntime() ? undefined : (draft.authMethod === "password" ? draft.passwordValue : undefined),
    password_hmac: draft.authMethod === "password" && draft.passwordValue ? (hasTauriRuntime() ? `sealed:${id}` : `preview_${id}`) : undefined,
    lifecycle_status: "active",
    payment_method_id: draft.paymentMethodId || undefined,
    linked_payment_profile_id: draft.paymentMethodId ? resolveCardMeta(draft.paymentMethodId)?.profileId : undefined,
    backup_codes: backupCodes.length > 0 ? backupCodes : undefined,
    account_region: draft.accountRegion?.trim() || undefined,
    kyc_identity_id: draft.kycIdentityId?.trim() || undefined,
    platform_uid: draft.platformUid?.trim() || undefined,
    org_workspace_id: draft.orgWorkspaceId?.trim() || undefined,
    passkey_device: draft.passkeyDevice?.trim() || undefined,
    recovery_key_single: draft.recoveryKeySingle?.trim() || undefined,
    last_used_at: now,
    use_count: 1,
    created_at: now,
  };

  const prevAccounts = [...vaultStore.quickAccounts];
  vaultStore.quickAccounts = [record, ...vaultStore.quickAccounts];
  if (draft.note?.trim()) {
    vaultStore.recoveryNotes = { ...vaultStore.recoveryNotes, [id]: draft.note.trim() };
  }
  if (draft.paymentPin?.trim()) {
    vaultStore.paymentPins = { ...vaultStore.paymentPins, [id]: draft.paymentPin.trim() };
  }

  const pendingSub =
    draft.billingAmountMinor && draft.billingAmountMinor > 0
      ? {
          id: `sub_${id}`,
          account_id: id,
          platform_id: record.platform_id,
          service_domain: record.service_domain,
          service_subcategory: record.service_subcategory,
          label: record.display_name,
          cycle: draft.billingCycle ?? "monthly",
          amount_minor: draft.billingAmountMinor,
          currency: draft.billingCurrency ?? "USD",
          payment_method_id: draft.paymentMethodId || (hasTauriRuntime() ? undefined : "card_1"),
          next_renewal_at: draft.nextRenewalAt ? `${draft.nextRenewalAt}T00:00:00.000Z` : new Date(Date.now() + 30 * 86400_000).toISOString(),
          auto_renew: true,
          status: "active" as const,
        }
      : null;

  if (hasTauriRuntime()) {
    void quickAddAccountV6({
      display_name: record.display_name,
      profile_id: record.profile_id,
      platform_id: record.platform_id,
      domain: record.domain || undefined,
      service_domain: record.service_domain,
      service_subcategory: record.service_subcategory,
      auth_method: record.auth_method,
      auth_provider_account_id: record.auth_provider_account_id,
      login_identifier: record.login_identifier,
      original_login_id: record.original_login_id,
      password_value: draft.authMethod === "password" ? draft.passwordValue?.trim() || undefined : undefined,
      backup_codes: backupCodes.length > 0 ? backupCodes.map((c) => c.code) : undefined,
      recovery_key_single: record.recovery_key_single,
      payment_method_id: record.payment_method_id,
      account_region: record.account_region,
      kyc_identity_id: record.kyc_identity_id,
      platform_uid: record.platform_uid,
      org_workspace_id: record.org_workspace_id,
      passkey_device: record.passkey_device,
      note: draft.note?.trim() || undefined,
    })
      .then((ack) => {
        const realId = ack?.entity_id || id;
        if (realId !== id) {
          vaultStore.quickAccounts = vaultStore.quickAccounts.map((a) => (a.id === id ? { ...a, id: realId } : a));
        }
        if (pendingSub) {
          upsertSubscription({ ...pendingSub, id: `sub_${realId}`, account_id: realId });
        }
        void bootstrap().catch(() => {});
      })
      .catch(() => {
        vaultStore.quickAccounts = prevAccounts;
      });
  } else if (pendingSub) {
    upsertSubscription(pendingSub);
  }

  return record;
}
const PREVIEW_MAIL_BILLING: Record<string, MailBillingMetadata> = {
  mail_spotify_bill: {
    mailId: "mail_spotify_bill",
    platformId: "spotify",
    platformName: "Spotify Premium",
    domain: "spotify.com",
    serviceDomain: "media",
    serviceSubcategory: "music",
    amountMinor: 1199,
    currency: "USD",
    cycle: "monthly",
    nextRenewalAt: "2027-01-09T00:00:00.000Z",
    paymentMethodId: "card_1",
  },
};
export function getMailBillingMetadata(mailId: string): MailBillingMetadata | null {
  const row = vaultStore.mailMessages.find((m) => m.message.id === mailId);
  if (row) {
    const body =
      vaultStore.mailSelectedBody?.message_id === mailId ? vaultStore.mailSelectedBody : null;
    const derived = deriveMailBillingMetadataFromMessage(row.message, body);
    if (derived) return derived;
  }
  return !hasTauriRuntime() ? (PREVIEW_MAIL_BILLING[mailId] ?? null) : null;
}
/** 向 Rust 单事务写入邮箱账单建壳并绑定可逆批次 Undo 句柄。 */
function createMailBillingSyncUndo(
  mailId: string,
  meta: MailBillingMetadata,
  revertLocal: () => void,
): () => void {
  let undone = false;
  let syncPromise: Promise<{ undo_handle: string } | null> | null = null;
  if (hasTauriRuntime()) {
    const epoch = sessionEpoch;
    const hasPm = vaultStore.entities.some((e) => e.id === meta.paymentMethodId);
    const activeProf = vaultStore.activeProfileId !== "all" ? vaultStore.activeProfileId : undefined;
    syncPromise = syncMailBillingAndCreateAccountV6({
      mail_message_id: mailId,
      account_name: meta.platformName,
      platform_id: meta.platformId,
      domain: meta.domain,
      service_domain: meta.serviceDomain,
      service_subcategory: meta.serviceSubcategory,
      cycle: meta.cycle,
      amount_minor: meta.amountMinor,
      currency: meta.currency,
      next_renewal_at: meta.nextRenewalAt,
      auto_renew: true,
      ...(hasPm ? { payment_method_id: meta.paymentMethodId } : {}),
      ...(activeProf ? { profile_id: activeProf } : {}),
    }).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch && !undone) revertLocal();
      });
      return null;
    });
  }
  return () => {
    undone = true;
    revertLocal();
    if (hasTauriRuntime() && syncPromise) {
      const epoch = sessionEpoch;
      void syncPromise.then(async (res) => {
        if (!res?.undo_handle || epoch !== sessionEpoch) return;
        await invokeCommand<ImportRollbackBatchResponse>("vault_import_rollback_batch", {
          request: { batch_id: res.undo_handle },
        });
      }).catch((err) => {
        reportV6WriteFailure(err);
      });
    }
  };
}
export function syncMailBillingToLedger(mailId: string): { undo: () => void; label: string } | null {
  const meta = getMailBillingMetadata(mailId);
  if (!meta) return null;

  const prevSubs = [...vaultStore.subscriptions];
  const prevSynced = [...vaultStore.syncedMailIds];

  const existingAcc = vaultStore.quickAccounts.find(
    (a) => a.platform_id === meta.platformId || a.domain === meta.domain,
  );
  const accountId = existingAcc?.id ?? `acc_mail_${meta.platformId}`;

  const pendingSub: SubscriptionBilling = {
    id: `sub_mail_${meta.platformId}`,
    account_id: accountId,
    platform_id: meta.platformId,
    service_domain: meta.serviceDomain,
    service_subcategory: meta.serviceSubcategory,
    label: meta.platformName,
    cycle: meta.cycle,
    amount_minor: meta.amountMinor,
    currency: meta.currency,
    payment_method_id: meta.paymentMethodId,
    next_renewal_at: meta.nextRenewalAt,
    auto_renew: true,
    status: "active",
  };
  if (hasTauriRuntime()) {
    projectSubscriptionLocal(pendingSub);
  } else {
    upsertSubscription(pendingSub);
  }

  if (!vaultStore.syncedMailIds.includes(mailId)) {
    vaultStore.syncedMailIds = [...vaultStore.syncedMailIds, mailId];
  }
  const undo = createMailBillingSyncUndo(mailId, meta, () => {
    vaultStore.subscriptions = prevSubs;
    vaultStore.syncedMailIds = prevSynced;
  });

  return {
    label: `${meta.platformName} (${formatDisambiguatedCurrency(meta.amountMinor, meta.currency)}/月)`,
    undo,
  };
}
function extractSenderHost(fromAddr: string): string {
  const raw = (fromAddr || "").trim().toLowerCase();
  const at = raw.lastIndexOf("@");
  if (at < 0) return "";
  const host = raw.slice(at + 1).replace(/>.*$/, "").trim();
  const parts = host.split(".");
  return parts.length >= 2 ? parts.slice(-2).join(".") : host;
}
/** R6.5a 邮箱未纳管漏录单一事实源（供左栏待审计数与右侧 MailAssetBridge 共同消费） */
export function getUnmanagedMailSummary(): { count: number; items: MailMessage[] } {
  const pool =
    vaultStore.mailMessages.length > 0
      ? vaultStore.mailMessages
      : !hasTauriRuntime()
        ? createPreviewMailMessages()
        : [];
  const managedKeys = new Set<string>();
  for (const acc of vaultStore.quickAccounts) {
    if (acc.lifecycle_status === "deleted_upstream") continue;
    if (acc.platform_id) managedKeys.add(acc.platform_id.toLowerCase());
    if (acc.domain) managedKeys.add(acc.domain.toLowerCase());
  }

  const seenPlatform = new Set<string>();
  const items: MailMessage[] = [];
  for (const row of pool) {
    const msg = row.message;
    const fromAddr =
      msg.from && typeof msg.from === "object"
        ? String((msg.from as { address?: unknown }).address ?? "")
        : "";
    const host = extractSenderHost(fromAddr);
    if (!host) continue;
    const spec = resolvePlatformByDomainOrName(host) ?? resolvePlatformByDomainOrName(msg.subject);
    const pid = spec?.id?.toLowerCase() ?? "";
    const dom = (spec?.domains[0] ?? host).toLowerCase();
    const isManaged = (pid && managedKeys.has(pid)) || (dom && managedKeys.has(dom));
    const dedupeKey = pid || dom;
    if (!isManaged && dedupeKey && !seenPlatform.has(dedupeKey)) {
      seenPlatform.add(dedupeKey);
      items.push(msg);
    }
  }
  return { count: items.length, items };
}
export interface AtomicMailBillingSyncResult {
  account: QuickAddAccountRecord;
  subscription: SubscriptionBilling;
  createdAccount: boolean;
  label: string;
  undo: () => void;
}
/** R6.5a 账单邮件原子入库记账：若平台尚未入库，单次原子创建账号壳（needs_credentials=true）+ 订阅账单，支持 100% 原子 Undo */
export function syncMailBillingAndCreateAccount(mailId: string): AtomicMailBillingSyncResult | null {
  const meta = getMailBillingMetadata(mailId);
  if (!meta) return null;

  const prevAccounts = [...vaultStore.quickAccounts];
  const prevEntities = [...vaultStore.entities];
  const prevSubs = [...vaultStore.subscriptions];
  const prevSynced = [...vaultStore.syncedMailIds];

  let existingAcc = vaultStore.quickAccounts.find(
    (a) =>
      a.lifecycle_status !== "deleted_upstream" &&
      (a.platform_id.toLowerCase() === meta.platformId.toLowerCase() ||
        a.domain.toLowerCase() === meta.domain.toLowerCase()),
  );
  let createdAccount = false;

  if (!existingAcc) {
    const nowIso = new Date().toISOString();
    const nowMs = Date.now();
    const accId = `acc_mail_${meta.platformId}`;
    existingAcc = {
      id: accId,
      profile_id: vaultStore.activeProfileId !== "all" ? vaultStore.activeProfileId : (vaultStore.profiles.find((p) => p.is_default)?.id ?? vaultStore.profiles[0]?.id ?? (hasTauriRuntime() ? "" : "prof_main")),
      platform_id: meta.platformId,
      display_name: meta.platformName,
      domain: meta.domain,
      service_domain: meta.serviceDomain,
      service_subcategory: meta.serviceSubcategory,
      auth_method: "password",
      login_identifier:
        vaultStore.mailMessages.find((m) => m.message.id === mailId)?.message.to_addresses?.[0] ??
        (!hasTauriRuntime() ? "ops@us-core.io" : ""),
      lifecycle_status: "active",
      payment_method_id: meta.paymentMethodId,
      needs_credentials: true,
      last_used_at: nowIso,
      use_count: 1,
      created_at: nowIso,
    };
    vaultStore.quickAccounts = [existingAcc, ...vaultStore.quickAccounts];
    vaultStore.entities = [
      {
        id: accId,
        entity_type: "platform_account",
        display_name: meta.platformName,
        status: "normal",
        risk_weight_max: 0,
        updated_at: nowMs,
      },
      ...vaultStore.entities,
    ];
    createdAccount = true;
  }

  const pendingSubscription: SubscriptionBilling = {
    id: `sub_mail_${meta.platformId}`,
    account_id: existingAcc.id,
    platform_id: meta.platformId,
    service_domain: meta.serviceDomain,
    service_subcategory: meta.serviceSubcategory,
    label: meta.platformName,
    cycle: meta.cycle,
    amount_minor: meta.amountMinor,
    currency: meta.currency,
    payment_method_id: meta.paymentMethodId,
    next_renewal_at: meta.nextRenewalAt,
    auto_renew: true,
    status: "active",
  };
  const subscription = hasTauriRuntime()
    ? projectSubscriptionLocal(pendingSubscription)
    : upsertSubscription(pendingSubscription);

  if (!vaultStore.syncedMailIds.includes(mailId)) {
    vaultStore.syncedMailIds = [...vaultStore.syncedMailIds, mailId];
  }
  const undo = createMailBillingSyncUndo(mailId, meta, () => {
    vaultStore.quickAccounts = prevAccounts;
    vaultStore.entities = prevEntities;
    vaultStore.subscriptions = prevSubs;
    vaultStore.syncedMailIds = prevSynced;
  });

  return {
    account: existingAcc,
    subscription,
    createdAccount,
    label: `${meta.platformName} (${formatDisambiguatedCurrency(meta.amountMinor, meta.currency)}/月)`,
    undo,
  };
}
export async function listProfilesV6(limit = 200): Promise<V6ProfileListResponse> {
  if (!hasTauriRuntime()) {
    return {
      profiles: vaultStore.profiles.map((p) => ({
        id: p.id, name: p.name, is_default: p.is_default,
        default_currency: p.default_currency, accent_color: p.accent_color ?? null,
        updated_at: new Date().toISOString(),
      })),
    };
  }
  const epoch = sessionEpoch;
  const res = await v6ListProfiles(limit);
  if (epoch === sessionEpoch) vaultStore.profiles = (res.profiles ?? []).map(mapV6ProfileItem);
  return res;
}
export async function listEssentialsV6(limit = 200): Promise<V6EssentialListResponse> {
  if (!hasTauriRuntime()) {
    return {
      essentials: vaultStore.essentials.map((e) => ({
        id: e.id, profile_id: e.profile_id, kind: e.kind, label: e.label, pinned_home: e.pinned_home,
      })),
    };
  }
  const epoch = sessionEpoch;
  const res = await v6ListEssentials(limit);
  if (epoch === sessionEpoch) vaultStore.essentials = (res.essentials ?? []).map(mapV6EssentialItem);
  return res;
}
export async function listSubscriptionsV6(limit = 200): Promise<V6SubscriptionListResponse> {
  if (!hasTauriRuntime()) {
    return {
      subscriptions: vaultStore.subscriptions.map((s) => ({
        id: s.id, account_id: s.account_id, payment_method_id: s.payment_method_id ?? null,
        cycle: s.cycle, amount_minor: s.amount_minor, currency: s.currency,
        next_renewal_at: s.next_renewal_at ?? null, auto_renew: s.auto_renew,
        status: s.status, source_mail_id: null,
      })),
    };
  }
  const epoch = sessionEpoch;
  const res = await v6ListSubscriptions(limit);
  if (epoch === sessionEpoch) vaultStore.subscriptions = (res.subscriptions ?? []).map(mapV6SubscriptionItem);
  return res;
}
export async function listRegistrationTemplatesV6(limit = 200): Promise<V6TemplateListResponse> {
  if (!hasTauriRuntime()) {
    return {
      templates: vaultStore.registrationTemplates.map((t) => ({
        id: t.id, name: t.name, profile_id: t.profile_id ?? null,
        enabled_fields_json: JSON.stringify(t.enabled_fields ?? []),
        preset_bindings_json: JSON.stringify(t.preset_bindings ?? {}),
        source_account_id: t.source_account_id ?? null,
      })),
    };
  }
  const epoch = sessionEpoch;
  const res = await v6ListRegistrationTemplates(limit);
  if (epoch === sessionEpoch) vaultStore.registrationTemplates = (res.templates ?? []).map(mapV6TemplateItem);
  return res;
}
export async function setCustomFxRatesV6(rates: Record<string, string>): Promise<V6CapabilityAck> {
  if (!hasTauriRuntime()) {
    vaultStore.customFxRates = { ...rates };
    return { capability: "vault_set_custom_fx_rates", implemented: true };
  }
  const res = await v6SetCustomFxRates(rates);
  vaultStore.customFxRates = { ...rates };
  return res;
}
export async function setMaskingModeV6(mode: V6RustMaskingMode): Promise<V6MaskingModeResponse> {
  if (!hasTauriRuntime()) {
    const blocked = mode === "full";
    vaultStore.v6MaskingPrivateCopyBlocked = blocked;
    vaultStore.v6MaskingRevealBlocked = blocked;
    return { mode, private_copy_blocked: blocked, reveal_blocked: blocked };
  }
  const res = await v6SetMaskingMode(mode);
  vaultStore.v6MaskingPrivateCopyBlocked = res.private_copy_blocked;
  vaultStore.v6MaskingRevealBlocked = res.reveal_blocked;
  return res;
}
export async function runSecurityAuditV6(): Promise<VaultSecurityStatus | null> {
  if (!hasTauriRuntime()) return vaultStore.securityStatus;
  const status = await v6RunSecurityAudit();
  vaultStore.securityStatus = status;
  setSecurityStatus(status);
  return status;
}
export async function updateLifecyclePrefsV6(
  request: V6LifecyclePrefsRequest,
): Promise<V6LifecyclePrefsResponse> {
  if (!hasTauriRuntime()) {
    appState.closeAction = request.close_action;
    appState.backgroundBlurShield = request.background_blur_shield;
    appState.lockOnMinimize = request.lock_on_minimize;
    return { ...request };
  }
  const res = await v6UpdateLifecyclePrefs(request);
  appState.closeAction = res.close_action === "lock_quit" ? "lock_quit" : "tray";
  appState.backgroundBlurShield = res.background_blur_shield;
  appState.lockOnMinimize = res.lock_on_minimize;
  return res;
}

registerV6CryptoLockedHook(() => {
  doResetStore();
});

registerMaskingModeSyncHandler((mode) => {
  if (!hasTauriRuntime()) return;
  void setMaskingModeV6(toRustV6MaskingMode(mode)).catch((err) => {
    reportV6WriteFailure(err, () => {
      setMaskingMode(mode === "full" ? "head_tail" : "full", { skipIpc: true });
    });
  });
});

registerNativeClipboardClearHandler(async () => {
  if (!hasTauriRuntime()) return;
  await clearClipboardNowV6().catch(() => undefined);
});
