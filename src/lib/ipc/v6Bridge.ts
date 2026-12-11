/**
 * Anchor Vault v6.1 · 26 条增量 Tauri IPC 桥接层（v6Bridge）
 *
 * 铁律：
 * - 100% 沿用 Tauri 原生 invoke 与 10 项 IpcErrorCode，严禁另造 {ok, data} 包装信封；
 * - 仅封装请求/响应类型、数据映射与裸 IPC 调用，不持有 Svelte $state；
 * - 严禁触碰存量 112 条命令契约。
 */

import { invoke } from "@tauri-apps/api/core";
import type {
  AccountLifecycleStatus,
  CurrencyCode,
  EssentialCredential,
  EssentialCredentialKind,
  IpcError,
  IpcErrorCode,
  MaskingMode,
  ProfileMeta,
  RegisterFieldKey,
  RegistrationTemplate,
  RiskStatus,
  SubscriptionBilling,
  VaultSecurityStatus,
} from "../types";

export type V6RustMaskingMode = "full" | "balanced" | "off";

export interface V6CapabilityAck {
  capability: string;
  implemented: boolean;
}

export interface V6MutationAck {
  entity_id: string;
  history_written: boolean;
}

export interface V6ProfileItem {
  id: string;
  name: string;
  is_default: boolean;
  default_currency: string;
  accent_color: string | null;
  updated_at: string;
}

export interface V6ProfileListResponse {
  profiles: V6ProfileItem[];
}

export interface V6EssentialItem {
  id: string;
  profile_id: string;
  kind: string;
  label: string;
  pinned_home: boolean;
}

export interface V6EssentialListResponse {
  essentials: V6EssentialItem[];
}

export interface V6SubscriptionItem {
  id: string;
  account_id: string;
  payment_method_id: string | null;
  cycle: string;
  amount_minor: number;
  currency: string;
  next_renewal_at: string | null;
  auto_renew: boolean;
  status: string;
  source_mail_id: string | null;
}

export interface V6SubscriptionListResponse {
  subscriptions: V6SubscriptionItem[];
}

export interface V6TemplateItem {
  id: string;
  name: string;
  profile_id: string | null;
  enabled_fields_json: string;
  preset_bindings_json: string;
  source_account_id: string | null;
}

export interface V6TemplateListResponse {
  templates: V6TemplateItem[];
}

export interface V6SyncMailBillingRequest {
  mail_message_id: string;
  account_name?: string;
  platform_id?: string;
  domain?: string;
  service_domain?: string;
  service_subcategory?: string;
  cycle?: string;
  amount_minor?: number;
  currency?: string;
  next_renewal_at?: string;
  payment_method_id?: string;
  auto_renew?: boolean;
  profile_id?: string;
}

export interface V6SyncMailBillingResponse {
  undo_handle: string;
  created_entity_ids: string[];
}

export interface V6CheckRegistrationCollisionsRequest {
  entity_id: string;
  candidate_password?: string;
  exclude_entity_id?: string;
  voip_number?: boolean;
  kyc_pending?: boolean;
  sso_parent_id?: string;
}

export interface V6CheckRegistrationCollisionsResponse {
  entity_id: string;
  password_collides: boolean;
  matched_entity_ids: string[];
  kyc_reminders: string[];
  sso_propagated_ids: string[];
  hmac_version: string | null;
}

export interface V6MaskingModeResponse {
  mode: V6RustMaskingMode;
  private_copy_blocked: boolean;
  reveal_blocked: boolean;
}

export interface V6ClearClipboardResponse {
  cleared: boolean;
}

export interface V6BiometricResponse {
  biometric_status: string;
  unlocked: boolean;
}

export interface V6LifecyclePrefsRequest {
  close_action: "tray" | "lock_quit";
  background_blur_shield: boolean;
  lock_on_minimize: boolean;
}

export interface V6LifecyclePrefsResponse {
  close_action: "tray" | "lock_quit";
  background_blur_shield: boolean;
  lock_on_minimize: boolean;
}

/** 兼容 B4 宿主将生命周期 3 开关透出到 vault_security_status 的可选扩展字段 */
export interface VaultSecurityStatusWithLifecycle extends VaultSecurityStatus {
  close_action?: "tray" | "lock_quit";
  background_blur_shield?: boolean;
  lock_on_minimize?: boolean;
}

const VALID_IPC_ERROR_CODES: readonly IpcErrorCode[] = [
  "not_implemented",
  "invalid_argument",
  "not_found",
  "conflict",
  "crypto_locked",
  "rate_limited",
  "validation_failed",
  "storage",
  "forbidden",
  "internal",
];

let _onCryptoLockedHook: (() => void) | null = null;

export function registerV6CryptoLockedHook(fn: (() => void) | null): void {
  _onCryptoLockedHook = fn;
}

export function toV6IpcError(err: unknown): IpcError {
  if (err && typeof err === "object") {
    const e = err as Partial<IpcError> & {
      code?: unknown;
      message?: unknown;
      detail?: unknown;
    };
    if (typeof e.code === "string" && (VALID_IPC_ERROR_CODES as readonly string[]).includes(e.code)) {
      return {
        code: e.code as IpcErrorCode,
        message: typeof e.message === "string" ? e.message : "IPC call failed",
        ...(typeof e.detail === "string" ? { detail: e.detail } : {}),
      };
    }
    if (typeof e.message === "string") {
      return { code: "internal", message: e.message };
    }
  }
  if (typeof err === "string") return { code: "internal", message: err };
  if (err instanceof Error) return { code: "internal", message: err.message };
  return { code: "internal", message: "Unknown IPC error" };
}

export async function invokeV6Command<T>(
  cmd: string,
  args?: Record<string, unknown>,
): Promise<T> {
  try {
    return await invoke<T>(cmd, args);
  } catch (raw) {
    const err = toV6IpcError(raw);
    if (err.code === "crypto_locked" && _onCryptoLockedHook) {
      _onCryptoLockedHook();
    }
    throw err;
  }
}

export function toRustV6MaskingMode(mode: MaskingMode): V6RustMaskingMode {
  return mode === "full" ? "full" : "balanced";
}

export function fromRustV6MaskingMode(mode: string | undefined | null): MaskingMode {
  return mode === "full" ? "full" : "head_tail";
}

export function mapLifecycleToRiskStatus(status: AccountLifecycleStatus | string): RiskStatus {
  switch (status) {
    case "active":
      return "normal";
    case "cooldown":
      return "risk_hold";
    case "appealing":
      return "appealing";
    case "banned":
      return "banned";
    case "archived":
    case "migrated":
    case "deleted_upstream":
    default:
      return "archived";
  }
}

export function mapV6ProfileItem(item: V6ProfileItem): ProfileMeta {
  const validCurrencies: CurrencyCode[] = ["CNY", "USD", "JPY", "EUR", "HKD"];
  const currency = (validCurrencies as string[]).includes(item.default_currency)
    ? (item.default_currency as CurrencyCode)
    : "CNY";
  return {
    id: item.id,
    name: item.name,
    is_default: item.is_default,
    default_currency: currency,
    accent_color: item.accent_color ?? "#D4B476",
    ext_fields: {},
  };
}

export function mapV6EssentialItem(item: V6EssentialItem): EssentialCredential {
  const validKinds: EssentialCredentialKind[] = ["wifi", "device", "pin", "router"];
  const kind = (validKinds as string[]).includes(item.kind)
    ? (item.kind as EssentialCredentialKind)
    : "device";
  return {
    id: item.id,
    profile_id: item.profile_id,
    kind,
    label: item.label,
    secret_value: "",
    pinned_home: item.pinned_home,
    updated_at: new Date().toISOString(),
  };
}

export function mapV6SubscriptionItem(item: V6SubscriptionItem): SubscriptionBilling {
  const validCycles = ["monthly", "quarterly", "yearly", "one_time"] as const;
  const cycle = (validCycles as readonly string[]).includes(item.cycle)
    ? (item.cycle as SubscriptionBilling["cycle"])
    : "monthly";
  const validCurrencies: CurrencyCode[] = ["CNY", "USD", "JPY", "EUR", "HKD"];
  const currency = (validCurrencies as string[]).includes(item.currency)
    ? (item.currency as CurrencyCode)
    : "CNY";
  const validStatuses = ["active", "paused", "canceled"] as const;
  const status = (validStatuses as readonly string[]).includes(item.status)
    ? (item.status as SubscriptionBilling["status"])
    : "active";
  return {
    id: item.id,
    account_id: item.account_id,
    payment_method_id: item.payment_method_id ?? undefined,
    cycle,
    amount_minor: item.amount_minor,
    currency,
    next_renewal_at: item.next_renewal_at ?? new Date().toISOString(),
    auto_renew: item.auto_renew,
    status,
  };
}

const VALID_REGISTER_FIELD_KEYS: readonly RegisterFieldKey[] = [
  "email",
  "phone",
  "username",
  "password",
  "card",
  "billing",
  "proxy",
  "address",
  "totp",
  "backup_email",
  "notes",
];

export function mapV6TemplateItem(item: V6TemplateItem): RegistrationTemplate {
  let enabledFields: RegisterFieldKey[] = [];
  let presetBindings: Record<string, string> = {};
  try {
    const parsed = JSON.parse(item.enabled_fields_json);
    if (Array.isArray(parsed)) {
      enabledFields = parsed
        .map(String)
        .filter((k): k is RegisterFieldKey =>
          (VALID_REGISTER_FIELD_KEYS as readonly string[]).includes(k),
        );
    }
  } catch {
    enabledFields = [];
  }
  try {
    const parsed = JSON.parse(item.preset_bindings_json);
    if (parsed && typeof parsed === "object") {
      presetBindings = parsed as Record<string, string>;
    }
  } catch {
    presetBindings = {};
  }
  return {
    id: item.id,
    name: item.name,
    profile_id: item.profile_id ?? "all",
    enabled_fields: enabledFields,
    preset_bindings: presetBindings,
    source_account_id: item.source_account_id ?? undefined,
  };
}

// ============================================================================
// 26 条 v6.1 增量 Tauri 命令直连桥接（与 src-tauri/src/commands/v6.rs 严格一一对应）
// ============================================================================

/** 1. vault_list_profiles */
export function v6ListProfiles(limit = 200): Promise<V6ProfileListResponse> {
  return invokeV6Command<V6ProfileListResponse>("vault_list_profiles", {
    request: { limit },
  });
}

/** 2. vault_upsert_profile */
export function v6UpsertProfile(request: {
  display_name: string;
  note?: string;
}): Promise<V6MutationAck> {
  return invokeV6Command<V6MutationAck>("vault_upsert_profile", { request });
}

/** 3. vault_list_essentials */
export function v6ListEssentials(limit = 200): Promise<V6EssentialListResponse> {
  return invokeV6Command<V6EssentialListResponse>("vault_list_essentials", {
    request: { limit },
  });
}

/** 4. vault_upsert_essential */
export function v6UpsertEssential(request: {
  display_name: string;
  note?: string;
}): Promise<V6MutationAck> {
  return invokeV6Command<V6MutationAck>("vault_upsert_essential", { request });
}

/** 5. vault_delete_essential */
export function v6DeleteEssential(id: string, reason?: string): Promise<V6CapabilityAck> {
  return invokeV6Command<V6CapabilityAck>("vault_delete_essential", {
    request: { id, ...(reason ? { reason } : {}) },
  });
}

/** 6. vault_complete_quick_setup */
export function v6CompleteQuickSetup(request: {
  display_name: string;
  secret_ref?: string;
}): Promise<V6CapabilityAck> {
  return invokeV6Command<V6CapabilityAck>("vault_complete_quick_setup", { request });
}

/** 7. vault_quick_add_account */
export function v6QuickAddAccount(request: {
  display_name: string;
  secret_ref?: string;
}): Promise<V6MutationAck> {
  return invokeV6Command<V6MutationAck>("vault_quick_add_account", { request });
}

/** 8. vault_update_entity_field */
export function v6UpdateEntityField(request: {
  entity_id: string;
  field_path: string;
  new_value: string;
  note?: string;
}): Promise<V6MutationAck> {
  return invokeV6Command<V6MutationAck>("vault_update_entity_field", { request });
}

/** 9. vault_toggle_backup_code_used */
export function v6ToggleBackupCodeUsed(request: {
  backup_code_ref: string;
  used: boolean;
}): Promise<V6CapabilityAck> {
  return invokeV6Command<V6CapabilityAck>("vault_toggle_backup_code_used", { request });
}

/** 10. vault_update_recovery_key_single */
export function v6UpdateRecoveryKeySingle(request: {
  entity_id: string;
  recovery_key: string;
  note?: string;
}): Promise<V6MutationAck> {
  return invokeV6Command<V6MutationAck>("vault_update_recovery_key_single", { request });
}

/** 11. vault_set_lifecycle_status */
export function v6SetLifecycleStatus(request: {
  entity_id: string;
  status: RiskStatus;
  note?: string;
}): Promise<V6MutationAck> {
  return invokeV6Command<V6MutationAck>("vault_set_lifecycle_status", { request });
}

/** 12. vault_list_subscriptions */
export function v6ListSubscriptions(limit = 200): Promise<V6SubscriptionListResponse> {
  return invokeV6Command<V6SubscriptionListResponse>("vault_list_subscriptions", {
    request: { limit },
  });
}

/** 13. vault_upsert_subscription */
export function v6UpsertSubscription(request: {
  display_name: string;
  card_ref?: string;
}): Promise<V6MutationAck> {
  return invokeV6Command<V6MutationAck>("vault_upsert_subscription", { request });
}

/** 14. vault_delete_subscription */
export function v6DeleteSubscription(id: string, reason?: string): Promise<V6CapabilityAck> {
  return invokeV6Command<V6CapabilityAck>("vault_delete_subscription", {
    request: { id, ...(reason ? { reason } : {}) },
  });
}

/** 15. vault_sync_mail_billing_and_create_account（诚实本地建壳 + 订阅记账 + Undo 句柄） */
export function v6SyncMailBillingAndCreateAccount(
  input: string | V6SyncMailBillingRequest,
): Promise<V6SyncMailBillingResponse> {
  const request: V6SyncMailBillingRequest =
    typeof input === "string" ? { mail_message_id: input } : input;
  return invokeV6Command<V6SyncMailBillingResponse>(
    "vault_sync_mail_billing_and_create_account",
    { request },
  );
}

/** 16. vault_set_custom_fx_rates */
export function v6SetCustomFxRates(
  rates: Record<string, string>,
): Promise<V6CapabilityAck> {
  return invokeV6Command<V6CapabilityAck>("vault_set_custom_fx_rates", {
    request: { rates },
  });
}

/** 17. vault_list_registration_templates */
export function v6ListRegistrationTemplates(limit = 200): Promise<V6TemplateListResponse> {
  return invokeV6Command<V6TemplateListResponse>("vault_list_registration_templates", {
    request: { limit },
  });
}

/** 18. vault_save_registration_template */
export function v6SaveRegistrationTemplate(request: {
  template_name: string;
  payload_ref?: string;
}): Promise<V6MutationAck> {
  return invokeV6Command<V6MutationAck>("vault_save_registration_template", { request });
}

/** 19. vault_delete_registration_template */
export function v6DeleteRegistrationTemplate(
  id: string,
  reason?: string,
): Promise<V6CapabilityAck> {
  return invokeV6Command<V6CapabilityAck>("vault_delete_registration_template", {
    request: { id, ...(reason ? { reason } : {}) },
  });
}

/** 20. vault_check_registration_collisions */
export function v6CheckRegistrationCollisions(
  request: V6CheckRegistrationCollisionsRequest,
): Promise<V6CheckRegistrationCollisionsResponse> {
  return invokeV6Command<V6CheckRegistrationCollisionsResponse>(
    "vault_check_registration_collisions",
    { request },
  );
}

/** 21. vault_set_masking_mode */
export function v6SetMaskingMode(mode: V6RustMaskingMode): Promise<V6MaskingModeResponse> {
  return invokeV6Command<V6MaskingModeResponse>("vault_set_masking_mode", {
    request: { mode },
  });
}

/** 22. vault_run_security_audit */
export function v6RunSecurityAudit(): Promise<VaultSecurityStatus> {
  return invokeV6Command<VaultSecurityStatus>("vault_run_security_audit");
}

/** 23. vault_upsert_custom_registry_item */
export function v6UpsertCustomRegistryItem(request: {
  registry_key: string;
  value_ref?: string;
}): Promise<V6MutationAck> {
  return invokeV6Command<V6MutationAck>("vault_upsert_custom_registry_item", { request });
}

/** 24. vault_clear_clipboard_now */
export function v6ClearClipboardNow(): Promise<V6ClearClipboardResponse> {
  return invokeV6Command<V6ClearClipboardResponse>("vault_clear_clipboard_now");
}

/** 25. vault_unlock_with_biometric（诚实降级：后端返回 not_implemented + LOCAL ONLY — no DPAPI/CNG） */
export function v6UnlockWithBiometric(): Promise<V6BiometricResponse> {
  return invokeV6Command<V6BiometricResponse>("vault_unlock_with_biometric");
}

/** 26. vault_update_lifecycle_prefs（严禁覆盖存量 vault_update_security_prefs） */
export function v6UpdateLifecyclePrefs(
  request: V6LifecyclePrefsRequest,
): Promise<V6LifecyclePrefsResponse> {
  return invokeV6Command<V6LifecyclePrefsResponse>("vault_update_lifecycle_prefs", {
    request,
  });
}

function hasTauriBridgeRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

// 预览态降级 + 真实 Tauri 直连的纯 IPC 便捷封装（不持有 Svelte $state）
export async function upsertProfileV6(request: { display_name: string; note?: string }): Promise<V6MutationAck> {
  if (!hasTauriBridgeRuntime()) return { entity_id: `prf_preview_${Date.now().toString(36)}`, history_written: false };
  return v6UpsertProfile(request);
}

export async function upsertEssentialV6(request: { display_name: string; note?: string }): Promise<V6MutationAck> {
  if (!hasTauriBridgeRuntime()) return { entity_id: `ess_preview_${Date.now().toString(36)}`, history_written: false };
  return v6UpsertEssential(request);
}

export async function deleteEssentialV6(id: string, reason?: string): Promise<V6CapabilityAck> {
  if (!hasTauriBridgeRuntime()) return { capability: "vault_delete_essential", implemented: true };
  return v6DeleteEssential(id, reason);
}

export async function completeQuickSetupV6(request: { display_name: string; secret_ref?: string }): Promise<V6CapabilityAck> {
  if (!hasTauriBridgeRuntime()) return { capability: "prof_main", implemented: true };
  return v6CompleteQuickSetup(request);
}

export async function quickAddAccountV6(request: { display_name: string; secret_ref?: string }): Promise<V6MutationAck> {
  if (!hasTauriBridgeRuntime()) return { entity_id: `acc_preview_${Date.now().toString(36)}`, history_written: false };
  return v6QuickAddAccount(request);
}

export async function updateEntityFieldV6(request: { entity_id: string; field_path: string; new_value: string; note?: string }): Promise<V6MutationAck> {
  if (!hasTauriBridgeRuntime()) return { entity_id: request.entity_id, history_written: true };
  return v6UpdateEntityField(request);
}

export async function toggleBackupCodeUsedV6(request: { backup_code_ref: string; used: boolean }): Promise<V6CapabilityAck> {
  if (!hasTauriBridgeRuntime()) return { capability: "vault_toggle_backup_code_used", implemented: true };
  return v6ToggleBackupCodeUsed(request);
}

export async function updateRecoveryKeySingleV6(request: { entity_id: string; recovery_key: string; note?: string }): Promise<V6MutationAck> {
  if (!hasTauriBridgeRuntime()) return { entity_id: request.entity_id, history_written: true };
  return v6UpdateRecoveryKeySingle(request);
}

export async function setLifecycleStatusV6(request: { entity_id: string; status: RiskStatus; note?: string }): Promise<V6MutationAck> {
  if (!hasTauriBridgeRuntime()) return { entity_id: request.entity_id, history_written: true };
  return v6SetLifecycleStatus(request);
}

export async function upsertSubscriptionV6(request: { display_name: string; card_ref?: string }): Promise<V6MutationAck> {
  if (!hasTauriBridgeRuntime()) return { entity_id: `sub_preview_${Date.now().toString(36)}`, history_written: false };
  return v6UpsertSubscription(request);
}

export async function deleteSubscriptionV6(id: string, reason?: string): Promise<V6CapabilityAck> {
  if (!hasTauriBridgeRuntime()) return { capability: "vault_delete_subscription", implemented: true };
  return v6DeleteSubscription(id, reason);
}

export async function syncMailBillingAndCreateAccountV6(
  input: string | V6SyncMailBillingRequest,
): Promise<V6SyncMailBillingResponse> {
  if (!hasTauriBridgeRuntime()) return { undo_handle: `imp_preview_${Date.now().toString(36)}`, created_entity_ids: [] };
  return v6SyncMailBillingAndCreateAccount(input);
}

export async function saveRegistrationTemplateV6(request: { template_name: string; payload_ref?: string }): Promise<V6MutationAck> {
  if (!hasTauriBridgeRuntime()) return { entity_id: `tpl_preview_${Date.now().toString(36)}`, history_written: false };
  return v6SaveRegistrationTemplate(request);
}

export async function deleteRegistrationTemplateV6(id: string, reason?: string): Promise<V6CapabilityAck> {
  if (!hasTauriBridgeRuntime()) return { capability: "vault_delete_registration_template", implemented: true };
  return v6DeleteRegistrationTemplate(id, reason);
}

export async function checkRegistrationCollisionsV6(
  request: V6CheckRegistrationCollisionsRequest,
): Promise<V6CheckRegistrationCollisionsResponse> {
  if (!hasTauriBridgeRuntime()) {
    if (request.voip_number) {
      throw toV6IpcError({
        code: "forbidden",
        message: "VoIP 号码注册被硬阻断",
        detail: "capability=vault_check_registration_collisions; rule=voip_hard_block",
      });
    }
    return {
      entity_id: request.entity_id,
      password_collides: false,
      matched_entity_ids: [],
      kyc_reminders: request.kyc_pending ? ["KYC 未完成：注册前需补齐身份核验"] : [],
      sso_propagated_ids: [],
      hmac_version: null,
    };
  }
  return v6CheckRegistrationCollisions(request);
}

export async function upsertCustomRegistryItemV6(request: { registry_key: string; value_ref?: string }): Promise<V6MutationAck> {
  if (!hasTauriBridgeRuntime()) return { entity_id: `cri_preview_${Date.now().toString(36)}`, history_written: false };
  return v6UpsertCustomRegistryItem(request);
}

export async function clearClipboardNowV6(): Promise<V6ClearClipboardResponse> {
  if (!hasTauriBridgeRuntime()) return { cleared: false };
  return v6ClearClipboardNow();
}

export async function unlockWithBiometricV6(): Promise<V6BiometricResponse> {
  if (!hasTauriBridgeRuntime()) {
    throw toV6IpcError({
      code: "not_implemented",
      message: "生物解锁未实现",
      detail: "LOCAL ONLY — no DPAPI/CNG; biometric_status=disabled_no_dpapi",
    });
  }
  return v6UnlockWithBiometric();
}
