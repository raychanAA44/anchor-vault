/**
 * Anchor Vault v6.1 · 26 条增量 Tauri IPC 桥接层（v6Bridge）
 *
 * 铁律：
 * - 100% 沿用 Tauri 原生 invoke 与 10 项 IpcErrorCode，严禁另造 {ok, data} 包装信封；
 * - 仅封装请求/响应类型、数据映射与裸 IPC 调用，不持有 Svelte $state；
 * - 严禁触碰存量 112 条命令契约。
 */

import { invoke } from "@tauri-apps/api/core";
import { mapLegacyCategoryToDomain } from "../registry/categoryTaxonomy";
import { resolvePlatformByDomainOrName } from "../registry/platformRegistry";
import { majorToMinor } from "../vault/billingLedger";
import type {
  AccountLifecycleStatus,
  BiometricStatus,
  CurrencyCode,
  EssentialCredential,
  EssentialCredentialKind,
  IpcError,
  IpcErrorCode,
  MailMessage,
  MailSanitizedBodyResponse,
  MaskingMode,
  ProfileBaseCurrencyCode,
  ProfileMeta,
  RegisterFieldKey,
  RegistrationTemplate,
  RiskStatus,
  ServiceDomain,
  ServiceSubcategory,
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
  cold_blob_id?: string;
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
  ssid?: string | null;
  wifi_security?: string | null;
  wifi_hidden?: boolean | null;
  has_secret?: boolean | null;
  secret_cold_blob_id?: string;
}

export interface V6UpsertProfilePayload {
  display_name: string;
  note?: string;
  id?: string;
  default_currency?: string;
  accent_color?: string;
  is_default?: boolean;
  archived?: boolean;
}

export interface V6UpsertEssentialPayload {
  display_name: string;
  note?: string;
  id?: string;
  profile_id?: string;
  kind?: string;
  pinned_home?: boolean;
  ssid?: string;
  wifi_security?: string;
  wifi_hidden?: boolean;
  secret_value?: string;
}

export interface V6QuickAddAccountPayload {
  display_name: string;
  secret_ref?: string;
  id?: string;
  profile_id?: string;
  platform_id?: string;
  domain?: string;
  service_domain?: string;
  service_subcategory?: string;
  auth_method?: string;
  auth_provider_account_id?: string;
  login_identifier?: string;
  original_login_id?: string;
  password_value?: string;
  totp_seed_input?: string;
  backup_codes?: string[];
  recovery_key_single?: string;
  payment_method_id?: string;
  region_code?: string;
  account_region?: string;
  kyc_identity_id?: string;
  platform_uid?: string;
  org_workspace_id?: string;
  passkey_device?: string;
  needs_credentials?: boolean;
  tags?: string[];
  note?: string;
}

export interface V6UpsertSubscriptionPayload {
  display_name: string;
  card_ref?: string;
  id?: string;
  account_id?: string;
  payment_method_id?: string;
  cycle?: string;
  amount_minor?: number;
  currency?: string;
  next_renewal_at?: string;
  auto_renew?: boolean;
  status?: string;
  source_mail_id?: string;
  note?: string;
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
  biometric_status: BiometricStatus;
  unlocked: boolean;
}

export interface BiometricStatusDto {
  status: BiometricStatus;
  enrolled: boolean;
  generation: number;
  provider: string;
  detail?: string;
}

export interface VerifyReauthRequest {
  method: "passphrase" | "biometric";
  passphrase?: string;
  reason?: string;
}

export interface VerifyReauthResponse {
  ok: boolean;
  method: string;
  verified_at_ms: number;
  error_code?: string;
}

export type SidecarHealthStatus =
  | "sidecar_ready"
  | "sidecar_missing"
  | "sidecar_dacl_blocked";

export interface SidecarHealthEntryDto {
  name: string;
  status: SidecarHealthStatus | string;
  path?: string;
  message?: string;
}

export interface SidecarIntegrityDto {
  all_ready: boolean;
  install_dir: string;
  mail_bridge: SidecarHealthEntryDto;
  mcp_bridge: SidecarHealthEntryDto;
}

export interface ImportDay1PaidClueDto {
  domain: string;
  matched_entity_count: number;
  entity_ids: string[];
}

export interface ImportDay1PolicyHitDto {
  platform_id: string;
  display_name: string;
  matched_entity_count: number;
  high_risk: boolean;
  risk_reasons: string[];
}

export interface ImportDay1DiagnosisResponse {
  batch_id?: string;
  total_imported: number;
  policy_matched_count: number;
  high_risk_platform_count: number;
  weak_password_count: number;
  reused_password_count: number;
  reused_password_groups: number;
  paid_service_clue_count: number;
  paid_service_domains: ImportDay1PaidClueDto[];
  policy_hits: ImportDay1PolicyHitDto[];
  elapsed_ms: number;
}

function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export async function getBiometricStatusV6(): Promise<BiometricStatusDto> {
  if (!isTauriRuntime()) {
    return {
      status: "hardware_unavailable",
      enrolled: false,
      generation: 0,
      provider: "preview",
    };
  }
  return await invokeV6Command<BiometricStatusDto>("vault_biometric_status");
}

export async function enrollBiometricV6(): Promise<BiometricStatusDto> {
  return await invokeV6Command<BiometricStatusDto>("vault_enroll_biometric");
}

export async function disableBiometricV6(): Promise<BiometricStatusDto> {
  return await invokeV6Command<BiometricStatusDto>("vault_disable_biometric");
}

export async function verifyReauthV6(
  request: VerifyReauthRequest,
): Promise<VerifyReauthResponse> {
  return await invokeV6Command<VerifyReauthResponse>("vault_verify_reauth", {
    request,
  });
}

export async function getSidecarHealthV6(): Promise<SidecarIntegrityDto> {
  if (!isTauriRuntime()) {
    return {
      all_ready: true,
      install_dir: "",
      mail_bridge: { name: "anchor-mail-bridge", status: "sidecar_ready" },
      mcp_bridge: { name: "anchor-mcp-bridge", status: "sidecar_ready" },
    };
  }
  return await invokeV6Command<SidecarIntegrityDto>("vault_sidecar_health");
}

export async function getImportDay1DiagnosisV6(
  batchId?: string | null,
): Promise<ImportDay1DiagnosisResponse | null> {
  if (!isTauriRuntime()) {
    return null;
  }
  return await invokeV6Command<ImportDay1DiagnosisResponse>(
    "vault_import_day1_diagnosis",
    { request: batchId ? { batch_id: batchId } : null },
  );
}

export interface V6LifecyclePrefsRequest {
  close_action: "tray" | "lock_quit";
  background_blur_shield: boolean;
  lock_on_minimize: boolean;
sound_enabled?: boolean;
}

export interface V6LifecyclePrefsResponse {
  close_action: "tray" | "lock_quit";
  background_blur_shield: boolean;
  lock_on_minimize: boolean;
sound_enabled?: boolean;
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

const PROFILE_CURRENCIES: readonly ProfileBaseCurrencyCode[] = ["CNY", "USD", "JPY", "EUR", "HKD"];

export function mapV6ProfileItem(item: V6ProfileItem): ProfileMeta {
  const currency: ProfileBaseCurrencyCode = (PROFILE_CURRENCIES as readonly string[]).includes(
    item.default_currency,
  )
    ? (item.default_currency as ProfileBaseCurrencyCode)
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
  const validWifiSec = ["WPA", "WEP", "nopass"] as const;
  const wifiSecurity =
    item.wifi_security && (validWifiSec as readonly string[]).includes(item.wifi_security)
      ? (item.wifi_security as EssentialCredential["wifi_security"])
      : undefined;
  return {
    id: item.id,
    profile_id: item.profile_id,
    kind,
    label: item.label,
    secret_value: "",
    pinned_home: item.pinned_home,
    ssid: item.ssid ?? undefined,
    wifi_security: wifiSecurity,
    hidden: item.wifi_hidden ?? undefined,
    updated_at: new Date().toISOString(),
    has_secret: Boolean(item.has_secret || item.secret_cold_blob_id),
    secret_cold_blob_id: item.secret_cold_blob_id ?? undefined,
  };
}

export function mapV6SubscriptionItem(item: V6SubscriptionItem): SubscriptionBilling {
  const validCycles = ["monthly", "quarterly", "yearly", "one_time"] as const;
  const cycle = (validCycles as readonly string[]).includes(item.cycle)
    ? (item.cycle as SubscriptionBilling["cycle"])
    : "monthly";
  const currency = (VALID_CURRENCIES as readonly string[]).includes(item.currency)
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
export function v6UpsertProfile(request: V6UpsertProfilePayload): Promise<V6MutationAck> {
  return invokeV6Command<V6MutationAck>("vault_upsert_profile", { request });
}

/** 3. vault_list_essentials */
export function v6ListEssentials(limit = 200, profileId?: string): Promise<V6EssentialListResponse> {
  return invokeV6Command<V6EssentialListResponse>("vault_list_essentials", {
    request: { limit, ...(profileId ? { profile_id: profileId } : {}) },
  });
}

/** 4. vault_upsert_essential */
export function v6UpsertEssential(request: V6UpsertEssentialPayload): Promise<V6MutationAck> {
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
export function v6QuickAddAccount(request: V6QuickAddAccountPayload): Promise<V6MutationAck> {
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
export function v6ListSubscriptions(limit = 200, profileId?: string): Promise<V6SubscriptionListResponse> {
  return invokeV6Command<V6SubscriptionListResponse>("vault_list_subscriptions", {
    request: { limit, ...(profileId ? { profile_id: profileId } : {}) },
  });
}

/** 13. vault_upsert_subscription */
export function v6UpsertSubscription(request: V6UpsertSubscriptionPayload): Promise<V6MutationAck> {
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
export async function upsertProfileV6(request: V6UpsertProfilePayload): Promise<V6MutationAck> {
  if (!hasTauriBridgeRuntime()) return { entity_id: request.id || `prf_preview_${Date.now().toString(36)}`, history_written: false };
  return v6UpsertProfile(request);
}

export async function upsertEssentialV6(request: V6UpsertEssentialPayload): Promise<V6MutationAck> {
  if (!hasTauriBridgeRuntime()) return { entity_id: request.id || `ess_preview_${Date.now().toString(36)}`, history_written: false };
  return v6UpsertEssential(request);
}

export async function deleteEssentialV6(id: string, reason?: string): Promise<V6CapabilityAck> {
  if (!hasTauriBridgeRuntime()) return { capability: "vault_delete_essential", implemented: true };
  return v6DeleteEssential(id, reason);
}

export async function completeQuickSetupV6(request: {
  display_name: string;
  secret_ref?: string;
  profile_id?: string;
  default_currency?: string;
  primary_contact?: string;
  masking_mode?: string;
}): Promise<V6CapabilityAck> {
  if (!hasTauriBridgeRuntime()) return { capability: "prof_main", implemented: true };
  return v6CompleteQuickSetup(request);
}

export async function quickAddAccountV6(request: V6QuickAddAccountPayload): Promise<V6MutationAck> {
  if (!hasTauriBridgeRuntime()) return { entity_id: request.id || `acc_preview_${Date.now().toString(36)}`, history_written: false };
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

export async function upsertSubscriptionV6(request: V6UpsertSubscriptionPayload): Promise<V6MutationAck> {
  if (!hasTauriBridgeRuntime()) return { entity_id: request.id || `sub_preview_${Date.now().toString(36)}`, history_written: false };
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

export interface MailBillingMetadata {
  mailId: string;
  platformId: string;
  platformName: string;
  domain: string;
  serviceDomain: ServiceDomain;
  serviceSubcategory: ServiceSubcategory;
  amountMinor: number;
  currency: CurrencyCode;
  cycle: "monthly" | "quarterly" | "yearly" | "one_time";
  nextRenewalAt: string;
  paymentMethodId: string;
}

const BILLING_KEYWORD_RE =
  /\b(invoice|receipt|billing|subscription|renewal|charged|payment|plan)\b|账单|发票|续费|扣款|收据/i;
const VALID_CURRENCIES: readonly CurrencyCode[] = [
  "CNY",
  "USD",
  "JPY",
  "EUR",
  "HKD",
  "GBP",
  "SGD",
  "AUD",
  "CAD",
  "CHF",
  "KRW",
  "TWD",
];

function normalizeBillingCurrency(raw?: string | null): CurrencyCode {
  const upper = (raw || "").trim().toUpperCase();
  if ((VALID_CURRENCIES as readonly string[]).includes(upper)) {
    return upper as CurrencyCode;
  }
  if (upper === "RMB") return "CNY";
  return "USD";
}

function extractRootDomainFromAddress(addr?: string | null): string {
  const raw = (addr || "").trim().toLowerCase();
  const at = raw.lastIndexOf("@");
  if (at < 0) return "";
  const host = raw.slice(at + 1).replace(/>.*$/, "").trim();
  const parts = host.split(".").filter(Boolean);
  return parts.length >= 2 ? parts.slice(-2).join(".") : host;
}

function parseAmountAndCurrencyFromText(text: string): { amountMinor: number; currency: CurrencyCode } | null {
  const m = text.match(
    /(?:(JP¥|US\$|NT\$|HK\$|S\$|A\$|C\$|GBP|SGD|AUD|CAD|CHF|KRW|TWD|USD|CNY|RMB|EUR|JPY|HKD)|([$¥￥€£₩]))\s*([0-9]{1,7}(?:,[0-9]{3})*(?:\.[0-9]{1,2})?)/i,
  );
  if (!m) return null;
  const numStr = (m[3] || "").replace(/,/g, "");
  const val = Number.parseFloat(numStr);
  if (!Number.isFinite(val) || val <= 0) return null;
  const token = (m[1] || m[2] || "$").toUpperCase();
  let currency: CurrencyCode = "USD";
  if (token === "CNY" || token === "RMB" || token === "¥" || token === "￥") currency = "CNY";
  else if (token === "EUR" || token === "€") currency = "EUR";
  else if (token === "JPY" || token === "JP¥") currency = "JPY";
  else if (token === "HKD" || token === "HK$") currency = "HKD";
  else if (token === "GBP" || token === "£") currency = "GBP";
  else if (token === "SGD" || token === "S$") currency = "SGD";
  else if (token === "AUD" || token === "A$") currency = "AUD";
  else if (token === "CAD" || token === "C$") currency = "CAD";
  else if (token === "CHF") currency = "CHF";
  else if (token === "KRW" || token === "₩") currency = "KRW";
  else if (token === "TWD" || token === "NT$") currency = "TWD";
  return { amountMinor: majorToMinor(val, currency), currency };
}

function inferBillingCycleFromText(text: string): "monthly" | "quarterly" | "yearly" | "one_time" {
  const lower = text.toLowerCase();
  if (/\b(yearly|annual|annually|per year|\/yr|\/year)\b|年付|按年|每年/.test(lower)) return "yearly";
  if (/\b(quarterly|every 3 months|\/qtr)\b|季付|按季|每季度/.test(lower)) return "quarterly";
  if (/\b(one[- ]time|lifetime)\b|买断|一次性/.test(lower)) return "one_time";
  return "monthly";
}

function inferNextRenewalIso(
  text: string,
  receivedAtMs: number,
  cycle: "monthly" | "quarterly" | "yearly" | "one_time",
): string {
  const cueRe = /(?:renew(?:s|al)?|next billing|next charge|due date|下次扣款|续费日期|有效期至)[^0-9]{0,36}(\d{4}-\d{2}-\d{2})/i;
  const cueHit = text.match(cueRe);
  if (cueHit?.[1]) {
    return `${cueHit[1]}T00:00:00.000Z`;
  }
  const baseMs = Number.isFinite(receivedAtMs) && receivedAtMs > 0 ? receivedAtMs : Date.now();
  const base = new Date(baseMs);
  if (cycle === "yearly") base.setUTCFullYear(base.getUTCFullYear() + 1);
  else if (cycle === "quarterly") base.setUTCMonth(base.getUTCMonth() + 3);
  else if (cycle === "monthly") base.setUTCMonth(base.getUTCMonth() + 1);
  return base.toISOString();
}

/**
 * R2-1：从真实 MailMessage + MailSanitizedBodyResponse 确定性派生账单元数据，
 * 解除 Tauri 运行态对 PREVIEW_MAIL_BILLING 的硬依赖。
 */
export function deriveMailBillingMetadataFromMessage(
  msg: MailMessage,
  body?: MailSanitizedBodyResponse | null,
): MailBillingMetadata | null {
  const summary = msg.extracted_summary;
  const signals = body?.extracted_signals;
  const combined = [
    msg.subject || "",
    summary?.summary_text || "",
    summary?.merchant || "",
    body?.plain_preview || "",
  ]
    .filter(Boolean)
    .join("\n");

  const parsedTextAmount = parseAmountAndCurrencyFromText(combined);
  const amountMinor =
    (typeof summary?.amount_minor === "number" && summary.amount_minor > 0 ? summary.amount_minor : null) ??
    (typeof signals?.amount_minor === "number" && signals.amount_minor > 0 ? signals.amount_minor : null) ??
    parsedTextAmount?.amountMinor ??
    null;

  const isBillingSignal = msg.event_class === "billing_receipt" || BILLING_KEYWORD_RE.test(combined);
  if (!isBillingSignal || amountMinor == null || amountMinor <= 0) {
    return null;
  }

  const currency = normalizeBillingCurrency(
    summary?.currency ?? signals?.currency ?? parsedTextAmount?.currency ?? "USD",
  );
  const senderHost = extractRootDomainFromAddress(msg.from?.address) || (signals?.detected_domain || "").trim().toLowerCase();
  const merchantHint = (summary?.merchant || signals?.merchant || "").trim();
  const spec =
    resolvePlatformByDomainOrName(senderHost) ??
    resolvePlatformByDomainOrName(merchantHint) ??
    resolvePlatformByDomainOrName(msg.subject);

  const domain = spec?.domains[0] ?? senderHost ?? "unknown.local";
  const fallbackSlug = domain.split(".")[0]?.replace(/[^a-z0-9_-]/gi, "_").toLowerCase() || "mail_service";
  const platformId = spec?.id ?? fallbackSlug;
  const platformName = merchantHint || spec?.display_name || msg.from?.name || domain;
  const bridged = mapLegacyCategoryToDomain("platform_account", spec?.id ?? platformName);
  const cycle = inferBillingCycleFromText(combined);
  const nextRenewalAt = inferNextRenewalIso(combined, msg.received_at, cycle);

  return {
    mailId: msg.id,
    platformId,
    platformName,
    domain,
    serviceDomain: spec?.domain ?? bridged.service_domain,
    serviceSubcategory: spec?.subcategory ?? bridged.service_subcategory,
    amountMinor,
    currency,
    cycle,
    nextRenewalAt,
    paymentMethodId: "",
  };
}

export interface AirlockPreviewMeta {
  categories: string[];
  blockedOtp: boolean;
}

/** R2-2：从 airgap_payload_preview JSON 提取独立脱敏气闸审计分类与 MAIL_OTP 拦截态（零原文回显）。 */
export function parseAirlockPreviewMeta(preview: string | null | undefined): AirlockPreviewMeta {
  if (!preview || typeof preview !== "string") {
    return { categories: [], blockedOtp: false };
  }
  try {
    const parsed = JSON.parse(preview) as {
      airlock?: { categories?: unknown; blocked_otp?: unknown };
    };
    const rawCats = Array.isArray(parsed?.airlock?.categories)
      ? parsed.airlock.categories.filter((x): x is string => typeof x === "string" && x.trim().length > 0)
      : [];
    const blockedOtp = Boolean(parsed?.airlock?.blocked_otp);
    return { categories: rawCats, blockedOtp };
  } catch {
    return {
      categories: [],
      blockedOtp: preview.includes("[REDACTED:MAIL_OTP]"),
    };
  }
}

