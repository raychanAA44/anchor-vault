/**
 * Anchor Vault R5-2 · Quick Access / Browser Bridge / Agentic Autofill 强类型 IPC 桥接
 *
 * 严格区分命令参数命名风格：
 * - Quick Access 命令使用 camelCase（对应 Rust `vault_quick_access_*`）；
 * - Browser Bridge 与 Agentic Autofill 命令使用 snake_case。
 */

import { invoke } from "@tauri-apps/api/core";
import type { VerifyReauthRequest } from "./v6Bridge";

export type QuickAccessStatus = "locked" | "full_mask" | "ready" | "empty";
export type QuickAccessCopyKind = "password" | "totp" | "av_pointer";

export interface QuickAccessStateDto {
  status: QuickAccessStatus;
  biometric_ready: boolean;
  hotkey: string;
  hotkey_conflict?: string | null;
  masking_mode: string;
  status_message: string;
  auto_type_available?: boolean;
}

export interface QuickAccessItemDto {
  entity_id: string;
  title: string;
  entity_type: string;
  domain?: string | null;
  username_display?: string | null;
  has_totp: boolean;
  has_password: boolean;
  av_pointer: string;
  usage_count: number;
  last_used_at_ms?: number | null;
}

export interface QuickAccessCopyResultDto {
  ok: boolean;
  action: string;
  ttl_secs: number;
  remaining_secs?: number | null;
  pointer?: string | null;
  message: string;
}

export interface QuickAccessTotpPreviewDto {
  entity_id: string;
  masked_code: string;
  remaining_secs: number;
  period_secs: number;
}

export type QuickAccessAutoTypeMode =
  | "username"
  | "password"
  | "username_tab_password"
  | "totp";

export interface QuickAccessAutoTypeResultDto {
  ok: boolean;
  mode: QuickAccessAutoTypeMode;
  code: string;
  message: string;
  injected_events: number;
}

export type BrowserBridgeHealthState =
  | "unregistered"
  | "ready"
  | "vault_locked"
  | "privacy_mask_full";

export interface BrowserBridgeStatusDto {
  desktop_service_ready: boolean;
  native_host_exe_path: string;
  manifest_path: string;
  manifest_exists: boolean;
  chrome_registered: boolean;
  edge_registered: boolean;
  extension_dir: string;
  extension_dir_exists: boolean;
  allowed_origins: string[];
  health_state: BrowserBridgeHealthState;
  last_handshake_at_ms?: number | null;
}

export type AutofillIntent = "credentials" | "totp" | "credentials_and_totp";

export interface DomainHighlightDto {
  full_host: string;
  subdomain_prefix: string;
  etld1: string;
  is_punycode: boolean;
  warning_label?: string | null;
}

export interface AgenticAutofillRawDetailDto {
  target_url: string;
  requested_at_ms: number;
  client_id: string;
  scope_summary: string;
  intent: AutofillIntent;
}

export interface AgenticAutofillApprovalDto {
  request_id: string;
  real_domain: DomainHighlightDto;
  client_id: string;
  client_name: string;
  matched_entity_id: string;
  matched_account_label: string;
  fill_fields: string[];
  requires_reauth: boolean;
  raw_request_detail: AgenticAutofillRawDetailDto;
}

export interface AgenticAutofillResultDto {
  filled: boolean;
  domain_etld1: string;
  fields_filled: string[];
  message: string;
}

export function hasTauriBridgeRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export function extractR5QuickErrorMessage(err: unknown, fallback: string): string {
  if (typeof err === "string" && err.trim()) return err.trim();
  if (err && typeof err === "object") {
    const obj = err as { message?: unknown; detail?: unknown };
    if (typeof obj.message === "string" && obj.message.trim()) return obj.message.trim();
    if (typeof obj.detail === "string" && obj.detail.trim()) return obj.detail.trim();
  }
  return fallback;
}

export async function getQuickAccessState(): Promise<QuickAccessStateDto> {
  if (!hasTauriBridgeRuntime()) {
    return {
      status: "ready",
      biometric_ready: false,
      hotkey: "Ctrl+Shift+Space",
      hotkey_conflict: null,
      masking_mode: "balanced",
      status_message: "浏览器预览模式",
    };
  }
  return invoke<QuickAccessStateDto>("vault_quick_access_state");
}

export async function showQuickAccess(): Promise<QuickAccessStateDto> {
  if (!hasTauriBridgeRuntime()) {
    return getQuickAccessState();
  }
  return invoke<QuickAccessStateDto>("vault_quick_access_show");
}

export async function hideQuickAccess(restoreFocus = true): Promise<boolean> {
  if (!hasTauriBridgeRuntime()) return true;
  return invoke<boolean>("vault_quick_access_hide", { restoreFocus });
}

export async function searchQuickAccess(
  query: string,
  limit = 5,
): Promise<QuickAccessItemDto[]> {
  if (!hasTauriBridgeRuntime()) return [];
  return invoke<QuickAccessItemDto[]>("vault_quick_access_search", { query, limit });
}

export async function copyQuickAccessItem(
  entityId: string,
  kind: QuickAccessCopyKind,
): Promise<QuickAccessCopyResultDto> {
  if (!hasTauriBridgeRuntime()) {
    return {
      ok: false,
      action: kind,
      ttl_secs: 0,
      message: "仅桌面端可用",
    };
  }
  return invoke<QuickAccessCopyResultDto>("vault_quick_access_copy", {
    entityId,
    kind,
  });
}

export async function autoTypeQuickAccessItem(
  entityId: string,
  mode: QuickAccessAutoTypeMode,
  submitEnter = false,
): Promise<QuickAccessAutoTypeResultDto> {
  if (!hasTauriBridgeRuntime()) {
    return {
      ok: false,
      mode,
      code: "auto_type_unsupported_os",
      message: "当前为浏览器预览态，不支持桌面自动键入，请改用隐私复制",
      injected_events: 0,
    };
  }
  return invoke<QuickAccessAutoTypeResultDto>("vault_quick_access_auto_type", {
    entityId,
    mode,
    submitEnter,
  });
}

export async function getQuickAccessTotpPreview(
  entityId: string,
): Promise<QuickAccessTotpPreviewDto> {
  if (!hasTauriBridgeRuntime()) {
    return {
      entity_id: entityId,
      masked_code: "••• •••",
      remaining_secs: 30,
      period_secs: 30,
    };
  }
  return invoke<QuickAccessTotpPreviewDto>("vault_quick_access_totp_preview", {
    entityId,
  });
}

export async function setQuickAccessHotkey(
  hotkey: string,
): Promise<QuickAccessStateDto> {
  if (!hasTauriBridgeRuntime()) {
    return {
      status: "ready",
      biometric_ready: false,
      hotkey,
      hotkey_conflict: null,
      masking_mode: "balanced",
      status_message: "浏览器预览模式",
    };
  }
  return invoke<QuickAccessStateDto>("vault_quick_access_set_hotkey", { hotkey });
}

export async function getBrowserBridgeStatus(): Promise<BrowserBridgeStatusDto> {
  if (!hasTauriBridgeRuntime()) {
    return {
      desktop_service_ready: false,
      native_host_exe_path: "",
      manifest_path: "",
      manifest_exists: false,
      chrome_registered: false,
      edge_registered: false,
      extension_dir: "",
      extension_dir_exists: false,
      allowed_origins: [],
      health_state: "unregistered",
      last_handshake_at_ms: null,
    };
  }
  return invoke<BrowserBridgeStatusDto>("vault_browser_bridge_status");
}

export async function registerBrowserBridge(
  extensionIds?: string[] | null,
): Promise<BrowserBridgeStatusDto> {
  if (!hasTauriBridgeRuntime()) {
    return getBrowserBridgeStatus();
  }
  return invoke<BrowserBridgeStatusDto>("vault_browser_bridge_register", {
    extension_ids: extensionIds && extensionIds.length > 0 ? extensionIds : null,
  });
}

export async function openBrowserExtensionDir(): Promise<string> {
  if (!hasTauriBridgeRuntime()) return "";
  return invoke<string>("vault_browser_bridge_open_extension_dir");
}

export async function listAgenticAutofillRequests(): Promise<
  AgenticAutofillApprovalDto[]
> {
  if (!hasTauriBridgeRuntime()) return [];
  return invoke<AgenticAutofillApprovalDto[]>("vault_agentic_autofill_list");
}

export async function resolveAgenticAutofill(params: {
  request_id: string;
  approved: boolean;
  reason?: string | null;
  reauth?: VerifyReauthRequest | null;
}): Promise<AgenticAutofillResultDto | null> {
  if (!hasTauriBridgeRuntime()) return null;
  return invoke<AgenticAutofillResultDto | null>(
    "vault_agentic_autofill_resolve",
    params,
  );
}
