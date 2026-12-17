/**
 * Anchor Vault R5-1 · 底层信任与灾备 IPC 强类型桥接
 *
 * 严格遵循 snake_case 参数规范与 Rust `#[serde(deny_unknown_fields)]` 契约，
 * 非 Tauri 预览态返回诚实安全默认。
 */

import { invoke } from "@tauri-apps/api/core";
import type { VerifyReauthRequest } from "./v6Bridge";

export type AuditIntegrityStatus = "ok" | "broken" | "empty";

export interface AuditIntegrityAlertDto {
  status: AuditIntegrityStatus;
  checked_count: number;
  broken_at_seq?: number | null;
  broken_event_id?: string | null;
  reason_code?: string | null;
  human_reason?: string | null;
  recommended_actions: string[];
  verified_at_ms: number;
}

export interface AuditChainEntryDto {
  seq: number;
  id: string;
  action_kind: string;
  actor: string;
  target_id?: string | null;
  summary_json: string;
  prev_hash: string;
  entry_hash: string;
  occurred_at: number;
}

export type EmergencyKitPaperSize = "a4" | "letter";

export interface ExportEmergencyKitPdfRequest {
  output_path: string;
  recovery_phrase_words: string[];
  paper_size?: EmergencyKitPaperSize;
  reauth: VerifyReauthRequest;
  confirm_verified?: boolean;
}

export interface ExportEmergencyKitPdfResponse {
  output_path: string;
  size_bytes: number;
  vault_fingerprint: string;
  paper_size: string;
  audit_seq: number;
  exported_at_ms: number;
  verified_at_ms?: number | null;
}

export interface EmergencyKitStatusDto {
  exported_at_ms?: number | null;
  verified_at_ms?: number | null;
}

export type CloudDirSyncHealthState =
  | "idle"
  | "dir_offline"
  | "permission_denied"
  | "partial_fragments_waiting"
  | "tampered_fragment_skipped";

export interface CloudDirSyncStatusDto {
  enabled: boolean;
  sync_dir_path?: string | null;
  webdav_enabled: boolean;
  device_id: string;
  trusted_peer_count: number;
  health_state: CloudDirSyncHealthState;
  last_sync_at_ms?: number | null;
  pending_conflict_count: number;
  skipped_partial_count: number;
  quarantined_peer_count: number;
  human_notice?: string | null;
}

export interface BindMcpClientBoundaryRequest {
  client_id: string;
  bound_profile_id?: string | null;
  bound_project_scope?: string | null;
}

export interface McpSessionBoundary {
  bound_profile_id?: string | null;
  bound_project_scope?: string | null;
}

function hasTauriBridgeRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export function extractR5TrustErrorMessage(err: unknown, fallback: string): string {
  if (typeof err === "string" && err.trim()) return err.trim();
  if (err && typeof err === "object") {
    const obj = err as { message?: unknown; detail?: unknown };
    if (typeof obj.message === "string" && obj.message.trim()) return obj.message.trim();
    if (typeof obj.detail === "string" && obj.detail.trim()) return obj.detail.trim();
  }
  return fallback;
}

export async function getAuditChainStatus(): Promise<AuditIntegrityAlertDto> {
  if (!hasTauriBridgeRuntime()) {
    return {
      status: "ok",
      checked_count: 12,
      recommended_actions: [],
      verified_at_ms: Date.now(),
    };
  }
  return invoke<AuditIntegrityAlertDto>("vault_audit_chain_status");
}

export async function listAuditChainEvents(limit = 50): Promise<AuditChainEntryDto[]> {
  if (!hasTauriBridgeRuntime()) return [];
  return invoke<AuditChainEntryDto[]>("vault_audit_chain_list", { limit });
}

export async function exportEmergencyKitPdf(
  request: ExportEmergencyKitPdfRequest,
): Promise<ExportEmergencyKitPdfResponse> {
  if (!hasTauriBridgeRuntime()) {
    throw new Error("仅桌面端支持导出离线矢量 PDF 急救卡");
  }
  return invoke<ExportEmergencyKitPdfResponse>("vault_export_emergency_kit_pdf", {
    request,
  });
}

export async function confirmEmergencyKitVerified(): Promise<EmergencyKitStatusDto> {
  if (!hasTauriBridgeRuntime()) {
    const now = Date.now();
    return { exported_at_ms: now, verified_at_ms: now };
  }
  return invoke<EmergencyKitStatusDto>("vault_confirm_emergency_kit_verified");
}

export async function getEmergencyKitStatus(): Promise<EmergencyKitStatusDto> {
  if (!hasTauriBridgeRuntime()) {
    return {};
  }
  return invoke<EmergencyKitStatusDto>("vault_emergency_kit_status");
}

export async function getCloudDirSyncStatus(): Promise<CloudDirSyncStatusDto> {
  if (!hasTauriBridgeRuntime()) {
    return {
      enabled: false,
      sync_dir_path: null,
      webdav_enabled: false,
      device_id: "preview-device",
      trusted_peer_count: 0,
      health_state: "idle",
      last_sync_at_ms: null,
      pending_conflict_count: 0,
      skipped_partial_count: 0,
      quarantined_peer_count: 0,
      human_notice: null,
    };
  }
  return invoke<CloudDirSyncStatusDto>("vault_sync_dir_status");
}

export async function bindMcpClientBoundary(
  request: BindMcpClientBoundaryRequest,
): Promise<McpSessionBoundary> {
  if (!hasTauriBridgeRuntime()) {
    return {
      bound_profile_id: request.bound_profile_id ?? null,
      bound_project_scope: request.bound_project_scope ?? null,
    };
  }
  return invoke<McpSessionBoundary>("vault_mcp_bind_client_boundary", {
    request,
  });
}
