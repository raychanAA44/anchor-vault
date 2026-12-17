/**
 * Anchor Vault Wave R5-4 · 非人类身份（NHI）台账、安全体检第 7 维与三步零停机轮换强类型桥接
 *
 * 严格对齐 src-tauri/src/commands/nhi.rs 与 src-tauri/src/core/nhi.rs（snake_case），
 * 严禁编造任何调用次数或假数据；纯浏览器预览态返回诚实空结果。
 */

import { invoke } from "@tauri-apps/api/core";
import { hasTauriRuntime } from "../stores/vaultStore.svelte";
import { isPrivacyMaskBlockedError } from "./mcpBridge";
import type { VerifyReauthRequest } from "./v6Bridge";

export type NhiRiskKind =
  | "scope_drift"
  | "expired"
  | "expiring_soon"
  | "zombie_60d"
  | "orphan_no_owner";

export interface NhiUsageObservationDto {
  total_calls_30d: number;
  last_call_at_ms?: number | null;
  last_actor?: string | null;
  recent_channels: string[];
}

export interface NhiIdentityDetailDto {
  id: string;
  owner_entity_id?: string | null;
  owner_display_name?: string | null;
  display_name: string;
  issuer: string;
  credential_kind: string;
  status: string;
  declared_scopes: string[];
  observed_scopes: string[];
  unused_declared_scopes: string[];
  av_pointer?: string | null;
  source: string;
  expires_at_ms?: number | null;
  last_observed_at_ms?: number | null;
  created_at_ms: number;
  updated_at_ms: number;
  usage_30d: NhiUsageObservationDto;
  risk_flags: NhiRiskKind[];
}

export interface NhiAuditFindingDto {
  identity_id: string;
  owner_entity_id?: string | null;
  display_name: string;
  issuer: string;
  risk_kind: NhiRiskKind;
  severity: "Err" | "Warn" | string;
  title: string;
  detail: string;
  recommended_action: string;
  can_zero_downtime_rotate: boolean;
  snapshot_hash: string;
}

export interface NhiAuditReportDto {
  checked_count: number;
  err_count: number;
  warn_count: number;
  latency_ms: number;
  findings: NhiAuditFindingDto[];
}

export interface NhiAffectedProjectDto {
  source_kind: "coding_shield_takeover" | "anchorvault_json" | "mcp_client" | string;
  label: string;
  config_path?: string | null;
  env_var_name?: string | null;
  requires_config_change: boolean;
}

export interface NhiRotationStepDto {
  step_no: number;
  title: string;
  description: string;
  automated: boolean;
}

export interface NhiRotationPlaybookDto {
  identity_id: string;
  display_name: string;
  issuer: string;
  av_pointer?: string | null;
  current_fingerprint_prefix?: string | null;
  recommended_scopes: string[];
  affected_projects: NhiAffectedProjectDto[];
  steps: NhiRotationStepDto[];
}

export interface RotateNhiSecretRequest {
  identity_id: string;
  new_secret: string;
  new_declared_scopes?: string[];
  new_expires_at_ms?: number;
  reason?: string;
  reauth?: VerifyReauthRequest;
}

export interface RotateNhiSecretResultDto {
  identity_id: string;
  owner_entity_id: string;
  av_pointer: string;
  new_fingerprint_prefix: string;
  zero_config_change_count: number;
  audit_seq: number;
  audit_entry_hash: string;
  resolved_risk_flags: string[];
  rotated_at_ms: number;
}

export function isNhiPrivacyBlocked(err: unknown): boolean {
  return isPrivacyMaskBlockedError(err);
}

export function extractNhiErrorMessage(
  err: unknown,
  fallback: string,
  zh = true,
): string {
  if (isPrivacyMaskBlockedError(err)) {
    return zh
      ? "当前处于隐私防窥模式，请先解除防窥后再继续操作。"
      : "Privacy mask is active. Unmask first to continue.";
  }
  if (typeof err === "string" && err.trim()) return err.trim();
  if (err && typeof err === "object") {
    const obj = err as { message?: unknown; detail?: unknown };
    if (typeof obj.message === "string" && obj.message.trim()) return obj.message.trim();
    if (typeof obj.detail === "string" && obj.detail.trim()) return obj.detail.trim();
  }
  return fallback;
}

export async function listNhiLedger(): Promise<NhiIdentityDetailDto[]> {
  if (!hasTauriRuntime()) return [];
  return invoke<NhiIdentityDetailDto[]>("vault_nhi_ledger_list");
}

export async function getNhiDetail(identityId: string): Promise<NhiIdentityDetailDto> {
  if (!hasTauriRuntime()) {
    throw new Error("仅桌面端支持读取机器凭据详情");
  }
  return invoke<NhiIdentityDetailDto>("vault_nhi_detail", {
    identity_id: identityId,
  });
}

export async function runNhiAuditCheck(): Promise<NhiAuditReportDto> {
  if (!hasTauriRuntime()) {
    return {
      checked_count: 0,
      err_count: 0,
      warn_count: 0,
      latency_ms: 0,
      findings: [],
    };
  }
  return invoke<NhiAuditReportDto>("vault_nhi_audit_check");
}

export async function getNhiRotationPlaybook(
  identityId: string,
): Promise<NhiRotationPlaybookDto> {
  if (!hasTauriRuntime()) {
    throw new Error("仅桌面端支持生成零停机轮换剧本");
  }
  return invoke<NhiRotationPlaybookDto>("vault_nhi_rotation_playbook", {
    identity_id: identityId,
  });
}

export async function rotateNhiSecret(
  request: RotateNhiSecretRequest,
): Promise<RotateNhiSecretResultDto> {
  if (!hasTauriRuntime()) {
    throw new Error("仅桌面端支持执行机器凭据零停机轮换");
  }
  return invoke<RotateNhiSecretResultDto>("vault_nhi_rotate_secret", {
    request,
  });
}
