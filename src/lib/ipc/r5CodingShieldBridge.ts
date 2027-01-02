/**
 * Anchor Vault Wave R5-3 · AI 编码护盾、明文配置托管与零落盘 DLP 巡检强类型桥接
 *
 * 严格对齐 src-tauri/src/commands/coding_shield.rs 的全部 9 条原生命令（snake_case），
 * 严禁在前端硬编码工具列表或能力分级，所有状态与等级均以 Rust 后端返回为准。
 */

import { invoke } from "@tauri-apps/api/core";
import { hasTauriRuntime } from "../stores/vaultStore.svelte";
import { isPrivacyMaskBlockedError } from "./mcpBridge";

export type ProtectionTier = "native_runtime_hook" | "conditional_runtime_hook" | "takeover_and_guidance";

export type ToolProtectionStatus =
  | "protected"
  | "unprotected"
  | "plaintext_found"
  | "config_error";

export interface PlaintextSummaryDto {
  item_id: string;
  source_file: string;
  key_name: string;
  secret_kind: string;
  masked_preview: string;
}

export interface CodingToolStatusDto {
  tool_id: string;
  display_name: string;
  installed: boolean;
  status: ToolProtectionStatus;
  protection_tier: ProtectionTier;
  supports_native_hook: boolean;
  runtime_hook_active: boolean;
  config_zero_plaintext: boolean;
  capabilities: string[];
  capability_summary: string;
  config_path?: string | null;
  hook_config_path: string;
  config_paths: string[];
  backup_available: boolean;
  plaintext_secret_count: number;
  plaintext_summaries: PlaintextSummaryDto[];
  error_kind?: string | null;
  last_checked_at_ms: number;
  summary_message: string;
}

export interface ShieldActionResultDto {
  tool_id: string;
  status: ToolProtectionStatus;
  hook_config_path: string;
  backup_path?: string | null;
  restored_exact_bytes: boolean;
  audit_seq: number;
  message: string;
}

export interface PlaintextConfigFindingDto {
  finding_id: string;
  tool_id: string;
  tool_name: string;
  config_path: string;
  server_name?: string | null;
  json_pointer: string;
  key_name: string;
  issuer_hint: string;
  masked_preview: string;
  short_fingerprint: string;
  staging_source_label: string;
}

export interface StageConfigTakeoverResultDto {
  proposal_id?: string | null;
  staged_proposal_ids: string[];
  skipped_tombstoned_ids: string[];
  staged_count: number;
  already_staged: boolean;
  audit_seq: number;
}

export interface ApplyTakeoverItem {
  config_path: string;
  json_pointer: string;
  key_name: string;
  entity_id: string;
  server_name?: string | null;
}

export interface ApplyTakeoverResultDto {
  updated_files: string[];
  replaced_keys_count: number;
  backup_paths: string[];
  audit_seq: number;
}

export interface RollbackTakeoverResultDto {
  config_path: string;
  restored_exact_bytes: boolean;
  audit_seq: number;
}

export interface DlpFindingDto {
  finding_id: string;
  severity: string;
  file_path: string;
  line_number: number;
  source_tool: string;
  source_kind: string;
  secret_kind: string;
  pattern_kind: string;
  observed_at_ms: number;
  fingerprint_prefix: string;
  short_fingerprint: string;
  match_status: "managed_rotate_recommended" | "unmanaged_orphan_leak" | string;
  matched_entity_id?: string | null;
  matched_entity_name?: string | null;
  matched_entity_title?: string | null;
  next_action: "rotate_in_vault" | "investigate_and_revoke" | string;
}

export interface DlpScanReportDto {
  scanned_files_count: number;
  total_findings_count: number;
  managed_match_count: number;
  orphan_leak_count: number;
  elapsed_ms: number;
  findings: DlpFindingDto[];
  audit_seq: number;
}

export interface AgentsMdSyncResultDto {
  target_path: string;
  written: boolean;
  zero_plaintext: boolean;
  managed_bindings_count: number;
  snippet: string;
  message: string;
}

export function isCodingShieldPrivacyBlocked(err: unknown): boolean {
  return isPrivacyMaskBlockedError(err);
}

export function extractCodingShieldErrorMessage(
  err: unknown,
  fallback: string,
  zh = true,
): string {
  if (isPrivacyMaskBlockedError(err)) {
    return zh
      ? "当前处于隐私防窥模式，请先解除防窥后再继续操作。"
      : "Privacy mask is active. Unmask first to continue.";
  }
  let raw = "";
  if (typeof err === "string") {
    raw = err.trim();
  } else if (err && typeof err === "object") {
    const obj = err as { message?: unknown; detail?: unknown };
    if (typeof obj.message === "string" && obj.message.trim()) {
      raw = obj.message.trim();
    } else if (typeof obj.detail === "string" && obj.detail.trim()) {
      raw = obj.detail.trim();
    }
  }
  if (!raw) return fallback;
  return raw;
}

export async function detectCodingTools(): Promise<CodingToolStatusDto[]> {
  if (!hasTauriRuntime()) return [];
  return invoke<CodingToolStatusDto[]>("vault_coding_shield_detect");
}

export async function installCodingShield(
  toolId: string,
): Promise<ShieldActionResultDto> {
  if (!hasTauriRuntime()) {
    throw new Error("仅桌面端支持安装运行态编码护盾");
  }
  return invoke<ShieldActionResultDto>("vault_coding_shield_install", {
    tool_id: toolId,
  });
}

export async function uninstallCodingShield(
  toolId: string,
): Promise<ShieldActionResultDto> {
  if (!hasTauriRuntime()) {
    throw new Error("仅桌面端支持卸载运行态编码护盾");
  }
  return invoke<ShieldActionResultDto>("vault_coding_shield_uninstall", {
    tool_id: toolId,
  });
}

export async function scanPlaintextConfigs(
  extraPaths?: string[],
): Promise<PlaintextConfigFindingDto[]> {
  if (!hasTauriRuntime()) return [];
  const cleaned = (extraPaths ?? []).map((p) => p.trim()).filter(Boolean);
  return invoke<PlaintextConfigFindingDto[]>("vault_coding_shield_scan_configs", {
    extra_paths: cleaned.length > 0 ? cleaned : null,
  });
}

export async function stageConfigTakeover(params: {
  finding_ids?: string[];
  extra_paths?: string[];
}): Promise<StageConfigTakeoverResultDto> {
  if (!hasTauriRuntime()) {
    throw new Error("仅桌面端支持将明文配置送入待审变更");
  }
  const cleanedPaths = (params.extra_paths ?? []).map((p) => p.trim()).filter(Boolean);
  const cleanedIds = (params.finding_ids ?? []).map((id) => id.trim()).filter(Boolean);
  return invoke<StageConfigTakeoverResultDto>("vault_coding_shield_stage_takeover", {
    finding_ids: cleanedIds.length > 0 ? cleanedIds : null,
    extra_paths: cleanedPaths.length > 0 ? cleanedPaths : null,
  });
}

export async function applyConfigTakeover(
  items: ApplyTakeoverItem[],
): Promise<ApplyTakeoverResultDto> {
  if (!hasTauriRuntime()) {
    throw new Error("仅桌面端支持改写外部配置文件");
  }
  return invoke<ApplyTakeoverResultDto>("vault_coding_shield_apply_takeover", {
    items,
  });
}

export async function rollbackConfigTakeover(
  configPath: string,
): Promise<RollbackTakeoverResultDto> {
  if (!hasTauriRuntime()) {
    throw new Error("仅桌面端支持无损回滚配置文件");
  }
  return invoke<RollbackTakeoverResultDto>("vault_coding_shield_rollback_takeover", {
    config_path: configPath,
  });
}

export async function scanTranscriptAndShellDlp(
  extraPaths?: string[],
): Promise<DlpScanReportDto> {
  if (!hasTauriRuntime()) {
    return {
      scanned_files_count: 0,
      total_findings_count: 0,
      managed_match_count: 0,
      orphan_leak_count: 0,
      elapsed_ms: 0,
      findings: [],
      audit_seq: 0,
    };
  }
  const cleaned = (extraPaths ?? []).map((p) => p.trim()).filter(Boolean);
  return invoke<DlpScanReportDto>("vault_coding_shield_scan_dlp", {
    extra_paths: cleaned.length > 0 ? cleaned : null,
  });
}

export async function syncAgentsMdGuidance(params: {
  project_dir?: string | null;
  write_to_disk?: boolean;
}): Promise<AgentsMdSyncResultDto> {
  if (!hasTauriRuntime()) {
    throw new Error("仅桌面端支持同步 AGENTS.md 协作规范");
  }
  const trimmed = params.project_dir?.trim() || null;
  return invoke<AgentsMdSyncResultDto>("vault_coding_shield_sync_agents_md", {
    project_dir: trimmed,
    write_to_disk: params.write_to_disk ?? true,
  });
}
