// Wave R4-13 · 平台政策动态更新引擎（Platform Policy Engine）前端 IPC 桥接
// 接入后端 7 条标准命令：
// 1. vault_policy_list
// 2. vault_policy_get
// 3. vault_policy_set_user_override
// 4. vault_policy_apply_diff
// 5. vault_policy_list_impacted
// 6. vault_policy_import_pack
// 7. vault_policy_export_pack

import { invoke } from "@tauri-apps/api/core";

export interface PolicyEvidenceItemDto {
  field: string;
  source_url: string;
  evidence_quote: string;
  published_date: string;
}

export interface PlatformPolicyViewDto {
  platform_id: string;
  display_name: string;
  domains: string[];
  official_fact: Record<string, unknown>;
  user_override: Record<string, unknown>;
  merged_fact: Record<string, unknown>;
  field_provenance: Record<string, string>;
  evidence: PolicyEvidenceItemDto[];
  published_date: string;
  last_verified_at: number;
  ttl_days: number;
  is_stale: boolean;
  updated_at: number;
}

export interface SetPolicyUserOverrideRequest {
  platform_id: string;
  overrides: Record<string, unknown>;
  merge?: boolean;
}

export interface PolicyCandidateChangeDto {
  field: string;
  new_value: unknown;
  source_url: string;
  evidence_quote: string;
  published_date: string;
}

export interface PolicyRejectedChangeDto {
  field: string;
  reason_code: string;
  reason: string;
}

export interface ApplyPolicyDiffRequest {
  platform_id: string;
  changes: PolicyCandidateChangeDto[];
}

export interface ApplyPolicyDiffResponse {
  policy: PlatformPolicyViewDto;
  applied_fields: string[];
  rejected: PolicyRejectedChangeDto[];
}

export interface PolicyImpactedEntityDto {
  entity_id: string;
  entity_type: string;
  display_name: string;
  platform_id: string;
  platform_name: string;
  severity: string;
  reasons: string[];
  recommended_action: string;
}

export interface ImportPolicyPackResponse {
  imported_count: number;
  skipped_count: number;
  platform_ids: string[];
  sha256: string;
}

export interface ExportPolicyPackResponse {
  pack_json: string;
  sha256: string;
  policy_count: number;
}

function hasTauriRuntime(): boolean {
  if (typeof window === "undefined") return false;
  const w = window as unknown as { __TAURI_INTERNALS__?: unknown; __TAURI__?: unknown };
  return Boolean(w.__TAURI_INTERNALS__ || w.__TAURI__);
}

let previewPolicies: PlatformPolicyViewDto[] = [
  {
    platform_id: "github",
    display_name: "GitHub",
    domains: ["github.com", "api.github.com"],
    official_fact: {
      mfa_required: true,
      pat_max_ttl_days: 365,
      classic_token_deprecated: true,
    },
    user_override: {},
    merged_fact: {
      mfa_required: true,
      pat_max_ttl_days: 365,
      classic_token_deprecated: true,
    },
    field_provenance: {
      mfa_required: "official",
      pat_max_ttl_days: "official",
      classic_token_deprecated: "official",
    },
    evidence: [
      {
        field: "mfa_required",
        source_url: "https://docs.github.com/en/authentication",
        evidence_quote: "GitHub requires active contributors to enable 2FA.",
        published_date: "2026-01-15",
      },
    ],
    published_date: "2026-01-15",
    last_verified_at: Date.now() - 86_400_000 * 40,
    ttl_days: 30,
    is_stale: true,
    updated_at: Date.now(),
  },
];

export async function listPolicies(): Promise<PlatformPolicyViewDto[]> {
  if (!hasTauriRuntime()) {
    return previewPolicies.map((p) => ({ ...p }));
  }
  return await invoke<PlatformPolicyViewDto[]>("vault_policy_list");
}

export async function getPolicy(platformId: string): Promise<PlatformPolicyViewDto> {
  if (!hasTauriRuntime()) {
    const found = previewPolicies.find((p) => p.platform_id === platformId);
    if (!found) throw new Error(`Policy not found: ${platformId}`);
    return { ...found };
  }
  return await invoke<PlatformPolicyViewDto>("vault_policy_get", {
    request: { platform_id: platformId },
  });
}

export async function setPolicyUserOverride(
  request: SetPolicyUserOverrideRequest,
): Promise<PlatformPolicyViewDto> {
  if (!hasTauriRuntime()) {
    const idx = previewPolicies.findIndex((p) => p.platform_id === request.platform_id);
    if (idx < 0) throw new Error(`Policy not found: ${request.platform_id}`);
    const prev = previewPolicies[idx];
    const nextOverride = request.merge
      ? { ...prev.user_override, ...request.overrides }
      : { ...request.overrides };
    const nextMerged = { ...prev.official_fact, ...nextOverride };
    const nextProv: Record<string, string> = {};
    for (const k of Object.keys(nextMerged)) {
      nextProv[k] = k in nextOverride ? "user_override" : "official";
    }
    const updated: PlatformPolicyViewDto = {
      ...prev,
      user_override: nextOverride,
      merged_fact: nextMerged,
      field_provenance: nextProv,
      updated_at: Date.now(),
    };
    previewPolicies[idx] = updated;
    return { ...updated };
  }
  return await invoke<PlatformPolicyViewDto>("vault_policy_set_user_override", {
    request: {
      platform_id: request.platform_id,
      overrides: request.overrides,
      merge: Boolean(request.merge),
    },
  });
}

export async function applyPolicyDiff(
  request: ApplyPolicyDiffRequest,
): Promise<ApplyPolicyDiffResponse> {
  if (!hasTauriRuntime()) {
    const policy = await getPolicy(request.platform_id);
    return { policy, applied_fields: [], rejected: [] };
  }
  return await invoke<ApplyPolicyDiffResponse>("vault_policy_apply_diff", { request });
}

export async function listPolicyImpacted(
  platformId?: string,
): Promise<PolicyImpactedEntityDto[]> {
  if (!hasTauriRuntime()) {
    return [];
  }
  return await invoke<PolicyImpactedEntityDto[]>("vault_policy_list_impacted", {
    query: platformId ? { platform_id: platformId } : null,
  });
}

export async function importPolicyPack(packJson: string): Promise<ImportPolicyPackResponse> {
  if (!hasTauriRuntime()) {
    return { imported_count: 0, skipped_count: 0, platform_ids: [], sha256: "preview-sha256" };
  }
  return await invoke<ImportPolicyPackResponse>("vault_policy_import_pack", {
    request: { pack_json: packJson },
  });
}

export async function exportPolicyPack(
  platformIds?: string[],
): Promise<ExportPolicyPackResponse> {
  if (!hasTauriRuntime()) {
    const selected =
      platformIds && platformIds.length > 0
        ? previewPolicies.filter((p) => platformIds.includes(p.platform_id))
        : previewPolicies;
    const sanitized = selected.map((p) => ({
      platform_id: p.platform_id,
      display_name: p.display_name,
      domains: p.domains,
      official_fact: p.official_fact,
      evidence: p.evidence,
      published_date: p.published_date,
      ttl_days: p.ttl_days,
    }));
    const pack = {
      format_version: 1,
      exported_at_ms: Date.now(),
      sha256: "preview-sha256",
      policies: sanitized,
    };
    return {
      pack_json: JSON.stringify(pack, null, 2),
      sha256: "preview-sha256",
      policy_count: sanitized.length,
    };
  }
  return await invoke<ExportPolicyPackResponse>("vault_policy_export_pack", {
    request: platformIds && platformIds.length > 0 ? { platform_ids: platformIds } : null,
  });
}

export function extractPolicyErrorMessage(err: unknown, fallback: string): string {
  if (typeof err === "string" && err.trim()) return err;
  if (err && typeof err === "object") {
    const o = err as { message?: unknown };
    if (typeof o.message === "string" && o.message.trim()) {
      return o.message;
    }
  }
  return fallback;
}
