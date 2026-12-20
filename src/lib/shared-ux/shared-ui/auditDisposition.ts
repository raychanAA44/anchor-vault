/**
 * Anchor Vault · 5-State Audit Disposition Model (M00 v1.3 · S1-Fix)
 *
 * States:
 * - needs_action: Active risk requiring user intervention
 * - accepted: Explicitly acknowledged risk (resurfaces if snapshot_hash drifts)
 * - deferred: Snoozed until deferred_until timestamp (resurfaces on expiry or hash drift)
 * - resolved: Achieved ONLY when a previously tracked finding disappears from active scanner output
 * - informational: Passive telemetry that does not block equilibrium
 *
 * Stored in existing `vault_settings` extension JSON field (zero Rust SQLCipher schema change).
 */

export type AuditDispositionState =
  | "needs_action"
  | "accepted"
  | "deferred"
  | "resolved"
  | "informational";

/**
 * User-initiated overrides allowed on an active finding still reported by the scanner.
 * Strictly forbids manually marking an unresolved active finding as `resolved` (anti-false-zero).
 */
export type UserAuditOverrideState = "accepted" | "deferred";

export interface AuditFindingLike {
  id: string;
  rule_id: string;
  severity: "high" | "medium" | "low" | "info" | string;
  entity_id?: string;
  title: string;
  detail?: string;
}

export interface AuditDispositionRecord {
  finding_id: string;
  state: AuditDispositionState;
  snapshot_hash: string;
  updated_at: number;
  deferred_until?: number | null;
  note?: string;
}

export type AuditDispositionMap = Record<string, AuditDispositionRecord>;

export const AUDIT_DISPOSITION_SETTINGS_KEY = "audit_dispositions_v1" as const;
export const DEFAULT_DEFER_DAYS = 30;

/**
 * Deterministic 32-bit FNV-1a hex hash of the finding's security-relevant fields.
 * Any change to severity, rule, entity, title, or detail invalidates prior dispositions.
 */
export function computeFindingSnapshotHash(finding: AuditFindingLike): string {
  const payload = [
    finding.id,
    finding.rule_id,
    finding.severity,
    finding.entity_id ?? "",
    finding.title,
    finding.detail ?? "",
  ].join("|");

  let hash = 0x811c9dc5;
  for (let i = 0; i < payload.length; i += 1) {
    hash ^= payload.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).padStart(8, "0");
}

export interface EffectiveDispositionResult {
  state: AuditDispositionState;
  resurfaced: boolean;
  resurfaceReason: "hash_changed" | "defer_expired" | "still_detected" | null;
  snapshotHash: string;
  record: AuditDispositionRecord | null;
}

/**
 * Resolves the effective disposition for an active finding with anti-false-zero resurfacing.
 * An active finding still present in `findings[]` can NEVER resolve to `"resolved"`.
 */
export function resolveEffectiveDisposition(
  finding: AuditFindingLike,
  dispositions: AuditDispositionMap,
  nowMs = Date.now(),
): EffectiveDispositionResult {
  const snapshotHash = computeFindingSnapshotHash(finding);
  if (finding.severity === "info") {
    return {
      state: "informational",
      resurfaced: false,
      resurfaceReason: null,
      snapshotHash,
      record: dispositions[finding.id] ?? null,
    };
  }

  const existing = dispositions[finding.id];
  if (!existing) {
    return {
      state: "needs_action",
      resurfaced: false,
      resurfaceReason: null,
      snapshotHash,
      record: null,
    };
  }

  if (existing.state === "informational") {
    return {
      state: "informational",
      resurfaced: false,
      resurfaceReason: null,
      snapshotHash,
      record: existing,
    };
  }

  // Anti-false-zero: if a record claims `resolved` while scanner still detects the finding,
  // refuse the fake resolution and resurface immediately as `needs_action`.
  if (existing.state === "resolved" || existing.state === "needs_action") {
    return {
      state: "needs_action",
      resurfaced: existing.state === "resolved",
      resurfaceReason: existing.state === "resolved" ? "still_detected" : null,
      snapshotHash,
      record: existing,
    };
  }

  if (existing.snapshot_hash !== snapshotHash) {
    return {
      state: "needs_action",
      resurfaced: true,
      resurfaceReason: "hash_changed",
      snapshotHash,
      record: existing,
    };
  }

  if (
    existing.state === "deferred" &&
    typeof existing.deferred_until === "number" &&
    existing.deferred_until <= nowMs
  ) {
    return {
      state: "needs_action",
      resurfaced: true,
      resurfaceReason: "defer_expired",
      snapshotHash,
      record: existing,
    };
  }

  return {
    state: existing.state,
    resurfaced: false,
    resurfaceReason: null,
    snapshotHash,
    record: existing,
  };
}

/**
 * Sets a user disposition override on an active finding.
 * Strictly restricted to `UserAuditOverrideState` ("accepted" | "deferred").
 * If an untyped caller passes `"resolved"` or any invalid value, it is refused and
 * downgraded to `"needs_action"` so active vulnerabilities can never be falsely marked resolved.
 */
export function setFindingDisposition(
  dispositions: AuditDispositionMap,
  finding: AuditFindingLike,
  state: UserAuditOverrideState,
  options: { nowMs?: number; deferDays?: number; note?: string } = {},
): AuditDispositionMap {
  const nowMs = options.nowMs ?? Date.now();
  const snapshotHash = computeFindingSnapshotHash(finding);

  const normalizedState: AuditDispositionState =
    state === "accepted" || state === "deferred" ? state : "needs_action";

  const deferredUntil =
    normalizedState === "deferred"
      ? nowMs + Math.max(1, options.deferDays ?? DEFAULT_DEFER_DAYS) * 86_400_000
      : null;

  return {
    ...dispositions,
    [finding.id]: {
      finding_id: finding.id,
      state: normalizedState,
      snapshot_hash: snapshotHash,
      updated_at: nowMs,
      deferred_until: deferredUntil,
      note: options.note,
    },
  };
}

export interface AuditDispositionSummary {
  needsActionCount: number;
  acceptedCount: number;
  deferredCount: number;
  resolvedCount: number;
  informationalCount: number;
  resurfacedCount: number;
  isZeroEquilibrium: boolean;
  statusLabelZh: string;
  statusLabelEn: string;
}

export function summarizeDispositions(
  findings: AuditFindingLike[],
  dispositions: AuditDispositionMap,
  nowMs = Date.now(),
): AuditDispositionSummary {
  let needsActionCount = 0;
  let acceptedCount = 0;
  let deferredCount = 0;
  let resolvedCount = 0;
  let informationalCount = 0;
  let resurfacedCount = 0;

  const activeIds = new Set<string>();
  for (const finding of findings) {
    activeIds.add(finding.id);
    const res = resolveEffectiveDisposition(finding, dispositions, nowMs);
    if (res.resurfaced) resurfacedCount += 1;
    switch (res.state) {
      case "needs_action":
        needsActionCount += 1;
        break;
      case "accepted":
        acceptedCount += 1;
        break;
      case "deferred":
        deferredCount += 1;
        break;
      case "informational":
        informationalCount += 1;
        break;
      case "resolved":
        // Active findings are never resolved; defensive fallback
        needsActionCount += 1;
        break;
    }
  }

  // Naturally count historical tracked findings that have disappeared from active scanner output
  for (const findingId of Object.keys(dispositions)) {
    if (!activeIds.has(findingId)) {
      resolvedCount += 1;
    }
  }

  const isZeroEquilibrium = needsActionCount === 0;
  const statusLabelZh = isZeroEquilibrium
    ? "全部风险已归零收束"
    : `尚有 ${needsActionCount} 项待处理风险`;
  const statusLabelEn = isZeroEquilibrium
    ? "All actionable risks settled"
    : `${needsActionCount} items require attention`;

  return {
    needsActionCount,
    acceptedCount,
    deferredCount,
    resolvedCount,
    informationalCount,
    resurfacedCount,
    isZeroEquilibrium,
    statusLabelZh,
    statusLabelEn,
  };
}

/**
 * Serializes disposition records for storage inside `vault_settings` JSON extension.
 */
export function serializeDispositions(dispositions: AuditDispositionMap): string {
  return JSON.stringify(dispositions);
}

/**
 * Safely parses disposition records from `vault_settings` JSON extension.
 */
export function deserializeDispositions(raw: string | null | undefined): AuditDispositionMap {
  if (!raw || typeof raw !== "string") return {};
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    const out: AuditDispositionMap = {};
    for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
      if (!value || typeof value !== "object") continue;
      const rec = value as Partial<AuditDispositionRecord>;
      if (
        typeof rec.finding_id === "string" &&
        typeof rec.snapshot_hash === "string" &&
        typeof rec.state === "string" &&
        typeof rec.updated_at === "number"
      ) {
        out[key] = {
          finding_id: rec.finding_id,
          state: rec.state as AuditDispositionState,
          snapshot_hash: rec.snapshot_hash,
          updated_at: rec.updated_at,
          deferred_until: rec.deferred_until ?? null,
          note: typeof rec.note === "string" ? rec.note : undefined,
        };
      }
    }
    return out;
  } catch {
    return {};
  }
}
