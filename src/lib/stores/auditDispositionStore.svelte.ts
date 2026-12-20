/**
 * Anchor Vault · R7-B Security Audit 5-State Disposition Store
 *
 * Consumes `shared-ux/shared-ui` auditDisposition core (`setFindingDisposition`,
 * `resolveEffectiveDisposition`, `summarizeDispositions`).
 *
 * Pure in-memory session state (zero browser storage writes).
 */

import {
  resolveEffectiveDisposition,
  setFindingDisposition,
  summarizeDispositions,
  type AuditDispositionMap,
  type AuditDispositionSummary,
  type AuditFindingLike,
  type EffectiveDispositionResult,
  type UserAuditOverrideState,
} from "../shared-ux/shared-ui";

export const auditDispositionState = $state<{
  dispositions: AuditDispositionMap;
  clockOffsetMs: number;
}>({
  dispositions: {},
  clockOffsetMs: 0,
});

export function getAuditNowMs(): number {
  return Date.now() + auditDispositionState.clockOffsetMs;
}

export function applyAuditDisposition(
  finding: AuditFindingLike,
  state: UserAuditOverrideState,
  options?: { deferDays?: number; note?: string },
): void {
  const next = setFindingDisposition(auditDispositionState.dispositions, finding, state, {
    nowMs: getAuditNowMs(),
    deferDays: options?.deferDays,
    note: options?.note,
  });
  auditDispositionState.dispositions = next;
}

export function clearAuditDisposition(findingId: string): void {
  if (!(findingId in auditDispositionState.dispositions)) return;
  const next = { ...auditDispositionState.dispositions };
  delete next[findingId];
  auditDispositionState.dispositions = next;
}

export function resetAllAuditDispositions(): void {
  auditDispositionState.dispositions = {};
  auditDispositionState.clockOffsetMs = 0;
}

export function resolveFindingDisposition(
  finding: AuditFindingLike,
  nowMs: number = getAuditNowMs(),
): EffectiveDispositionResult {
  return resolveEffectiveDisposition(
    finding,
    auditDispositionState.dispositions,
    nowMs,
  );
}

export function summarizeVaultDispositions(
  findings: AuditFindingLike[],
  nowMs: number = getAuditNowMs(),
): AuditDispositionSummary {
  return summarizeDispositions(
    findings,
    auditDispositionState.dispositions,
    nowMs,
  );
}

/** Diagnostic hook for automated anti-false-zero / expiry verification. */
export function advanceAuditClockDays(days: number): void {
  auditDispositionState.clockOffsetMs += Math.round(days * 86_400_000);
}

/** Diagnostic hook for automated snapshot_hash fingerprint drift verification. */
export function simulateAuditSnapshotDrift(findingId: string): boolean {
  const existing = auditDispositionState.dispositions[findingId];
  if (!existing) return false;
  const next = {
    ...auditDispositionState.dispositions,
    [findingId]: {
      ...existing,
      snapshot_hash: `${existing.snapshot_hash}::drifted`,
    },
  };
  auditDispositionState.dispositions = next;
  return true;
}
