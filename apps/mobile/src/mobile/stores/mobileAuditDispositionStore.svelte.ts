/**
 * Anchor Vault Mobile · M4-B Security Audit 5-State Disposition Store
 *
 * Consumes `@anchor/shared-ui` auditDisposition core (`setFindingDisposition`,
 * `resolveEffectiveDisposition`, `summarizeDispositions`).
 *
 * Persistence boundary: 纯内存 `$state` 存储（零浏览器明文存储、零跨重启保留）。
 * 真机持久化后续经 Tauri IPC 镜像至 SQLCipher `vault_settings` JSON（LOCAL / DEVICE ONLY）；
 * 锁屏时由 `resetAllMobileAuditDispositions()` 同步原地清空。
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
} from "@anchor/shared-ui";

export const mobileAuditDispositionState = $state<{
  dispositions: AuditDispositionMap;
  clockOffsetMs: number;
}>({
  dispositions: {},
  clockOffsetMs: 0,
});

export function getMobileAuditNowMs(): number {
  return Date.now() + mobileAuditDispositionState.clockOffsetMs;
}

export function applyMobileAuditDisposition(
  finding: AuditFindingLike,
  state: UserAuditOverrideState,
  options?: { deferDays?: number; note?: string },
): void {
  const next = setFindingDisposition(
    mobileAuditDispositionState.dispositions,
    finding,
    state,
    {
      nowMs: getMobileAuditNowMs(),
      deferDays: options?.deferDays,
      note: options?.note,
    },
  );
  mobileAuditDispositionState.dispositions = next;
}

export function clearMobileAuditDisposition(findingId: string): void {
  if (!(findingId in mobileAuditDispositionState.dispositions)) return;
  const next = { ...mobileAuditDispositionState.dispositions };
  delete next[findingId];
  mobileAuditDispositionState.dispositions = next;
}

export function resetAllMobileAuditDispositions(): void {
  for (const key of Object.keys(mobileAuditDispositionState.dispositions)) {
    delete mobileAuditDispositionState.dispositions[key];
  }
  mobileAuditDispositionState.clockOffsetMs = 0;
}

export function resolveMobileFindingDisposition(
  finding: AuditFindingLike,
  nowMs: number = getMobileAuditNowMs(),
): EffectiveDispositionResult {
  return resolveEffectiveDisposition(
    finding,
    mobileAuditDispositionState.dispositions,
    nowMs,
  );
}

export function summarizeMobileVaultDispositions(
  findings: AuditFindingLike[],
  nowMs: number = getMobileAuditNowMs(),
): AuditDispositionSummary {
  return summarizeDispositions(
    findings,
    mobileAuditDispositionState.dispositions,
    nowMs,
  );
}

/** Diagnostic hook for automated +31d expiry anti-false-zero verification. */
export function advanceMobileAuditClockDays(days: number): void {
  mobileAuditDispositionState.clockOffsetMs += Math.round(days * 86_400_000);
}

/** Diagnostic hook for automated snapshot_hash fingerprint drift verification. */
export function simulateMobileAuditSnapshotDrift(findingId: string): boolean {
  const existing = mobileAuditDispositionState.dispositions[findingId];
  if (!existing) return false;
  const next = {
    ...mobileAuditDispositionState.dispositions,
    [findingId]: {
      ...existing,
      snapshot_hash: `${existing.snapshot_hash}::drifted`,
    },
  };
  mobileAuditDispositionState.dispositions = next;
  return true;
}
