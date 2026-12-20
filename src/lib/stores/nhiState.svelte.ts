/**
 * Anchor Vault Wave R5-4 · 非人类身份（NHI）台账、第 7 维巡检与零停机轮换全局瞬态状态
 *
 * 严格纯内存态（零浏览器本地存储）；锁屏时立即清零所有凭据详情与轮换会话状态。
 */

import { appState, closeSecurityAudit } from "./appState.svelte";
import { openTarget } from "./navigationStore.svelte";
import {
  extractNhiErrorMessage,
  listNhiLedger,
  runNhiAuditCheck,
  type NhiAuditReportDto,
  type NhiIdentityDetailDto,
} from "../ipc/r5NhiBridge";

export type NhiRotationOrigin = "vault" | "audit" | "dlp";

export const nhiState = $state({
  items: [] as NhiIdentityDetailDto[],
  loadingLedger: false,
  ledgerError: null as string | null,
  auditReport: null as NhiAuditReportDto | null,
  loadingAudit: false,
  auditError: null as string | null,
  selectedIdentityId: null as string | null,
  focusVaultNhiSeq: 0,
  rotationDrawerOpen: false,
  rotationIdentityId: null as string | null,
  rotationOrigin: null as NhiRotationOrigin | null,
  lastRotatedAtMs: 0,
});

export function clearNhiTransientState(): void {
  nhiState.items = [];
  nhiState.loadingLedger = false;
  nhiState.ledgerError = null;
  nhiState.auditReport = null;
  nhiState.loadingAudit = false;
  nhiState.auditError = null;
  nhiState.selectedIdentityId = null;
  nhiState.rotationDrawerOpen = false;
  nhiState.rotationIdentityId = null;
  nhiState.rotationOrigin = null;
}

export async function refreshNhiLedger(): Promise<NhiIdentityDetailDto[]> {
  if (appState.locked) return [];
  nhiState.loadingLedger = true;
  nhiState.ledgerError = null;
  try {
    const list = await listNhiLedger();
    nhiState.items = list;
    if (
      nhiState.selectedIdentityId &&
      !list.some((x) => x.id === nhiState.selectedIdentityId)
    ) {
      nhiState.selectedIdentityId = list[0]?.id ?? null;
    } else if (!nhiState.selectedIdentityId && list.length > 0) {
      nhiState.selectedIdentityId = list[0].id;
    }
    return list;
  } catch (err) {
    nhiState.ledgerError = extractNhiErrorMessage(
      err,
      appState.lang === "zh" ? "读取机器凭据台账失败" : "Failed to load machine identities",
      appState.lang === "zh",
    );
    return [];
  } finally {
    nhiState.loadingLedger = false;
  }
}

export async function refreshNhiAudit(): Promise<NhiAuditReportDto | null> {
  if (appState.locked) return null;
  nhiState.loadingAudit = true;
  nhiState.auditError = null;
  try {
    const report = await runNhiAuditCheck();
    nhiState.auditReport = report;
    return report;
  } catch (err) {
    nhiState.auditError = extractNhiErrorMessage(
      err,
      appState.lang === "zh" ? "执行机器凭据巡检失败" : "Failed to run NHI audit check",
      appState.lang === "zh",
    );
    return null;
  } finally {
    nhiState.loadingAudit = false;
  }
}

export async function openVaultNhiDetail(
  identityId?: string | null,
  ownerEntityId?: string | null,
): Promise<void> {
  closeSecurityAudit();
  if (nhiState.items.length === 0 && !appState.locked) {
    await refreshNhiLedger();
  }
  const matched =
    (identityId ? nhiState.items.find((x) => x.id === identityId) : undefined) ??
    (ownerEntityId
      ? nhiState.items.find((x) => x.owner_entity_id === ownerEntityId)
      : undefined);
  if (matched) {
    nhiState.selectedIdentityId = matched.id;
  } else if (identityId) {
    nhiState.selectedIdentityId = identityId;
  }
  appState.page = "vault";
  nhiState.focusVaultNhiSeq += 1;
}

export function openNhiRotationModal(
  identityId: string,
  origin: NhiRotationOrigin = "vault",
): void {
  if (!identityId || appState.locked) return;
  if (origin === "audit") {
    closeSecurityAudit();
  }
  nhiState.rotationIdentityId = identityId;
  nhiState.rotationOrigin = origin;
  nhiState.rotationDrawerOpen = true;
}

export function closeNhiRotationModal(): void {
  nhiState.rotationDrawerOpen = false;
  nhiState.rotationIdentityId = null;
  nhiState.rotationOrigin = null;
}

export async function openNhiRotationByOwnerEntity(
  ownerEntityId: string,
  origin: NhiRotationOrigin = "dlp",
): Promise<void> {
  if (!ownerEntityId || appState.locked) return;
  let list = nhiState.items;
  if (list.length === 0) {
    list = await refreshNhiLedger();
  }
  const hit = list.find(
    (x) => x.owner_entity_id === ownerEntityId || x.id === ownerEntityId,
  );
  if (hit) {
    nhiState.selectedIdentityId = hit.id;
    openNhiRotationModal(hit.id, origin);
    return;
  }
  openTarget({ view: "vault", entityId: ownerEntityId });
}

export async function notifyNhiRotated(): Promise<void> {
  nhiState.lastRotatedAtMs = Date.now();
  await Promise.allSettled([refreshNhiLedger(), refreshNhiAudit()]);
}
