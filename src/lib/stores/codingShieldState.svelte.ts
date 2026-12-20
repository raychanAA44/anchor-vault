/**
 * Anchor Vault Wave R5-3 · AI 编码护盾瞬态内存状态（Svelte 5 Runes）
 *
 * 严格纯内存态，严禁写入任何浏览器本地存储；锁屏时立即全量清零。
 * 用于衔接「扫描明文 -> 送入待审变更 -> 审批落库 -> 一键零明文改写 -> 无损回滚」闭环。
 */

import type { StagingProposal } from "../types";
import type {
  AgentsMdSyncResultDto,
  ApplyTakeoverItem,
  ApplyTakeoverResultDto,
  CodingToolStatusDto,
  DlpScanReportDto,
  PlaintextConfigFindingDto,
} from "../ipc/r5CodingShieldBridge";

export type CodingShieldSection = "tools" | "takeover" | "dlp";

export interface ReadyTakeoverRewriteItem {
  finding_id: string;
  entity_id: string;
  tool_id: string;
  tool_name: string;
  config_path: string;
  json_pointer: string;
  key_name: string;
  server_name?: string | null;
  issuer_hint: string;
  masked_preview: string;
  approved_at_ms: number;
}

export interface AppliedTakeoverFileRecord {
  config_path: string;
  replaced_keys_count: number;
  updated_at_ms: number;
  audit_seq: number;
  entity_ids: string[];
}

export interface ApprovedOrphanTakeoverRecord {
  proposal_id: string;
  finding_id?: string;
  entity_id: string;
  display_name: string;
  approved_at_ms: number;
}

export const codingShieldState = $state({
  activeSection: "tools" as CodingShieldSection,
  tools: [] as CodingToolStatusDto[],
  findings: [] as PlaintextConfigFindingDto[],
  extraScanPaths: [] as string[],
  stagedBindings: {} as Record<string, PlaintextConfigFindingDto>,
  readyToApply: [] as ReadyTakeoverRewriteItem[],
  approvedOrphans: [] as ApprovedOrphanTakeoverRecord[],
  appliedTakeoverFiles: [] as AppliedTakeoverFileRecord[],
  dlpReport: null as DlpScanReportDto | null,
  agentsSyncResult: null as AgentsMdSyncResultDto | null,
  focusRequestSeq: 0,
});

export function clearCodingShieldTransientState(): void {
  codingShieldState.tools = [];
  codingShieldState.findings = [];
  codingShieldState.extraScanPaths = [];
  codingShieldState.stagedBindings = {};
  codingShieldState.readyToApply = [];
  codingShieldState.approvedOrphans = [];
  codingShieldState.appliedTakeoverFiles = [];
  codingShieldState.dlpReport = null;
  codingShieldState.agentsSyncResult = null;
}

export function requestCodingShieldSection(
  section: CodingShieldSection,
  extraPath?: string,
): void {
  codingShieldState.activeSection = section;
  if (extraPath && extraPath.trim()) {
    const clean = extraPath.trim();
    if (!codingShieldState.extraScanPaths.includes(clean)) {
      codingShieldState.extraScanPaths = [...codingShieldState.extraScanPaths, clean];
    }
  }
  codingShieldState.focusRequestSeq += 1;
}

export function registerStagedFindings(list: PlaintextConfigFindingDto[]): void {
  if (list.length === 0) return;
  const next = { ...codingShieldState.stagedBindings };
  for (const item of list) {
    next[item.finding_id] = item;
  }
  codingShieldState.stagedBindings = next;
}

export function isCodingShieldProposal(p: StagingProposal | null | undefined): boolean {
  if (!p) return false;
  if (p.source === "coding_shield") return true;
  if (p.payload.note?.startsWith("coding_shield_takeover:")) return true;
  return (p.payload.entity_items ?? []).some((it) =>
    (it.tags ?? []).includes("coding_shield"),
  );
}

/**
 * 在右侧待审变更批准编码护盾提案后调用：
 * 将后端返回的 applied_entity_ids 与已暂存的 finding 元数据配对，生成待改写清单。
 */
export function recordApprovedCodingTakeover(
  proposal: StagingProposal | null | undefined,
  appliedEntityIds: string[] | undefined,
  selectedEntityItemIds?: string[],
): number {
  if (!proposal || !isCodingShieldProposal(proposal)) return 0;
  const entityIds = appliedEntityIds ?? [];
  if (entityIds.length === 0) return 0;

  const allItems = proposal.payload.entity_items ?? [];
  const effectiveItems =
    selectedEntityItemIds && selectedEntityItemIds.length > 0
      ? allItems.filter((it) => selectedEntityItemIds.includes(it.item_id))
      : allItems;

  let matchedCount = 0;
  const now = Date.now();
  const nextReady = [...codingShieldState.readyToApply];
  const nextOrphans = [...codingShieldState.approvedOrphans];

  for (let idx = 0; idx < entityIds.length; idx += 1) {
    const entityId = entityIds[idx];
    const stagingItem = effectiveItems[idx];
    if (!entityId) continue;

    const bound =
      (stagingItem ? codingShieldState.stagedBindings[stagingItem.item_id] : undefined) ??
      (stagingItem
        ? codingShieldState.findings.find((f) => f.finding_id === stagingItem.item_id)
        : undefined);

    if (bound) {
      const dedupIdx = nextReady.findIndex(
        (x) =>
          x.config_path === bound.config_path &&
          x.json_pointer === bound.json_pointer &&
          x.key_name === bound.key_name,
      );
      const record: ReadyTakeoverRewriteItem = {
        finding_id: bound.finding_id,
        entity_id: entityId,
        tool_id: bound.tool_id,
        tool_name: bound.tool_name,
        config_path: bound.config_path,
        json_pointer: bound.json_pointer,
        key_name: bound.key_name,
        server_name: bound.server_name ?? null,
        issuer_hint: bound.issuer_hint,
        masked_preview: bound.masked_preview,
        approved_at_ms: now,
      };
      if (dedupIdx >= 0) {
        nextReady[dedupIdx] = record;
      } else {
        nextReady.push(record);
      }
      matchedCount += 1;
    } else {
      if (!nextOrphans.some((o) => o.entity_id === entityId)) {
        nextOrphans.push({
          proposal_id: proposal.id,
          finding_id: stagingItem?.item_id,
          entity_id: entityId,
          display_name: stagingItem?.display_name ?? entityId,
          approved_at_ms: now,
        });
      }
    }
  }

  codingShieldState.readyToApply = nextReady;
  codingShieldState.approvedOrphans = nextOrphans;
  return matchedCount;
}

export function reconcileApprovedOrphansWithFindings(
  findings: PlaintextConfigFindingDto[],
): number {
  if (codingShieldState.approvedOrphans.length === 0 || findings.length === 0) return 0;
  let promoted = 0;
  const remainingOrphans: ApprovedOrphanTakeoverRecord[] = [];
  const nextReady = [...codingShieldState.readyToApply];

  for (const orphan of codingShieldState.approvedOrphans) {
    const bound = orphan.finding_id
      ? findings.find((f) => f.finding_id === orphan.finding_id)
      : undefined;
    if (!bound) {
      remainingOrphans.push(orphan);
      continue;
    }
    const dedupIdx = nextReady.findIndex(
      (x) =>
        x.config_path === bound.config_path &&
        x.json_pointer === bound.json_pointer &&
        x.key_name === bound.key_name,
    );
    const record: ReadyTakeoverRewriteItem = {
      finding_id: bound.finding_id,
      entity_id: orphan.entity_id,
      tool_id: bound.tool_id,
      tool_name: bound.tool_name,
      config_path: bound.config_path,
      json_pointer: bound.json_pointer,
      key_name: bound.key_name,
      server_name: bound.server_name ?? null,
      issuer_hint: bound.issuer_hint,
      masked_preview: bound.masked_preview,
      approved_at_ms: orphan.approved_at_ms,
    };
    if (dedupIdx >= 0) {
      nextReady[dedupIdx] = record;
    } else {
      nextReady.push(record);
    }
    promoted += 1;
  }

  if (promoted > 0) {
    codingShieldState.readyToApply = nextReady;
    codingShieldState.approvedOrphans = remainingOrphans;
  }
  return promoted;
}

export function markTakeoverApplied(
  appliedItems: ApplyTakeoverItem[],
  res: ApplyTakeoverResultDto,
): void {
  const appliedKeys = new Set(
    appliedItems.map((it) => `${it.config_path}|${it.json_pointer}|${it.key_name}`),
  );
  codingShieldState.readyToApply = codingShieldState.readyToApply.filter(
    (it) => !appliedKeys.has(`${it.config_path}|${it.json_pointer}|${it.key_name}`),
  );

  const now = Date.now();
  const nextFiles = [...codingShieldState.appliedTakeoverFiles];
  for (const filePath of res.updated_files) {
    const related = appliedItems.filter((it) => it.config_path === filePath);
    const entityIds = Array.from(new Set(related.map((it) => it.entity_id)));
    const existingIdx = nextFiles.findIndex((f) => f.config_path === filePath);
    const entry: AppliedTakeoverFileRecord = {
      config_path: filePath,
      replaced_keys_count: related.length || res.replaced_keys_count,
      updated_at_ms: now,
      audit_seq: res.audit_seq,
      entity_ids: entityIds,
    };
    if (existingIdx >= 0) {
      nextFiles[existingIdx] = entry;
    } else {
      nextFiles.unshift(entry);
    }
  }
  codingShieldState.appliedTakeoverFiles = nextFiles;
}

export function markTakeoverRolledBack(configPath: string): void {
  codingShieldState.appliedTakeoverFiles = codingShieldState.appliedTakeoverFiles.filter(
    (f) => f.config_path !== configPath,
  );
}

export interface CodingTakeoverHandoffInfo {
  text: string;
  ctaLabel: string;
}

/**
 * 右侧待审变更面板批准后的统一承接提示：
 * 覆盖「已批准待改写」「跨会话已批准待匹配」「已改写可一键无损回滚」三种状态，避免审完断链。
 */
export function getCodingTakeoverHandoffInfo(
  zh: boolean,
): CodingTakeoverHandoffInfo | null {
  const readyCount = codingShieldState.readyToApply.length;
  if (readyCount > 0) {
    return {
      text: zh
        ? `编码托管已入库 ${readyCount} 项 · 下一步前往应用无明文改写（原文件将加密备份可回滚）`
        : `${readyCount} managed secret(s) approved · next: apply zero-plaintext rewrite (reversible)`,
      ctaLabel: zh ? "应用改写 / 回滚" : "Apply / Rollback",
    };
  }
  const orphanCount = codingShieldState.approvedOrphans.length;
  if (orphanCount > 0) {
    return {
      text: zh
        ? `编码托管已入库 ${orphanCount} 项 · 前往扫描匹配对应配置文件并应用改写`
        : `${orphanCount} coding takeover item(s) approved · scan & match config to rewrite`,
      ctaLabel: zh ? "前往匹配改写" : "Match & Rewrite",
    };
  }
  const appliedCount = codingShieldState.appliedTakeoverFiles.length;
  if (appliedCount > 0) {
    return {
      text: zh
        ? `已无明文托管 ${appliedCount} 个配置文件 · 原文件已加密备份，可随时一键无损回滚`
        : `${appliedCount} config file(s) rewritten with encrypted backup · one-click rollback ready`,
      ctaLabel: zh ? "查看 / 无损回滚" : "View / Rollback",
    };
  }
  return null;
}
