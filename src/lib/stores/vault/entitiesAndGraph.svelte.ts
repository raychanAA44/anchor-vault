/** Anchor Vault · 实体/组/边/风险/图谱/SSH/扫盘粉碎/粘贴编译动作。 */
import { hasTauriRuntime, emptyPage, toIpcError, isPrivacyMaskBlocked, sessionEpoch, extractMutationReceipt, applyMutationReceipt, vaultStore, invokeCommand, withLoading, notePreviewEmpty, refreshOverview } from "./coreState.svelte";
import { listMailChannels } from "./mailActions.svelte";
import { normalizeEntityType } from "../../i18n";
import { appState, showToast } from "../appState.svelte";
import { navigationStore } from "../navigationStore.svelte";
import type { AppealLog, AppealLogQuery, CommitRegistrationRequest, CommitRegistrationResponse, CreateStagingProposalRequest, DeleteEdgeRequest, DeleteEdgeResponse, DeleteEntityRequest, DeleteEntityResponse, EdgeNeighborhood, EdgeQuery, EntityDetail, EntityQuery, EntitySummary, FieldHistoryEntry, FieldHistoryQuery, GraphProjectionResponse, Group, IpSnapshot, IpSnapshotQuery, Page, PreflightScoreRequest, PreflightScoreResponse, RebindEdgeRequest, RebindEdgeResponse, RecordUsageEventRequest, RegistrationDraft, RegistrationDraftQuery, ResolveStagingRequest, ResolveStagingResponse, RestoreEntityRequest, RevealSecretRequest, RevealSecretResponse, RiskPropagationReport, RollbackFieldRequest, RollbackFieldResponse, SaveRegistrationDraftRequest, SealSecretRequest, SecretRef, StagingProposal, UpsertEdgeRequest, UpsertEntityRequest, UpsertGroupRequest, UsageEvent, UsageEventQuery, Entity, Edge, AddScanWhitelistRootRequest, CommitPasteSlotRequest, CommitPasteSlotResponse, CompilePasteRequest, CompilePasteResponse, ExecuteShredRequest, ExecuteShredResponse, GenerateSshKeyRequest, GenerateSshKeyResponse, ListShredReceiptsQuery, RemoveScanWhitelistRootRequest, RemoveScanWhitelistRootResponse, ScanWhitelistRequest, ScanWhitelistResponse, ScanWhitelistRoot, ShredReceipt, StageScannedFilesRequest, StageScannedFilesResponse, SshSignRequest, SshSignResponse } from "../../types";
export async function listEntities(query: EntityQuery = {}): Promise<Page<EntitySummary>> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    const empty = emptyPage<EntitySummary>();
    if (query.only_archived) vaultStore.archivedEntities = [];
    else if (!query.include_archived) vaultStore.entities = [];
    return empty;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const page = await invokeCommand<Page<EntitySummary>>("vault_list_entities", { query });
    if (epoch !== sessionEpoch) return emptyPage<EntitySummary>();
    const normItems = (page.items ?? []).map((item) => ({
      ...item,
      entity_type: normalizeEntityType(item.entity_type),
    }));
    if (query.only_archived) vaultStore.archivedEntities = normItems;
    else if (!query.include_archived) vaultStore.entities = normItems;
    // include_archived=true 时不覆盖主列表，避免污染当前筛选视图
    return page;
  });
}
export async function getEntity(entity_id: string): Promise<EntityDetail | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    vaultStore.selectedEntity = null;
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const detail = await invokeCommand<EntityDetail>("vault_get_entity", { entity_id });
    if (epoch !== sessionEpoch) return null;
    vaultStore.selectedEntity = detail;
    return detail;
  });
}
export async function queryEdges(query: EdgeQuery): Promise<EdgeNeighborhood | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () =>
    invokeCommand<EdgeNeighborhood>("vault_query_edges", { query }),
  );
}
export async function listProxyNodeDetails(): Promise<Entity[]> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return [];
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const page = await invokeCommand<Page<EntitySummary>>("vault_list_entities", {
      query: { entity_type: "proxy_node" } satisfies EntityQuery,
    });
    if (epoch !== sessionEpoch) return [];
    const items = page.items ?? [];
    const out: Entity[] = [];
    for (const s of items) {
      if (epoch !== sessionEpoch) return [];
      try {
        const detail = await invokeCommand<EntityDetail>("vault_get_entity", { entity_id: s.id });
        if (epoch !== sessionEpoch) return [];
        if (detail && detail.entity) out.push(detail.entity);
      } catch { /* skip single failed detail */ }
    }
    return out;
  });
}
export async function setProxyEgressPolicy(
  proxyEntityId: string,
  egressPrivateIpBlocked: boolean,
): Promise<Entity | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const detail = await invokeCommand<EntityDetail>("vault_get_entity", { entity_id: proxyEntityId });
    if (epoch !== sessionEpoch) return null;
    const entity = detail.entity;
    const updatedAttrs = { ...(entity.attributes as unknown as Record<string, unknown>), egress_private_ip_blocked: egressPrivateIpBlocked };
    const req: UpsertEntityRequest = {
      id: entity.id,
      display_name: entity.display_name,
      region_code: entity.region_code,
      group_ids: entity.group_ids,
      status: entity.status,
      tags: entity.tags,
      attributes: updatedAttrs as unknown as UpsertEntityRequest["attributes"],
    };
    const saved = await invokeCommand<Entity>("vault_upsert_entity", { request: req });
    if (epoch !== sessionEpoch) return null;
    try {
      await listEntities({ entity_type: "proxy_node" }).catch(() => {});
    } catch { /* keep entity list */ }
    try {
      await listMailChannels().catch(() => {});
    } catch { /* keep channel list */ }
    return saved;
  });
}
export async function listIpSnapshots(
  query: IpSnapshotQuery = {},
): Promise<Page<IpSnapshot>> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return emptyPage<IpSnapshot>();
  }
  return withLoading(async () =>
    invokeCommand<Page<IpSnapshot>>("vault_list_ip_snapshots", { query }),
  );
}
export async function listUsageEvents(
  query: UsageEventQuery = {},
): Promise<Page<UsageEvent>> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    vaultStore.usageEvents = [];
    return emptyPage<UsageEvent>();
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const page = await invokeCommand<Page<UsageEvent>>("vault_list_usage_events", { query });
    if (epoch !== sessionEpoch) return emptyPage<UsageEvent>();
    vaultStore.usageEvents = page.items ?? [];
    return page;
  });
}
export async function recordUsageEvent(request: RecordUsageEventRequest): Promise<UsageEvent> {
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const saved = await invokeCommand<UsageEvent>("vault_record_usage_event", { request });
    if (epoch !== sessionEpoch) return saved;
    // 成功后刷新遥测快照与近期用量，保持总览一致。
    try {
      await refreshOverview();
    } catch {
      // 概览刷新失败不吞没主写入结果，错误已记入 vaultStore.error。
    }
    try {
      await listUsageEvents({});
    } catch {
      // 同上。
    }
    return saved;
  });
}
export async function listFieldHistory(
  query: FieldHistoryQuery,
): Promise<Page<FieldHistoryEntry>> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    vaultStore.fieldHistory = [];
    return emptyPage<FieldHistoryEntry>();
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const page = await invokeCommand<Page<FieldHistoryEntry>>("vault_list_field_history", {
      query,
    });
    if (epoch !== sessionEpoch) return emptyPage<FieldHistoryEntry>();
    vaultStore.fieldHistory = page.items ?? [];
    return page;
  });
}
export async function listAppealLogs(query: AppealLogQuery = {}): Promise<Page<AppealLog>> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return emptyPage<AppealLog>();
  }
  return withLoading(async () =>
    invokeCommand<Page<AppealLog>>("vault_list_appeal_logs", { query }),
  );
}
export async function listRegistrationDrafts(
  query: RegistrationDraftQuery = {},
): Promise<Page<RegistrationDraft>> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    vaultStore.registrationDrafts = [];
    return emptyPage<RegistrationDraft>();
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const page = await invokeCommand<Page<RegistrationDraft>>(
      "vault_list_registration_drafts",
      { query },
    );
    if (epoch !== sessionEpoch) return emptyPage<RegistrationDraft>();
    vaultStore.registrationDrafts = page.items ?? [];
    return page;
  });
}
export async function getRegistrationDraft(draft_id: string): Promise<RegistrationDraft | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () =>
    invokeCommand<RegistrationDraft>("vault_get_registration_draft", { draft_id }),
  );
}
export async function listGroups(): Promise<Group[]> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    vaultStore.groups = [];
    return [];
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const groups = await invokeCommand<Group[]>("vault_list_groups");
    if (epoch !== sessionEpoch) return [];
    vaultStore.groups = groups ?? [];
    return vaultStore.groups;
  });
}
export async function upsertGroup(request: UpsertGroupRequest): Promise<Group> {
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const saved = await invokeCommand<Group>("vault_upsert_group", { request });
    if (epoch === sessionEpoch) {
      await listGroups().catch(() => undefined);
      await applyMutationReceipt(extractMutationReceipt(saved), ["entities", "overview"]).catch(
        () => undefined,
      );
    }
    return saved;
  });
}
export async function upsertEntity(request: UpsertEntityRequest): Promise<Entity> {
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const saved = await invokeCommand<Entity>("vault_upsert_entity", { request });
    if (epoch === sessionEpoch) {
      await applyMutationReceipt(extractMutationReceipt(saved), ["entities", "overview", "graph"]).catch(
        () => undefined,
      );
    }
    return saved;
  });
}
export async function deleteEntity(request: DeleteEntityRequest): Promise<DeleteEntityResponse> {
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<DeleteEntityResponse>("vault_delete_entity", { request });
    if (epoch === sessionEpoch) {
      await applyMutationReceipt(extractMutationReceipt(res), ["entities", "overview", "graph"]).catch(
        () => undefined,
      );
    }
    return res;
  });
}
export async function restoreEntity(request: RestoreEntityRequest): Promise<Entity> {
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const saved = await invokeCommand<Entity>("vault_restore_entity", { request });
    if (epoch === sessionEpoch) {
      await applyMutationReceipt(extractMutationReceipt(saved), ["entities", "overview"]).catch(
        () => undefined,
      );
    }
    return saved;
  });
}
export async function upsertEdge(request: UpsertEdgeRequest): Promise<Edge> {
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const saved = await invokeCommand<Edge>("vault_upsert_edge", { request });
    if (epoch === sessionEpoch) {
      await applyMutationReceipt(extractMutationReceipt(saved), ["graph"]).catch(() => undefined);
    }
    return saved;
  });
}
export async function deleteEdge(request: DeleteEdgeRequest): Promise<DeleteEdgeResponse> {
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<DeleteEdgeResponse>("vault_delete_edge", { request });
    if (epoch === sessionEpoch) {
      await applyMutationReceipt(extractMutationReceipt(res), ["graph"]).catch(() => undefined);
    }
    return res;
  });
}
export async function rebindEdge(request: RebindEdgeRequest): Promise<RebindEdgeResponse> {
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<RebindEdgeResponse>("vault_rebind_edge", { request });
    if (epoch === sessionEpoch) {
      await applyMutationReceipt(extractMutationReceipt(res), ["graph"]).catch(() => undefined);
    }
    return res;
  });
}
export async function rollbackField(
  request: RollbackFieldRequest,
): Promise<RollbackFieldResponse> {
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<RollbackFieldResponse>("vault_rollback_field", { request });
    if (epoch === sessionEpoch) {
      await applyMutationReceipt(extractMutationReceipt(res), ["entities", "overview", "graph"]).catch(
        () => undefined,
      );
    }
    return res;
  });
}
export async function saveRegistrationDraft(
  request: SaveRegistrationDraftRequest,
): Promise<RegistrationDraft> {
  return withLoading(async () =>
    invokeCommand<RegistrationDraft>("vault_save_registration_draft", { request }),
  );
}
export async function commitRegistration(
  request: CommitRegistrationRequest,
): Promise<CommitRegistrationResponse> {
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<CommitRegistrationResponse>("vault_commit_registration", { request });
    if (epoch === sessionEpoch) {
      await applyMutationReceipt(extractMutationReceipt(res), ["entities", "overview", "graph", "staging"]).catch(
        () => undefined,
      );
    }
    return res;
  });
}
export async function sealSecret(request: SealSecretRequest): Promise<SecretRef> {
  return withLoading(async () => invokeCommand<SecretRef>("vault_seal_secret", { request }));
}
export async function revealSecret(
  request: RevealSecretRequest,
): Promise<RevealSecretResponse> {
  return withLoading(async () => {
    try {
      return await invokeCommand<RevealSecretResponse>("vault_reveal_secret", { request });
    } catch (raw) {
      const ipcErr = toIpcError(raw);
      vaultStore.error = ipcErr;
      if (isPrivacyMaskBlocked(ipcErr)) {
        showToast(ipcErr.detail ? `${ipcErr.message} (${ipcErr.detail})` : ipcErr.message);
      }
      throw ipcErr;
    }
  });
}
export async function createStagingProposal(
  request: CreateStagingProposalRequest,
): Promise<StagingProposal> {
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const created = await invokeCommand<StagingProposal>("vault_create_staging_proposal", {
      request,
    });
    if (epoch === sessionEpoch) {
      await applyMutationReceipt(extractMutationReceipt(created), ["staging"]).catch(() => undefined);
    }
    return created;
  });
}
export async function resolveStagingProposal(
  request: ResolveStagingRequest,
): Promise<ResolveStagingResponse> {
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<ResolveStagingResponse>(
      "vault_resolve_staging_proposal",
      { request },
    );
    if (epoch === sessionEpoch) {
      await applyMutationReceipt(extractMutationReceipt(res), ["staging", "entities", "overview", "graph"]).catch(
        () => undefined,
      );
      await vaultStore.refreshSyncConflictEntityIds().catch(() => null);
    }
    return res;
  });
}
export async function getRiskPropagation(
  entity_id: string,
): Promise<RiskPropagationReport | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    vaultStore.lastRiskReport = null;
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const report = await invokeCommand<RiskPropagationReport>("vault_get_risk_propagation", {
      entity_id,
    });
    if (epoch !== sessionEpoch) return null;
    vaultStore.lastRiskReport = report;
    return report;
  });
}
export async function preflightScore(
  request: PreflightScoreRequest,
): Promise<PreflightScoreResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    vaultStore.preflight = null;
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<PreflightScoreResponse>("vault_preflight_score", {
      request,
    });
    if (epoch !== sessionEpoch) return null;
    vaultStore.preflight = res;
    return res;
  });
}
export async function refreshGraphProjection(): Promise<GraphProjectionResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    vaultStore.graphProjection = null;
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const proj = await invokeCommand<GraphProjectionResponse>("vault_get_graph_projection");
    if (epoch !== sessionEpoch) return null;
    vaultStore.graphProjection = proj;
    return proj;
  });
}
export async function generateSshKey(
  request: GenerateSshKeyRequest,
): Promise<GenerateSshKeyResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<GenerateSshKeyResponse>("vault_generate_ssh_key", { request });
    if (epoch !== sessionEpoch) return null;
    if (!res || res.session_epoch !== sessionEpoch) return null;
    await applyMutationReceipt(extractMutationReceipt(res), ["entities", "overview", "graph"]).catch(
      () => undefined,
    );
    return res;
  });
}
export async function sshSign(request: SshSignRequest): Promise<SshSignResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<SshSignResponse>("vault_ssh_sign", { request });
    if (epoch !== sessionEpoch) return null;
    return res;
  });
}
export async function listScanWhitelistRoots(): Promise<ScanWhitelistRoot[]> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    vaultStore.whitelistRoots = [];
    return [];
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const list = await invokeCommand<ScanWhitelistRoot[]>("vault_list_scan_whitelist_roots");
    if (epoch !== sessionEpoch) return [];
    vaultStore.whitelistRoots = list ?? [];
    return vaultStore.whitelistRoots;
  });
}
export async function addScanWhitelistRoot(
  request: AddScanWhitelistRootRequest,
): Promise<ScanWhitelistRoot | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const saved = await invokeCommand<ScanWhitelistRoot>("vault_add_scan_whitelist_root", { request });
    if (epoch !== sessionEpoch) return null;
    try {
      await listScanWhitelistRoots().catch(() => undefined);
    } catch { /* 保持空态 */ }
    return saved;
  });
}
export async function removeScanWhitelistRoot(
  request: RemoveScanWhitelistRootRequest,
): Promise<RemoveScanWhitelistRootResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<RemoveScanWhitelistRootResponse>("vault_remove_scan_whitelist_root", {
      request,
    });
    if (epoch !== sessionEpoch) return null;
    try {
      await listScanWhitelistRoots().catch(() => undefined);
    } catch { /* 保持空态 */ }
    await applyMutationReceipt(extractMutationReceipt(res), []).catch(() => undefined);
    return res;
  });
}
export async function scanWhitelist(
  request: ScanWhitelistRequest = { root_ids: [] },
): Promise<ScanWhitelistResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    vaultStore.scanResult = null;
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<ScanWhitelistResponse>("vault_scan_whitelist", { request });
    if (epoch !== sessionEpoch) return null;
    vaultStore.scanResult = res;
    try {
      await listScanWhitelistRoots().catch(() => undefined);
    } catch { /* 保持空态 */ }
    return res;
  });
}
export async function stageScannedFiles(
  request: StageScannedFilesRequest,
): Promise<StageScannedFilesResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<StageScannedFilesResponse>("vault_stage_scanned_files", { request });
    if (epoch !== sessionEpoch) return null;
    await applyMutationReceipt(extractMutationReceipt(res), ["staging"]).catch(() => undefined);
    return res;
  });
}
export async function listShredReceipts(
  query: ListShredReceiptsQuery = {},
): Promise<ShredReceipt[]> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    vaultStore.shredReceipts = [];
    return [];
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const list = await invokeCommand<ShredReceipt[]>("vault_list_shred_receipts", { query });
    if (epoch !== sessionEpoch) return [];
    vaultStore.shredReceipts = list ?? [];
    return vaultStore.shredReceipts;
  });
}
export async function executeShred(
  request: ExecuteShredRequest,
): Promise<ExecuteShredResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<ExecuteShredResponse>("vault_execute_shred", { request });
    if (epoch !== sessionEpoch) return null;
    await applyMutationReceipt(extractMutationReceipt(res), [
      "shred_receipts",
      "entities",
      "overview",
      "graph",
    ]).catch(() => undefined);
    return res;
  });
}
export async function compilePaste(
  request: CompilePasteRequest,
): Promise<CompilePasteResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  const epoch = sessionEpoch;
  vaultStore.pasteCompiling = true;
  try {
    const res = await withLoading(async () =>
      invokeCommand<CompilePasteResponse>("vault_compile_paste", { request }),
    );
    if (epoch !== sessionEpoch) return null;
    if (!res || res.session_epoch !== sessionEpoch) return null;
    vaultStore.pasteCompileResult = res;
    return res;
  } catch {
    return null;
  } finally {
    if (epoch === sessionEpoch) vaultStore.pasteCompiling = false;
  }
}
export async function commitPasteSlot(
  request: CommitPasteSlotRequest,
): Promise<CommitPasteSlotResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<CommitPasteSlotResponse>("vault_commit_paste_slot", { request });
    if (epoch !== sessionEpoch) return null;
    vaultStore.pasteCompileResult = null;
    await applyMutationReceipt(extractMutationReceipt(res), ["staging", "entities", "overview"]).catch(
      () => undefined,
    );
    return res;
  });
}
export function clearPasteCompile(): void {
  vaultStore.pasteCompileResult = null;
  vaultStore.pasteCompiling = false;
}
let pastePrefillSeq = 0;
export function requestPasteRegisterPrefill(res: CompilePasteResponse): void {
  pastePrefillSeq += 1;
  const seq = pastePrefillSeq;
  const fields = res.fields ?? [];
  const lower = (s: string): string => s.toLowerCase();
  const pick = (needles: string[]): string | undefined => {
    for (const f of fields) {
      const k = lower(`${f.key} ${f.label}`);
      if (needles.some((n) => k.includes(n))) return f.masked_value;
    }
    return undefined;
  };
  const prefill = res.prefill;
  const platformName = prefill?.platform_name ?? pick(["platform", "service", "target", "site"]) ?? res.suggested_display_name;
  const hostName = prefill?.host ?? prefill?.domain ?? pick(["host", "domain", "url", "server"]);
  const accountName =
    prefill?.account_identifier ??
    prefill?.username ??
    prefill?.email_address ??
    pick(["account", "username", "user", "email", "login", "handle"]);
  const emailName = prefill?.email_address;
  const domainName = prefill?.domain;
  const loginUrl = prefill?.login_url;
  const serviceType = prefill?.service_type;
  navigationStore.registerHandoff = {
    targetPlatformName: platformName,
    host: hostName,
    account: accountName,
    email: emailName,
    domain: domainName,
    loginUrl,
    serviceType,
    source: "paste",
    seq,
  };
  vaultStore.pastePrefill = {
    seq,
    targetPlatformName: platformName,
    host: hostName,
    account: accountName,
    summary: res.summary,
    format: res.format,
    cookieTtl: res.cookie_ttl,
    fields,
  };
  appState.page = "register";
}
