/**
 * Anchor Vault · vaultStore 核心状态（Svelte 5 Runes）。
 * 共享响应式状态、会话纪元与锁屏重置单源真相；各域动作模块经此读写同一 vaultStore 单例。
 */
import { listEntities, getEntity, refreshGraphProjection, listShredReceipts } from "./entitiesAndGraph.svelte";
import { listMailChannels, listMailboxAccounts, getMailHubSnapshot, createPreviewMailChannels, createPreviewMailMessages } from "./mailActions.svelte";
import { createSeedProfiles, createSeedEssentials, createSeedSubscriptions, createSeedRegistrationTemplates, createSeedQuickAccounts, createSeedQuickFieldHistory, createSeedRecoveryNotes } from "./v6SeedsAndCrud.svelte";
import type { QuickFieldHistoryRecord } from "./v6SeedsAndCrud.svelte";
import { invoke } from "@tauri-apps/api/core";
import { normalizeEntityType } from "../../i18n";
import { mapLegacyCategoryToDomain } from "../../registry/categoryTaxonomy";
import { resolvePlatformByDomainOrName } from "../../registry/platformRegistry";
import { claimClipboardLease, clearClipboardLease } from "../clipboardLease.svelte";
import { appState, setMaskingMode, setPendingCount, setSecurityStatus, setSoundPreference, showToast } from "../appState.svelte";
import { resetNavigationStore } from "../navigationStore.svelte";
import { clearConsoleStreamStore } from "../consoleStreamStore.svelte";
import { clearClipboardNowV6, fromRustV6MaskingMode, mapV6EssentialItem, mapV6ProfileItem, mapV6SubscriptionItem, mapV6TemplateItem, toRustV6MaskingMode, v6ListEssentials, v6ListProfiles, v6ListRegistrationTemplates, v6ListSubscriptions, v6SetMaskingMode } from "../../ipc/v6Bridge";
import type { EntityDetail, EntitySummary, EssentialCredential, ProfileMeta, PhoneLineType, RegistrationTemplate, QuickAddAccountRecord, SubscriptionBilling, FieldHistoryEntry, GraphProjectionResponse, Group, IpcError, IpcErrorCode, ListStagingQuery, MailChannelView, MailMessageListItem, MailOtpBannerDto, MailSanitizedBodyResponse, MailboxBoundAccountSummary, UnmanagedMailCandidate, OverviewSnapshot, Page, PreflightScoreResponse, RegistrationDraft, RiskPropagationReport, StagingProposal, UsageEvent, VaultSecurityStatus, ActivityHeartbeatResponse, CheckPassphraseStrengthResponse, ForgeMasterKeyRequest, ForgeMasterKeyResponse, LockVaultResult, PrivateCopyRequest, PrivateCopyResponse, RotatePassphraseRequest, RotatePassphraseResponse, SecurityPrefs, UnlockVaultRequest, UnlockVaultResult, VaultEnvelopeProbeResponse, VaultEnvelopeInfo, PrepareRotationChallengeResponse, VaultRotateMasterKeyRequest, VaultRotateMasterKeyResponse, VaultUnlockWithRecoveryRequest, CreateSnapshotRequest, CreateSnapshotResponse, ListSnapshotsResponse, SnapshotRecordDto, RollbackSnapshotRequest, RollbackSnapshotResponse, ExportAvBackupRequest, ExportAvBackupResponse, RestoreAvBackupRequest, RestoreAvBackupResponse, RunColdGcResponse, ExportPortableArchiveRequest, ExportPortableArchiveResponse, ExportOfflineCapsuleRequest, ExportOfflineCapsuleResponse, BackfillPasswordHmacResponse, CheckPasswordCollisionRequest, CheckPasswordCollisionResponse, ConsoleDiffItem, ConsoleRunRequest, ConsoleRunResponse, GeneratePatternPasswordRequest, GeneratePatternPasswordResponse, LocalToolRequest, LocalToolResponse, PasswordPatternSummary, ProbeOllamaResponse, UpsertPasswordPatternRequest, CompilePasteResponse, CookieTtlSummary, PasteExtractedField, PasteFormatKind, ScanWhitelistResponse, ScanWhitelistRoot, ShredReceipt, MutationDomain, MutationReceipt, PickFileRequest, SaveFileRequest, PickFolderRequest, PickPathResponse, RevealInFolderRequest, RevealInFolderResponse, ImportProbeRequest, ImportProbeResponse, ImportPreviewRequest, ImportPreviewResponse, ImportCommitRequest, ImportCommitResponse, ImportBatchSummaryDto, ListImportBatchesResponse, ImportRollbackBatchRequest, ImportRollbackBatchResponse, ExportFailedImportCsvRequest, ExportFailedImportCsvResponse, WriteImportTemplateRequest, WriteImportTemplateResponse, SyncConfigDto, UpdateSyncConfigRequest, SyncPeerDto, ListSyncPeersResponse, TrustSyncPeerRequest, SyncDeltaExportResponse, SyncScanApplyResponse, SyncConflictEntityIdsResponse } from "../../types";
import type { VaultSecurityStatusWithLifecycle } from "../../ipc/v6Bridge";
/** 运行时哨兵：桌面 Tauri 宿主内为 true，纯浏览器为 false。 */
export function hasTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}
export function emptyPage<T>(): Page<T> {
  return { items: [], total: 0 };
}
export function toIpcError(err: unknown): IpcError {
  if (err && typeof err === "object") {
    const e = err as Partial<IpcError> & { code?: unknown; message?: unknown; detail?: unknown };
    const valid: IpcErrorCode[] = [
      "not_implemented",
      "invalid_argument",
      "not_found",
      "conflict",
      "crypto_locked",
      "rate_limited",
      "validation_failed",
      "storage",
      "forbidden",
      "internal",
    ];
    if (typeof e.code === "string" && (valid as string[]).includes(e.code)) {
      return {
        code: e.code as IpcErrorCode,
        message: typeof e.message === "string" ? e.message : (appState.lang === "zh" ? "IPC 调用失败" : "IPC call failed"),
        ...(typeof e.detail === "string" ? { detail: e.detail } : {}),
      };
    }
    if (typeof e.message === "string") {
      return { code: "internal", message: e.message };
    }
  }
  if (typeof err === "string") return { code: "internal", message: err };
  if (err instanceof Error) return { code: "internal", message: err.message };
  return { code: "internal", message: appState.lang === "zh" ? "未知 IPC 错误" : "Unknown IPC error" };
}
export function isPrivacyMaskBlocked(err: IpcError): boolean {
  return (
    err.code === "forbidden" ||
    (err.code === "validation_failed" && Boolean(err.detail?.includes("PRIVACY_MASK_BLOCKED")))
  );
}
/** 关键写/高敏 IPC 失败时统一回滚前端乐观状态并透出真实错误，杜绝前后端脑裂。 */
export function reportV6WriteFailure(raw: unknown, rollback?: () => void): IpcError {
  const ipcErr = toIpcError(raw);
  rollback?.();
  vaultStore.error = ipcErr;
  showToast(ipcErr.detail ? `${ipcErr.message} (${ipcErr.detail})` : ipcErr.message);
  return ipcErr;
}
export function previewRejected(): IpcError {
  return {
    code: "not_implemented",
    message: appState.lang === "zh" ? "预览模式·非持久化：请在桌面端 Tauri 内运行以读写真实保险库" : "Preview mode · non-persistent: run inside desktop Tauri to read and write the real vault",
  };
}
function syncPreviewFlag(): void {
  if (typeof window !== "undefined") {
    appState.isPreviewMode = !hasTauriRuntime();
  }
}
function syncPending(count: number): void {
  setPendingCount(count);
  appState.pendingCount = count;
}
/** 隐私剪贴板 TTL 倒计时句柄：新拷贝覆盖旧计时，锁屏/重置时清理。 */
let clipboardTimer: ReturnType<typeof setInterval> | null = null;
function clearClipboardTimer(): void {
  if (clipboardTimer) {
    clearInterval(clipboardTimer);
    clipboardTimer = null;
  }
}
function startClipboardCountdown(ttlSecs: number): void {
  clearClipboardTimer();
  vaultStore.clipboardRemainingSecs = ttlSecs;
  if (ttlSecs <= 0) return;
  clipboardTimer = setInterval(() => {
    const left = vaultStore.clipboardRemainingSecs - 1;
    vaultStore.clipboardRemainingSecs = left > 0 ? left : 0;
    if (left <= 0) {
      clearClipboardTimer();
      vaultStore.clipboardLastSha256 = null;
      void clearClipboardNowV6().catch(() => undefined);
    }
  }, 1000);
}
/**
 * 会话纪元：锁屏 / 重置（doResetStore）时自增。
 * 所有异步 IPC 在首个 await 前捕获当前纪元，写回 $state 前校验；
 * 不匹配即判定为跨会话陈旧响应，丢弃且不回写高敏数据、错误态或加载态。
 */
export let sessionEpoch = 0;
/** Rust 后端真实会话代次追踪：仅用于拦截旧会话延迟到达的 vault://mail-otp 事件。 */
let backendMailEpoch: number | null = null;
let minBackendMailEpoch = 0;
/** 集中式变异回执水位：仅单调递增，锁屏清零。 */
let lastMutationRevision = 0;
export function getLastMutationRevision(): number {
  return lastMutationRevision;
}
export function acceptBackendMailEpoch(remoteEpoch: number): boolean {
  if (appState.locked) return false;
  if (typeof remoteEpoch !== "number" || !Number.isFinite(remoteEpoch)) return false;
  if (remoteEpoch < minBackendMailEpoch) return false;
  if (backendMailEpoch !== null && remoteEpoch < backendMailEpoch) return false;
  if (backendMailEpoch === null || remoteEpoch > backendMailEpoch) {
    backendMailEpoch = remoteEpoch;
  }
  return true;
}
/** 兼容提取变异回执：优先 mutation_receipt，其次校验 receipt（revision + domains 数组）。 */
export function extractMutationReceipt(res: unknown): MutationReceipt | null {
  if (!res || typeof res !== "object") return null;
  const record = res as Record<string, unknown>;
  const fromMutation = record["mutation_receipt"];
  if (fromMutation && typeof fromMutation === "object") {
    const candidate = fromMutation as Partial<MutationReceipt>;
    if (typeof candidate.revision === "number" && Array.isArray(candidate.domains)) {
      return candidate as MutationReceipt;
    }
  }
  const fromReceipt = record["receipt"];
  if (fromReceipt && typeof fromReceipt === "object") {
    const candidate = fromReceipt as Partial<MutationReceipt>;
    if (typeof candidate.revision === "number" && Array.isArray(candidate.domains)) {
      return candidate as MutationReceipt;
    }
  }
  return null;
}
/** 集中式变异回执分发：按目标域去重并行刷新，全部带会话纪元守卫与安全吞错。 */
export async function applyMutationReceipt(
  receipt?: MutationReceipt | null,
  fallbackDomains: MutationDomain[] = [],
): Promise<void> {
  const epoch = sessionEpoch;
  let domains: MutationDomain[] = [];
  if (receipt && typeof receipt.revision === "number") {
    if (receipt.revision > lastMutationRevision) lastMutationRevision = receipt.revision;
    if (Array.isArray(receipt.domains)) domains = [...receipt.domains];
  } else {
    domains = [...fallbackDomains];
  }
  const target = new Set<MutationDomain>(domains);
  if (target.size === 0) return;
  if (epoch !== sessionEpoch) return;
  const jobs: Array<Promise<unknown>> = [];
  const swallow = (task: Promise<unknown>): Promise<unknown> => task.catch(() => undefined);
  if (target.has("entities") || target.has("cookie_ttl")) {
    jobs.push(
      swallow(
        (async () => {
          await listEntities({ include_archived: false }).catch(() => undefined);
          if (epoch !== sessionEpoch) return;
          const selected = vaultStore.selectedEntity;
          if (selected && receipt) {
            const affected = receipt.affected_entity_ids ?? [];
            const primary = receipt.primary_entity_id;
            const selectedId = selected.entity.id;
            if (affected.includes(selectedId) || primary === selectedId) {
              try {
                const detail = await getEntity(selectedId).catch(() => null);
                if (epoch !== sessionEpoch) return;
                if (!detail) vaultStore.selectedEntity = null;
              } catch {
                /* 保持旧选中，避免闪断 */
              }
            }
          }
        })(),
      ),
    );
  }
  if (target.has("overview") || target.has("risk")) {
    jobs.push(swallow(refreshOverview()));
  }
  if (target.has("graph")) {
    jobs.push(swallow(refreshGraphProjection()));
  }
  if (target.has("staging")) {
    jobs.push(swallow(listStagingProposals({ status: "pending", page: { limit: 50 } })));
  }
  if (target.has("staging") || target.has("entities")) {
    jobs.push(swallow(vaultStore.refreshSyncConflictEntityIds()));
  }
  if (target.has("shred_receipts")) {
    jobs.push(swallow(listShredReceipts({})));
  }
  if (target.has("mail")) {
    jobs.push(swallow(listMailChannels()));
    jobs.push(swallow(getMailHubSnapshot()));
    jobs.push(swallow(listMailboxAccounts()));
  }
  await Promise.all(jobs);
}
class VaultStoreState {
  loading = $state(false);
  error = $state<IpcError | null>(null);
  initialized = $state(false);
  isPreviewMode = $state(!hasTauriRuntime());
  securityStatus = $state<VaultSecurityStatus | null>(null);
  probeStatus = $state<VaultEnvelopeProbeResponse | null>(null);
  securityPrefs = $state<SecurityPrefs | null>(null);
  clipboardRemainingSecs = $state(0);
  clipboardLastSha256 = $state<string | null>(null);
  overview = $state<OverviewSnapshot | null>(null);
  entities = $state<EntitySummary[]>([]);
  archivedEntities = $state<EntitySummary[]>([]);
  groups = $state<Group[]>([]);
  selectedEntity = $state<EntityDetail | null>(null);
  fieldHistory = $state<FieldHistoryEntry[]>([]);
  usageEvents = $state<UsageEvent[]>([]);
  registrationDrafts = $state<RegistrationDraft[]>([]);
  stagingProposals = $state<StagingProposal[]>([]);
  /** 后端真实待审总数（严禁用已加载的不完整前端数组长度覆盖）。 */
  stagingTotal = $state(0);
  /** 后端分页游标；为空表示无更多页。 */
  stagingNextCursor = $state<string | null>(null);
  graphProjection = $state<GraphProjectionResponse | null>(null);
  preflight = $state<PreflightScoreResponse | null>(null);
  lastRiskReport = $state<RiskPropagationReport | null>(null);
  /* ---- Phase 2A 批 1 · 邮箱中枢 ---- */
  mailChannels = $state<MailChannelView[]>([]);
  mailMessages = $state<MailMessageListItem[]>([]);
  mailTotal = $state(0);
  mailSelectedBody = $state<MailSanitizedBodyResponse | null>(null);
  activeMailOtp = $state<MailOtpBannerDto | null>(null);
  mailboxAccounts = $state<MailboxBoundAccountSummary[]>([]);
  unmanagedMailCandidates = $state<UnmanagedMailCandidate[]>([]);
  /* ---- Phase 2A 批 2 · 本地工具 / 指令台 / 习惯公式 ---- */
  ollamaProbe = $state<ProbeOllamaResponse | null>(null);
  passwordPatterns = $state<PasswordPatternSummary[]>([]);
  /* ---- Phase 2B Batch 2 · 无盘 SSH 工坊 / 白名单扫盘 / 粉碎 / 全局粘贴 ---- */
  whitelistRoots = $state<ScanWhitelistRoot[]>([]);
  scanResult = $state<ScanWhitelistResponse | null>(null);
  shredReceipts = $state<ShredReceipt[]>([]);
  pasteCompileResult = $state<CompilePasteResponse | null>(null);
  pasteCompiling = $state(false);
  pastePrefill = $state<{
    seq: number;
    targetPlatformName?: string;
    host?: string;
    account?: string;
    summary: string;
    format: PasteFormatKind;
    cookieTtl?: CookieTtlSummary;
    fields: PasteExtractedField[];
  } | null>(null);
  mailPolicy = $state<{ requireProxyIsolation: boolean; defaultCacheDays: 0 | 30 | 90 }>({
    requireProxyIsolation: true,
    defaultCacheDays: 30,
  });
  registerFormState = $state<{ platform: string; groupId: string; slots: Record<string, string> }>({
    platform: "Oracle Cloud",
    groupId: "",
    slots: {},
  });
  consoleInjection = $state<{
    active: boolean;
    seq: number;
    pulseUntil: number;
    diffs: ConsoleDiffItem[];
    prevSnapshot: {
      platform: string;
      groupId: string;
      slots: Record<string, string>;
      checked: Record<string, boolean>;
      authMode: string;
      pwdMode: string;
    } | null;
  }>({ active: false, seq: 0, pulseUntil: 0, diffs: [], prevSnapshot: null });
  /* ---- Phase 3A · 主权信封 / 快照 / GC / 轮换挑战 ---- */
  envelopeInfo = $state<VaultEnvelopeInfo | null>(null);
  snapshots = $state<SnapshotRecordDto[]>([]);
  snapshotsMaxRetained = $state(30);
  lastGcResult = $state<RunColdGcResponse | null>(null);
  rotationChallenge = $state<PrepareRotationChallengeResponse | null>(null);
  /* ---- Phase 3B · 导入向导 / 多端增量同步 / 同步冲突实体 ---- */
  importBatches = $state<ImportBatchSummaryDto[]>([]);
  syncConfig = $state<SyncConfigDto | null>(null);
  syncPeers = $state<SyncPeerDto[]>([]);
  syncConflictEntityIds = $state<string[]>([]);

  pendingStagingCount = $derived(
    this.stagingProposals.filter((p) => p.status === "pending").length,
  );

  /** 只读会话纪元：供调用方判定响应是否属于当前会话，不提供写入口。 */
  get sessionEpoch(): number {
    return sessionEpoch;
  }

  /** 不开库信封探测；预览态返回 null 并标记预览空态。 */
  async probeEnvelope(): Promise<VaultEnvelopeProbeResponse | null> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      return null;
    }
    const epoch = sessionEpoch;
    const probe = await invokeCommand<VaultEnvelopeProbeResponse>("vault_probe_envelope");
    if (epoch !== sessionEpoch) return null;
    vaultStore.probeStatus = probe;
    return probe;
  }

  async checkPassphraseStrength(passphrase: string): Promise<CheckPassphraseStrengthResponse | null> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      return null;
    }
    return invokeCommand<CheckPassphraseStrengthResponse>("vault_check_passphrase_strength", {
      request: { passphrase },
    });
  }

  async forgeMasterKey(request: ForgeMasterKeyRequest): Promise<ForgeMasterKeyResponse> {
    return invokeCommand<ForgeMasterKeyResponse>("vault_forge_master_key", { request });
  }

  async unlockVault(request: UnlockVaultRequest): Promise<UnlockVaultResult> {
    return invokeCommand<UnlockVaultResult>("vault_unlock", { request });
  }

  async lockVault(): Promise<LockVaultResult | null> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      return null;
    }
    return invokeCommand<LockVaultResult>("vault_lock");
  }

  async rotatePassphrase(request: RotatePassphraseRequest): Promise<RotatePassphraseResponse> {
    return invokeCommand<RotatePassphraseResponse>("vault_rotate_passphrase", { request });
  }

  /* ---- Phase 3A · 主权信封 / 快照 / .avbackup / 冷块 GC / 防锁定导出 / 离线胶囊 ---- */

  async getEnvelopeInfo(): Promise<VaultEnvelopeInfo | null> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      const epoch = sessionEpoch;
      const preview: VaultEnvelopeInfo = {
        format_version: 2,
        generation: 1,
        has_recovery_slot: true,
        has_pending_rekey: false,
        biometric_status: "disabled_no_dpapi",
        argon2_params: { memory_kib: 65536, iterations: 3, parallelism: 1 },
      };
      if (epoch !== sessionEpoch) return null;
      vaultStore.envelopeInfo = preview;
      return preview;
    }
    const epoch = sessionEpoch;
    const info = await invokeCommand<VaultEnvelopeInfo>("vault_envelope_info");
    if (epoch !== sessionEpoch) return null;
    vaultStore.envelopeInfo = info;
    return info;
  }

  async prepareRotationChallenge(): Promise<PrepareRotationChallengeResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      throw previewRejected();
    }
    const epoch = sessionEpoch;
    const res = await invokeCommand<PrepareRotationChallengeResponse>(
      "vault_prepare_rotation_challenge",
    );
    if (epoch !== sessionEpoch) throw previewRejected();
    vaultStore.rotationChallenge = res;
    return res;
  }

  async rotateMasterKey(
    request: VaultRotateMasterKeyRequest,
  ): Promise<VaultRotateMasterKeyResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      throw previewRejected();
    }
    const epoch = sessionEpoch;
    try {
      const res = await invokeCommand<VaultRotateMasterKeyResponse>(
        "vault_rotate_master_key",
        { request },
      );
      if (epoch !== sessionEpoch) return res;
      vaultStore.rotationChallenge = null;
      void this.getEnvelopeInfo().catch(() => null);
      void this.listSnapshots().catch(() => null);
      void refreshSecurityStatus().catch(() => null);
      return res;
    } catch (raw) {
      if (epoch === sessionEpoch) vaultStore.rotationChallenge = null;
      throw raw;
    }
  }

  async unlockWithRecovery(
    request: VaultUnlockWithRecoveryRequest,
  ): Promise<UnlockVaultResult> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      throw previewRejected();
    }
    const epoch = sessionEpoch;
    const res = await invokeCommand<UnlockVaultResult>("vault_unlock_with_recovery", {
      request,
    });
    if (epoch !== sessionEpoch) return res;
    void bootstrap().catch(() => undefined);
    void this.getEnvelopeInfo().catch(() => null);
    void this.listSnapshots().catch(() => null);
    void this.refreshSyncConflictEntityIds().catch(() => null);
    void refreshSecurityStatus().catch(() => null);
    return res;
  }

  async createSnapshot(request: CreateSnapshotRequest): Promise<CreateSnapshotResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      throw previewRejected();
    }
    const epoch = sessionEpoch;
    const res = await invokeCommand<CreateSnapshotResponse>("vault_create_snapshot", {
      request,
    });
    if (epoch !== sessionEpoch) return res;
    void this.listSnapshots().catch(() => null);
    return res;
  }

  async listSnapshots(): Promise<ListSnapshotsResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      const epoch = sessionEpoch;
      const previewSnap: SnapshotRecordDto = {
        id: "preview-snapshot-1",
        generation: 1,
        kind: "manual",
        schema_version: 1,
        file_name: "preview-manual.avsnap",
        db_sha256: "preview",
        referenced_blob_count: 0,
        envelope_path: "preview",
        size_bytes: 0,
        created_at: Date.now(),
      };
      const preview: ListSnapshotsResponse = {
        snapshots: [previewSnap],
        max_retained: 30,
      };
      if (epoch !== sessionEpoch) return preview;
      vaultStore.snapshots = preview.snapshots;
      vaultStore.snapshotsMaxRetained = preview.max_retained;
      return preview;
    }
    const epoch = sessionEpoch;
    const res = await invokeCommand<ListSnapshotsResponse>("vault_list_snapshots");
    if (epoch !== sessionEpoch) return res;
    vaultStore.snapshots = res.snapshots ?? [];
    vaultStore.snapshotsMaxRetained = res.max_retained ?? 30;
    return res;
  }

  async rollbackSnapshot(
    request: RollbackSnapshotRequest,
  ): Promise<RollbackSnapshotResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      throw previewRejected();
    }
    const epoch = sessionEpoch;
    const res = await invokeCommand<RollbackSnapshotResponse>("vault_rollback_snapshot", {
      request,
    });
    if (epoch !== sessionEpoch) return res;
    void bootstrap().catch(() => undefined);
    void this.getEnvelopeInfo().catch(() => null);
    void this.listSnapshots().catch(() => null);
    void this.refreshSyncConflictEntityIds().catch(() => null);
    void refreshSecurityStatus().catch(() => null);
    void refreshOverview().catch(() => null);
    return res;
  }

  async exportAvBackup(
    request: ExportAvBackupRequest,
  ): Promise<ExportAvBackupResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      throw previewRejected();
    }
    return invokeCommand<ExportAvBackupResponse>("vault_export_avbackup", { request });
  }

  async restoreAvBackup(
    request: RestoreAvBackupRequest,
  ): Promise<RestoreAvBackupResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      throw previewRejected();
    }
    const epoch = sessionEpoch;
    const res = await invokeCommand<RestoreAvBackupResponse>("vault_restore_avbackup", {
      request,
    });
    if (epoch !== sessionEpoch) return res;
    void this.getEnvelopeInfo().catch(() => null);
    void this.listSnapshots().catch(() => null);
    void this.refreshSyncConflictEntityIds().catch(() => null);
    void refreshSecurityStatus().catch(() => null);
    return res;
  }

  async runColdGc(): Promise<RunColdGcResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      throw previewRejected();
    }
    const epoch = sessionEpoch;
    const res = await invokeCommand<RunColdGcResponse>("vault_run_cold_gc");
    if (epoch !== sessionEpoch) return res;
    vaultStore.lastGcResult = res;
    return res;
  }

  async exportPortableArchive(
    request: ExportPortableArchiveRequest,
  ): Promise<ExportPortableArchiveResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      throw previewRejected();
    }
    return invokeCommand<ExportPortableArchiveResponse>("vault_export_portable_archive", {
      request,
    });
  }

  async exportOfflineCapsule(
    request: ExportOfflineCapsuleRequest,
  ): Promise<ExportOfflineCapsuleResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      if (request.preview_only) {
        return {
          output_path: request.output_path,
          size_bytes: 0,
          entity_count: 0,
          totp_included: false,
          excluded_sensitive_counts: {
            mail_messages: 0,
            mail_otp_codes: 0,
            ssh_private_keys: 0,
            session_states: 0,
            totp_seeds_omitted: 0,
            other_restricted_blobs: 0,
          },
          csp_script_sha256: "preview",
          allowed_fields_applied: request.allowed_fields_preview ?? [],
          under_300kb_budget: true,
        };
      }
      throw previewRejected();
    }
    return invokeCommand<ExportOfflineCapsuleResponse>("vault_export_offline_capsule", {
      request,
    });
  }

  /* ---- Phase 3B · 原生系统文件/目录选择器（4 条） ---- */

  async pickFile(request: PickFileRequest = {}): Promise<PickPathResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      return { cancelled: true };
    }
    return invokeCommand<PickPathResponse>("vault_pick_file", { request });
  }

  async saveFile(request: SaveFileRequest = {}): Promise<PickPathResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      return { cancelled: true };
    }
    return invokeCommand<PickPathResponse>("vault_save_file", { request });
  }

  async pickFolder(request: PickFolderRequest = {}): Promise<PickPathResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      return { cancelled: true };
    }
    return invokeCommand<PickPathResponse>("vault_pick_folder", { request });
  }

  async revealInFolder(request: RevealInFolderRequest): Promise<RevealInFolderResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      return { revealed: false, canonical_path: request.path };
    }
    return invokeCommand<RevealInFolderResponse>("vault_reveal_in_folder", { request });
  }

  /* ---- Phase 3B · 5 步导入向导与原子回滚（7 条） ---- */

  async importProbeFile(request: ImportProbeRequest): Promise<ImportProbeResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      throw previewRejected();
    }
    return withLoading(async () =>
      invokeCommand<ImportProbeResponse>("vault_import_probe_file", { request }),
    );
  }

  async importPreview(request: ImportPreviewRequest): Promise<ImportPreviewResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      throw previewRejected();
    }
    return withLoading(async () =>
      invokeCommand<ImportPreviewResponse>("vault_import_preview", { request }),
    );
  }

  async importCommit(request: ImportCommitRequest): Promise<ImportCommitResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      throw previewRejected();
    }
    return withLoading(async () => {
      const epoch = sessionEpoch;
      const res = await invokeCommand<ImportCommitResponse>("vault_import_commit", { request });
      if (epoch !== sessionEpoch) return res;
      await applyMutationReceipt(extractMutationReceipt(res), [
        "entities",
        "overview",
        "graph",
        "staging",
      ]).catch(() => undefined);
      await this.listImportBatches().catch(() => ({ batches: [] }));
      await this.refreshSyncConflictEntityIds().catch(() => ({ entity_ids: [] }));
      return res;
    });
  }

  async listImportBatches(): Promise<ListImportBatchesResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      vaultStore.importBatches = [];
      return { batches: [] };
    }
    const epoch = sessionEpoch;
    const res = await invokeCommand<ListImportBatchesResponse>("vault_import_list_batches");
    if (epoch !== sessionEpoch) return { batches: [] };
    vaultStore.importBatches = res.batches ?? [];
    return res;
  }

  async rollbackImportBatch(
    request: ImportRollbackBatchRequest,
  ): Promise<ImportRollbackBatchResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      throw previewRejected();
    }
    return withLoading(async () => {
      const epoch = sessionEpoch;
      const res = await invokeCommand<ImportRollbackBatchResponse>("vault_import_rollback_batch", {
        request,
      });
      if (epoch !== sessionEpoch) return res;
      await applyMutationReceipt(extractMutationReceipt(res), [
        "entities",
        "overview",
        "graph",
        "staging",
      ]).catch(() => undefined);
      await this.listImportBatches().catch(() => ({ batches: [] }));
      await this.refreshSyncConflictEntityIds().catch(() => ({ entity_ids: [] }));
      return res;
    });
  }

  async exportFailedImportCsv(
    request: ExportFailedImportCsvRequest,
  ): Promise<ExportFailedImportCsvResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      throw previewRejected();
    }
    return invokeCommand<ExportFailedImportCsvResponse>("vault_import_export_failed_csv", {
      request,
    });
  }

  async writeImportTemplate(
    request: WriteImportTemplateRequest,
  ): Promise<WriteImportTemplateResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      throw previewRejected();
    }
    return invokeCommand<WriteImportTemplateResponse>("vault_import_write_template", { request });
  }

  /* ---- Phase 3B · 零外连本地文件夹增量同步（7 条） ---- */

  async getSyncConfig(): Promise<SyncConfigDto | null> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      const epoch = sessionEpoch;
      const preview: SyncConfigDto = {
        enabled: false,
        device_id: "preview-device",
        device_name: "Preview Device",
        device_public_key_b64: "preview",
        exclude_mail_messages: true,
        last_export_seq: 0,
      };
      if (epoch !== sessionEpoch) return null;
      vaultStore.syncConfig = preview;
      return preview;
    }
    const epoch = sessionEpoch;
    const res = await invokeCommand<SyncConfigDto>("vault_sync_get_config");
    if (epoch !== sessionEpoch) return null;
    vaultStore.syncConfig = res;
    return res;
  }

  async updateSyncConfig(request: UpdateSyncConfigRequest): Promise<SyncConfigDto> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      throw previewRejected();
    }
    const epoch = sessionEpoch;
    const res = await invokeCommand<SyncConfigDto>("vault_sync_update_config", { request });
    if (epoch !== sessionEpoch) return res;
    vaultStore.syncConfig = res;
    return res;
  }

  async listSyncPeers(): Promise<ListSyncPeersResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      vaultStore.syncPeers = [];
      return { peers: [] };
    }
    const epoch = sessionEpoch;
    const res = await invokeCommand<ListSyncPeersResponse>("vault_sync_list_peers");
    if (epoch !== sessionEpoch) return { peers: [] };
    vaultStore.syncPeers = res.peers ?? [];
    return res;
  }

  async trustSyncPeer(request: TrustSyncPeerRequest): Promise<SyncPeerDto> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      throw previewRejected();
    }
    const epoch = sessionEpoch;
    const res = await invokeCommand<SyncPeerDto>("vault_sync_trust_peer", { request });
    if (epoch !== sessionEpoch) return res;
    await this.listSyncPeers().catch(() => ({ peers: [] }));
    return res;
  }

  async exportSyncDelta(): Promise<SyncDeltaExportResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      throw previewRejected();
    }
    return withLoading(async () => {
      const epoch = sessionEpoch;
      const res = await invokeCommand<SyncDeltaExportResponse>("vault_sync_export_delta");
      if (epoch !== sessionEpoch) return res;
      await this.getSyncConfig().catch(() => null);
      return res;
    });
  }

  async scanAndApplySync(): Promise<SyncScanApplyResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      throw previewRejected();
    }
    return withLoading(async () => {
      const epoch = sessionEpoch;
      const res = await invokeCommand<SyncScanApplyResponse>("vault_sync_scan_and_apply");
      if (epoch !== sessionEpoch) return res;
      await applyMutationReceipt(extractMutationReceipt(res), [
        "staging",
        "entities",
        "overview",
        "graph",
      ]).catch(() => undefined);
      await Promise.allSettled([
        this.refreshSyncConflictEntityIds(),
        this.listSyncPeers(),
        this.getSyncConfig(),
        listStagingProposals({ status: "pending", page: { limit: 50 } }),
      ]);
      return res;
    });
  }

  async refreshSyncConflictEntityIds(): Promise<SyncConflictEntityIdsResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      vaultStore.syncConflictEntityIds = [];
      return { entity_ids: [] };
    }
    const epoch = sessionEpoch;
    const res = await invokeCommand<SyncConflictEntityIdsResponse>(
      "vault_sync_list_conflict_entity_ids",
    );
    if (epoch !== sessionEpoch) return { entity_ids: [] };
    vaultStore.syncConflictEntityIds = res.entity_ids ?? [];
    return res;
  }

  async getSecurityPrefs(): Promise<SecurityPrefs | null> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      return null;
    }
    const epoch = sessionEpoch;
    const prefs = await invokeCommand<SecurityPrefs>("vault_get_security_prefs");
    if (epoch !== sessionEpoch) return null;
    vaultStore.securityPrefs = prefs;
    return prefs;
  }

  async updateSecurityPrefs(request: SecurityPrefs): Promise<SecurityPrefs> {
    const epoch = sessionEpoch;
    const prefs = await invokeCommand<SecurityPrefs>("vault_update_security_prefs", { request });
    // 返回值签名非空：跨会话陈旧响应不回写 $state，仅回显本次请求值，避免旧会话偏好回流。
    if (epoch !== sessionEpoch) return request;
    vaultStore.securityPrefs = prefs;
    return prefs;
  }

  async touchActivity(): Promise<ActivityHeartbeatResponse | null> {
    if (!hasTauriRuntime()) return null;
    try {
      return await invoke<ActivityHeartbeatResponse>("vault_touch_activity");
    } catch {
      return null;
    }
  }

  async privateCopy(
    request: PrivateCopyRequest,
    toastLabel?: string,
    lease?: { id: string; durationMs?: number; label?: string },
  ): Promise<PrivateCopyResponse | null> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      if (request.text) {
        let previewCopied = false;
        try {
          // CLIPBOARD_NON_SENSITIVE_OK: non-tauri browser preview fallback only (production Tauri routes via vault_private_copy)
          const writeText = navigator.clipboard?.writeText?.bind(navigator.clipboard);
          if (writeText) {
            await writeText(request.text);
            previewCopied = true;
          }
        } catch {
          /* 预览态剪贴板不可用时静默，但绝不伪造 copied 成功回执 */
        }
        if (!previewCopied) return null;
        if (lease) claimClipboardLease(lease.id, lease.durationMs ?? 30_000, lease.label ?? toastLabel ?? "");
        if (toastLabel) showToast(`${toastLabel} · 30s`);
        return { copied: true, sha256: "", ttl_secs: 0 };
      }
      return null;
    }
    const epoch = sessionEpoch;
    try {
      const res = await invokeCommand<PrivateCopyResponse>("vault_private_copy", { request });
      if (epoch !== sessionEpoch) return null;
      if (res.copied === true) {
        const leaseMs = res.ttl_secs > 0 ? res.ttl_secs * 1000 : (lease?.durationMs ?? 30_000);
        if (lease) claimClipboardLease(lease.id, leaseMs, lease.label ?? toastLabel ?? "");
        vaultStore.clipboardLastSha256 = res.sha256;
        startClipboardCountdown(res.ttl_secs);
        appState.copyPulseTtlSecs = res.ttl_secs > 0 ? res.ttl_secs : 30;
        appState.copyPulseSeq += 1;
        if (toastLabel) showToast(`${toastLabel} · ${res.ttl_secs}s`);
        if (res.usage_event_id && vaultStore.initialized) {
          void refreshOverview().catch(() => {});
        }
        return res;
      }
      return null;
    } catch (raw) {
      const ipcErr = toIpcError(raw);
      vaultStore.error = ipcErr;
      if (isPrivacyMaskBlocked(ipcErr)) {
        showToast(ipcErr.detail ? `${ipcErr.message} (${ipcErr.detail})` : ipcErr.message);
      }
      throw ipcErr;
    }
  }

  reset(): void {
    doResetStore();
  }

  /* ---- Phase 2A 批 2 · 本地工具 / 指令台 / 习惯公式与抗撞库 ---- */

  /** 本地工具（0 LLM 确定性体检）：预览态诚实拒跑，绝不静默创建待审提案。 */
  async runLocalTool(request: LocalToolRequest): Promise<LocalToolResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      return {
        tool: request.tool,
        latency_ms: 0,
        summary: appState.lang === "zh"
          ? `预览模式·非持久化：本地工具 ${request.tool} 未执行，未创建任何待审变更`
          : `Preview mode · non-persistent: local tool ${request.tool} did not run; no proposals created`,
        findings: [],
        created_proposal_ids: [],
        raw_lines: appState.lang === "zh"
          ? ["预览模式 · 本地工具未执行", "未连接本地加密库，未生成待审提案"]
          : ["Preview Mode · local tool not executed", "Local encrypted vault is not connected; no proposals created"],
      };
    }
    return withLoading(async () => {
      const epoch = sessionEpoch;
      const res = await invokeCommand<LocalToolResponse>("vault_run_local_tool", { request });
      if (epoch !== sessionEpoch) {
        return {
          tool: request.tool,
          latency_ms: 0,
          summary: appState.lang === "zh" ? "会话已重置，本地工具结果已丢弃" : "Session reset; local tool results discarded",
          findings: [],
          created_proposal_ids: [],
          raw_lines: [],
        };
      }
      return res;
    });
  }

  /** Ollama 本地探活：预览态显式离线并保持本地规则降级。 */
  async probeOllama(): Promise<ProbeOllamaResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      const preview: ProbeOllamaResponse = {
        status: "offline",
        endpoint: "127.0.0.1:11434",
        latency_ms: 0,
        fallback_mode: "local_rules",
        message: appState.lang === "zh" ? "预览模式 · 未连接本机模型，数字助手保持本地规则降级" : "Preview Mode · local model unavailable; Assistant stays on local rules",
      };
      vaultStore.ollamaProbe = preview;
      return preview;
    }
    return withLoading(async () => {
      const epoch = sessionEpoch;
      const probe = await invokeCommand<ProbeOllamaResponse>("vault_probe_ollama");
      if (epoch !== sessionEpoch) {
        return {
          status: "offline",
          endpoint: "127.0.0.1:11434",
          latency_ms: 0,
          fallback_mode: "local_rules",
          message: appState.lang === "zh" ? "会话已重置，探活结果已丢弃" : "Session reset; probe results discarded",
        };
      }
      vaultStore.ollamaProbe = probe;
      return probe;
    });
  }

  /** 指令台单轮执行：预览态返回非持久化示例 diff，绝不写注册台或真相库。 */
  async runConsoleCommand(request: ConsoleRunRequest): Promise<ConsoleRunResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      if (looksLikePrefillPrompt(request.prompt)) {
        return {
          schema_version: "1",
          action: "prefill_register",
          degrade_tier: "template_fallback",
          ollama_status: "offline",
          redacted_count: 0,
          airgap_payload_preview: "(preview)",
          trace_steps: appState.lang === "zh"
            ? [
                "预览模式 · 本地规则识别注册预填意图，未调用本机模型",
                "预览模式 · 生成非持久化示例差异，未写入注册台",
                "预览模式 · 注入需人工确认，不落盘、不创建待审变更",
              ]
            : [
                "Preview Mode · local rules detected a registration prefill intent; no local model called",
                "Preview Mode · generated a non-persistent sample diff; nothing written to Register",
                "Preview Mode · injection needs human confirmation; nothing persisted or staged",
              ],
          summary: appState.lang === "zh"
            ? "预览模式·非持久化：注册预填意图已识别，以下差异仅供演示，未写入任何数据"
            : "Preview mode · non-persistent: registration prefill intent detected; the diff below is a demo and nothing was written",
          diffs: [
            { slot_key: "email", label: "Email", old_value: "", new_value: "preview@example.com" },
          ],
          can_inject: true,
        };
      }
      return {
        schema_version: "1",
        action: "unknown",
        degrade_tier: "local_rules",
        ollama_status: "offline",
        redacted_count: 0,
        airgap_payload_preview: "(preview)",
        trace_steps: [appState.lang === "zh" ? "预览模式 · 未匹配注册预填意图，数字助手未执行" : "Preview Mode · no registration prefill intent matched; Assistant did not run"],
        summary: appState.lang === "zh" ? "预览模式·非持久化：未匹配注册预填意图，未产生可注入差异" : "Preview mode · non-persistent: no registration prefill intent matched; no injectable diff produced",
        diffs: [],
        can_inject: false,
      };
    }
    return withLoading(async () => {
      const epoch = sessionEpoch;
      const res = await invokeCommand<ConsoleRunResponse>("vault_run_console_command", { request });
      if (epoch !== sessionEpoch) {
        return {
          schema_version: "1",
          action: "unknown",
          degrade_tier: "local_rules",
          ollama_status: "offline",
          redacted_count: 0,
          airgap_payload_preview: "(preview)",
          trace_steps: [],
          summary: appState.lang === "zh" ? "会话已重置，数字助手结果已丢弃" : "Session reset; Assistant results discarded",
          diffs: [],
          can_inject: false,
        };
      }
      return res;
    });
  }

  /** 习惯公式列表：预览态诚实空列表，不伪造公式。 */
  async listPasswordPatterns(): Promise<PasswordPatternSummary[]> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      vaultStore.passwordPatterns = [];
      return [];
    }
    return withLoading(async () => {
      const epoch = sessionEpoch;
      const list = await invokeCommand<PasswordPatternSummary[]>("vault_list_password_patterns");
      if (epoch !== sessionEpoch) return [];
      vaultStore.passwordPatterns = list;
      return list;
    });
  }

  /** 新建/更新习惯公式：预览态仅内存回显（template_plaintext 绝不回显、绝不落盘）。 */
  async upsertPasswordPattern(
    request: UpsertPasswordPatternRequest,
  ): Promise<PasswordPatternSummary> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      const now = Date.now();
      const preview: PasswordPatternSummary = {
        id: request.id ?? "preview-pattern-1",
        name: request.name,
        template_ref: { kind: "password_pattern", cold_blob_id: "preview-blob" },
        template_masked_hint: "***",
        is_default: request.is_default,
        min_length: request.min_length ?? 12,
        min_char_classes: request.min_char_classes ?? 3,
        hmac_version: "password-hmac/v1",
        backfill_completed: false,
        created_at: now,
        updated_at: now,
      };
      const rest = vaultStore.passwordPatterns.filter((p) => p.id !== preview.id);
      vaultStore.passwordPatterns = [...rest, preview];
      return preview;
    }
    return withLoading(async () => {
      const epoch = sessionEpoch;
      const saved = await invokeCommand<PasswordPatternSummary>("vault_upsert_password_pattern", {
        request,
      });
      // 会话已重置：不回写前端状态，也不再续发列表刷新 IPC。
      if (epoch !== sessionEpoch) return saved;
      try {
        const list = await invokeCommand<PasswordPatternSummary[]>("vault_list_password_patterns");
        if (epoch === sessionEpoch) vaultStore.passwordPatterns = list;
      } catch {
        /* 保存已成功，列表刷新失败时保留旧列表，等待下次显式刷新 */
      }
      return saved;
    });
  }

  /** 按习惯公式生成口令：预览态确定性演示值，绝不封装冷块（无 sealed_ref）。 */
  async generatePatternPassword(
    request: GeneratePatternPasswordRequest,
  ): Promise<GeneratePatternPasswordResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      const site = request.site_name.trim() || "site";
      const generated = `Prev-${site}-K7#mQ2`;
      return {
        generated_password: generated,
        length: generated.length,
        char_classes: 3,
        collision_rerolls: 0,
        hmac_version: "password-hmac/v1",
      };
    }
    return withLoading(async () => {
      const epoch = sessionEpoch;
      const res = await invokeCommand<GeneratePatternPasswordResponse>(
        "vault_generate_pattern_password",
        { request },
      );
      if (epoch !== sessionEpoch) {
        // 会话已重置：绝不回传明文口令。
        return {
          generated_password: "",
          length: 0,
          char_classes: 0,
          collision_rerolls: 0,
          hmac_version: "password-hmac/v1",
        };
      }
      return res;
    });
  }

  /** 抗撞库校验：预览态无法比对指纹，诚实返回「未命中 + 未回填」。 */
  async checkPasswordCollision(
    request: CheckPasswordCollisionRequest,
  ): Promise<CheckPasswordCollisionResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      return {
        collides: false,
        matched_entity_ids: [],
        hmac_version: "password-hmac/v1",
        backfill_completed: false,
      };
    }
    return withLoading(async () => {
      const epoch = sessionEpoch;
      const res = await invokeCommand<CheckPasswordCollisionResponse>(
        "vault_check_password_collision",
        { request },
      );
      if (epoch !== sessionEpoch) {
        return {
          collides: false,
          matched_entity_ids: [],
          hmac_version: "password-hmac/v1",
          backfill_completed: false,
        };
      }
      return res;
    });
  }

  /** 历史口令 HMAC 指纹回填：预览态零扫描零插入。 */
  async backfillPasswordHmac(): Promise<BackfillPasswordHmacResponse> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      return {
        scanned_blobs: 0,
        inserted_fingerprints: 0,
        backfill_completed: false,
        hmac_version: "password-hmac/v1",
      };
    }
    return withLoading(async () => {
      const epoch = sessionEpoch;
      const res = await invokeCommand<BackfillPasswordHmacResponse>("vault_backfill_password_hmac");
      if (epoch !== sessionEpoch) {
        return {
          scanned_blobs: 0,
          inserted_fingerprints: 0,
          backfill_completed: false,
          hmac_version: "password-hmac/v1",
        };
      }
      await applyMutationReceipt(extractMutationReceipt(res), []).catch(() => undefined);
      return res;
    });
  }

  // === R6.1 v6.0 Foundation State & CRUD（Tauri 生产态默认零假数据，仅浏览器预览态装载种子） ===
  profiles: ProfileMeta[] = $state(hasTauriRuntime() ? [] : createSeedProfiles());
  activeProfileId: string = $state(hasTauriRuntime() ? "all" : "prof_main");
  essentials: EssentialCredential[] = $state(hasTauriRuntime() ? [] : createSeedEssentials());
  subscriptions: SubscriptionBilling[] = $state(hasTauriRuntime() ? [] : createSeedSubscriptions());
  registrationTemplates: RegistrationTemplate[] = $state(hasTauriRuntime() ? [] : createSeedRegistrationTemplates());
  quickAccounts: QuickAddAccountRecord[] = $state(hasTauriRuntime() ? [] : createSeedQuickAccounts());
  hydratedCards: {
    id: string;
    profile_id: string;
    bank_name: string;
    last4: string;
    expiry: string;
    holder: string;
    network: "VISA" | "MC" | "AMEX" | "UNIONPAY" | "CARD";
    physical_state: "normal" | "expired";
    expired: boolean;
    has_cvv: boolean;
  }[] = $state([]);
  hydratedIdentities: {
    id: string;
    profile_id: string;
    display_name: string;
    english_name: string;
    region_code: string;
    doc_type: string;
    doc_last4: string;
    dob: string;
    expiry_date: string;
  }[] = $state([]);
  hydratedContacts: {
    id: string;
    profile_id: string;
    kind: "email" | "phone";
    label: string;
    raw_value: string;
    carrier?: string;
    country_code?: string;
    region_code?: string;
    line_type?: PhoneLineType;
  }[] = $state([]);
  vaultSubView: "directory" | "ledger" | "graph" = $state("directory");
  quickFieldHistory: QuickFieldHistoryRecord[] = $state(hasTauriRuntime() ? [] : createSeedQuickFieldHistory());
  recoveryNotes: Record<string, string> = $state(hasTauriRuntime() ? {} : createSeedRecoveryNotes());
  paymentPins: Record<string, string> = $state({});
  syncedMailIds: string[] = $state([]);
  customFxRates: Record<string, string> = $state({});
  v6MaskingPrivateCopyBlocked: boolean = $state(false);
  v6MaskingRevealBlocked: boolean = $state(false);
  seedPhones: {
    id: string;
    profile_id: string;
    label: string;
    number_masked: string;
    carrier: string;
    phone_line_type: PhoneLineType;
  }[] = $state(
    hasTauriRuntime()
      ? []
      : [
          {
            id: "phone_sim_main",
            profile_id: "prof_main",
            label: "主实体 SIM · +86 138••••8000",
            number_masked: "+86 138••••8000",
            carrier: "China Mobile",
            phone_line_type: "physical_sim",
          },
          {
            id: "phone_voip_gv",
            profile_id: "prof_biz",
            label: "Google Voice · +1 415••••6021",
            number_masked: "+1 415••••6021",
            carrier: "Google Voice",
            phone_line_type: "voip",
          },
        ],
  );
}
export const vaultStore = new VaultStoreState();
/** 桌面端真实 IPC；预览模式由各调用方显式短路，本函数绝不回退 Mock。 */
export async function invokeCommand<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  syncPreviewFlag();
  // 捕获当前会话纪元：await 期间若锁屏/重置，陈旧错误绝不再写回 $state。
  const epoch = sessionEpoch;
  if (!hasTauriRuntime()) {
    const err = previewRejected();
    vaultStore.error = err;
    throw err;
  }
  try {
    const data = await invoke<T>(cmd, args);
    if (epoch === sessionEpoch) vaultStore.error = null;
    return data;
  } catch (raw) {
    const parsed = toIpcError(raw);
    if (epoch === sessionEpoch) vaultStore.error = parsed;
    throw parsed;
  }
}
export function withLoading<T>(task: () => Promise<T>): Promise<T> {
  const epoch = sessionEpoch;
  vaultStore.loading = true;
  return task().finally(() => {
    // 仅当纪元未变时清除加载态，避免陈旧 finally 覆盖锁屏/重置后的新会话状态。
    if (epoch === sessionEpoch) vaultStore.loading = false;
  });
}
export function notePreviewEmpty(): void {
  syncPreviewFlag();
  vaultStore.isPreviewMode = true;
  appState.isPreviewMode = true;
}
export async function refreshSecurityStatus(): Promise<VaultSecurityStatus | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    vaultStore.securityStatus = null;
    setSecurityStatus(null);
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const s = await invokeCommand<VaultSecurityStatus>("vault_security_status");
    if (epoch !== sessionEpoch) return null;
    vaultStore.securityStatus = s;
    setSecurityStatus(s);
    return s;
  });
}
export async function refreshOverview(): Promise<OverviewSnapshot | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    vaultStore.overview = null;
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const snap = await invokeCommand<OverviewSnapshot>("vault_get_overview_snapshot");
    if (epoch !== sessionEpoch) return null;
    vaultStore.overview = snap;
    return snap;
  });
}
export async function listStagingProposals(
  query: ListStagingQuery = {},
): Promise<Page<StagingProposal>> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    vaultStore.stagingProposals = [];
    vaultStore.stagingTotal = 0;
    vaultStore.stagingNextCursor = null;
    syncPending(0);
    return emptyPage<StagingProposal>();
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const status = query.status ?? "pending";
    const page = query.page ?? { limit: 50 };
    const res = await invokeCommand<Page<StagingProposal>>("vault_list_staging_proposals", {
      query: { ...query, status, page },
    });
    if (epoch !== sessionEpoch) return emptyPage<StagingProposal>();
    const items = res.items ?? [];
    if (query.page?.cursor) {
      const seen = new Set(vaultStore.stagingProposals.map((p) => p.id));
      vaultStore.stagingProposals = [
        ...vaultStore.stagingProposals,
        ...items.filter((p) => !seen.has(p.id)),
      ];
    } else {
      vaultStore.stagingProposals = items;
    }
    const total = res.total ?? vaultStore.stagingProposals.length;
    vaultStore.stagingTotal = total;
    vaultStore.stagingNextCursor = res.next_cursor ?? null;
    syncPending(total);
    return res;
  });
}
/** 追加下一页待审提案；无游标时直接返回空页（不发起 IPC）。 */
export async function loadMoreStagingProposals(): Promise<Page<StagingProposal>> {
  const cursor = vaultStore.stagingNextCursor;
  if (!cursor) {
    return { items: [], total: vaultStore.stagingTotal };
  }
  return listStagingProposals({
    status: "pending",
    page: { limit: 50, cursor },
  });
}
export async function bootstrap(): Promise<void> {
  syncPreviewFlag();
  vaultStore.isPreviewMode = !hasTauriRuntime();
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    vaultStore.securityStatus = null;
    vaultStore.overview = null;
    vaultStore.entities = [];
    vaultStore.archivedEntities = [];
    vaultStore.groups = [];
    vaultStore.stagingProposals = [];
    vaultStore.stagingTotal = 0;
    vaultStore.stagingNextCursor = null;
    vaultStore.importBatches = [];
    vaultStore.syncPeers = [];
    vaultStore.syncConflictEntityIds = [];
    syncPending(0);
    setSecurityStatus(null);
    void vaultStore.getEnvelopeInfo().catch(() => null);
    void vaultStore.listSnapshots().catch(() => null);
    void vaultStore.getSyncConfig().catch(() => null);
    return;
  }
  const epoch = sessionEpoch;
  vaultStore.loading = true;
  try {
    const [
      securityStatus,
      overview,
      entitiesPage,
      groups,
      stagingPage,
      v6ProfilesRes,
      v6EssentialsRes,
      v6SubscriptionsRes,
      v6TemplatesRes,
      v6MaskRes,
    ] = await Promise.all([
      invokeCommand<VaultSecurityStatus>("vault_security_status"),
      invokeCommand<OverviewSnapshot>("vault_get_overview_snapshot"),
      invokeCommand<Page<EntitySummary>>("vault_list_entities", {
        query: { include_archived: true, page: { limit: 200 } },
      }),
      invokeCommand<Group[]>("vault_list_groups"),
      invokeCommand<Page<StagingProposal>>("vault_list_staging_proposals", {
        query: { status: "pending", page: { limit: 50 } },
      }),
      v6ListProfiles(200),
      v6ListEssentials(200),
      v6ListSubscriptions(200),
      v6ListRegistrationTemplates(200),
      v6SetMaskingMode(toRustV6MaskingMode(appState.maskingMode)),
    ]);
    // 聚合结果仅在会话纪元未变时落库，锁屏/重置后一律丢弃陈旧快照。
    if (epoch !== sessionEpoch) return;
    vaultStore.securityStatus = securityStatus;
    vaultStore.overview = overview;
    vaultStore.entities = (entitiesPage.items ?? []).map((item) => ({
      ...item,
      entity_type: normalizeEntityType(item.entity_type),
    }));
    vaultStore.groups = groups ?? [];
    vaultStore.stagingProposals = stagingPage.items ?? [];
    vaultStore.stagingTotal = stagingPage.total ?? vaultStore.stagingProposals.length;
    vaultStore.stagingNextCursor = stagingPage.next_cursor ?? null;

    // Phase 3 · 一次性水合 v6.1 实体集合与安全掩码/生命周期默认基线
    vaultStore.profiles = (v6ProfilesRes.profiles ?? []).map(mapV6ProfileItem);
    const defaultProf = vaultStore.profiles.find((p) => p.is_default) ?? vaultStore.profiles[0];
    if (defaultProf) {
      vaultStore.activeProfileId = defaultProf.id;
    }
    vaultStore.essentials = (v6EssentialsRes.essentials ?? []).map(mapV6EssentialItem);
    vaultStore.subscriptions = (v6SubscriptionsRes.subscriptions ?? []).map(mapV6SubscriptionItem);
    vaultStore.registrationTemplates = (v6TemplatesRes.templates ?? []).map(mapV6TemplateItem);

    // WO-GA-S0-01 · 单真源水合：由 SQLCipher entities 真实派生 quickAccounts / cards / identities / contacts
    const details = await Promise.all(
      vaultStore.entities.map((summary) =>
        invokeCommand<EntityDetail>("vault_get_entity", { entity_id: summary.id }).catch(() => null),
      ),
    );
    if (epoch !== sessionEpoch) return;
    const defaultProfileId = defaultProf?.id ?? "prof_main";
    const hydratedAccounts: QuickAddAccountRecord[] = [];
    const nextCards: typeof vaultStore.hydratedCards = [];
    const nextIdentities: typeof vaultStore.hydratedIdentities = [];
    const nextContacts: typeof vaultStore.hydratedContacts = [];
    const nextPhones: typeof vaultStore.seedPhones = [];
    const nextNotes: Record<string, string> = {};

    const readV6Tag = (tags: string[] | undefined, prefix: string): string | undefined => {
      if (!tags) return undefined;
      const found = tags.find((t) => t.startsWith(prefix));
      return found ? found.slice(prefix.length) : undefined;
    };

    for (const detail of details) {
      if (!detail?.entity) continue;
      const ent = detail.entity;
      const entType = normalizeEntityType(ent.entity_type);
      const tags = ent.tags ?? [];
      const profId = readV6Tag(tags, "_v6:p=") || defaultProfileId;
      const attrsRaw = ent.attributes as unknown as Record<string, unknown> | undefined;
      const attrs = (attrsRaw && typeof attrsRaw === "object" ? attrsRaw : {}) as Record<string, unknown>;

      if (entType === "platform_account" || entType === "cloud_account" || entType === "ssh_key") {
        const platformRaw = readV6Tag(tags, "_v6:pl=") || (typeof attrs.platform_name === "string" ? attrs.platform_name : "") || ent.display_name;
        const spec = resolvePlatformByDomainOrName(platformRaw);
        const domainVal = typeof attrs.login_url === "string" ? attrs.login_url : (spec?.domains[0] ?? "");
        const bridged = mapLegacyCategoryToDomain(entType, platformRaw);
        const sdom = (readV6Tag(tags, "_v6:sd=") as QuickAddAccountRecord["service_domain"] | undefined) ?? spec?.domain ?? bridged.service_domain;
        const ssub = (readV6Tag(tags, "_v6:ss=") as QuickAddAccountRecord["service_subcategory"] | undefined) ?? spec?.subcategory ?? bridged.service_subcategory;
        const authRaw = readV6Tag(tags, "_v6:am=") || (typeof attrs.login_method === "string" ? attrs.login_method : "password");
        const validAuth = ["password", "passkey", "sso", "phone_otp", "email_otp"] as const;
        const authMethod: QuickAddAccountRecord["auth_method"] = (validAuth as readonly string[]).includes(authRaw)
          ? (authRaw as QuickAddAccountRecord["auth_method"])
          : "password";
        const lcRaw = readV6Tag(tags, "_v6:lc=") || (ent.status === "archived" ? "archived" : ent.status === "banned" ? "banned" : ent.status === "appealing" ? "appealing" : ent.status === "expiring" || ent.status === "risk_hold" ? "cooldown" : "active");
        const validLc = ["active", "cooldown", "appealing", "banned", "archived", "migrated", "deleted_upstream"] as const;
        const lifecycleStatus: QuickAddAccountRecord["lifecycle_status"] = (validLc as readonly string[]).includes(lcRaw)
          ? (lcRaw as QuickAddAccountRecord["lifecycle_status"])
          : "active";
        const hasPasswordRef = Boolean(attrs.password_ref);
        const hasTotpRef = Boolean(attrs.totp_secret_ref);
        const bcCount = Number(readV6Tag(tags, "_v6:bc=") || 0);
        const updatedIso = ent.updated_at ? new Date(ent.updated_at).toISOString() : new Date().toISOString();
        const createdIso = ent.created_at ? new Date(ent.created_at).toISOString() : updatedIso;
        if (typeof attrs.notes === "string" && attrs.notes.trim()) {
          nextNotes[ent.id] = attrs.notes.trim();
        }
        hydratedAccounts.push({
          id: ent.id,
          profile_id: profId,
          platform_id: spec?.id ?? platformRaw.toLowerCase().replace(/[^a-z0-9]+/g, "-"),
          display_name: ent.display_name,
          domain: domainVal,
          service_domain: sdom,
          service_subcategory: ssub,
          auth_method: authMethod,
          auth_provider_account_id: readV6Tag(tags, "_v6:sso="),
          login_identifier: typeof attrs.handle === "string" ? attrs.handle : undefined,
          password_value: undefined,
          password_hmac: hasPasswordRef ? `sealed:${ent.id}` : undefined,
          original_login_id: readV6Tag(tags, "_v6:ol="),
          lifecycle_status: lifecycleStatus,
          backup_codes: bcCount > 0 ? Array.from({ length: bcCount }, (_, idx) => ({ code: `••••-${idx + 1}`, used: false })) : undefined,
          payment_method_id: readV6Tag(tags, "_v6:pm="),
          linked_payment_profile_id: profId,
          totp_code: hasTotpRef ? "••• •••" : undefined,
          account_region: readV6Tag(tags, "_v6:ar=") ?? ent.region_code ?? undefined,
          kyc_identity_id: readV6Tag(tags, "_v6:kyc="),
          platform_uid: readV6Tag(tags, "_v6:uid="),
          org_workspace_id: readV6Tag(tags, "_v6:org="),
          passkey_device: readV6Tag(tags, "_v6:pkd="),
          last_used_at: updatedIso,
          use_count: 1,
          created_at: createdIso,
        });
      } else if (entType === "card") {
        const last4 = typeof attrs.last4 === "string" ? attrs.last4 : "";
        const expMonth = typeof attrs.expiry_month === "number" ? String(attrs.expiry_month).padStart(2, "0") : "";
        const expYear = typeof attrs.expiry_year === "number" ? String(attrs.expiry_year).slice(-2) : "";
        const brandRaw = String(attrs.brand ?? "").toLowerCase();
        const network: "VISA" | "MC" | "AMEX" | "UNIONPAY" | "CARD" =
          brandRaw.includes("visa") ? "VISA" : brandRaw.includes("master") ? "MC" : brandRaw.includes("amex") ? "AMEX" : brandRaw.includes("union") ? "UNIONPAY" : "CARD";
        const expired = ent.status === "archived" || ent.status === "banned" || String(attrs.status ?? "") === "expired";
        nextCards.push({
          id: ent.id,
          profile_id: profId,
          bank_name: typeof attrs.label === "string" && attrs.label.trim() ? attrs.label : ent.display_name,
          last4,
          expiry: expMonth && expYear ? `${expMonth}/${expYear}` : "—",
          holder: ent.display_name.toUpperCase(),
          network,
          physical_state: expired ? "expired" : "normal",
          expired,
          has_cvv: Boolean(attrs.cvv_ref),
        });
      } else if (entType === "identity") {
        const first = typeof attrs.first_name === "string" ? attrs.first_name : "";
        const last = typeof attrs.last_name === "string" ? attrs.last_name : "";
        const docs = Array.isArray(attrs.documents) ? (attrs.documents as Record<string, unknown>[]) : [];
        const doc0 = docs[0] ?? {};
        nextIdentities.push({
          id: ent.id,
          profile_id: profId,
          display_name: typeof attrs.chinese_name === "string" && attrs.chinese_name.trim() ? attrs.chinese_name : ent.display_name,
          english_name: `${first} ${last}`.trim().toUpperCase() || ent.display_name.toUpperCase(),
          region_code: ent.region_code ?? (typeof attrs.nationality === "string" ? attrs.nationality : "US"),
          doc_type: typeof doc0.doc_type === "string" ? doc0.doc_type : "ID",
          doc_last4: typeof doc0.number_last4 === "string" ? doc0.number_last4 : "••••",
          dob: typeof attrs.date_of_birth === "string" ? attrs.date_of_birth : "—",
          expiry_date: typeof doc0.expires_at === "string" ? doc0.expires_at : "—",
        });
      } else if (entType === "phone") {
        const formatted = typeof attrs.number_formatted === "string" && attrs.number_formatted.trim()
          ? attrs.number_formatted
          : `${typeof attrs.country_code === "string" ? attrs.country_code : ""} ${typeof attrs.number_digits === "string" ? attrs.number_digits : ""}`.trim();
        const carrier = typeof attrs.carrier === "string" && attrs.carrier.trim() ? attrs.carrier : ent.display_name;
        const ltRaw = String(attrs.line_type ?? "physical_sim");
        const lineType: PhoneLineType = ltRaw === "voip" || ltRaw === "esim" ? (ltRaw as PhoneLineType) : "physical_sim";
        nextContacts.push({
          id: ent.id,
          profile_id: profId,
          kind: "phone",
          label: ent.display_name,
          raw_value: formatted || ent.display_name,
          carrier,
          country_code: typeof attrs.country_code === "string" ? attrs.country_code : "",
          region_code: ent.region_code ?? "US",
          line_type: lineType,
        });
        nextPhones.push({
          id: ent.id,
          profile_id: profId,
          label: `${ent.display_name}${formatted ? ` · ${formatted}` : ""}`,
          number_masked: formatted || ent.display_name,
          carrier,
          phone_line_type: lineType,
        });
      } else if (entType === "email") {
        const addr = typeof attrs.address === "string" ? attrs.address : ent.display_name;
        nextContacts.push({
          id: ent.id,
          profile_id: profId,
          kind: "email",
          label: ent.display_name,
          raw_value: addr,
        });
      }
    }
    vaultStore.quickAccounts = hydratedAccounts;
    vaultStore.hydratedCards = nextCards;
    vaultStore.hydratedIdentities = nextIdentities;
    vaultStore.hydratedContacts = nextContacts;
    vaultStore.seedPhones = nextPhones;
    vaultStore.recoveryNotes = nextNotes;
    vaultStore.v6MaskingPrivateCopyBlocked = v6MaskRes.private_copy_blocked;
    vaultStore.v6MaskingRevealBlocked = v6MaskRes.reveal_blocked;
    setMaskingMode(fromRustV6MaskingMode(v6MaskRes.mode), { skipIpc: true });

    // 生命周期 3 开关兼容读取（若 7a28f2b 未透出则回退安全默认：tray / true / false）
    const secExt = securityStatus as VaultSecurityStatusWithLifecycle;
    appState.closeAction = secExt.close_action === "lock_quit" ? "lock_quit" : "tray";
    appState.backgroundBlurShield =
      typeof secExt.background_blur_shield === "boolean" ? secExt.background_blur_shield : true;
    appState.lockOnMinimize =
      typeof secExt.lock_on_minimize === "boolean" ? secExt.lock_on_minimize : false;
    const soundPref = (secExt as { sound_enabled?: boolean }).sound_enabled;
    if (typeof soundPref === "boolean") {
      setSoundPreference(soundPref);
    }

    vaultStore.initialized = true;
    vaultStore.error = null;
    setSecurityStatus(securityStatus);
    syncPending(vaultStore.stagingTotal);
    void vaultStore.getEnvelopeInfo().catch(() => null);
    void vaultStore.listSnapshots().catch(() => null);
    void vaultStore.refreshSyncConflictEntityIds().catch(() => null);
  } catch (raw) {
    // 锁屏/重置后到达的陈旧失败不写回错误态，也不向调用方抛出旧会话异常。
    if (epoch !== sessionEpoch) return;
    const parsed = toIpcError(raw);
    vaultStore.error = parsed;
    throw parsed;
  } finally {
    if (epoch === sessionEpoch) vaultStore.loading = false;
  }
}
/** 锁屏/切换保险库时清空内存缓存，阻断高敏字段残留。 */
export function doResetStore(): void {
  // 递增会话纪元：作废所有在途 IPC 响应，杜绝锁屏/重置后旧会话数据回填。
  sessionEpoch += 1;
  if (backendMailEpoch !== null) {
    minBackendMailEpoch = Math.max(minBackendMailEpoch, backendMailEpoch + 1);
    backendMailEpoch = null;
  }
  clearClipboardTimer();
  vaultStore.securityStatus = null;
  vaultStore.probeStatus = null;
  vaultStore.securityPrefs = null;
  vaultStore.clipboardRemainingSecs = 0;
  vaultStore.clipboardLastSha256 = null;
  vaultStore.overview = null;
  vaultStore.entities = [];
  vaultStore.archivedEntities = [];
  vaultStore.groups = [];
  vaultStore.selectedEntity = null;
  vaultStore.fieldHistory = [];
  vaultStore.usageEvents = [];
  vaultStore.registrationDrafts = [];
  vaultStore.stagingProposals = [];
  vaultStore.stagingTotal = 0;
  vaultStore.stagingNextCursor = null;
  vaultStore.graphProjection = null;
  vaultStore.preflight = null;
  vaultStore.lastRiskReport = null;
  vaultStore.mailChannels = [];
  vaultStore.mailMessages = [];
  vaultStore.mailTotal = 0;
  vaultStore.mailSelectedBody = null;
  vaultStore.activeMailOtp = null;
  vaultStore.mailboxAccounts = [];
  vaultStore.unmanagedMailCandidates = [];
  vaultStore.ollamaProbe = null;
  vaultStore.passwordPatterns = [];
  vaultStore.whitelistRoots = [];
  vaultStore.scanResult = null;
  vaultStore.shredReceipts = [];
  vaultStore.pasteCompileResult = null;
  vaultStore.pasteCompiling = false;
  vaultStore.pastePrefill = null;
  vaultStore.mailPolicy = { requireProxyIsolation: true, defaultCacheDays: 30 };
  vaultStore.registerFormState = { platform: "Oracle Cloud", groupId: "", slots: {} };
  vaultStore.consoleInjection = {
    active: false,
    seq: 0,
    pulseUntil: 0,
    diffs: [],
    prevSnapshot: null,
  };
  vaultStore.envelopeInfo = null;
  vaultStore.snapshots = [];
  vaultStore.snapshotsMaxRetained = 30;
  vaultStore.lastGcResult = null;
  vaultStore.rotationChallenge = null;
  vaultStore.importBatches = [];
  vaultStore.syncConfig = null;
  vaultStore.syncPeers = [];
  vaultStore.syncConflictEntityIds = [];
  // R6.6 彻底擦除全部 v6.0 内存资产数组与剪贴板租约
  clearClipboardLease();
  vaultStore.profiles = [];
  vaultStore.essentials = [];
  vaultStore.subscriptions = [];
  vaultStore.registrationTemplates = [];
  vaultStore.quickAccounts = [];
  vaultStore.hydratedCards = [];
  vaultStore.hydratedIdentities = [];
  vaultStore.hydratedContacts = [];
  vaultStore.seedPhones = [];
  vaultStore.quickFieldHistory = [];
  vaultStore.recoveryNotes = {};
  vaultStore.paymentPins = {};
  vaultStore.syncedMailIds = [];
  vaultStore.customFxRates = {};
  vaultStore.activeProfileId = "all";
  vaultStore.v6MaskingPrivateCopyBlocked = false;
  vaultStore.v6MaskingRevealBlocked = false;
  appState.activeProfileId = "all";
  // 锁屏重置严格绕过 registerMaskingModeSyncHandler，严禁反向调用 vault_set_masking_mode
  setMaskingMode("head_tail", { skipIpc: true });
  vaultStore.error = null;
  vaultStore.initialized = false;
  vaultStore.loading = false;
  lastMutationRevision = 0;
  resetNavigationStore();
  clearConsoleStreamStore();
  appState.settingsOpen = false;
  appState.importWizardOpen = false;
  appState.paletteOpen = false;
  appState.keymapOpen = false;
  appState.quickAddContext = { open: false };
  appState.securityAuditOpen = false;
  appState.consoleOpen = false;
  appState.toastVisible = false;
  appState.privacyCurtainActive = false;
  appState.focusVaultId = null;
  appState.consoleDraft = "";
  syncPending(0);
  setSecurityStatus(null);
}
/** R6.6 纯浏览器预览态重新解锁后重播种子数据，保证锁屏-解锁闭环可反复演示 */
export function restorePreviewSeedsIfNeeded(): void {
  if (hasTauriRuntime()) return;
  if (vaultStore.profiles.length === 0) vaultStore.profiles = createSeedProfiles();
  if (vaultStore.essentials.length === 0) vaultStore.essentials = createSeedEssentials();
  if (vaultStore.subscriptions.length === 0) vaultStore.subscriptions = createSeedSubscriptions();
  if (vaultStore.registrationTemplates.length === 0) vaultStore.registrationTemplates = createSeedRegistrationTemplates();
  if (vaultStore.quickAccounts.length === 0) vaultStore.quickAccounts = createSeedQuickAccounts();
  if (vaultStore.quickFieldHistory.length === 0) vaultStore.quickFieldHistory = createSeedQuickFieldHistory();
  if (Object.keys(vaultStore.recoveryNotes).length === 0) vaultStore.recoveryNotes = createSeedRecoveryNotes();
  if (vaultStore.mailChannels.length === 0) vaultStore.mailChannels = createPreviewMailChannels();
  if (vaultStore.mailMessages.length === 0) vaultStore.mailMessages = createPreviewMailMessages();
}
export function reset(): void {
  doResetStore();
}
/** 预览态本地意图判定：仅用于指令台演示 diff，不产生任何持久化副作用。 */
function looksLikePrefillPrompt(prompt: string): boolean {
  const text = prompt.trim().toLowerCase();
  if (!text) return false;
  if (/(注册|注入|平台|新建)/.test(text)) return true;
  return /\b(prefill|register|platform|oracle|cloud|aws|azure|gcp)\b/i.test(text);
}
