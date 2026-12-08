/**
 * Anchor Vault P1A-FE-STORE · 统一前端 Store（Svelte 5 Runes）
 *
 * - 桌面端 100% 真实 Tauri IPC，绝不静默回退假数据。
 * - 纯浏览器无 Tauri 宿主时显式走预览降级分支（诚实空态 / 预览拒写），
 *   并同步标记 appState.isPreviewMode，供 UI 提示「预览模式·非持久化」。
 * - 桌面端走受控 IPC 直达 Rust 侧，禁止任何公网直连与明文落盘，
 *   高敏字段禁止打印到控制台。
 */

import { invoke } from "@tauri-apps/api/core";
import { normalizeEntityType } from "../i18n";
import type {
  AddressFingerprintRequest,
  AddressFingerprintResponse,
  AppealLog,
  AppealLogQuery,
  CommitRegistrationRequest,
  CommitRegistrationResponse,
  CreateStagingProposalRequest,
  CreateAppealFromMailRequest,
  DatabaseInitResult,
  DeleteEdgeRequest,
  DeleteEdgeResponse,
  DeleteEntityRequest,
  DeleteEntityResponse,
  EdgeNeighborhood,
  EdgeQuery,
  EntityDetail,
  EntityQuery,
  EntitySummary,
  FieldHistoryEntry,
  FieldHistoryQuery,
  GraphProjectionResponse,
  Group,
  IpSnapshot,
  IpSnapshotQuery,
  IpcError,
  IpcErrorCode,
  ListStagingQuery,
  DeleteMailChannelRequest,
  DeleteMailChannelResponse,
  DiscoverUnmanagedMailRequest,
  DiscoverUnmanagedMailResponse,
  GetActiveMailOtpRequest,
  GetMailSanitizedBodyRequest,
  ImportEmlRequest,
  ImportEmlResponse,
  ListMailboxAccountsRequest,
  MailBlockedResource,
  MailChannelView,
  MailExtractedSignals,
  MailHubSnapshot,
  MailMessage,
  MailMessageListItem,
  MailMessageQuery,
  MailOtpBannerDto,
  MailSanitizedBodyResponse,
  MailSearchQuery,
  MailboxBoundAccountSummary,
  MarkMailReadRequest,
  SoftDeleteMailRequest,
  SoftDeleteMailResponse,
  SyncMailChannelRequest,
  SyncMailChannelResponse,
  UnmanagedMailCandidate,
  UpsertMailChannelRequest,
  OverviewSnapshot,
  Page,
  PreflightScoreRequest,
  PreflightScoreResponse,
  RebindEdgeRequest,
  RebindEdgeResponse,
  RecordUsageEventRequest,
  RegistrationDraft,
  RegistrationDraftQuery,
  ResolveStagingRequest,
  ResolveStagingResponse,
  RestoreEntityRequest,
  RevealSecretRequest,
  RevealSecretResponse,
  RiskPropagationReport,
  RollbackFieldRequest,
  RollbackFieldResponse,
  SaveRegistrationDraftRequest,
  SealSecretRequest,
  SecretRef,
  StagingProposal,
  UpsertEdgeRequest,
  UpsertEntityRequest,
  UpsertGroupRequest,
  UsageEvent,
  UsageEventQuery,
  VaultSecurityStatus,
  Entity,
  Edge,
  ActivityHeartbeatResponse,
  CheckPassphraseStrengthResponse,
  ForgeMasterKeyRequest,
  ForgeMasterKeyResponse,
  LockVaultResult,
  PrivateCopyRequest,
  PrivateCopyResponse,
  RotatePassphraseRequest,
  RotatePassphraseResponse,
  SecurityPrefs,
  UnlockVaultRequest,
  UnlockVaultResult,
  VaultEnvelopeProbeResponse,
  VaultEnvelopeInfo,
  PrepareRotationChallengeResponse,
  VaultRotateMasterKeyRequest,
  VaultRotateMasterKeyResponse,
  VaultUnlockWithRecoveryRequest,
  CreateSnapshotRequest,
  CreateSnapshotResponse,
  ListSnapshotsResponse,
  SnapshotRecordDto,
  RollbackSnapshotRequest,
  RollbackSnapshotResponse,
  ExportAvBackupRequest,
  ExportAvBackupResponse,
  RestoreAvBackupRequest,
  RestoreAvBackupResponse,
  RunColdGcResponse,
  ExportPortableArchiveRequest,
  ExportPortableArchiveResponse,
  ExportOfflineCapsuleRequest,
  ExportOfflineCapsuleResponse,
  /* ---- Phase 2A · 批 2：本地工具 / Ollama 探活 / 习惯公式 / 指令台 ---- */
  BackfillPasswordHmacResponse,
  CheckPasswordCollisionRequest,
  CheckPasswordCollisionResponse,
  ConsoleDiffItem,
  ConsoleRunRequest,
  ConsoleRunResponse,
  GeneratePatternPasswordRequest,
  GeneratePatternPasswordResponse,
  LocalToolRequest,
  LocalToolResponse,
  PasswordPatternSummary,
  ProbeOllamaResponse,
  UpsertPasswordPatternRequest,
  FetchMailRemoteImagesRequest,
  FetchMailRemoteImagesResponse,
  MailOAuthStartRequest,
  MailOAuthStartResponse,
  MailOAuthCompleteRequest,
  MailOAuthCompleteResponse,
  MailOAuthLoopbackStatusRequest,
  MailOAuthLoopbackStatusResponse,
  MailOAuthRefreshRequest,
  MailOAuthRefreshResponse,
  /* ---- Phase 2B · Batch 2：无盘 SSH 工坊 / 白名单扫盘 / 粉碎 / 全局粘贴 ---- */
  AddScanWhitelistRootRequest,
  CommitPasteSlotRequest,
  CommitPasteSlotResponse,
  CompilePasteRequest,
  CompilePasteResponse,
  CookieTtlSummary,
  ExecuteShredRequest,
  ExecuteShredResponse,
  GenerateSshKeyRequest,
  GenerateSshKeyResponse,
  ListShredReceiptsQuery,
  PasteExtractedField,
  PasteFormatKind,
  RemoveScanWhitelistRootRequest,
  RemoveScanWhitelistRootResponse,
  ScanWhitelistRequest,
  ScanWhitelistResponse,
  ScanWhitelistRoot,
  ShredReceipt,
  StageScannedFilesRequest,
  StageScannedFilesResponse,
  SshSignRequest,
  SshSignResponse,
  MutationDomain,
  MutationReceipt,
  /* ---- Phase 3B · 原生系统对话框 / 5 步导入向导 / 零外连增量同步 ---- */
  PickFileRequest,
  SaveFileRequest,
  PickFolderRequest,
  PickPathResponse,
  RevealInFolderRequest,
  RevealInFolderResponse,
  ImportProbeRequest,
  ImportProbeResponse,
  ImportPreviewRequest,
  ImportPreviewResponse,
  ImportCommitRequest,
  ImportCommitResponse,
  ImportBatchSummaryDto,
  ListImportBatchesResponse,
  ImportRollbackBatchRequest,
  ImportRollbackBatchResponse,
  ExportFailedImportCsvRequest,
  ExportFailedImportCsvResponse,
  WriteImportTemplateRequest,
  WriteImportTemplateResponse,
  SyncConfigDto,
  UpdateSyncConfigRequest,
  SyncPeerDto,
  ListSyncPeersResponse,
  TrustSyncPeerRequest,
  SyncDeltaExportResponse,
  SyncScanApplyResponse,
  SyncConflictEntityIdsResponse,
} from "../types";
import { appState, setPendingCount, setSecurityStatus, showToast } from "./appState.svelte";
import { navigationStore, resetNavigationStore } from "./navigationStore.svelte";
import { clearConsoleStreamStore } from "./consoleStreamStore.svelte";

/** 运行时哨兵：桌面 Tauri 宿主内为 true，纯浏览器为 false。 */
export function hasTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

function emptyPage<T>(): Page<T> {
  return { items: [], total: 0 };
}

function toIpcError(err: unknown): IpcError {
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

function previewRejected(): IpcError {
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
    }
  }, 1000);
}

/**
 * 会话纪元：锁屏 / 重置（doResetStore）时自增。
 * 所有异步 IPC 在首个 await 前捕获当前纪元，写回 $state 前校验；
 * 不匹配即判定为跨会话陈旧响应，丢弃且不回写高敏数据、错误态或加载态。
 */
let sessionEpoch = 0;
/** Rust 后端真实会话代次追踪：仅用于拦截旧会话延迟到达的 vault://mail-otp 事件。 */
let backendMailEpoch: number | null = null;
let minBackendMailEpoch = 0;
/** 集中式变异回执水位：仅单调递增，锁屏清零。 */
let lastMutationRevision = 0;

export function getLastMutationRevision(): number {
  return lastMutationRevision;
}

function acceptBackendMailEpoch(remoteEpoch: number): boolean {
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

  async privateCopy(request: PrivateCopyRequest, toastLabel?: string): Promise<PrivateCopyResponse | null> {
    if (!hasTauriRuntime()) {
      notePreviewEmpty();
      if (request.text) {
        try {
          await navigator.clipboard?.writeText(request.text);
        } catch {
          /* 预览态剪贴板不可用时静默 */
        }
        if (toastLabel) showToast(toastLabel);
        return { copied: true, sha256: "", ttl_secs: 0 };
      }
      return null;
    }
    const epoch = sessionEpoch;
    const res = await invokeCommand<PrivateCopyResponse>("vault_private_copy", { request });
    if (epoch !== sessionEpoch) return null;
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
}

export const vaultStore = new VaultStoreState();

/** 桌面端真实 IPC；预览模式由各调用方显式短路，本函数绝不回退 Mock。 */
async function invokeCommand<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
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

function withLoading<T>(task: () => Promise<T>): Promise<T> {
  const epoch = sessionEpoch;
  vaultStore.loading = true;
  return task().finally(() => {
    // 仅当纪元未变时清除加载态，避免陈旧 finally 覆盖锁屏/重置后的新会话状态。
    if (epoch === sessionEpoch) vaultStore.loading = false;
  });
}

function notePreviewEmpty(): void {
  syncPreviewFlag();
  vaultStore.isPreviewMode = true;
  appState.isPreviewMode = true;
}

/* ------------------------------- 查询 ------------------------------- */

export async function initDatabase(): Promise<DatabaseInitResult | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<DatabaseInitResult>("vault_initialize_database");
    if (epoch !== sessionEpoch) return null;
    vaultStore.initialized = true;
    return res;
  });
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

export async function computeAddressFingerprint(
  request: AddressFingerprintRequest,
): Promise<AddressFingerprintResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () =>
    invokeCommand<AddressFingerprintResponse>("vault_address_fingerprint", { request }),
  );
}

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

export async function listMailMessages(
  query: MailMessageQuery = {},
): Promise<Page<MailMessage>> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return emptyPage<MailMessage>();
  }
  return withLoading(async () =>
    invokeCommand<Page<MailMessage>>("vault_list_mail_messages", { query }),
  );
}

/* ---------------- Phase 2A 批 1 · 邮箱中枢 / 被动 OTP ---------------- */

export async function listMailChannels(): Promise<MailChannelView[]> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    vaultStore.mailChannels = [];
    return [];
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const channels = await invokeCommand<MailChannelView[]>("vault_list_mail_channels");
    if (epoch !== sessionEpoch) return [];
    vaultStore.mailChannels = channels ?? [];
    return vaultStore.mailChannels;
  });
}

export async function upsertMailChannel(request: UpsertMailChannelRequest): Promise<MailChannelView | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const saved = await invokeCommand<MailChannelView>("vault_upsert_mail_channel", { request });
    if (epoch !== sessionEpoch) return null;
    await applyMutationReceipt(extractMutationReceipt(saved), ["mail"]).catch(() => undefined);
    return saved;
  });
}

export async function deleteMailChannel(request: DeleteMailChannelRequest): Promise<DeleteMailChannelResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<DeleteMailChannelResponse>("vault_delete_mail_channel", { request });
    if (epoch !== sessionEpoch) return null;
    await applyMutationReceipt(extractMutationReceipt(res), ["mail"]).catch(() => undefined);
    return res;
  });
}

export async function syncMailChannel(request: SyncMailChannelRequest): Promise<SyncMailChannelResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<SyncMailChannelResponse>("vault_sync_mail_channel", { request });
    if (epoch !== sessionEpoch) return null;
    await applyMutationReceipt(extractMutationReceipt(res), ["mail"]).catch(() => undefined);
    return res;
  });
}

export async function importEml(request: ImportEmlRequest): Promise<ImportEmlResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<ImportEmlResponse>("vault_import_eml", { request });
    if (epoch !== sessionEpoch) return null;
    await applyMutationReceipt(extractMutationReceipt(res), ["mail"]).catch(() => undefined);
    return res;
  });
}

export async function searchMailMessages(query: MailSearchQuery): Promise<Page<MailMessageListItem>> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    vaultStore.mailMessages = [];
    vaultStore.mailTotal = 0;
    return emptyPage<MailMessageListItem>();
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const page = await invokeCommand<Page<MailMessageListItem>>("vault_search_mail_messages", { query });
    if (epoch !== sessionEpoch) return emptyPage<MailMessageListItem>();
    vaultStore.mailMessages = page.items ?? [];
    vaultStore.mailTotal = page.total ?? vaultStore.mailMessages.length;
    return page;
  });
}

export async function getMailSanitizedBody(message_id: string): Promise<MailSanitizedBodyResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    vaultStore.mailSelectedBody = null;
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const body = await invokeCommand<MailSanitizedBodyResponse>("vault_get_mail_sanitized_body", { request: { message_id } satisfies GetMailSanitizedBodyRequest });
    if (epoch !== sessionEpoch) return null;
    vaultStore.mailSelectedBody = body;
    return body;
  });
}

export async function markMailRead(request: MarkMailReadRequest): Promise<MailMessage | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const updated = await invokeCommand<MailMessage>("vault_mark_mail_read", { request });
    if (epoch !== sessionEpoch) return null;
    const idx = vaultStore.mailMessages.findIndex((item) => item.message.id === updated.id);
    if (idx >= 0) {
      vaultStore.mailMessages[idx] = { ...vaultStore.mailMessages[idx], message: updated };
    }
    await applyMutationReceipt(extractMutationReceipt(updated), ["mail"]).catch(() => undefined);
    return updated;
  });
}

export async function softDeleteMail(request: SoftDeleteMailRequest): Promise<SoftDeleteMailResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<SoftDeleteMailResponse>("vault_soft_delete_mail", { request });
    if (epoch !== sessionEpoch) return null;
    await applyMutationReceipt(extractMutationReceipt(res), ["mail"]).catch(() => undefined);
    return res;
  });
}

export async function createAppealFromMail(request: CreateAppealFromMailRequest): Promise<AppealLog | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<AppealLog>("vault_create_appeal_from_mail", { request });
    if (epoch !== sessionEpoch) return null;
    await applyMutationReceipt(extractMutationReceipt(res), ["mail"]).catch(() => undefined);
    return res;
  });
}

export async function discoverUnmanagedAccounts(request: DiscoverUnmanagedMailRequest): Promise<DiscoverUnmanagedMailResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    vaultStore.unmanagedMailCandidates = [];
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<DiscoverUnmanagedMailResponse>("vault_discover_unmanaged_accounts", { request });
    if (epoch !== sessionEpoch) return null;
    vaultStore.unmanagedMailCandidates = res.candidates ?? [];
    if (request.create_proposals) {
      try {
        await listStagingProposals({ status: "pending", page: { limit: 50 } }).catch(() => {});
      } catch { /* 待审计数刷新失败不吞没主结果 */ }
    }
    return res;
  });
}

export async function getActiveMailOtp(mailbox_entity_id?: string): Promise<MailOtpBannerDto | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  const epoch = sessionEpoch;
  const req: GetActiveMailOtpRequest = mailbox_entity_id ? { mailbox_entity_id } : {};
  const otp = await invokeCommand<MailOtpBannerDto | null>("vault_get_active_mail_otp", { request: req });
  if (epoch !== sessionEpoch) return null;
  if (!otp || !acceptBackendMailEpoch(otp.session_epoch)) return null;
  vaultStore.activeMailOtp = otp;
  return otp;
}

export async function listMailboxAccounts(mailbox_entity_id?: string): Promise<MailboxBoundAccountSummary[]> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    vaultStore.mailboxAccounts = [];
    return [];
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const req: ListMailboxAccountsRequest = mailbox_entity_id ? { mailbox_entity_id } : {};
    const accounts = await invokeCommand<MailboxBoundAccountSummary[]>("vault_list_mailbox_accounts", { request: req });
    if (epoch !== sessionEpoch) return [];
    vaultStore.mailboxAccounts = accounts ?? [];
    return vaultStore.mailboxAccounts;
  });
}

export function setActiveMailOtp(otp: MailOtpBannerDto | null): boolean {
  if (!otp) {
    vaultStore.activeMailOtp = null;
    return false;
  }
  if (!acceptBackendMailEpoch(otp.session_epoch)) return false;
  vaultStore.activeMailOtp = otp;
  return true;
}

/* ---- Phase 2B Batch 1 - OAuth2 / single-shot proxied remote images / trusted-egress policy ---- */

export async function mailOAuthStart(
  request: MailOAuthStartRequest,
): Promise<MailOAuthStartResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<MailOAuthStartResponse>("vault_mail_oauth_start", { request });
    if (epoch !== sessionEpoch) return null;
    if (!res || res.session_epoch !== sessionEpoch) return null;
    return res;
  });
}

export async function mailOAuthLoopbackStatus(
  request: MailOAuthLoopbackStatusRequest,
): Promise<MailOAuthLoopbackStatusResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<MailOAuthLoopbackStatusResponse>("vault_mail_oauth_loopback_status", {
      request,
    });
    if (epoch !== sessionEpoch) return null;
    return res;
  });
}

export async function mailOAuthComplete(
  request: MailOAuthCompleteRequest,
): Promise<MailOAuthCompleteResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<MailOAuthCompleteResponse>("vault_mail_oauth_complete", { request });
    if (epoch !== sessionEpoch) return null;
    if (!res || res.session_epoch !== sessionEpoch) return null;
    await applyMutationReceipt(extractMutationReceipt(res), ["mail"]).catch(() => undefined);
    return res;
  });
}

export async function mailOAuthRefresh(
  request: MailOAuthRefreshRequest,
): Promise<MailOAuthRefreshResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<MailOAuthRefreshResponse>("vault_mail_oauth_refresh", { request });
    if (epoch !== sessionEpoch) return null;
    await applyMutationReceipt(extractMutationReceipt(res), ["mail"]).catch(() => undefined);
    return res;
  });
}

export async function fetchMailRemoteImages(
  request: FetchMailRemoteImagesRequest,
): Promise<FetchMailRemoteImagesResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<FetchMailRemoteImagesResponse>("vault_mail_fetch_remote_images", {
      request,
    });
    if (epoch !== sessionEpoch) return null;
    if (!res || res.session_epoch !== sessionEpoch) return null;
    return res;
  });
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

export async function getMailHubSnapshot(): Promise<MailHubSnapshot | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () =>
    invokeCommand<MailHubSnapshot>("vault_get_mail_hub_snapshot"),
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

/* ------------------------------- 写入 ------------------------------- */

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
  return withLoading(async () =>
    invokeCommand<RevealSecretResponse>("vault_reveal_secret", { request }),
  );
}

/* --------------------------- 暂存 / 风险 / 图谱 --------------------------- */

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

/* ----------------- Phase 2B Batch 2 · 无盘 SSH / 白名单扫盘 / 粉碎 / 全局粘贴 ----------------- */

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

/* ------------------------------- 聚合 ------------------------------- */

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
    const [securityStatus, overview, entitiesPage, groups, stagingPage] = await Promise.all([
      invokeCommand<VaultSecurityStatus>("vault_security_status"),
      invokeCommand<OverviewSnapshot>("vault_get_overview_snapshot"),
      invokeCommand<Page<EntitySummary>>("vault_list_entities", { query: {} }),
      invokeCommand<Group[]>("vault_list_groups"),
      invokeCommand<Page<StagingProposal>>("vault_list_staging_proposals", {
        query: { status: "pending", page: { limit: 50 } },
      }),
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
function doResetStore(): void {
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
  appState.focusVaultId = null;
  appState.consoleDraft = "";
  syncPending(0);
  setSecurityStatus(null);
}

export function reset(): void {
  doResetStore();
}

/* --------------------------- P1B 信封 / 安全 / 剪贴板 --------------------------- */

export async function probeEnvelope(): Promise<VaultEnvelopeProbeResponse | null> {
  return vaultStore.probeEnvelope();
}

export async function checkPassphraseStrength(
  passphrase: string,
): Promise<CheckPassphraseStrengthResponse | null> {
  return vaultStore.checkPassphraseStrength(passphrase);
}

export async function forgeMasterKey(request: ForgeMasterKeyRequest): Promise<ForgeMasterKeyResponse> {
  return vaultStore.forgeMasterKey(request);
}

export async function unlockVault(request: UnlockVaultRequest): Promise<UnlockVaultResult> {
  return vaultStore.unlockVault(request);
}

export async function lockVault(): Promise<LockVaultResult | null> {
  return vaultStore.lockVault();
}

export async function rotatePassphrase(
  request: RotatePassphraseRequest,
): Promise<RotatePassphraseResponse> {
  return vaultStore.rotatePassphrase(request);
}

/* --------------------------- Phase 3A · 主权信封 / 快照 / 灾备 --------------------------- */

export async function getEnvelopeInfo(): Promise<VaultEnvelopeInfo | null> {
  return vaultStore.getEnvelopeInfo();
}

export async function prepareRotationChallenge(): Promise<PrepareRotationChallengeResponse> {
  return vaultStore.prepareRotationChallenge();
}

export async function rotateMasterKey(
  request: VaultRotateMasterKeyRequest,
): Promise<VaultRotateMasterKeyResponse> {
  return vaultStore.rotateMasterKey(request);
}

export async function unlockWithRecovery(
  request: VaultUnlockWithRecoveryRequest,
): Promise<UnlockVaultResult> {
  return vaultStore.unlockWithRecovery(request);
}

export async function createSnapshot(
  request: CreateSnapshotRequest,
): Promise<CreateSnapshotResponse> {
  return vaultStore.createSnapshot(request);
}

export async function listSnapshots(): Promise<ListSnapshotsResponse> {
  return vaultStore.listSnapshots();
}

export async function rollbackSnapshot(
  request: RollbackSnapshotRequest,
): Promise<RollbackSnapshotResponse> {
  return vaultStore.rollbackSnapshot(request);
}

export async function exportAvBackup(
  request: ExportAvBackupRequest,
): Promise<ExportAvBackupResponse> {
  return vaultStore.exportAvBackup(request);
}

export async function restoreAvBackup(
  request: RestoreAvBackupRequest,
): Promise<RestoreAvBackupResponse> {
  return vaultStore.restoreAvBackup(request);
}

export async function runColdGc(): Promise<RunColdGcResponse> {
  return vaultStore.runColdGc();
}

export async function exportPortableArchive(
  request: ExportPortableArchiveRequest,
): Promise<ExportPortableArchiveResponse> {
  return vaultStore.exportPortableArchive(request);
}

export async function exportOfflineCapsule(
  request: ExportOfflineCapsuleRequest,
): Promise<ExportOfflineCapsuleResponse> {
  return vaultStore.exportOfflineCapsule(request);
}

/* --------------------------- Phase 3B · 原生对话框 / 导入向导 / 增量同步 --------------------------- */

export async function pickFile(request: PickFileRequest = {}): Promise<PickPathResponse> {
  return vaultStore.pickFile(request);
}

export async function saveFile(request: SaveFileRequest = {}): Promise<PickPathResponse> {
  return vaultStore.saveFile(request);
}

export async function pickFolder(request: PickFolderRequest = {}): Promise<PickPathResponse> {
  return vaultStore.pickFolder(request);
}

export async function revealInFolder(
  request: RevealInFolderRequest,
): Promise<RevealInFolderResponse> {
  return vaultStore.revealInFolder(request);
}

export async function importProbeFile(
  request: ImportProbeRequest,
): Promise<ImportProbeResponse> {
  return vaultStore.importProbeFile(request);
}

export async function importPreview(
  request: ImportPreviewRequest,
): Promise<ImportPreviewResponse> {
  return vaultStore.importPreview(request);
}

export async function importCommit(
  request: ImportCommitRequest,
): Promise<ImportCommitResponse> {
  return vaultStore.importCommit(request);
}

export async function listImportBatches(): Promise<ListImportBatchesResponse> {
  return vaultStore.listImportBatches();
}

export async function rollbackImportBatch(
  request: ImportRollbackBatchRequest,
): Promise<ImportRollbackBatchResponse> {
  return vaultStore.rollbackImportBatch(request);
}

export async function exportFailedImportCsv(
  request: ExportFailedImportCsvRequest,
): Promise<ExportFailedImportCsvResponse> {
  return vaultStore.exportFailedImportCsv(request);
}

export async function writeImportTemplate(
  request: WriteImportTemplateRequest,
): Promise<WriteImportTemplateResponse> {
  return vaultStore.writeImportTemplate(request);
}

export async function getSyncConfig(): Promise<SyncConfigDto | null> {
  return vaultStore.getSyncConfig();
}

export async function updateSyncConfig(
  request: UpdateSyncConfigRequest,
): Promise<SyncConfigDto> {
  return vaultStore.updateSyncConfig(request);
}

export async function listSyncPeers(): Promise<ListSyncPeersResponse> {
  return vaultStore.listSyncPeers();
}

export async function trustSyncPeer(request: TrustSyncPeerRequest): Promise<SyncPeerDto> {
  return vaultStore.trustSyncPeer(request);
}

export async function exportSyncDelta(): Promise<SyncDeltaExportResponse> {
  return vaultStore.exportSyncDelta();
}

export async function scanAndApplySync(): Promise<SyncScanApplyResponse> {
  return vaultStore.scanAndApplySync();
}

export async function refreshSyncConflictEntityIds(): Promise<SyncConflictEntityIdsResponse> {
  return vaultStore.refreshSyncConflictEntityIds();
}

export async function getSecurityPrefs(): Promise<SecurityPrefs | null> {
  return vaultStore.getSecurityPrefs();
}

export async function updateSecurityPrefs(request: SecurityPrefs): Promise<SecurityPrefs> {
  return vaultStore.updateSecurityPrefs(request);
}

export async function touchActivity(): Promise<ActivityHeartbeatResponse | null> {
  return vaultStore.touchActivity();
}

export async function privateCopy(
  request: PrivateCopyRequest,
  toastLabel?: string,
): Promise<PrivateCopyResponse | null> {
  return vaultStore.privateCopy(request, toastLabel);
}

/* ------------------ Phase 2A 批 2 · 本地工具 / 指令台 / 密码公式 ------------------ */

export async function runLocalTool(request: LocalToolRequest): Promise<LocalToolResponse> {
  return vaultStore.runLocalTool(request);
}

export async function probeOllama(): Promise<ProbeOllamaResponse> {
  return vaultStore.probeOllama();
}

export async function runConsoleCommand(request: ConsoleRunRequest): Promise<ConsoleRunResponse> {
  return vaultStore.runConsoleCommand(request);
}

export async function listPasswordPatterns(): Promise<PasswordPatternSummary[]> {
  return vaultStore.listPasswordPatterns();
}

export async function upsertPasswordPattern(
  request: UpsertPasswordPatternRequest,
): Promise<PasswordPatternSummary> {
  return vaultStore.upsertPasswordPattern(request);
}

export async function generatePatternPassword(
  request: GeneratePatternPasswordRequest,
): Promise<GeneratePatternPasswordResponse> {
  return vaultStore.generatePatternPassword(request);
}

export async function checkPasswordCollision(
  request: CheckPasswordCollisionRequest,
): Promise<CheckPasswordCollisionResponse> {
  return vaultStore.checkPasswordCollision(request);
}

export async function backfillPasswordHmac(): Promise<BackfillPasswordHmacResponse> {
  return vaultStore.backfillPasswordHmac();
}

/* ------------------ Phase 2A 批 2 · 注册台快照 / 指令台注入 / 邮箱策略 ------------------ */

/**
 * 注册台快照：仅镜像非敏感表单状态（平台 / 分组 / 槽位），
 * 口令及任何密钥字段一律在前端 Store 之外，绝不进入镜像。
 */
export function registerSnapshot(snap: {
  platform: string;
  groupId: string;
  slots: Record<string, string>;
  checked: Record<string, boolean>;
  authMode: string;
  pwdMode: string;
}): void {
  const slots: Record<string, string> = {};
  for (const [key, value] of Object.entries(snap.slots)) {
    if (/^(password|passwd|passphrase|pwd)$/i.test(key)) continue;
    slots[key] = value;
  }
  vaultStore.registerFormState = {
    platform: snap.platform,
    groupId: snap.groupId,
    slots,
  };
}

/** 应用指令台 diff 注入：递增序号并保留可撤销的注册台前快照。 */
export function applyConsoleInjection(
  diffs: ConsoleDiffItem[],
  prevSnapshot: {
    platform: string;
    groupId: string;
    slots: Record<string, string>;
    checked: Record<string, boolean>;
    authMode: string;
    pwdMode: string;
  },
): void {
  vaultStore.consoleInjection = {
    active: true,
    seq: vaultStore.consoleInjection.seq + 1,
    pulseUntil: Date.now() + 1500,
    diffs: [...diffs],
    prevSnapshot: {
      platform: prevSnapshot.platform,
      groupId: prevSnapshot.groupId,
      slots: { ...prevSnapshot.slots },
      checked: { ...prevSnapshot.checked },
      authMode: prevSnapshot.authMode,
      pwdMode: prevSnapshot.pwdMode,
    },
  };
}

/** 撤销注入：保留 prevSnapshot 供注册台还原后由 clearConsoleInjection 彻底复位。 */
export function undoConsoleInjection(): void {
  const current = vaultStore.consoleInjection;
  vaultStore.consoleInjection = {
    active: false,
    seq: current.seq + 1,
    pulseUntil: 0,
    diffs: [],
    prevSnapshot: current.prevSnapshot,
  };
}

/** 彻底复位注入态（组件卸载 / 锁屏重置使用）。 */
export function clearConsoleInjection(): void {
  vaultStore.consoleInjection = {
    active: false,
    seq: 0,
    pulseUntil: 0,
    diffs: [],
    prevSnapshot: null,
  };
}

/** 合并邮箱中枢策略补丁（不涉及任何网络直连）。代理隔离恒为只读开启，不可关闭。 */
export function setMailPolicy(
  patch: Partial<{ requireProxyIsolation: boolean; defaultCacheDays: 0 | 30 | 90 }>,
): void {
  vaultStore.mailPolicy = { ...vaultStore.mailPolicy, ...patch, requireProxyIsolation: true };
}

/** 预览态本地意图判定：仅用于指令台演示 diff，不产生任何持久化副作用。 */
function looksLikePrefillPrompt(prompt: string): boolean {
  const text = prompt.trim().toLowerCase();
  if (!text) return false;
  if (/(注册|注入|平台|新建)/.test(text)) return true;
  return /\b(prefill|register|platform|oracle|cloud|aws|azure|gcp)\b/i.test(text);
}
