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
import { mapLegacyCategoryToDomain } from "../registry/categoryTaxonomy";
import { getPlatformSpec, resolvePlatformByDomainOrName } from "../registry/platformRegistry";
import { runSecurityAudit } from "../vault/securityAudit";
import { buildBillingLedger } from "../vault/billingLedger";
import { clearClipboardLease, registerNativeClipboardClearHandler } from "./clipboardLease.svelte";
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
  AccountDomainBridge,
  AccountLifecycleStatus,
  RiskStatus,
  BillingLedgerReport,
  CurrencyCode,
  ServiceDomain,
  ServiceSubcategory,
  EntitySummary,
  EssentialCredential,
  ProfileMeta,
  PhoneLineType,
  RegisterFieldKey,
  RegistrationTemplate,
  QuickAddAccountInput,
  QuickAddAccountRecord,
  QuickSetupPayload,
  SecurityAuditReport,
  SubscriptionBilling,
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
import { appState, registerMaskingModeSyncHandler, setMaskingMode, setPendingCount, setSecurityStatus, showToast } from "./appState.svelte";
import { navigationStore, resetNavigationStore } from "./navigationStore.svelte";
import { clearConsoleStreamStore } from "./consoleStreamStore.svelte";
import {
  clearClipboardNowV6,
  completeQuickSetupV6,
  deleteEssentialV6,
  deleteRegistrationTemplateV6,
  deleteSubscriptionV6,
  fromRustV6MaskingMode,
  mapLifecycleToRiskStatus,
  mapV6EssentialItem,
  mapV6ProfileItem,
  mapV6SubscriptionItem,
  mapV6TemplateItem,
  quickAddAccountV6,
  registerV6CryptoLockedHook,
  saveRegistrationTemplateV6,
  setLifecycleStatusV6,
  syncMailBillingAndCreateAccountV6,
  toggleBackupCodeUsedV6,
  toRustV6MaskingMode,
  updateEntityFieldV6,
  updateRecoveryKeySingleV6,
  upsertEssentialV6,
  upsertProfileV6,
  upsertSubscriptionV6,
  v6ListEssentials,
  v6ListProfiles,
  v6ListRegistrationTemplates,
  v6ListSubscriptions,
  v6RunSecurityAudit,
  v6SetCustomFxRates,
  v6SetMaskingMode,
  v6UpdateLifecyclePrefs,
  type V6CapabilityAck,
  type V6EssentialListResponse,
  type V6LifecyclePrefsRequest,
  type V6LifecyclePrefsResponse,
  type V6MaskingModeResponse,
  type V6ProfileListResponse,
  type V6RustMaskingMode,
  type V6SubscriptionListResponse,
  type V6TemplateListResponse,
  type VaultSecurityStatusWithLifecycle,
  deriveMailBillingMetadataFromMessage,
  type MailBillingMetadata,
} from "../ipc/v6Bridge";
export * from "../ipc/v6Bridge";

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

function isPrivacyMaskBlocked(err: IpcError): boolean {
  return (
    err.code === "forbidden" ||
    (err.code === "validation_failed" && Boolean(err.detail?.includes("PRIVACY_MASK_BLOCKED")))
  );
}

/** 关键写/高敏 IPC 失败时统一回滚前端乐观状态并透出真实错误，杜绝前后端脑裂。 */
function reportV6WriteFailure(raw: unknown, rollback?: () => void): IpcError {
  const ipcErr = toIpcError(raw);
  rollback?.();
  vaultStore.error = ipcErr;
  showToast(ipcErr.detail ? `${ipcErr.message} (${ipcErr.detail})` : ipcErr.message);
  return ipcErr;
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
      void clearClipboardNowV6().catch(() => undefined);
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
    try {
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

  // === R6.1 v6.0 Foundation State & CRUD ===
  profiles: ProfileMeta[] = $state(createSeedProfiles());
  activeProfileId: string = $state("prof_main");
  essentials: EssentialCredential[] = $state(createSeedEssentials());
  subscriptions: SubscriptionBilling[] = $state(createSeedSubscriptions());
  registrationTemplates: RegistrationTemplate[] = $state(createSeedRegistrationTemplates());
  quickAccounts: QuickAddAccountRecord[] = $state(createSeedQuickAccounts());
  vaultSubView: "directory" | "ledger" | "graph" = $state("directory");
  quickFieldHistory: QuickFieldHistoryRecord[] = $state(createSeedQuickFieldHistory());
  recoveryNotes: Record<string, string> = $state(createSeedRecoveryNotes());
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
  }[] = $state([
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
  ]);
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
    const seeds = createPreviewMailChannels();
    vaultStore.mailChannels = seeds;
    return seeds;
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
    const all = createPreviewMailMessages();
    const filtered = all.filter((item) => {
      if (query.mailbox_entity_id && item.message.mailbox_entity_id !== query.mailbox_entity_id) return false;
      if (query.event_class && item.message.event_class !== query.event_class) return false;
      if (query.search_text && query.search_text.trim()) {
        const kw = query.search_text.trim().toLowerCase();
        const hay = `${item.message.subject} ${item.message.from?.address ?? ""} ${item.message.from?.name ?? ""}`.toLowerCase();
        if (!hay.includes(kw)) return false;
      }
      return true;
    });
    vaultStore.mailMessages = filtered;
    vaultStore.mailTotal = filtered.length;
    return { items: filtered, total: filtered.length, next_cursor: undefined };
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
    const body = getPreviewMailBody(message_id);
    vaultStore.mailSelectedBody = body;
    return body;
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
      invokeCommand<Page<EntitySummary>>("vault_list_entities", { query: {} }),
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
  // R6.6 彻底擦除全部 v6.0 内存资产数组与剪贴板租约
  clearClipboardLease();
  vaultStore.profiles = [];
  vaultStore.essentials = [];
  vaultStore.subscriptions = [];
  vaultStore.registrationTemplates = [];
  vaultStore.quickAccounts = [];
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


// === R6.1 v6.0 Seed Factories, CRUD & Legacy Account Bridge ===

function isoDaysFromNow(days: number): string {
  const d = new Date(Date.now() + days * 86_400_000);
  return d.toISOString();
}

function createSeedProfiles(): ProfileMeta[] {
  return [
    {
      id: "prof_main",
      name: "主档案",
      is_default: true,
      default_currency: "CNY",
      accent_color: "#D4B476",
      ext_fields: { region: "CN" },
    },
    {
      id: "prof_biz",
      name: "独立业务档案",
      is_default: false,
      default_currency: "USD",
      accent_color: "#226260",
      ext_fields: { region: "US" },
    },
  ];
}

function createSeedEssentials(): EssentialCredential[] {
  const now = new Date().toISOString();
  return [
    {
      id: "ess_wifi_home",
      profile_id: "prof_main",
      kind: "wifi",
      label: "家庭 5G Wi-Fi",
      ssid: "Anchor-Home-5G",
      wifi_security: "WPA",
      secret_value: "Cedar#Harbor2026",
      pinned_home: true,
      updated_at: now,
    },
    {
      id: "ess_mac_login",
      profile_id: "prof_main",
      kind: "device",
      label: "MacBook Pro 开机密码",
      secret_value: "Vault@Studio88",
      pinned_home: true,
      updated_at: now,
    },
    {
      id: "ess_nas_admin",
      profile_id: "prof_biz",
      kind: "router",
      label: "Synology NAS 管理员",
      secret_value: "Nas!Core9410",
      pinned_home: false,
      updated_at: now,
      ext_fields: { lan_ip: "192.168.10.20" },
    },
    {
      id: "ess_door_pin",
      profile_id: "prof_main",
      kind: "pin",
      label: "工作室门禁 PIN",
      secret_value: "482916",
      pinned_home: false,
      updated_at: now,
    },
  ];
}

function createSeedSubscriptions(): SubscriptionBilling[] {
  return [
    {
      id: "sub_openai_plus",
      account_id: "acc_openai",
      payment_method_id: "card_1",
      platform_id: "openai",
      service_domain: "workspace",
      service_subcategory: "ai",
      label: "OpenAI Plus",
      cycle: "monthly",
      amount_minor: 2000,
      currency: "USD",
      next_renewal_at: isoDaysFromNow(6),
      auto_renew: true,
      status: "active",
    },
    {
      id: "sub_claude_pro",
      account_id: "acc_claude",
      payment_method_id: "card_1",
      platform_id: "claude",
      service_domain: "workspace",
      service_subcategory: "ai",
      label: "Claude Pro",
      cycle: "monthly",
      amount_minor: 2000,
      currency: "USD",
      next_renewal_at: isoDaysFromNow(14),
      auto_renew: true,
      status: "active",
    },
    {
      id: "sub_cursor_pro",
      account_id: "acc_cursor",
      payment_method_id: "card_1",
      platform_id: "cursor",
      service_domain: "infrastructure",
      service_subcategory: "code",
      label: "Cursor Pro",
      cycle: "yearly",
      amount_minor: 19200,
      currency: "USD",
      next_renewal_at: isoDaysFromNow(21),
      auto_renew: true,
      status: "active",
    },
    {
      id: "sub_cf_pro",
      account_id: "acc_cf",
      payment_method_id: "card_2",
      platform_id: "cloudflare",
      service_domain: "infrastructure",
      service_subcategory: "network_domain",
      label: "Cloudflare Pro",
      cycle: "monthly",
      amount_minor: 2000,
      currency: "USD",
      next_renewal_at: isoDaysFromNow(28),
      auto_renew: true,
      status: "active",
    },
    {
      id: "sub_bili_vip",
      account_id: "acc_bili",
      payment_method_id: "card_2",
      platform_id: "bilibili",
      service_domain: "media",
      service_subcategory: "video",
      label: "Bilibili 大会员",
      cycle: "yearly",
      amount_minor: 14800,
      currency: "CNY",
      next_renewal_at: isoDaysFromNow(19),
      auto_renew: true,
      status: "active",
    },
    {
      id: "sub_yt_jp",
      account_id: "acc_yt_jp",
      payment_method_id: "card_2",
      platform_id: "youtube",
      service_domain: "media",
      service_subcategory: "video",
      label: "YouTube Premium JP",
      cycle: "monthly",
      amount_minor: 128000,
      currency: "JPY",
      next_renewal_at: isoDaysFromNow(9),
      auto_renew: true,
      status: "active",
    },
  ];
}

function createSeedRegistrationTemplates(): RegistrationTemplate[] {
  const now = new Date().toISOString();
  return [
    {
      id: "tpl_cn_life",
      name: "国内生活标准",
      profile_id: "prof_main",
      enabled_fields: ["phone", "password"],
      preset_bindings: {},
      created_at: now,
      updated_at: now,
    },
    {
      id: "tpl_global_sub",
      name: "海外订阅标准",
      profile_id: "prof_biz",
      enabled_fields: ["email", "password", "card", "billing"],
      preset_bindings: { card_id: "card_1" },
      created_at: now,
      updated_at: now,
    },
    {
      id: "tpl_dev_iso",
      name: "开发隔离配置",
      profile_id: "prof_biz",
      enabled_fields: ["email", "username", "password", "totp", "proxy"],
      preset_bindings: { proxy_id: "px_1" },
      created_at: now,
      updated_at: now,
    },
  ];
}

export function setActiveProfile(profileId: string): void {
  if (vaultStore.profiles.some((p) => p.id === profileId)) {
    vaultStore.activeProfileId = profileId;
  }
}

export function upsertProfile(profile: ProfileMeta): ProfileMeta {
  const prevProfiles = [...vaultStore.profiles];
  const list = [...vaultStore.profiles];
  const idx = list.findIndex((p) => p.id === profile.id);
  const next = profile.is_default
    ? list.map((p) => ({ ...p, is_default: p.id === profile.id }))
    : list;
  if (idx >= 0) next[idx] = { ...profile };
  else next.push({ ...profile });
  vaultStore.profiles = next;
  if (hasTauriRuntime()) {
    const epoch = sessionEpoch;
    void upsertProfileV6({
      display_name: profile.name,
      note: typeof profile.ext_fields?.note === "string" ? profile.ext_fields.note : undefined,
    }).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) vaultStore.profiles = prevProfiles;
      });
    });
  }
  return profile;
}

export function deleteProfile(profileId: string): boolean {
  if (vaultStore.profiles.length <= 1) return false;
  const next = vaultStore.profiles.filter((p) => p.id !== profileId);
  if (next.length === vaultStore.profiles.length) return false;
  if (!next.some((p) => p.is_default) && next[0]) {
    next[0] = { ...next[0], is_default: true };
  }
  vaultStore.profiles = next;
  if (vaultStore.activeProfileId === profileId && next[0]) {
    vaultStore.activeProfileId = next[0].id;
  }
  return true;
}

export function upsertEssential(cred: EssentialCredential): EssentialCredential {
  const prevEssentials = [...vaultStore.essentials];
  const stamped: EssentialCredential = { ...cred, updated_at: cred.updated_at || new Date().toISOString() };
  const idx = vaultStore.essentials.findIndex((e) => e.id === stamped.id);
  if (idx >= 0) {
    vaultStore.essentials = vaultStore.essentials.map((e, i) => (i === idx ? stamped : e));
  } else {
    vaultStore.essentials = [stamped, ...vaultStore.essentials];
  }
  if (hasTauriRuntime()) {
    const epoch = sessionEpoch;
    void upsertEssentialV6({
      display_name: stamped.label,
      note: typeof stamped.ext_fields?.note === "string" ? stamped.ext_fields.note : undefined,
    }).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) vaultStore.essentials = prevEssentials;
      });
    });
  }
  return stamped;
}

export function deleteEssential(id: string): boolean {
  const prevEssentials = [...vaultStore.essentials];
  const before = vaultStore.essentials.length;
  vaultStore.essentials = vaultStore.essentials.filter((e) => e.id !== id);
  if (hasTauriRuntime() && vaultStore.essentials.length < before) {
    const epoch = sessionEpoch;
    void deleteEssentialV6(id).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) vaultStore.essentials = prevEssentials;
      });
    });
  }
  return vaultStore.essentials.length < before;
}

export function upsertSubscription(sub: SubscriptionBilling): SubscriptionBilling {
  const prevSubs = [...vaultStore.subscriptions];
  const idx = vaultStore.subscriptions.findIndex((s) => s.id === sub.id);
  if (idx >= 0) {
    vaultStore.subscriptions = vaultStore.subscriptions.map((s, i) => (i === idx ? { ...sub } : s));
  } else {
    vaultStore.subscriptions = [{ ...sub }, ...vaultStore.subscriptions];
  }
  if (hasTauriRuntime()) {
    const epoch = sessionEpoch;
    void upsertSubscriptionV6({
      display_name: sub.label || sub.platform_id || sub.account_id,
      card_ref: sub.payment_method_id,
    }).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) vaultStore.subscriptions = prevSubs;
      });
    });
  }
  return sub;
}

export function deleteSubscription(id: string): boolean {
  const prevSubs = [...vaultStore.subscriptions];
  const before = vaultStore.subscriptions.length;
  vaultStore.subscriptions = vaultStore.subscriptions.filter((s) => s.id !== id);
  if (hasTauriRuntime() && vaultStore.subscriptions.length < before) {
    const epoch = sessionEpoch;
    void deleteSubscriptionV6(id).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) vaultStore.subscriptions = prevSubs;
      });
    });
  }
  return vaultStore.subscriptions.length < before;
}

export function upsertRegistrationTemplate(tpl: RegistrationTemplate): RegistrationTemplate {
  const prevTemplates = [...vaultStore.registrationTemplates];
  const now = new Date().toISOString();
  const stamped: RegistrationTemplate = {
    ...tpl,
    created_at: tpl.created_at ?? now,
    updated_at: now,
  };
  const idx = vaultStore.registrationTemplates.findIndex((t) => t.id === stamped.id);
  if (idx >= 0) {
    vaultStore.registrationTemplates = vaultStore.registrationTemplates.map((t, i) =>
      i === idx ? stamped : t,
    );
  } else {
    vaultStore.registrationTemplates = [stamped, ...vaultStore.registrationTemplates];
  }
  if (hasTauriRuntime()) {
    const epoch = sessionEpoch;
    void saveRegistrationTemplateV6({
      template_name: stamped.name,
    }).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) vaultStore.registrationTemplates = prevTemplates;
      });
    });
  }
  return stamped;
}

export function deleteRegistrationTemplate(id: string): boolean {
  const prevTemplates = [...vaultStore.registrationTemplates];
  const before = vaultStore.registrationTemplates.length;
  vaultStore.registrationTemplates = vaultStore.registrationTemplates.filter((t) => t.id !== id);
  if (hasTauriRuntime() && vaultStore.registrationTemplates.length < before) {
    const epoch = sessionEpoch;
    void deleteRegistrationTemplateV6(id).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) vaultStore.registrationTemplates = prevTemplates;
      });
    });
  }
  return vaultStore.registrationTemplates.length < before;
}

/** 既有账号向后兼容桥接：无损补全 platform_id / service_domain / service_subcategory */
export function resolveAccountDomainBridge(input: {
  entity_type?: string | null;
  display_name?: string | null;
  platform_id?: string | null;
  domain?: string | null;
}): AccountDomainBridge {
  const spec =
    resolvePlatformByDomainOrName(input.platform_id) ??
    resolvePlatformByDomainOrName(input.domain) ??
    resolvePlatformByDomainOrName(input.display_name);
  if (spec) {
    return {
      platform_id: spec.id,
      service_domain: spec.domain,
      service_subcategory: spec.subcategory,
    };
  }
  return mapLegacyCategoryToDomain(input.entity_type, input.platform_id ?? input.display_name);
}


// === R6.2 QuickAdd Accounts, SSO Seed & Security Audit Bridge ===

function createSeedQuickAccounts(): QuickAddAccountRecord[] {
  const now = Date.now();
  const ago = (hours: number) => new Date(now - hours * 3_600_000).toISOString();
  return [
    {
      id: "acc_gh",
      profile_id: "prof_biz",
      platform_id: "github",
      display_name: "GitHub Enterprise",
      domain: "github.com",
      service_domain: "infrastructure",
      service_subcategory: "code",
      auth_method: "password",
      login_identifier: "ops@us-core.io",
      original_login_id: "alex_gh_root",
      password_value: "K9x#AnchorVault!82",
      backup_codes: [
        { code: "GH9A-4K2M", used: true, used_at: "2026-08-12T10:20:00.000Z" },
        { code: "GH7P-8N3Q", used: true, used_at: "2026-10-04T16:45:00.000Z" },
        { code: "GH2W-5X9V", used: false },
        { code: "GH6T-1R4B", used: false },
        { code: "GH8C-3Z7L", used: false },
        { code: "GH4D-9F2H", used: false },
        { code: "GH5J-6M8K", used: false },
        { code: "GH3S-7V1N", used: false },
      ],
      password_hmac: "hmac_gh_unique_1",
      lifecycle_status: "active",
      payment_method_id: "card_1",
      linked_payment_profile_id: "prof_biz",
      totp_code: "482 910",
      last_used_at: ago(1),
      use_count: 42,
      created_at: ago(720),
    },
    {
      id: "acc_gh_oss",
      profile_id: "prof_main",
      platform_id: "github",
      display_name: "GitHub Personal OSS",
      domain: "github.com",
      service_domain: "infrastructure",
      service_subcategory: "code",
      auth_method: "passkey",
      login_identifier: "alex@personal.dev",
      original_login_id: "alex_oss",
      password_value: "P4ss#OssKey!99",
      password_hmac: "hmac_gh_oss_unique",
      lifecycle_status: "active",
      last_used_at: ago(5),
      use_count: 19,
      created_at: ago(540),
    },
    {
      id: "acc_gh_archived",
      profile_id: "prof_biz",
      platform_id: "github",
      display_name: "GitHub Legacy Archive",
      domain: "github.com",
      service_domain: "infrastructure",
      service_subcategory: "code",
      auth_method: "password",
      login_identifier: "legacy@us-core.io",
      original_login_id: "legacy_root_2023",
      password_value: "Old#Legacy!77",
      password_hmac: "hmac_gh_legacy",
      lifecycle_status: "archived",
      last_used_at: ago(4800),
      use_count: 4,
      created_at: ago(9000),
    },
    {
      id: "acc_openai_api",
      profile_id: "prof_biz",
      platform_id: "openai",
      display_name: "OpenAI API Sandbox",
      domain: "platform.openai.com",
      service_domain: "workspace",
      service_subcategory: "ai",
      auth_method: "password",
      login_identifier: "api@us-core.io",
      password_value: "Sk#OpenAiLab!44",
      password_hmac: "hmac_oai_api_unique",
      lifecycle_status: "active",
      payment_method_id: "card_3",
      linked_payment_profile_id: "prof_biz",
      last_used_at: ago(8),
      use_count: 14,
      created_at: ago(300),
    },
    {
      id: "acc_openai",
      profile_id: "prof_biz",
      platform_id: "openai",
      display_name: "OpenAI Plus",
      domain: "openai.com",
      service_domain: "workspace",
      service_subcategory: "ai",
      auth_method: "password",
      login_identifier: "lab-relay@sandbox-node.dev",
      password_value: "Oai$Studio2026#9Q",
      password_hmac: "hmac_shared_demo",
      lifecycle_status: "active",
      payment_method_id: "card_1",
      linked_payment_profile_id: "prof_biz",
      totp_code: "731 044",
      last_used_at: ago(2),
      use_count: 37,
      created_at: ago(600),
    },
    {
      id: "acc_notion_sso",
      profile_id: "prof_biz",
      platform_id: "notion",
      display_name: "Notion Workspace",
      domain: "notion.so",
      service_domain: "workspace",
      service_subcategory: "docs",
      auth_method: "sso",
      auth_provider_account_id: "acc_gh",
      login_identifier: "ops@us-core.io",
      lifecycle_status: "active",
      last_used_at: ago(3),
      use_count: 29,
      created_at: ago(500),
    },
    {
      id: "acc_cf",
      profile_id: "prof_biz",
      platform_id: "cloudflare",
      display_name: "Cloudflare Edge",
      domain: "cloudflare.com",
      service_domain: "infrastructure",
      service_subcategory: "network_domain",
      auth_method: "password",
      login_identifier: "ops@us-core.io",
      password_value: "Cf!Edge9410#Zero",
      password_hmac: "hmac_cf_unique_2",
      lifecycle_status: "active",
      payment_method_id: "card_2",
      linked_payment_profile_id: "prof_biz",
      totp_code: "190 628",
      last_used_at: ago(5),
      use_count: 24,
      created_at: ago(480),
    },
    {
      id: "acc_stripe",
      profile_id: "prof_biz",
      platform_id: "stripe",
      display_name: "Stripe Billing",
      domain: "stripe.com",
      service_domain: "finance",
      service_subcategory: "billing",
      auth_method: "password",
      login_identifier: "billing-alert@acme-infra.io",
      password_value: "Oai$Studio2026#9Q",
      password_hmac: "hmac_shared_demo",
      lifecycle_status: "active",
      payment_method_id: "card_2",
      linked_payment_profile_id: "prof_main",
      totp_code: "854 219",
      last_used_at: ago(8),
      use_count: 19,
      created_at: ago(420),
    },
    {
      id: "acc_wechat",
      profile_id: "prof_main",
      platform_id: "wechat",
      display_name: "微信主号",
      domain: "wechat.com",
      service_domain: "social",
      service_subcategory: "messaging",
      auth_method: "phone_otp",
      login_identifier: "+86 13800138000",
      password_value: "Wx#Home8821!",
      password_hmac: "hmac_wx_unique_3",
      lifecycle_status: "active",
      last_used_at: ago(4),
      use_count: 34,
      created_at: ago(900),
    },
    {
      id: "acc_bili",
      profile_id: "prof_main",
      platform_id: "bilibili",
      display_name: "Bilibili 大会员",
      domain: "bilibili.com",
      service_domain: "media",
      service_subcategory: "video",
      auth_method: "password",
      login_identifier: "+86 13800138000",
      password_value: "Bili2026@9",
      password_hmac: "hmac_bili_unique_4",
      lifecycle_status: "active",
      payment_method_id: "card_2",
      linked_payment_profile_id: "prof_main",
      last_used_at: ago(12),
      use_count: 16,
      created_at: ago(360),
    },
    {
      id: "acc_claude",
      profile_id: "prof_biz",
      platform_id: "claude",
      display_name: "Claude Pro",
      domain: "claude.ai",
      service_domain: "workspace",
      service_subcategory: "ai",
      auth_method: "email_otp",
      login_identifier: "ops@us-core.io",
      lifecycle_status: "active",
      payment_method_id: "card_1",
      linked_payment_profile_id: "prof_biz",
      last_used_at: ago(6),
      use_count: 22,
      created_at: ago(300),
    },
    {
      id: "acc_taobao",
      profile_id: "prof_main",
      platform_id: "taobao",
      display_name: "淘宝 88VIP",
      domain: "taobao.com",
      service_domain: "commerce",
      service_subcategory: "shopping",
      auth_method: "phone_otp",
      login_identifier: "+86 13800138000",
      original_login_id: "tb_alex_2018",
      lifecycle_status: "active",
      payment_method_id: "card_1",
      linked_payment_profile_id: "prof_main",
      last_used_at: ago(7),
      use_count: 14,
      created_at: ago(820),
    },
  ];
}

export function quickAddAccount(input: QuickAddAccountInput): QuickAddAccountRecord {
  const now = new Date().toISOString();
  const spec = getPlatformSpec(input.platform_id) ?? resolvePlatformByDomainOrName(input.display_name);
  const bridged = mapLegacyCategoryToDomain("platform_account", input.platform_id || input.display_name);
  const id = `acc_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
  const pwd = input.auth_method === "sso" ? undefined : input.password_value?.trim() || undefined;

  const rec: QuickAddAccountRecord = {
    id,
    profile_id: input.profile_id || vaultStore.profiles[0]?.id || "prof_main",
    platform_id: spec?.id ?? (input.platform_id || input.display_name.toLowerCase().replace(/[^a-z0-9]+/g, "-")),
    display_name: input.display_name.trim() || spec?.display_name || "New Account",
    domain: input.domain?.trim() || spec?.domains[0] || "",
    service_domain: input.service_domain ?? spec?.domain ?? bridged.service_domain,
    service_subcategory: input.service_subcategory ?? spec?.subcategory ?? bridged.service_subcategory,
    auth_method: input.auth_method,
    auth_provider_account_id: input.auth_method === "sso" ? input.auth_provider_account_id : undefined,
    login_identifier: input.login_identifier?.trim() || undefined,
    password_value: pwd,
    password_hmac: pwd ? `hmac_${pwd}` : undefined,
    original_login_id: input.original_login_id?.trim() || undefined,
    lifecycle_status: "active",
    backup_codes: input.backup_codes,
    payment_method_id: input.payment_method_id || undefined,
    linked_payment_profile_id: input.profile_id || "prof_main",
    account_region: input.account_region?.trim() || undefined,
    kyc_identity_id: input.kyc_identity_id?.trim() || undefined,
    platform_uid: input.platform_uid?.trim() || undefined,
    org_workspace_id: input.org_workspace_id?.trim() || undefined,
    passkey_device: input.passkey_device?.trim() || undefined,
    recovery_key_single: input.recovery_key_single?.trim() || undefined,
    needs_credentials: input.needs_credentials,
    last_used_at: now,
    use_count: 1,
    created_at: now,
  };

  const prevAccounts = [...vaultStore.quickAccounts];
  const prevSubs = [...vaultStore.subscriptions];
  vaultStore.quickAccounts = [rec, ...vaultStore.quickAccounts];

  if (input.billing && input.billing.amount_minor > 0) {
    upsertSubscription({
      id: `sub_${id}`,
      account_id: id,
      payment_method_id: input.payment_method_id,
      platform_id: rec.platform_id,
      service_domain: rec.service_domain,
      service_subcategory: rec.service_subcategory,
      label: rec.display_name,
      cycle: input.billing.cycle,
      amount_minor: input.billing.amount_minor,
      currency: input.billing.currency,
      next_renewal_at: isoDaysFromNow(input.billing.cycle === "yearly" ? 365 : 30),
      auto_renew: input.billing.auto_renew ?? true,
      status: "active",
    });
  }

  if (hasTauriRuntime()) {
    const epoch = sessionEpoch;
    void quickAddAccountV6({
      display_name: rec.display_name,
    }).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) {
          vaultStore.quickAccounts = prevAccounts;
          vaultStore.subscriptions = prevSubs;
        }
      });
    });
  }
  return rec;
}

export function completeQuickSetup(payload: QuickSetupPayload): void {
  const main = vaultStore.profiles.find((p) => p.is_default) ?? vaultStore.profiles[0];
  const profileId = main?.id ?? "prof_main";
  upsertProfile({
    id: profileId,
    name: payload.profile_name.trim() || "主档案",
    is_default: true,
    default_currency: payload.default_currency,
    accent_color: main?.accent_color ?? "#D4B476",
    ext_fields: {
      ...(main?.ext_fields ?? {}),
      ...(payload.primary_contact ? { primary_contact: payload.primary_contact.trim() } : {}),
    },
  });

  for (const pid of payload.selected_platform_ids) {
    const exists = vaultStore.quickAccounts.some(
      (a) => a.platform_id === pid && a.profile_id === profileId,
    );
    if (exists) continue;
    const spec = getPlatformSpec(pid);
    if (!spec) continue;
    quickAddAccount({
      profile_id: profileId,
      platform_id: spec.id,
      display_name: spec.display_name,
      domain: spec.domains[0],
      auth_method: spec.auth_methods.includes("phone_otp") && spec.identifier_type === "phone" ? "phone_otp" : "password",
      login_identifier: payload.primary_contact?.trim() || undefined,
    });
  }
  if (hasTauriRuntime()) {
    void completeQuickSetupV6({
      display_name: payload.profile_name.trim() || "主档案",
    }).catch((err) => {
      reportV6WriteFailure(err);
    });
  }
  vaultStore.initialized = true;
}

export function getScopedQuickAccounts(profileId: "all" | string): QuickAddAccountRecord[] {
  const nowMs = Date.now();
  return vaultStore.quickAccounts
    .filter((a) => a.lifecycle_status !== "archived" && a.lifecycle_status !== "deleted_upstream")
    .filter((a) => profileId === "all" || a.profile_id === profileId)
    .sort((a, b) => {
      const da = Math.max(0, (nowMs - Date.parse(a.last_used_at)) / 86_400_000);
      const db = Math.max(0, (nowMs - Date.parse(b.last_used_at)) / 86_400_000);
      const sa = a.use_count * Math.pow(0.5, da / 14);
      const sb = b.use_count * Math.pow(0.5, db / 14);
      return sb - sa;
    });
}

export function getScopedEssentials(profileId: "all" | string): EssentialCredential[] {
  return vaultStore.essentials.filter((e) => profileId === "all" || e.profile_id === profileId);
}

export function computeVaultSecurityAudit(
  profileId: "all" | string = "all",
  lang: "zh" | "en" = "zh",
): SecurityAuditReport {
  const scopedAccounts = vaultStore.quickAccounts.filter(
    (a) =>
      a.lifecycle_status !== "archived" &&
      a.lifecycle_status !== "deleted_upstream" &&
      (profileId === "all" || a.profile_id === profileId),
  );
  const cardEntities = vaultStore.entities.filter(
    (e) => normalizeEntityType(e.entity_type) === "card",
  );
  const cards =
    cardEntities.length > 0
      ? cardEntities.map((c) => ({
          id: c.id,
          display_name: c.display_name,
          status: c.status === "archived" || c.status === "banned" ? "expired" : c.status,
        }))
      : [
          { id: "card_1", display_name: "Mercury Visa •••• 4821", exp_year: 2028, exp_month: 8, status: "active" },
          { id: "card_2", display_name: "Brex MC •••• 9104", exp_year: 2025, exp_month: 8, status: "expired" },
        ];

  return runSecurityAudit({
    accounts: scopedAccounts.map((a) => ({
      id: a.id,
      display_name: a.display_name,
      platform_id: a.platform_id,
      profile_id: a.profile_id,
      password_value: a.password_value,
      password_hmac: a.password_hmac,
      linked_payment_profile_id: a.linked_payment_profile_id,
      linked_contact_profile_id: a.linked_contact_profile_id,
    })),
    cards,
    lang,
  });
}


// === Anchor Vault v0.8 R6.3 · 资产三态视角、拖放换绑历史、恢复码核销与账本聚合 ===

export interface QuickFieldHistoryRecord {
  id: string;
  account_id: string;
  field_label: string;
  old_value: string;
  new_value: string;
  changed_at: string;
  kind: "password" | "rebind" | "lifecycle" | "note";
}

function createSeedQuickFieldHistory(): QuickFieldHistoryRecord[] {
  return [
    {
      id: "qfh_1",
      account_id: "acc_gh",
      field_label: "登录密码",
      old_value: "Gh#Legacy2025!41",
      new_value: "K9x#Vault2026!82",
      changed_at: "2026-09-18T08:30:00Z",
      kind: "password",
    },
    {
      id: "qfh_2",
      account_id: "acc_gh",
      field_label: "登录密码",
      old_value: "Root@2024Git99",
      new_value: "Gh#Legacy2025!41",
      changed_at: "2025-11-04T14:12:00Z",
      kind: "password",
    },
    {
      id: "qfh_3",
      account_id: "acc_openai",
      field_label: "扣款支付卡",
      old_value: "Brex MC •••• 9104",
      new_value: "Mercury Visa •••• 4821",
      changed_at: "2026-11-01T09:00:00Z",
      kind: "rebind",
    },
  ];
}

function createSeedRecoveryNotes(): Record<string, string> {
  return {
    acc_gh: "2024-03 企业席位首单尾号 4821 · 原始绑定邮箱 ops@us-core.io · 启用硬件 YubiKey 备援",
    acc_openai: "2025-01 首笔 Plus 账单尾号 4821 · 账单邮编 94107",
  };
}

export function setVaultSubView(view: "directory" | "ledger" | "graph"): void {
  vaultStore.vaultSubView = view;
}

export function getAccountFieldHistory(accountId: string): QuickFieldHistoryRecord[] {
  return vaultStore.quickFieldHistory
    .filter((h) => h.account_id === accountId)
    .sort((a, b) => Date.parse(b.changed_at) - Date.parse(a.changed_at));
}

export function updateRecoveryNote(accountId: string, note: string): void {
  vaultStore.recoveryNotes = {
    ...vaultStore.recoveryNotes,
    [accountId]: note,
  };
}

export function rebindQuickAccount(
  accountId: string,
  target: { profileId?: string; paymentMethodId?: string },
): { undo: () => void; summary: string } | null {
  const idx = vaultStore.quickAccounts.findIndex((a) => a.id === accountId);
  if (idx < 0) return null;
  const prev = vaultStore.quickAccounts[idx];
  const next: QuickAddAccountRecord = { ...prev };
  const changes: string[] = [];
  const histEntries: QuickFieldHistoryRecord[] = [];
  const now = new Date().toISOString();

  if (target.profileId && target.profileId !== prev.profile_id) {
    const oldProf = vaultStore.profiles.find((p) => p.id === prev.profile_id)?.name ?? prev.profile_id;
    const newProf = vaultStore.profiles.find((p) => p.id === target.profileId)?.name ?? target.profileId;
    next.profile_id = target.profileId;
    changes.push(`档案 → ${newProf}`);
    histEntries.push({
      id: `qfh_${Date.now().toString(36)}_p`,
      account_id: accountId,
      field_label: "归属档案",
      old_value: oldProf,
      new_value: newProf,
      changed_at: now,
      kind: "rebind",
    });
  }

  if (target.paymentMethodId && target.paymentMethodId !== prev.payment_method_id) {
    const oldCard = prev.payment_method_id || "未绑定";
    next.payment_method_id = target.paymentMethodId;
    changes.push(`扣款卡 → ${target.paymentMethodId}`);
    histEntries.push({
      id: `qfh_${Date.now().toString(36)}_c`,
      account_id: accountId,
      field_label: "扣款支付卡",
      old_value: oldCard,
      new_value: target.paymentMethodId,
      changed_at: now,
      kind: "rebind",
    });
  }

  if (changes.length === 0) return null;

  const updatedList = [...vaultStore.quickAccounts];
  updatedList[idx] = next;
  vaultStore.quickAccounts = updatedList;
  vaultStore.quickFieldHistory = [...histEntries, ...vaultStore.quickFieldHistory];

  // Sync subscription payment_method_id if present
  const prevSubs = vaultStore.subscriptions.map((s) => ({ ...s }));
  if (target.paymentMethodId) {
    vaultStore.subscriptions = vaultStore.subscriptions.map((s) =>
      s.account_id === accountId ? { ...s, payment_method_id: target.paymentMethodId } : s,
    );
  }

  const histIds = new Set(histEntries.map((h) => h.id));
  const undo = () => {
    vaultStore.quickAccounts = vaultStore.quickAccounts.map((a) => (a.id === accountId ? prev : a));
    vaultStore.quickFieldHistory = vaultStore.quickFieldHistory.filter((h) => !histIds.has(h.id));
    vaultStore.subscriptions = prevSubs;
  };

  return {
    undo,
    summary: `${prev.display_name} · ${changes.join(" / ")}`,
  };
}

export function toggleBackupCodeUsed(
  accountId: string,
  codeIndex: number,
): { remaining: number; total: number } | null {
  const idx = vaultStore.quickAccounts.findIndex((a) => a.id === accountId);
  if (idx < 0) return null;
  const acc = vaultStore.quickAccounts[idx];
  const codes = [...(acc.backup_codes ?? [])];
  if (codeIndex < 0 || codeIndex >= codes.length) return null;
  const cur = codes[codeIndex];
  codes[codeIndex] = {
    ...cur,
    used: !cur.used,
    used_at: !cur.used ? new Date().toISOString() : undefined,
  };
  const prevAccounts = [...vaultStore.quickAccounts];
  const updated = [...vaultStore.quickAccounts];
  updated[idx] = { ...acc, backup_codes: codes };
  vaultStore.quickAccounts = updated;
  const remaining = codes.filter((c) => !c.used).length;
  if (hasTauriRuntime()) {
    const epoch = sessionEpoch;
    void toggleBackupCodeUsedV6({
      backup_code_ref: `${accountId}:${codeIndex}`,
      used: codes[codeIndex].used,
    }).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) vaultStore.quickAccounts = prevAccounts;
      });
    });
  }
  return { remaining, total: codes.length };
}

export function addBackupCodes(accountId: string, rawText: string): number {
  const idx = vaultStore.quickAccounts.findIndex((a) => a.id === accountId);
  if (idx < 0) return 0;
  const lines = rawText
    .split(/[\r\n,;]+/)
    .map((s) => s.trim())
    .filter((s) => s.length >= 4);
  if (lines.length === 0) return 0;
  const acc = vaultStore.quickAccounts[idx];
  const existing = acc.backup_codes ?? [];
  const existingSet = new Set(existing.map((c) => c.code));
  const added = lines
    .filter((code) => !existingSet.has(code))
    .map((code) => ({ code, used: false }));
  if (added.length === 0) return 0;
  const updated = [...vaultStore.quickAccounts];
  updated[idx] = { ...acc, backup_codes: [...existing, ...added] };
  vaultStore.quickAccounts = updated;
  return added.length;
}

export function setLifecycleStatus(
  accountId: string,
  status: AccountLifecycleStatus,
  appealCooldownUntil?: string,
): void {
  const idx = vaultStore.quickAccounts.findIndex((a) => a.id === accountId);
  if (idx < 0) return;
  const prevAccounts = [...vaultStore.quickAccounts];
  const prevHistory = [...vaultStore.quickFieldHistory];
  const prev = vaultStore.quickAccounts[idx];
  const updated = [...vaultStore.quickAccounts];
  updated[idx] = {
    ...prev,
    lifecycle_status: status,
    appeal_cooldown_until: status === "appealing" ? (appealCooldownUntil ?? prev.appeal_cooldown_until) : undefined,
  };
  vaultStore.quickAccounts = updated;
  vaultStore.quickFieldHistory = [
    {
      id: `qfh_${Date.now().toString(36)}_lc`,
      account_id: accountId,
      field_label: "生命周期状态",
      old_value: prev.lifecycle_status,
      new_value: status,
      changed_at: new Date().toISOString(),
      kind: "lifecycle",
    },
    ...vaultStore.quickFieldHistory,
  ];
  if (hasTauriRuntime()) {
    const epoch = sessionEpoch;
    void setLifecycleStatusV6({
      entity_id: accountId,
      status: mapLifecycleToRiskStatus(status),
    }).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) {
          vaultStore.quickAccounts = prevAccounts;
          vaultStore.quickFieldHistory = prevHistory;
        }
      });
    });
  }
}

export function getArchivedOrTrashedAccounts(
  profileId: "all" | string,
  bucket: "archived" | "trash",
): QuickAddAccountRecord[] {
  return vaultStore.quickAccounts
    .filter((a) => profileId === "all" || a.profile_id === profileId)
    .filter((a) =>
      bucket === "archived"
        ? a.lifecycle_status === "archived"
        : a.lifecycle_status === "deleted_upstream",
    );
}

export function getAccountSubscription(accountId: string): SubscriptionBilling | undefined {
  return vaultStore.subscriptions.find((s) => s.account_id === accountId);
}

export function getScopedLedgerReport(
  profileId: "all" | string = "all",
  targetCurrency: CurrencyCode = "CNY",
): BillingLedgerReport {
  const scopedIds = new Set(
    vaultStore.quickAccounts
      .filter((a) => profileId === "all" || a.profile_id === profileId)
      .map((a) => a.id),
  );
  const subs =
    profileId === "all"
      ? vaultStore.subscriptions
      : vaultStore.subscriptions.filter((s) => scopedIds.has(s.account_id));

  const accountMetaById: Record<string, { display_name?: string; platform_id?: string; service_domain?: ServiceDomain; service_subcategory?: ServiceSubcategory }> = {};
  for (const a of vaultStore.quickAccounts) {
    accountMetaById[a.id] = {
      display_name: a.display_name,
      platform_id: a.platform_id,
      service_domain: a.service_domain,
      service_subcategory: a.service_subcategory,
    };
  }
  return buildBillingLedger(subs, { targetCurrency, accountMetaById });
}


// === R6.3b 同平台多账号查询 + 轻量原地编辑（自动落盘 field_history）===

export type EditableAccountField =
  | "display_name"
  | "login_identifier"
  | "password_value"
  | "original_login_id"
  | "recovery_key_single"
  | "account_region"
  | "kyc_identity_id"
  | "platform_uid"
  | "org_workspace_id"
  | "passkey_device"
  | "note";

export function getSiblingAccounts(
  accountId: string,
  profileId: "all" | string = "all",
): QuickAddAccountRecord[] {
  const target = vaultStore.quickAccounts.find((a) => a.id === accountId);
  if (!target) return [];
  const key = (target.platform_id || target.domain || "").toLowerCase();
  return vaultStore.quickAccounts.filter((a) => {
    if (a.lifecycle_status === "archived" || a.lifecycle_status === "deleted_upstream") return false;
    if (profileId !== "all" && a.profile_id !== profileId) return false;
    const k = (a.platform_id || a.domain || "").toLowerCase();
    return Boolean(key) && k === key;
  });
}

export function updateEntityField(
  accountId: string,
  field: EditableAccountField,
  nextValue: string,
): boolean {
  const idx = vaultStore.quickAccounts.findIndex((a) => a.id === accountId);
  if (idx < 0) return false;
  const prev = vaultStore.quickAccounts[idx];

  if (field === "note") {
    const oldNote = vaultStore.recoveryNotes[accountId] ?? "";
    if (oldNote === nextValue) return false;
    vaultStore.recoveryNotes = { ...vaultStore.recoveryNotes, [accountId]: nextValue };
    vaultStore.quickFieldHistory = [
      {
        id: `qfh_${Date.now().toString(36)}_note`,
        account_id: accountId,
        field_label: "运维备注",
        old_value: oldNote,
        new_value: nextValue,
        changed_at: new Date().toISOString(),
        kind: "note",
      },
      ...vaultStore.quickFieldHistory,
    ];
    return true;
  }

  const oldVal = String(prev[field] ?? "");
  if (oldVal === nextValue) return false;

  const prevAccounts = [...vaultStore.quickAccounts];
  const prevHistory = [...vaultStore.quickFieldHistory];
  const updated = [...vaultStore.quickAccounts];
  updated[idx] = { ...prev, [field]: nextValue };
  vaultStore.quickAccounts = updated;

  const labelMap: Record<Exclude<EditableAccountField, "note">, string> = {
    display_name: "账号称呼",
    login_identifier: "登录标识",
    password_value: "主密码",
    original_login_id: "原始登录名",
    recovery_key_single: "恢复密钥",
    account_region: "账号地区",
    kyc_identity_id: "实名档案",
    platform_uid: "平台 UID",
    org_workspace_id: "组织 ID",
    passkey_device: "Passkey 设备",
  };
  vaultStore.quickFieldHistory = [
    {
      id: `qfh_${Date.now().toString(36)}_${field}`,
      account_id: accountId,
      field_label: labelMap[field],
      old_value: oldVal,
      new_value: nextValue,
      changed_at: new Date().toISOString(),
      kind: field === "password_value" ? "password" : "note",
    },
    ...vaultStore.quickFieldHistory,
  ];
  if (hasTauriRuntime() && (field === "display_name" || field === "account_region")) {
    const epoch = sessionEpoch;
    void updateEntityFieldV6({
      entity_id: accountId,
      field_path: field === "account_region" ? "region_code" : "display_name",
      new_value: nextValue,
    }).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) {
          vaultStore.quickAccounts = prevAccounts;
          vaultStore.quickFieldHistory = prevHistory;
        }
      });
    });
  }
  return true;
}

export function updateRecoveryKeySingle(accountId: string, nextKey: string): boolean {
  const prevAccounts = [...vaultStore.quickAccounts];
  const prevHistory = [...vaultStore.quickFieldHistory];
  const trimmed = nextKey.trim();
  const ok = updateEntityField(accountId, "recovery_key_single", trimmed);
  if (ok && hasTauriRuntime() && trimmed.length > 0) {
    const epoch = sessionEpoch;
    void updateRecoveryKeySingleV6({
      entity_id: accountId,
      recovery_key: trimmed,
    }).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch) {
          vaultStore.quickAccounts = prevAccounts;
          vaultStore.quickFieldHistory = prevHistory;
        }
      });
    });
  }
  return ok;
}


// === R6.4 注册中心防撞车、模板保存、旧账号克隆、入库与邮箱账单同步 ===

export interface RegistrationDraftInput {
  platformId: string;
  platformName: string;
  domain: string;
  serviceDomain: ServiceDomain;
  serviceSubcategory: ServiceSubcategory;
  profileId: string;
  authMethod: "password" | "sso" | "phone_otp" | "email_otp" | "passkey";
  authProviderAccountId?: string;
  loginIdentifier: string;
  originalLoginId?: string;
  passwordValue: string;
  paymentMethodId?: string;
  billingCycle?: "monthly" | "quarterly" | "yearly" | "one_time";
  billingAmountMinor?: number;
  billingCurrency?: CurrencyCode;
  nextRenewalAt?: string;
  proxyNodeLabel?: string;
  billingAddress?: string;
  backupCodesRaw?: string;
  note?: string;
  clonedFromAccountId?: string;
  phoneLineType?: PhoneLineType;
  phoneEntityId?: string;
  kycIdentityId?: string;
  accountRegion?: string;
  platformUid?: string;
  orgWorkspaceId?: string;
  passkeyDevice?: string;
  recoveryKeySingle?: string;
  paymentPin?: string;
}

export interface RegistrationCollisionItem {
  id: string;
  level: "block" | "warn";
  kind:
    | "same_platform_duplicate"
    | "cross_profile"
    | "expired_card"
    | "password_reuse"
    | "voip_phone_blocked"
    | "kyc_identity_missing";
  title_zh: string;
  title_en: string;
  detail_zh: string;
  detail_en: string;
  sourceEntityId?: string;
  sourceLifecycle?: AccountLifecycleStatus;
}

const CARD_PROFILE_MAP: Record<string, { profileId: string; label: string; expired?: boolean; platformId?: string }> = {
  card_1: { profileId: "prof_main", label: "Mercury Visa •••• 4821", platformId: "mercury" },
  card_2: { profileId: "prof_main", label: "Brex Corporate MC •••• 9104", expired: true },
  card_3: { profileId: "prof_biz", label: "Wise Business •••• 3309" },
};

export function checkRegistrationCollisions(
  draft: RegistrationDraftInput,
): RegistrationCollisionItem[] {
  const issues: RegistrationCollisionItem[] = [];
  const login = draft.loginIdentifier.trim().toLowerCase();
  const pKey = (draft.platformId || draft.domain || "").toLowerCase();

  if (login && pKey) {
    const dup = vaultStore.quickAccounts.find((a) => {
      const ak = (a.platform_id || a.domain || "").toLowerCase();
      return ak === pKey && (a.login_identifier ?? "").trim().toLowerCase() === login;
    });
    if (dup) {
      const stateZh =
        dup.lifecycle_status === "archived"
          ? "已归档"
          : dup.lifecycle_status === "deleted_upstream"
            ? "已注销"
            : dup.lifecycle_status === "appealing"
              ? "申诉中"
              : "活跃";
      issues.push({
        id: `col_dup_${dup.id}`,
        level: "block",
        kind: "same_platform_duplicate",
        title_zh: `同平台${stateZh} · ${dup.display_name.slice(0, 10)}`,
        title_en: `Duplicate (${dup.lifecycle_status}) · ${dup.display_name.slice(0, 12)}`,
        detail_zh: `同平台${stateZh} · ${dup.display_name}`,
        detail_en: `Duplicate on platform (${dup.display_name}).`,
        sourceEntityId: dup.id,
        sourceLifecycle: dup.lifecycle_status,
      });
    }
  }

  if (draft.paymentMethodId) {
    const card = CARD_PROFILE_MAP[draft.paymentMethodId];
    if (card?.expired) {
      issues.push({
        id: `col_exp_${draft.paymentMethodId}`,
        level: "block",
        kind: "expired_card",
        title_zh: `扣款卡已过期 · ${card.label.slice(-9)}`,
        title_en: `Card expired · ${card.label.slice(-9)}`,
        detail_zh: `扣款卡已过期 · ${card.label}`,
        detail_en: `${card.label} expired.`,
        sourceEntityId: draft.paymentMethodId,
      });
    }
    if (card && draft.profileId && card.profileId !== draft.profileId) {
      issues.push({
        id: `col_xprof_${draft.paymentMethodId}`,
        level: "block",
        kind: "cross_profile",
        title_zh: `跨档案冲突 · 归属「${(vaultStore.profiles.find((p) => p.id === card.profileId)?.name ?? "主档案").slice(0, 6)}」`,
        title_en: `Cross-profile card conflict`,
        detail_zh: `${card.label} 归属其他档案`,
        detail_en: `${card.label} belongs to another profile.`,
        sourceEntityId: draft.paymentMethodId,
      });
    }
  }

  if (draft.authMethod === "password" && draft.passwordValue.trim().length >= 6) {
    const pwdMatch = vaultStore.quickAccounts.find(
      (a) => a.password_value && a.password_value === draft.passwordValue.trim(),
    );
    if (pwdMatch) {
      issues.push({
        id: `col_pwd_${pwdMatch.id}`,
        level: "warn",
        kind: "password_reuse",
        title_zh: `密码跨站复用 · ${pwdMatch.display_name.slice(0, 8)}`,
        title_en: `Reused password · ${pwdMatch.display_name.slice(0, 10)}`,
        detail_zh: `与「${pwdMatch.display_name}」同密`,
        detail_en: `Matches ${pwdMatch.display_name}.`,
        sourceEntityId: pwdMatch.id,
      });
    }
  }

  const spec = getPlatformSpec(draft.platformId) ?? resolvePlatformByDomainOrName(draft.domain);
  const constraints = spec?.verification_constraints;
  if (constraints?.non_voip_phone) {
    let resolvedLineType: PhoneLineType | undefined = draft.phoneLineType;
    if (!resolvedLineType && draft.phoneEntityId) {
      const hitSeed = vaultStore.seedPhones.find((ph) => ph.id === draft.phoneEntityId);
      if (hitSeed) resolvedLineType = hitSeed.phone_line_type;
    }
    if (resolvedLineType === "voip") {
      issues.push({
        id: `col_voip_${draft.platformId || "plat"}`,
        level: "block",
        kind: "voip_phone_blocked",
        title_zh: "禁止虚拟号 · 须换实体 SIM",
        title_en: "VoIP blocked · use SIM",
        detail_zh: "该平台拒收 VoIP 号，请改用实体 SIM",
        detail_en: "Platform rejects VoIP numbers; use physical SIM.",
      });
    }
  }

  if (constraints?.real_name_kyc && !draft.kycIdentityId) {
    issues.push({
      id: `col_kyc_${draft.platformId || "plat"}`,
      level: "warn",
      kind: "kyc_identity_missing",
      title_zh: "建议关联实名身份档案",
      title_en: "Link KYC identity profile",
      detail_zh: "该平台涉及实名核验，建议绑定身份档案",
      detail_en: "Platform requires real-name KYC; link an identity.",
    });
  }

  return issues;
}

export function deriveDraftFromAccount(accountId: string): Partial<RegistrationDraftInput> | null {
  const src = vaultStore.quickAccounts.find((a) => a.id === accountId);
  if (!src) return null;
  return {
    profileId: src.profile_id,
    loginIdentifier: src.login_identifier,
    paymentMethodId: src.payment_method_id,
    authMethod: src.auth_method === "sso" ? "password" : src.auth_method,
    passwordValue: "",
    clonedFromAccountId: src.id,
  };
}

export function saveRegistrationTemplate(input: {
  name: string;
  profile_id: string;
  enabled_fields?: RegisterFieldKey[];
  card_id?: string;
  proxy_id?: string;
}): RegistrationTemplate {
  const now = new Date().toISOString();
  return upsertRegistrationTemplate({
    id: `tpl_${Date.now().toString(36)}`,
    name: input.name.trim(),
    profile_id: input.profile_id,
    enabled_fields: input.enabled_fields ?? ["email", "password"],
    preset_bindings: {
      card_id: input.card_id,
      proxy_id: input.proxy_id,
    },
    created_at: now,
    updated_at: now,
  });
}

export function commitQuickRegistration(draft: RegistrationDraftInput): QuickAddAccountRecord {
  const now = new Date().toISOString();
  const id = `acc_reg_${Date.now().toString(36)}`;
  const backupCodes = (draft.backupCodesRaw ?? "")
    .split(/[\r\n,;]+/)
    .map((x) => x.trim())
    .filter((x) => x.length >= 4)
    .map((code) => ({ code, used: false }));

  const record: QuickAddAccountRecord = {
    id,
    profile_id: draft.profileId || "prof_main",
    platform_id: draft.platformId || "custom",
    display_name: draft.platformName.trim() || draft.domain || "New Account",
    domain: draft.domain.trim(),
    service_domain: draft.serviceDomain,
    service_subcategory: draft.serviceSubcategory,
    auth_method: draft.authMethod,
    auth_provider_account_id: draft.authMethod === "sso" ? draft.authProviderAccountId : undefined,
    login_identifier: draft.loginIdentifier.trim(),
    original_login_id: draft.originalLoginId?.trim() || undefined,
    password_value: draft.authMethod === "password" ? draft.passwordValue : undefined,
    password_hmac: draft.authMethod === "password" ? `hmac_${id}` : undefined,
    lifecycle_status: "active",
    payment_method_id: draft.paymentMethodId || undefined,
    linked_payment_profile_id: draft.paymentMethodId ? CARD_PROFILE_MAP[draft.paymentMethodId]?.profileId : undefined,
    backup_codes: backupCodes.length > 0 ? backupCodes : undefined,
    account_region: draft.accountRegion?.trim() || undefined,
    kyc_identity_id: draft.kycIdentityId?.trim() || undefined,
    platform_uid: draft.platformUid?.trim() || undefined,
    org_workspace_id: draft.orgWorkspaceId?.trim() || undefined,
    passkey_device: draft.passkeyDevice?.trim() || undefined,
    recovery_key_single: draft.recoveryKeySingle?.trim() || undefined,
    last_used_at: now,
    use_count: 1,
    created_at: now,
  };

  vaultStore.quickAccounts = [record, ...vaultStore.quickAccounts];
  if (draft.note?.trim()) {
    vaultStore.recoveryNotes = { ...vaultStore.recoveryNotes, [id]: draft.note.trim() };
  }
  if (draft.paymentPin?.trim()) {
    vaultStore.paymentPins = { ...vaultStore.paymentPins, [id]: draft.paymentPin.trim() };
  }

  if (draft.billingAmountMinor && draft.billingAmountMinor > 0) {
    upsertSubscription({
      id: `sub_${id}`,
      account_id: id,
      platform_id: record.platform_id,
      service_domain: record.service_domain,
      service_subcategory: record.service_subcategory,
      label: record.display_name,
      cycle: draft.billingCycle ?? "monthly",
      amount_minor: draft.billingAmountMinor,
      currency: draft.billingCurrency ?? "USD",
      payment_method_id: draft.paymentMethodId || "card_1",
      next_renewal_at: draft.nextRenewalAt ? `${draft.nextRenewalAt}T00:00:00.000Z` : new Date(Date.now() + 30 * 86400_000).toISOString(),
      auto_renew: true,
      status: "active",
    });
  }

  return record;
}

const PREVIEW_MAIL_BILLING: Record<string, MailBillingMetadata> = {
  mail_spotify_bill: {
    mailId: "mail_spotify_bill",
    platformId: "spotify",
    platformName: "Spotify Premium",
    domain: "spotify.com",
    serviceDomain: "media",
    serviceSubcategory: "music",
    amountMinor: 1199,
    currency: "USD",
    cycle: "monthly",
    nextRenewalAt: "2027-01-09T00:00:00.000Z",
    paymentMethodId: "card_1",
  },
};

export function getMailBillingMetadata(mailId: string): MailBillingMetadata | null {
  const row = vaultStore.mailMessages.find((m) => m.message.id === mailId);
  if (row) {
    const body =
      vaultStore.mailSelectedBody?.message_id === mailId ? vaultStore.mailSelectedBody : null;
    const derived = deriveMailBillingMetadataFromMessage(row.message, body);
    if (derived) return derived;
  }
  return !hasTauriRuntime() ? (PREVIEW_MAIL_BILLING[mailId] ?? null) : null;
}

/** 向 Rust 单事务写入邮箱账单建壳并绑定可逆批次 Undo 句柄。 */
function createMailBillingSyncUndo(
  mailId: string,
  meta: MailBillingMetadata,
  revertLocal: () => void,
): () => void {
  let undone = false;
  let syncPromise: Promise<{ undo_handle: string } | null> | null = null;
  if (hasTauriRuntime()) {
    const epoch = sessionEpoch;
    const hasPm = vaultStore.entities.some((e) => e.id === meta.paymentMethodId);
    const activeProf = vaultStore.activeProfileId !== "all" ? vaultStore.activeProfileId : undefined;
    syncPromise = syncMailBillingAndCreateAccountV6({
      mail_message_id: mailId,
      account_name: meta.platformName,
      platform_id: meta.platformId,
      domain: meta.domain,
      service_domain: meta.serviceDomain,
      service_subcategory: meta.serviceSubcategory,
      cycle: meta.cycle,
      amount_minor: meta.amountMinor,
      currency: meta.currency,
      next_renewal_at: meta.nextRenewalAt,
      auto_renew: true,
      ...(hasPm ? { payment_method_id: meta.paymentMethodId } : {}),
      ...(activeProf ? { profile_id: activeProf } : {}),
    }).catch((err) => {
      reportV6WriteFailure(err, () => {
        if (epoch === sessionEpoch && !undone) revertLocal();
      });
      return null;
    });
  }
  return () => {
    undone = true;
    revertLocal();
    if (hasTauriRuntime() && syncPromise) {
      const epoch = sessionEpoch;
      void syncPromise.then(async (res) => {
        if (!res?.undo_handle || epoch !== sessionEpoch) return;
        await invokeCommand<ImportRollbackBatchResponse>("vault_import_rollback_batch", {
          request: { batch_id: res.undo_handle },
        });
      }).catch((err) => {
        reportV6WriteFailure(err);
      });
    }
  };
}

export function syncMailBillingToLedger(mailId: string): { undo: () => void; label: string } | null {
  const meta = getMailBillingMetadata(mailId);
  if (!meta) return null;

  const prevSubs = [...vaultStore.subscriptions];
  const prevSynced = [...vaultStore.syncedMailIds];

  const existingAcc = vaultStore.quickAccounts.find(
    (a) => a.platform_id === meta.platformId || a.domain === meta.domain,
  );
  const accountId = existingAcc?.id ?? `acc_mail_${meta.platformId}`;

  upsertSubscription({
    id: `sub_mail_${meta.platformId}`,
    account_id: accountId,
    platform_id: meta.platformId,
    service_domain: meta.serviceDomain,
    service_subcategory: meta.serviceSubcategory,
    label: meta.platformName,
    cycle: meta.cycle,
    amount_minor: meta.amountMinor,
    currency: meta.currency,
    payment_method_id: meta.paymentMethodId,
    next_renewal_at: meta.nextRenewalAt,
    auto_renew: true,
    status: "active",
  });

  if (!vaultStore.syncedMailIds.includes(mailId)) {
    vaultStore.syncedMailIds = [...vaultStore.syncedMailIds, mailId];
  }
  const undo = createMailBillingSyncUndo(mailId, meta, () => {
    vaultStore.subscriptions = prevSubs;
    vaultStore.syncedMailIds = prevSynced;
  });

  return {
    label: `${meta.platformName} ($${(meta.amountMinor / 100).toFixed(2)}/月)`,
    undo,
  };
}

function extractSenderHost(fromAddr: string): string {
  const raw = (fromAddr || "").trim().toLowerCase();
  const at = raw.lastIndexOf("@");
  if (at < 0) return "";
  const host = raw.slice(at + 1).replace(/>.*$/, "").trim();
  const parts = host.split(".");
  return parts.length >= 2 ? parts.slice(-2).join(".") : host;
}

/** R6.5a 邮箱未纳管漏录单一事实源（供左栏待审计数与右侧 MailAssetBridge 共同消费） */
export function getUnmanagedMailSummary(): { count: number; items: MailMessage[] } {
  const pool =
    vaultStore.mailMessages.length > 0
      ? vaultStore.mailMessages
      : !hasTauriRuntime()
        ? createPreviewMailMessages()
        : [];
  const managedKeys = new Set<string>();
  for (const acc of vaultStore.quickAccounts) {
    if (acc.lifecycle_status === "deleted_upstream") continue;
    if (acc.platform_id) managedKeys.add(acc.platform_id.toLowerCase());
    if (acc.domain) managedKeys.add(acc.domain.toLowerCase());
  }

  const seenPlatform = new Set<string>();
  const items: MailMessage[] = [];
  for (const row of pool) {
    const msg = row.message;
    const fromAddr =
      msg.from && typeof msg.from === "object"
        ? String((msg.from as { address?: unknown }).address ?? "")
        : "";
    const host = extractSenderHost(fromAddr);
    if (!host) continue;
    const spec = resolvePlatformByDomainOrName(host) ?? resolvePlatformByDomainOrName(msg.subject);
    const pid = spec?.id?.toLowerCase() ?? "";
    const dom = (spec?.domains[0] ?? host).toLowerCase();
    const isManaged = (pid && managedKeys.has(pid)) || (dom && managedKeys.has(dom));
    const dedupeKey = pid || dom;
    if (!isManaged && dedupeKey && !seenPlatform.has(dedupeKey)) {
      seenPlatform.add(dedupeKey);
      items.push(msg);
    }
  }
  return { count: items.length, items };
}

export interface AtomicMailBillingSyncResult {
  account: QuickAddAccountRecord;
  subscription: SubscriptionBilling;
  createdAccount: boolean;
  label: string;
  undo: () => void;
}

/** R6.5a 账单邮件原子入库记账：若平台尚未入库，单次原子创建账号壳（needs_credentials=true）+ 订阅账单，支持 100% 原子 Undo */
export function syncMailBillingAndCreateAccount(mailId: string): AtomicMailBillingSyncResult | null {
  const meta = getMailBillingMetadata(mailId);
  if (!meta) return null;

  const prevAccounts = [...vaultStore.quickAccounts];
  const prevEntities = [...vaultStore.entities];
  const prevSubs = [...vaultStore.subscriptions];
  const prevSynced = [...vaultStore.syncedMailIds];

  let existingAcc = vaultStore.quickAccounts.find(
    (a) =>
      a.lifecycle_status !== "deleted_upstream" &&
      (a.platform_id.toLowerCase() === meta.platformId.toLowerCase() ||
        a.domain.toLowerCase() === meta.domain.toLowerCase()),
  );
  let createdAccount = false;

  if (!existingAcc) {
    const nowIso = new Date().toISOString();
    const nowMs = Date.now();
    const accId = `acc_mail_${meta.platformId}`;
    existingAcc = {
      id: accId,
      profile_id: vaultStore.activeProfileId !== "all" ? vaultStore.activeProfileId : "prof_main",
      platform_id: meta.platformId,
      display_name: meta.platformName,
      domain: meta.domain,
      service_domain: meta.serviceDomain,
      service_subcategory: meta.serviceSubcategory,
      auth_method: "password",
      login_identifier:
        vaultStore.mailMessages.find((m) => m.message.id === mailId)?.message.to_addresses?.[0] ??
        (!hasTauriRuntime() ? "ops@us-core.io" : ""),
      lifecycle_status: "active",
      payment_method_id: meta.paymentMethodId,
      needs_credentials: true,
      last_used_at: nowIso,
      use_count: 1,
      created_at: nowIso,
    };
    vaultStore.quickAccounts = [existingAcc, ...vaultStore.quickAccounts];
    vaultStore.entities = [
      {
        id: accId,
        entity_type: "platform_account",
        display_name: meta.platformName,
        status: "normal",
        risk_weight_max: 0,
        updated_at: nowMs,
      },
      ...vaultStore.entities,
    ];
    createdAccount = true;
  }

  const subscription = upsertSubscription({
    id: `sub_mail_${meta.platformId}`,
    account_id: existingAcc.id,
    platform_id: meta.platformId,
    service_domain: meta.serviceDomain,
    service_subcategory: meta.serviceSubcategory,
    label: meta.platformName,
    cycle: meta.cycle,
    amount_minor: meta.amountMinor,
    currency: meta.currency,
    payment_method_id: meta.paymentMethodId,
    next_renewal_at: meta.nextRenewalAt,
    auto_renew: true,
    status: "active",
  });

  if (!vaultStore.syncedMailIds.includes(mailId)) {
    vaultStore.syncedMailIds = [...vaultStore.syncedMailIds, mailId];
  }
  const undo = createMailBillingSyncUndo(mailId, meta, () => {
    vaultStore.quickAccounts = prevAccounts;
    vaultStore.entities = prevEntities;
    vaultStore.subscriptions = prevSubs;
    vaultStore.syncedMailIds = prevSynced;
  });

  return {
    account: existingAcc,
    subscription,
    createdAccount,
    label: `${meta.platformName} ($${(meta.amountMinor / 100).toFixed(2)}/月)`,
    undo,
  };
}

function createPreviewMailChannels(): MailChannelView[] {
  const now = Date.now();
  return [
    {
      channel: {
        id: "ch_ops",
        mailbox_entity_id: "mb_ops",
        protocol: "imap_readonly",
        host: "imap.us-core.io",
        port: 993,
        tls_mode: "implicit_tls",
        username: "ops@us-core.io",
        folder: "INBOX",
        last_uid: 412,
        sync_status: "idle",
        last_sync_at: now - 120_000,
        cache_days: 90,
        channel_version: 1,
        cred_format_version: 1,
        cred_version: 1,
        reauth_required: false,
        created_at: now - 86_400_000,
        updated_at: now - 60_000,
      },
      mailbox_address: "ops@us-core.io",
      mailbox_group_ids: ["prof_biz"],
      proxy_name: "LA-01 Direct",
      proxy_missing_warning: false,
      proxy_egress_private_ip_blocked: false,
      bound_account_count: 6,
    },
    {
      channel: {
        id: "ch_personal",
        mailbox_entity_id: "mb_personal",
        protocol: "gmail_oauth2",
        tls_mode: "implicit_tls",
        username: "alex@personal.dev",
        folder: "INBOX",
        last_uid: 188,
        sync_status: "idle",
        last_sync_at: now - 300_000,
        cache_days: 90,
        channel_version: 1,
        cred_format_version: 1,
        cred_version: 1,
        reauth_required: false,
        created_at: now - 86_400_000,
        updated_at: now - 60_000,
      },
      mailbox_address: "alex@personal.dev",
      mailbox_group_ids: ["prof_main"],
      proxy_missing_warning: false,
      proxy_egress_private_ip_blocked: false,
      bound_account_count: 3,
    },
  ];
}

function createPreviewMailMessages(): MailMessageListItem[] {
  const now = Date.now();
  return [
    {
      message: {
        id: "mail_figma_otp",
        mailbox_entity_id: "mb_ops",
        remote_uid: "u412",
        folder: "INBOX",
        from: { name: "Figma", address: "no-reply@figma.com" },
        to_addresses: ["ops@us-core.io"],
        subject: "Verify your Figma workspace · Code 649218",
        received_at: now - 180_000,
        event_class: "verification_code",
        extracted_summary: { summary_text: "OTP 649 218" },
        verification_expires_at: now + 600_000,
        link_status: "unmatched",
        is_read: false,
        created_at: now - 180_000,
      },
      channel_id: "ch_ops",
      blocked_resource_count: 0,
      otp_active: true,
      otp_masked_hint: "649 218",
    },
    {
      message: {
        id: "mail_spotify_bill",
        mailbox_entity_id: "mb_ops",
        remote_uid: "u411",
        folder: "INBOX",
        from: { name: "Spotify Billing", address: "billing@spotify.com" },
        to_addresses: ["ops@us-core.io"],
        subject: "Your Spotify Premium receipt · $11.99 / mo",
        received_at: now - 3_600_000,
        event_class: "billing_receipt",
        link_status: "unmatched",
        is_read: false,
        created_at: now - 3_600_000,
      },
      channel_id: "ch_ops",
      blocked_resource_count: 1,
      otp_active: false,
    },
    {
      message: {
        id: "mail_gh_otp",
        mailbox_entity_id: "mb_ops",
        remote_uid: "u410",
        folder: "INBOX",
        from: { name: "GitHub", address: "noreply@github.com" },
        to_addresses: ["ops@us-core.io"],
        subject: "[GitHub] Sudo verification code 482910",
        received_at: now - 7_200_000,
        event_class: "verification_code",
        extracted_summary: { summary_text: "OTP 482 910" },
        link_status: "linked",
        linked_platform_ids: ["acc_gh"],
        is_read: true,
        created_at: now - 7_200_000,
      },
      channel_id: "ch_ops",
      blocked_resource_count: 0,
      otp_active: true,
      otp_masked_hint: "482 910",
    },
    {
      message: {
        id: "mail_cf_appeal",
        mailbox_entity_id: "mb_ops",
        remote_uid: "u409",
        folder: "INBOX",
        from: { name: "Cloudflare Trust & Safety", address: "support@cloudflare.com" },
        to_addresses: ["ops@us-core.io"],
        subject: "Ticket #CF-99214: Edge zone ownership verification update",
        received_at: now - 28_800_000,
        event_class: "appeal_update",
        link_status: "linked",
        linked_platform_ids: ["acc_cf"],
        is_read: true,
        created_at: now - 28_800_000,
      },
      channel_id: "ch_ops",
      blocked_resource_count: 0,
      otp_active: false,
    },
    {
      message: {
        id: "mail_oai_notice",
        mailbox_entity_id: "mb_personal",
        remote_uid: "u188",
        folder: "INBOX",
        from: { name: "OpenAI", address: "noreply@openai.com" },
        to_addresses: ["alex@personal.dev"],
        subject: "New API key created in your OpenAI organization",
        received_at: now - 43_200_000,
        event_class: "account_notice",
        link_status: "linked",
        linked_platform_ids: ["acc_openai"],
        is_read: true,
        created_at: now - 43_200_000,
      },
      channel_id: "ch_personal",
      blocked_resource_count: 0,
      otp_active: false,
    },
  ];
}

function getPreviewMailBody(messageId: string): MailSanitizedBodyResponse {
  const bodies: Record<string, { html: string; plain: string }> = {
    mail_figma_otp: {
      html: `<div style="font-family:sans-serif;line-height:1.6"><p>Hi there,</p><p>Use the verification code below to finish setting up your <b>Figma</b> workspace for <code>ops@us-core.io</code>:</p><p style="font-size:22px;font-weight:700;letter-spacing:4px">649 218</p><p>This code expires in 10 minutes.</p></div>`,
      plain: "Use verification code 649 218 to finish setting up your Figma workspace for ops@us-core.io.",
    },
    mail_spotify_bill: {
      html: `<div style="font-family:sans-serif;line-height:1.6"><p><b>Spotify Premium Individual</b></p><p>Amount paid: <b>$11.99 USD</b> (Monthly recurring)</p><p>Payment method: Mercury Visa •••• 4821</p><p>Next renewal date: <b>2027-01-09</b></p></div>`,
      plain: "Spotify Premium Individual receipt: $11.99 / mo on Mercury Visa 4821, next renewal 2027-01-09.",
    },
    mail_gh_otp: {
      html: `<div style="font-family:sans-serif;line-height:1.6"><p>Your GitHub Enterprise sudo verification code is <b>482 910</b>.</p></div>`,
      plain: "Your GitHub Enterprise sudo verification code is 482 910.",
    },
    mail_cf_appeal: {
      html: `<div style="font-family:sans-serif;line-height:1.6"><p>Your Cloudflare Enterprise zone verification ticket #CF-99214 has been received and assigned to Trust &amp; Safety.</p></div>`,
      plain: "Cloudflare ticket #CF-99214 received.",
    },
    mail_oai_notice: {
      html: `<div style="font-family:sans-serif;line-height:1.6"><p>A new scoped API key was created in your OpenAI organization.</p></div>`,
      plain: "A new scoped API key was created in your OpenAI organization.",
    },
  };
  const hit = bodies[messageId] ?? { html: "<p>Message preview</p>", plain: "Message preview" };
  return {
    message_id: messageId,
    sanitized_html: hit.html,
    plain_preview: hit.plain,
    blocked_resource_count: messageId === "mail_spotify_bill" ? 1 : 0,
    blocked_items: messageId === "mail_spotify_bill" ? [{ kind: "remote_image", count: 1 }] : [],
    extracted_signals: { otp_present: messageId.includes("otp"), confirm_links_redacted: [], ticket_numbers: [], error_codes: [] },
    sanitized_html_sha256: "preview_sha256",
    remote_image_count: messageId === "mail_spotify_bill" ? 1 : 0,
  };
}


// ============================================================================
// Phase 3 · v6.1 状态编排层（其余纯 IPC 桥接与类型均由 ../ipc/v6Bridge 透出）
// ============================================================================

export async function listProfilesV6(limit = 200): Promise<V6ProfileListResponse> {
  if (!hasTauriRuntime()) {
    return {
      profiles: vaultStore.profiles.map((p) => ({
        id: p.id, name: p.name, is_default: p.is_default,
        default_currency: p.default_currency, accent_color: p.accent_color ?? null,
        updated_at: new Date().toISOString(),
      })),
    };
  }
  const epoch = sessionEpoch;
  const res = await v6ListProfiles(limit);
  if (epoch === sessionEpoch) vaultStore.profiles = (res.profiles ?? []).map(mapV6ProfileItem);
  return res;
}

export async function listEssentialsV6(limit = 200): Promise<V6EssentialListResponse> {
  if (!hasTauriRuntime()) {
    return {
      essentials: vaultStore.essentials.map((e) => ({
        id: e.id, profile_id: e.profile_id, kind: e.kind, label: e.label, pinned_home: e.pinned_home,
      })),
    };
  }
  const epoch = sessionEpoch;
  const res = await v6ListEssentials(limit);
  if (epoch === sessionEpoch) vaultStore.essentials = (res.essentials ?? []).map(mapV6EssentialItem);
  return res;
}

export async function listSubscriptionsV6(limit = 200): Promise<V6SubscriptionListResponse> {
  if (!hasTauriRuntime()) {
    return {
      subscriptions: vaultStore.subscriptions.map((s) => ({
        id: s.id, account_id: s.account_id, payment_method_id: s.payment_method_id ?? null,
        cycle: s.cycle, amount_minor: s.amount_minor, currency: s.currency,
        next_renewal_at: s.next_renewal_at ?? null, auto_renew: s.auto_renew,
        status: s.status, source_mail_id: null,
      })),
    };
  }
  const epoch = sessionEpoch;
  const res = await v6ListSubscriptions(limit);
  if (epoch === sessionEpoch) vaultStore.subscriptions = (res.subscriptions ?? []).map(mapV6SubscriptionItem);
  return res;
}

export async function listRegistrationTemplatesV6(limit = 200): Promise<V6TemplateListResponse> {
  if (!hasTauriRuntime()) {
    return {
      templates: vaultStore.registrationTemplates.map((t) => ({
        id: t.id, name: t.name, profile_id: t.profile_id ?? null,
        enabled_fields_json: JSON.stringify(t.enabled_fields ?? []),
        preset_bindings_json: JSON.stringify(t.preset_bindings ?? {}),
        source_account_id: t.source_account_id ?? null,
      })),
    };
  }
  const epoch = sessionEpoch;
  const res = await v6ListRegistrationTemplates(limit);
  if (epoch === sessionEpoch) vaultStore.registrationTemplates = (res.templates ?? []).map(mapV6TemplateItem);
  return res;
}

export async function setCustomFxRatesV6(rates: Record<string, string>): Promise<V6CapabilityAck> {
  if (!hasTauriRuntime()) {
    vaultStore.customFxRates = { ...rates };
    return { capability: "vault_set_custom_fx_rates", implemented: true };
  }
  const res = await v6SetCustomFxRates(rates);
  vaultStore.customFxRates = { ...rates };
  return res;
}

export async function setMaskingModeV6(mode: V6RustMaskingMode): Promise<V6MaskingModeResponse> {
  if (!hasTauriRuntime()) {
    const blocked = mode === "full";
    vaultStore.v6MaskingPrivateCopyBlocked = blocked;
    vaultStore.v6MaskingRevealBlocked = blocked;
    return { mode, private_copy_blocked: blocked, reveal_blocked: blocked };
  }
  const res = await v6SetMaskingMode(mode);
  vaultStore.v6MaskingPrivateCopyBlocked = res.private_copy_blocked;
  vaultStore.v6MaskingRevealBlocked = res.reveal_blocked;
  return res;
}

export async function runSecurityAuditV6(): Promise<VaultSecurityStatus | null> {
  if (!hasTauriRuntime()) return vaultStore.securityStatus;
  const status = await v6RunSecurityAudit();
  vaultStore.securityStatus = status;
  setSecurityStatus(status);
  return status;
}

export async function updateLifecyclePrefsV6(
  request: V6LifecyclePrefsRequest,
): Promise<V6LifecyclePrefsResponse> {
  if (!hasTauriRuntime()) {
    appState.closeAction = request.close_action;
    appState.backgroundBlurShield = request.background_blur_shield;
    appState.lockOnMinimize = request.lock_on_minimize;
    return { ...request };
  }
  const res = await v6UpdateLifecyclePrefs(request);
  appState.closeAction = res.close_action === "lock_quit" ? "lock_quit" : "tray";
  appState.backgroundBlurShield = res.background_blur_shield;
  appState.lockOnMinimize = res.lock_on_minimize;
  return res;
}

registerV6CryptoLockedHook(() => {
  doResetStore();
});

registerMaskingModeSyncHandler((mode) => {
  if (!hasTauriRuntime()) return;
  void setMaskingModeV6(toRustV6MaskingMode(mode)).catch((err) => {
    reportV6WriteFailure(err, () => {
      setMaskingMode(mode === "full" ? "head_tail" : "full", { skipIpc: true });
    });
  });
});

registerNativeClipboardClearHandler(async () => {
  if (!hasTauriRuntime()) return;
  await clearClipboardNowV6().catch(() => undefined);
});
