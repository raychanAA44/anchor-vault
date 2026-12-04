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
} from "../types";
import { appState, setPendingCount, setSecurityStatus, showToast } from "./appState.svelte";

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
        message: typeof e.message === "string" ? e.message : "IPC 调用失败",
        ...(typeof e.detail === "string" ? { detail: e.detail } : {}),
      };
    }
    if (typeof e.message === "string") {
      return { code: "internal", message: e.message };
    }
  }
  if (typeof err === "string") return { code: "internal", message: err };
  if (err instanceof Error) return { code: "internal", message: err.message };
  return { code: "internal", message: "未知 IPC 错误" };
}

function previewRejected(): IpcError {
  return {
    code: "not_implemented",
    message: "预览模式·非持久化：请在桌面端 Tauri 内运行以读写真实保险库",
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
    if (toastLabel) showToast(`${toastLabel} · ${res.ttl_secs}s`);
    if (res.usage_event_id && vaultStore.initialized) {
      void refreshOverview().catch(() => {});
    }
    return res;
  }

  reset(): void {
    doResetStore();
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
    if (query.only_archived) vaultStore.archivedEntities = page.items ?? [];
    else if (!query.include_archived) vaultStore.entities = page.items ?? [];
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
    try {
      await listMailChannels().catch(() => {});
    } catch { /* 保持通道列表空态 */ }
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
    try {
      await listMailChannels().catch(() => {});
    } catch { /* 保持通道列表空态 */ }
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

export async function markMailRead(request: MarkMailReadRequest): Promise<boolean> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return false;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    await invokeCommand<unknown>("vault_mark_mail_read", { request });
    if (epoch !== sessionEpoch) return false;
    return true;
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
    return res;
  });
}

export async function createAppealFromMail(request: CreateAppealFromMailRequest): Promise<unknown> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<unknown>("vault_create_appeal_from_mail", { request });
    if (epoch !== sessionEpoch) return null;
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
    }
    return saved;
  });
}

export async function upsertEntity(request: UpsertEntityRequest): Promise<Entity> {
  return withLoading(async () => invokeCommand<Entity>("vault_upsert_entity", { request }));
}

export async function deleteEntity(request: DeleteEntityRequest): Promise<DeleteEntityResponse> {
  return withLoading(async () =>
    invokeCommand<DeleteEntityResponse>("vault_delete_entity", { request }),
  );
}

export async function restoreEntity(request: RestoreEntityRequest): Promise<Entity> {
  return withLoading(async () =>
    invokeCommand<Entity>("vault_restore_entity", { request }),
  );
}

export async function upsertEdge(request: UpsertEdgeRequest): Promise<Edge> {
  return withLoading(async () => invokeCommand<Edge>("vault_upsert_edge", { request }));
}

export async function deleteEdge(request: DeleteEdgeRequest): Promise<DeleteEdgeResponse> {
  return withLoading(async () =>
    invokeCommand<DeleteEdgeResponse>("vault_delete_edge", { request }),
  );
}

export async function rebindEdge(request: RebindEdgeRequest): Promise<RebindEdgeResponse> {
  return withLoading(async () =>
    invokeCommand<RebindEdgeResponse>("vault_rebind_edge", { request }),
  );
}

export async function rollbackField(
  request: RollbackFieldRequest,
): Promise<RollbackFieldResponse> {
  return withLoading(async () =>
    invokeCommand<RollbackFieldResponse>("vault_rollback_field", { request }),
  );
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
  return withLoading(async () =>
    invokeCommand<CommitRegistrationResponse>("vault_commit_registration", { request }),
  );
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
      await listStagingProposals({}).catch(() => undefined);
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
      await listStagingProposals({}).catch(() => undefined);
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
    syncPending(0);
    setSecurityStatus(null);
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
    vaultStore.entities = entitiesPage.items ?? [];
    vaultStore.groups = groups ?? [];
    vaultStore.stagingProposals = stagingPage.items ?? [];
    vaultStore.stagingTotal = stagingPage.total ?? vaultStore.stagingProposals.length;
    vaultStore.stagingNextCursor = stagingPage.next_cursor ?? null;
    vaultStore.initialized = true;
    vaultStore.error = null;
    setSecurityStatus(securityStatus);
    syncPending(vaultStore.stagingTotal);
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
  vaultStore.error = null;
  vaultStore.initialized = false;
  vaultStore.loading = false;
  appState.settingsOpen = false;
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
