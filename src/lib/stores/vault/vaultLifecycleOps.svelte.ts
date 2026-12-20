/** Anchor Vault · 信封/铸造/解锁/锁定/轮换/快照/备份/导入/同步与安全偏好动作。 */
import { hasTauriRuntime, sessionEpoch, vaultStore, invokeCommand, withLoading, notePreviewEmpty } from "./coreState.svelte";
import type { AddressFingerprintRequest, AddressFingerprintResponse, DatabaseInitResult, ActivityHeartbeatResponse, CheckPassphraseStrengthResponse, ForgeMasterKeyRequest, ForgeMasterKeyResponse, LockVaultResult, PrivateCopyRequest, PrivateCopyResponse, RotatePassphraseRequest, RotatePassphraseResponse, SecurityPrefs, UnlockVaultRequest, UnlockVaultResult, VaultEnvelopeProbeResponse, VaultEnvelopeInfo, PrepareRotationChallengeResponse, VaultRotateMasterKeyRequest, VaultRotateMasterKeyResponse, VaultUnlockWithRecoveryRequest, CreateSnapshotRequest, CreateSnapshotResponse, ListSnapshotsResponse, RollbackSnapshotRequest, RollbackSnapshotResponse, ExportAvBackupRequest, ExportAvBackupResponse, RestoreAvBackupRequest, RestoreAvBackupResponse, RunColdGcResponse, ExportPortableArchiveRequest, ExportPortableArchiveResponse, ExportOfflineCapsuleRequest, ExportOfflineCapsuleResponse, BackfillPasswordHmacResponse, CheckPasswordCollisionRequest, CheckPasswordCollisionResponse, ConsoleDiffItem, ConsoleRunRequest, ConsoleRunResponse, GeneratePatternPasswordRequest, GeneratePatternPasswordResponse, LocalToolRequest, LocalToolResponse, PasswordPatternSummary, ProbeOllamaResponse, UpsertPasswordPatternRequest, PickFileRequest, SaveFileRequest, PickFolderRequest, PickPathResponse, RevealInFolderRequest, RevealInFolderResponse, ImportProbeRequest, ImportProbeResponse, ImportPreviewRequest, ImportPreviewResponse, ImportCommitRequest, ImportCommitResponse, ListImportBatchesResponse, ImportRollbackBatchRequest, ImportRollbackBatchResponse, ExportFailedImportCsvRequest, ExportFailedImportCsvResponse, WriteImportTemplateRequest, WriteImportTemplateResponse, SyncConfigDto, UpdateSyncConfigRequest, SyncPeerDto, ListSyncPeersResponse, TrustSyncPeerRequest, SyncDeltaExportResponse, SyncScanApplyResponse, SyncConflictEntityIdsResponse } from "../../types";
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
