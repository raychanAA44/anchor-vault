//! 应用运行时状态：数据目录、SQLCipher 单真源会话与内存邻接索引。
//!
//! Phase 1A 起彻底退役 V0.1「加密热存储 + 内存图谱」双轨：
//! * `Locked` 态不持有任何数据库/冷块句柄，也绝不开库；
//! * `Unlocked` 态持有 SQLCipher 连接、冷块存储与只读邻接索引；
//! * `lock()` 丢弃整个会话，`ColdStore` 的 `Drop` 负责清零冷块子密钥。
//!
//! Phase 1B 起启动态恒为 `Locked`：只有 `vault_unlock` / `vault_forge_master_key`
//! 成功后才装载会话。`vault.envelope` 仅包裹 32 字节 RootKey，口令轮换只重包裹
//! 同一 RootKey，绝不改写 `vault.db` 或冷块文件。

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::json;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::core::backup::{avbackup, capsule_export, snapshot};
use crate::core::clipboard;
use crate::core::crypto::{
    self, MailCredentialKey, PwdHmacKey, VaultMasterKeys, DEFAULT_ARGON2_ITERATIONS,
    DEFAULT_ARGON2_MEMORY_KIB, DEFAULT_ARGON2_PARALLELISM, KEY_LEN, SALT_LEN,
};
use crate::core::entities::MailChannelProtocol;
use crate::core::storage::cold::ColdStore;
use crate::core::storage::envelope::{
    self, EnvelopeError, VaultEnvelope, VaultProcessLock, ENVELOPE_FILE,
};
#[cfg(any(debug_assertions, test))]
use crate::core::storage::keys::VaultKeys;
use crate::core::storage::sqlcipher::repo;
use crate::core::storage::sqlcipher::{DbError, SqlCipherDb};
use crate::ipc::{
    Argon2Params, CapsuleExcludedSensitiveCounts, CreateSnapshotRequest,
    CreateSnapshotResponse, EnvelopeFormatVersion, EnvelopeStatus, ExportAvBackupRequest,
    ExportAvBackupResponse, ExportOfflineCapsuleRequest, ExportOfflineCapsuleResponse,
    ExportPortableArchiveRequest, ExportPortableArchiveResponse, IpcError, ListSnapshotsResponse,
    LockVaultResult, PrepareRotationChallengeResponse, RecoveryPhraseChallenge,
    RecoverySlot, RestoreAvBackupRequest, RestoreAvBackupResponse, RollbackSnapshotRequest,
    RollbackSnapshotResponse, RunColdGcResponse, SecurityPrefs, SnapshotKind, SnapshotRecordDto,
    VaultEnvelopeInfo, VaultEnvelopeProbeResponse, VaultRotateMasterKeyRequest,
    VaultRotateMasterKeyResponse, VaultUnlockWithRecoveryRequest,
};
use crate::mail::bridge::ActiveBridge;

pub const SECURITY_PREFS_FILE: &str = "security_prefs.json";
pub const IDLE_LOCK_MINUTES_CHOICES: [u32; 4] = [5, 15, 30, 60];
pub const CLIPBOARD_TTL_SECS_CHOICES: [u64; 3] = [15, 30, 60];
#[allow(dead_code)]
pub const OAUTH_PENDING_TTL_MS: i64 = 10 * 60 * 1000;
pub const ROTATION_MIN_DISPLAY_SECS: u32 = 10;
pub const ROTATION_CHALLENGE_TTL_MS: i64 = 10 * 60 * 1000;
#[allow(dead_code)]
pub const PASTE_TRANSIENT_TTL_MS: i64 = 120 * 1000;
#[allow(dead_code)]
const MAX_OAUTH_PENDING_SLOTS: usize = 64;
#[allow(dead_code)]
const MAX_PASTE_TRANSIENT_SLOTS: usize = 32;

/// OAuth2 挂起态条目：绑定 `state`、PKCE verifier、`provider`、`channel_id` 与 `session_epoch`，
/// 单次消费并在 `lock()` 时全部清零。
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct OAuthPendingEntry {
    pub redirect_uri: String,
    pub pkce_verifier: Zeroizing<String>,
    #[zeroize(skip)]
    pub provider: MailChannelProtocol,
    pub channel_id: Option<String>,
    pub mailbox_entity_id: String,
    pub client_id: String,
    pub client_secret: Option<Zeroizing<String>>,
    pub proxy_node_id: Option<String>,
    pub folder: Option<String>,
    pub cache_days: Option<u16>,
    pub session_epoch: u64,
    pub created_at: i64,
    pub callback_url: Option<Zeroizing<String>>,
    pub loopback_error: Option<String>,
}

impl std::fmt::Debug for OAuthPendingEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthPendingEntry")
            .field("redirect_uri", &self.redirect_uri)
            .field("pkce_verifier", &"<redacted>")
            .field("provider", &self.provider)
            .field("channel_id", &self.channel_id)
            .field("mailbox_entity_id", &self.mailbox_entity_id)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("proxy_node_id", &self.proxy_node_id)
            .field("session_epoch", &self.session_epoch)
            .field("created_at", &self.created_at)
            .field(
                "callback_url",
                &self.callback_url.as_ref().map(|_| "<redacted>"),
            )
            .field("loopback_error", &self.loopback_error)
            .finish()
    }
}

/// OAuth2 刷新单飞守卫：每个 `(channel_id, cred_version)` 同时最多一个刷新在途；
/// 离开作用域按原 `session_epoch` 精确释放。
#[derive(Debug)]
#[allow(dead_code)]
pub struct OAuthRefreshGuard {
    inflight: Arc<Mutex<HashMap<(String, u64), u64>>>,
    key: (String, u64),
    epoch: u64,
}

impl Drop for OAuthRefreshGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.inflight.lock() {
            if map.get(&self.key).copied() == Some(self.epoch) {
                map.remove(&self.key);
            }
        }
    }
}

/// `⌘V` 全局粘贴编译内存瞬态槽：120 秒 TTL、绑定 `session_epoch`、单次消费、锁屏清零。
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PasteTransientSlot {
    pub slot_id: String,
    pub format_kind: String,
    pub payload_bytes: Zeroizing<Vec<u8>>,
    pub session_epoch: u64,
    pub created_at: i64,
    pub expires_at: i64,
}

impl std::fmt::Debug for PasteTransientSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasteTransientSlot")
            .field("slot_id", &self.slot_id)
            .field("format_kind", &self.format_kind)
            .field("payload_bytes", &"<redacted>")
            .field("session_epoch", &self.session_epoch)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// SSH `spawn_blocking` 密钥生成并发上限 1 的 RAII 守卫。
#[derive(Debug)]
#[allow(dead_code)]
pub struct SshKeygenGuard {
    busy: Arc<AtomicBool>,
}

impl Drop for SshKeygenGuard {
    fn drop(&mut self) {
        self.busy.store(false, Ordering::SeqCst);
    }
}

/// 换钥四阶段故障注入点（生产命令恒传 `None`；单测模拟进程崩溃）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RekeyFaultPoint {
    BeforePendingWrite,
    AfterPendingBeforeRekey,
    AfterRekeyBeforePrimaryReplace,
    AfterPrimaryReplaceBeforePendingDelete,
}

/// 回滚两阶段换库的崩溃注入点（生产恒不启用；仅 `cfg(test)`）。
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SnapshotSwapFaultPoint {
    BeforePendingWrite,
    AfterPendingWrite,
    AfterDbReplaceBeforeEnvelopeWrite,
    AfterEnvelopeBeforePendingDelete,
}

#[cfg(test)]
thread_local! {
    static TEST_PRE_MIGRATION_RECORD_INSERT_FAULT: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    static TEST_PRE_MIGRATION_CLEANUP_FAULT: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    static TEST_SNAPSHOT_SWAP_FAULT: std::cell::Cell<Option<SnapshotSwapFaultPoint>> =
        const { std::cell::Cell::new(None) };
    static TEST_UNLOCK_ADOPT_ATTEMPTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn set_pre_migration_record_insert_fault(fail: bool) {
    TEST_PRE_MIGRATION_RECORD_INSERT_FAULT.with(|flag| flag.set(fail));
}

#[cfg(test)]
pub(crate) fn set_pre_migration_cleanup_fault(fail: bool) {
    TEST_PRE_MIGRATION_CLEANUP_FAULT.with(|flag| flag.set(fail));
}

#[cfg(test)]
fn take_pre_migration_record_insert_fault() -> bool {
    // 保持置位直到测试显式清除：同一解锁可能依次尝试主/备候选。
    TEST_PRE_MIGRATION_RECORD_INSERT_FAULT.with(std::cell::Cell::get)
}

#[cfg(test)]
fn take_pre_migration_cleanup_fault() -> bool {
    TEST_PRE_MIGRATION_CLEANUP_FAULT.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(crate) fn set_snapshot_swap_test_fault(point: Option<SnapshotSwapFaultPoint>) {
    TEST_SNAPSHOT_SWAP_FAULT.with(|flag| flag.set(point));
}

#[cfg(test)]
fn take_snapshot_swap_fault(point: SnapshotSwapFaultPoint) -> bool {
    TEST_SNAPSHOT_SWAP_FAULT.with(|flag| {
        if flag.get() == Some(point) {
            flag.set(None);
            true
        } else {
            false
        }
    })
}

#[cfg(test)]
pub(crate) fn reset_unlock_adopt_attempts() {
    TEST_UNLOCK_ADOPT_ATTEMPTS.with(|counter| counter.set(0));
}

#[cfg(test)]
pub(crate) fn unlock_adopt_attempts() -> usize {
    TEST_UNLOCK_ADOPT_ATTEMPTS.with(std::cell::Cell::get)
}

#[cfg(test)]
fn note_unlock_adopt_attempt() {
    TEST_UNLOCK_ADOPT_ATTEMPTS.with(|counter| counter.set(counter.get() + 1));
}

#[cfg(test)]
fn inject_snapshot_swap_fault(point: SnapshotSwapFaultPoint) -> Result<(), IpcError> {
    if take_snapshot_swap_fault(point) {
        Err(IpcError::storage(format!("故障注入：{point:?}")))
    } else {
        Ok(())
    }
}

fn cleanup_unregistered_snapshot_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    {
        if take_pre_migration_cleanup_fault() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "注入：清理未登记快照目录失败",
            ));
        }
    }
    if dir.exists() {
        fs::remove_dir_all(dir)
    } else {
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnlockCandidateKind {    Primary,
    Pending,
    Backup,
    Snapshot,
}

struct UnlockCandidate {
    kind: UnlockCandidateKind,
    envelope: VaultEnvelope,
    path: PathBuf,
}

/// 一次性恢复词展示挑战：绑定 `session_epoch`，`lock()` 立即清零移除。
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RotationChallengeState {
    pub challenge_id: String,
    pub word_positions: Vec<u8>,
    pub words: Vec<String>,
    pub created_at_ms: i64,
    pub min_display_secs: u32,
    pub expires_at_ms: i64,
    #[zeroize(skip)]
    pub session_epoch: u64,
}

/// 换钥基线：仅保留非密元数据与 `Zeroizing` 密钥材料。
#[derive(Zeroize, ZeroizeOnDrop)]
struct RotationBaseline {
    cold_root_key: Zeroizing<[u8; KEY_LEN]>,
    hkdf_salt: Zeroizing<[u8; SALT_LEN]>,
    #[zeroize(skip)]
    generation: u64,
    #[zeroize(skip)]
    vault_id: String,
    #[zeroize(skip)]
    params: Argon2Params,
    #[zeroize(skip)]
    pre_snapshot_id: String,
}

pub struct VaultRuntime {
    data_dir: PathBuf,
    db_path: PathBuf,
    dev_mode: bool,
    state: Mutex<VaultSessionState>,
    security_prefs: Mutex<SecurityPrefs>,
    active_envelope: Mutex<Option<VaultEnvelope>>,
    session_secrets: Mutex<Option<SessionKeySnapshot>>,
    last_activity_ms: AtomicI64,
    last_otp_purge_ms: AtomicI64,
    envelope_io_lock: Arc<Mutex<()>>,
    session_epoch: AtomicU64,
    active_bridges: Mutex<Vec<Arc<ActiveBridge>>>,
    oauth_pending: Mutex<HashMap<String, OAuthPendingEntry>>,
    oauth_refresh_inflight: Arc<Mutex<HashMap<(String, u64), u64>>>,
    paste_slots: Mutex<HashMap<String, PasteTransientSlot>>,
    #[allow(dead_code)]
    ssh_keygen_busy: Arc<AtomicBool>,
    rotation_challenge: Mutex<Option<RotationChallengeState>>,
    last_audit_integrity: Mutex<Option<crate::core::audit_chain::AuditIntegrityAlertDto>>,
}

pub enum VaultSessionState {
    Locked,
    Unlocked(VaultSession),
}

pub struct VaultSession {
    pub db: SqlCipherDb,
    pub cold: ColdStore,
    pub index: AdjacencyIndex,
    pub pwd_hmac: crate::core::crypto::PwdHmacKey,
    #[allow(dead_code)]
    pub mail_key: crate::core::crypto::MailCredentialKey,
}

/// 会话密钥快照：仅存于运行时内存，锁屏即清零丢弃。
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SessionKeySnapshot {
    pub db_key: [u8; KEY_LEN],
    pub cold_root_key: [u8; KEY_LEN],
    pub hkdf_salt: [u8; SALT_LEN],
    #[zeroize(skip)]
    pub envelope: Option<VaultEnvelope>,
}

impl SessionKeySnapshot {
    pub fn from_master_keys(
        keys: &VaultMasterKeys,
        hkdf_salt: [u8; SALT_LEN],
        envelope: VaultEnvelope,
    ) -> Self {
        Self {
            db_key: *keys.db_key,
            cold_root_key: *keys.cold_root_key,
            hkdf_salt,
            envelope: Some(envelope),
        }
    }

    pub fn master_keys(&self) -> VaultMasterKeys {
        VaultMasterKeys::from_parts(self.db_key, self.cold_root_key)
    }
}

/// 一次成功解锁/创建所需的全部内存对象；由 `spawn_blocking` 离线构造后
/// 再原子安装进运行时，避免在 async 线程执行 Argon2id。
pub struct PreparedUnlock {
    envelope: VaultEnvelope,
    session: VaultSession,
    session_keys: SessionKeySnapshot,
    recovery_phrase_words: Zeroizing<Vec<String>>,
}

impl PreparedUnlock {
    pub fn envelope(&self) -> &VaultEnvelope {
        &self.envelope
    }

    pub fn recovery_phrase_words(&self) -> &[String] {
        self.recovery_phrase_words.as_slice()
    }
}

impl std::fmt::Debug for PreparedUnlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedUnlock")
            .field("envelope", &self.envelope)
            .field(
                "recovery_phrase_words",
                &format!("<redacted {} words>", self.recovery_phrase_words.len()),
            )
            .finish_non_exhaustive()
    }
}

/// 只存 ID，不缓存任何敏感字符串。
#[derive(Debug, Default, Clone)]
pub struct AdjacencyIndex {
    edges_by_entity: HashMap<String, Vec<String>>,
    group_ids_by_entity: HashMap<String, Vec<String>>,
}

impl AdjacencyIndex {
    pub fn build(db: &SqlCipherDb) -> Result<Self, DbError> {
        let snapshot =
            repo::adjacency_snapshot(db).map_err(|err| DbError::Query(err.to_string()))?;
        let mut index = Self::default();
        index.apply(snapshot);
        Ok(index)
    }

    /// 写事务提交后刷新；Phase 1 保持全量重建，确保内存索引不漂移。
    pub fn rebuild(&mut self, db: &SqlCipherDb) -> Result<(), DbError> {
        let snapshot =
            repo::adjacency_snapshot(db).map_err(|err| DbError::Query(err.to_string()))?;
        self.edges_by_entity.clear();
        self.group_ids_by_entity.clear();
        self.apply(snapshot);
        Ok(())
    }

    fn apply(&mut self, snapshot: repo::AdjacencySnapshot) {
        for (edge_id, from, to) in snapshot.edges {
            self.edges_by_entity
                .entry(from.clone())
                .or_default()
                .push(edge_id.clone());
            if to != from {
                self.edges_by_entity.entry(to).or_default().push(edge_id);
            }
        }
        for (entity_id, group_id) in snapshot.groups {
            self.group_ids_by_entity
                .entry(entity_id)
                .or_default()
                .push(group_id);
        }
    }

    #[allow(dead_code)]
    pub fn edge_ids(&self, entity_id: &str) -> &[String] {
        self.edges_by_entity
            .get(entity_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    #[allow(dead_code)]
    pub fn group_ids(&self, entity_id: &str) -> &[String] {
        self.group_ids_by_entity
            .get(entity_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

impl VaultRuntime {
    /// 生产启动唯一入口：恒为锁定态，绝不自动打开 `vault.db` 或装载开发密钥。
    pub fn new_locked(data_dir: impl AsRef<Path>, dev_mode: bool) -> Self {
        let data_dir = data_dir.as_ref().to_path_buf();
        let db_path = data_dir.join("vault.db");
        let security_prefs = load_security_prefs(&data_dir);
        Self {
            data_dir,
            db_path,
            dev_mode,
            state: Mutex::new(VaultSessionState::Locked),
            security_prefs: Mutex::new(security_prefs),
            active_envelope: Mutex::new(None),
            session_secrets: Mutex::new(None),
            last_activity_ms: AtomicI64::new(envelope::now_millis()),
            last_otp_purge_ms: AtomicI64::new(0),
            envelope_io_lock: Arc::new(Mutex::new(())),
            session_epoch: AtomicU64::new(0),
            active_bridges: Mutex::new(Vec::new()),
            oauth_pending: Mutex::new(HashMap::new()),
            oauth_refresh_inflight: Arc::new(Mutex::new(HashMap::new())),
            paste_slots: Mutex::new(HashMap::new()),
            ssh_keygen_busy: Arc::new(AtomicBool::new(false)),
            rotation_challenge: Mutex::new(None),
            last_audit_integrity: Mutex::new(None),
        }
    }

    /// 单元测试专用开发态装配；Release 不编译任何 `vault.master` 路径。
    #[cfg(any(debug_assertions, test))]
    #[allow(dead_code)]
    pub fn open_dev(data_dir: impl AsRef<Path>, keys: VaultKeys) -> Result<Self, DbError> {
        let data_dir = data_dir.as_ref().to_path_buf();
        let db_path = data_dir.join("vault.db");
        let dev_mode = keys.dev_mode();

        let mut db = SqlCipherDb::open(&db_path, keys.subkeys().db())?;
        db.initialize()?;
        let cold = ColdStore::new(&data_dir, *keys.subkeys().cold())
            .map_err(|err| DbError::Open(format!("冷块存储初始化失败: {err}")))?;
        let index = AdjacencyIndex::build(&db)?;
        let pwd_hmac = PwdHmacKey::from_bytes(*keys.subkeys().pwd_hmac());
        let mail_key = MailCredentialKey::from_bytes(*keys.subkeys().mail());
        let session = VaultSession {
            db,
            cold,
            index,
            pwd_hmac,
            mail_key,
        };
        let session_keys = SessionKeySnapshot {
            db_key: *keys.subkeys().db(),
            cold_root_key: *keys.subkeys().cold(),
            hkdf_salt: [0u8; SALT_LEN],
            envelope: None,
        };
        repo::backfill_if_needed(&session.db, &session.cold, &session.pwd_hmac)
            .map_err(|err| DbError::Exec(format!("密码指纹回填失败: {err}")))?;
        crate::mail::ingest::repair_legacy_mail_redaction(&session.db, &session.cold)
            .map_err(|err| DbError::Exec(format!("存量邮件脱敏修复失败: {}", err.message)))?;
        repo::fail_orphaned_shredding_receipts(
            &session.db,
            "SHRED_INTERRUPTED_BY_LOCK_OR_CRASH",
            envelope::now_millis(),
        )
        .map_err(|err| DbError::Exec(format!("滞留粉碎回执收口失败: {err}")))?;

        Ok(Self {
            data_dir: data_dir.clone(),
            db_path,
            dev_mode,
            state: Mutex::new(VaultSessionState::Unlocked(session)),
            security_prefs: Mutex::new(load_security_prefs(&data_dir)),
            active_envelope: Mutex::new(None),
            session_secrets: Mutex::new(Some(session_keys)),
            last_activity_ms: AtomicI64::new(envelope::now_millis()),
            last_otp_purge_ms: AtomicI64::new(0),
            envelope_io_lock: Arc::new(Mutex::new(())),
            session_epoch: AtomicU64::new(0),
            active_bridges: Mutex::new(Vec::new()),
            oauth_pending: Mutex::new(HashMap::new()),
            oauth_refresh_inflight: Arc::new(Mutex::new(HashMap::new())),
            paste_slots: Mutex::new(HashMap::new()),
            ssh_keygen_busy: Arc::new(AtomicBool::new(false)),
            rotation_challenge: Mutex::new(None),
            last_audit_integrity: Mutex::new(None),
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn dev_mode(&self) -> bool {
        self.dev_mode
    }

    /// 信封 I/O 专用序列化锁：命令层在 `spawn_blocking` 内最外层持有，
    /// 路径锁（`envelope::with_path_lock`）永远在其内层。
    pub fn envelope_io_lock(&self) -> Arc<Mutex<()>> {
        Arc::clone(&self.envelope_io_lock)
    }

    /// 跨 Rust 会话代次：任何一次 `lock()`（包括原本已锁定）都会推进。
    pub fn session_epoch(&self) -> u64 {
        self.session_epoch.load(Ordering::SeqCst)
    }

    pub fn is_locked(&self) -> bool {
        self.state
            .lock()
            .map(|guard| matches!(*guard, VaultSessionState::Locked))
            .unwrap_or(true)
    }

    /// 统一真锁：无条件推进会话代次，丢弃 SQLCipher / 冷块 / 邻接索引，
    /// 终止并等待全部 `mail-bridge` 侧车退出，最后仅清理本应用写入的剪贴板。
    ///
    /// 关键顺序：活动侧车句柄在状态锁内取出，`TerminateProcess` / `wait()` 必须在
    /// 状态锁外执行，避免侧车退出回调或命令线程再次进入 `with_session` 造成死锁。
    pub fn lock(&self) -> LockVaultResult {
        // 锁前最后一次 heartbeat 回收：即使查询路径从未触发，也不把过期 OTP
        // 明文冷块带进下一次解锁周期。失败不阻断锁屏（fail-safe）。
        let _ = self.purge_expired_mail_otp(envelope::now_millis());
        let mut to_reap: Vec<Arc<ActiveBridge>> = Vec::new();
        {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.session_epoch.fetch_add(1, Ordering::SeqCst);
            *guard = VaultSessionState::Locked;
            if let Ok(mut envelope) = self.active_envelope.lock() {
                *envelope = None;
            }
            if let Ok(mut bridges) = self.active_bridges.lock() {
                to_reap.append(&mut bridges);
            }
            if let Ok(mut pending) = self.oauth_pending.lock() {
                pending.clear();
            }
            if let Ok(mut inflight) = self.oauth_refresh_inflight.lock() {
                inflight.clear();
            }
            if let Ok(mut slots) = self.paste_slots.lock() {
                slots.clear();
            }
            crate::core::sync::lan_pair::global_registry().clear_all();
            if let Ok(mut challenge) = self.rotation_challenge.lock() {
                *challenge = None;
            }
            if let Ok(mut secrets) = self.session_secrets.lock() {
                *secrets = None;
            }
        }
        // 必须在释放 self.state 锁之后再停止 SSH Agent、MCP Server、NetProbe 与 InwardSearch，
        // 防止后台工作线程与 lock() 发生 AB-BA 死锁，并确保手动锁屏、自动锁屏、托盘退出 100% 等价停服。
        crate::core::ssh_agent::stop_global_ssh_agent();
        crate::core::mcp_server::stop_global_mcp_server();
        crate::core::net_probe::global_net_probe_manager().stop();
        crate::core::inward_search::global_inward_search_manager().stop();
        for bridge in to_reap {
            bridge.terminate_and_wait();
        }
        // 锁外循环兜底：任何在本函数取出句柄之后才注册的迟到进程都必须被回收。
        while self.active_bridge_count() > 0 {
            let next = self
                .active_bridges
                .lock()
                .ok()
                .and_then(|mut bridges| bridges.pop());
            match next {
                Some(bridge) => bridge.terminate_and_wait(),
                None => break,
            }
        }
        let _ = clipboard::clear_if_owned();
        LockVaultResult {
            locked: true,
            envelope_status: EnvelopeStatus::Locked,
            zeroized: true,
        }
    }

    /// 三处提交点统一代次复核：DB commit 前、剪贴板写入前、事件发送前。
    pub fn ensure_session_epoch(&self, expected: u64) -> Result<(), IpcError> {
        if self.session_epoch() == expected {
            Ok(())
        } else {
            Err(IpcError::crypto_locked(
                "会话代次已变化（已锁定），已拒绝迟到提交",
            ))
        }
    }

    /// 注册活动侧车；若会话代次已变化则立即拒绝，由调用方终止并 wait。
    pub fn register_bridge(
        &self,
        expected_epoch: u64,
        bridge: Arc<ActiveBridge>,
    ) -> Result<(), Arc<ActiveBridge>> {
        let _guard = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if self.session_epoch.load(Ordering::SeqCst) != expected_epoch {
            return Err(bridge);
        }
        match self.active_bridges.lock() {
            Ok(mut bridges) => {
                bridges.push(bridge);
                Ok(())
            }
            Err(poisoned) => {
                let mut bridges = poisoned.into_inner();
                bridges.push(bridge);
                Ok(())
            }
        }
    }

    pub fn unregister_bridge(&self, id: u64) {
        if let Ok(mut bridges) = self.active_bridges.lock() {
            bridges.retain(|bridge| bridge.id() != id);
        }
    }

    pub fn active_bridge_count(&self) -> usize {
        self.active_bridges
            .lock()
            .map(|bridges| bridges.len())
            .unwrap_or(0)
    }

    // -----------------------------------------------------------------------
    // Phase 2B 内存状态槽（OAuth 挂起态 / 单飞刷新锁 / PasteTransientSlot / SSH 并发闸）
    // -----------------------------------------------------------------------

    #[allow(dead_code)]
    pub fn insert_oauth_pending(
        &self,
        state: String,
        entry: OAuthPendingEntry,
    ) -> Result<(), IpcError> {
        if self.is_locked() {
            return Err(IpcError::crypto_locked("金库已锁定，禁止写入 OAuth 挂起态"));
        }
        self.ensure_session_epoch(entry.session_epoch)?;
        if state.trim().is_empty() {
            return Err(IpcError::invalid_argument("OAuth state 不得为空"));
        }
        let now_ms = entry.created_at;
        let mut guard = self
            .oauth_pending
            .lock()
            .map_err(|_| IpcError::storage("OAuth 挂起态锁已中毒"))?;
        guard.retain(|_, item| {
            item.session_epoch == entry.session_epoch
                && now_ms.saturating_sub(item.created_at) <= OAUTH_PENDING_TTL_MS
        });
        if guard.len() >= MAX_OAUTH_PENDING_SLOTS {
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, item)| item.created_at)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(state, entry);
        Ok(())
    }

    #[allow(dead_code)]
    pub fn take_oauth_pending(
        &self,
        state: &str,
        now_ms: i64,
    ) -> Result<OAuthPendingEntry, IpcError> {
        if self.is_locked() {
            return Err(IpcError::crypto_locked("金库已锁定，OAuth 挂起态已清除"));
        }
        let current_epoch = self.session_epoch();
        let entry = {
            let mut guard = self
                .oauth_pending
                .lock()
                .map_err(|_| IpcError::storage("OAuth 挂起态锁已中毒"))?;
            guard.remove(state)
        }
        .ok_or_else(|| IpcError::not_found("OAuth state 不存在或已消费"))?;

        if entry.session_epoch != current_epoch {
            drop(entry);
            return Err(IpcError::crypto_locked(
                "OAuth 会话代次已变更，请重新发起授权",
            ));
        }
        if now_ms < entry.created_at
            || now_ms.saturating_sub(entry.created_at) > OAUTH_PENDING_TTL_MS
        {
            drop(entry);
            return Err(IpcError::conflict("OAuth 授权会话已超时（> 10 分钟），请重试"));
        }
        Ok(entry)
    }

    #[allow(dead_code)]
    pub fn attach_oauth_loopback_callback(
        &self,
        state: &str,
        expected_epoch: u64,
        callback_url: Option<String>,
        error: Option<String>,
        now_ms: i64,
    ) -> Result<(), IpcError> {
        if self.is_locked() {
            return Err(IpcError::crypto_locked("金库已锁定，拒绝写入回调结果"));
        }
        self.ensure_session_epoch(expected_epoch)?;
        let mut guard = self
            .oauth_pending
            .lock()
            .map_err(|_| IpcError::storage("OAuth 挂起态锁已中毒"))?;
        let entry = guard
            .get_mut(state)
            .ok_or_else(|| IpcError::not_found("OAuth state 不存在或已消费"))?;
        if entry.session_epoch != expected_epoch {
            return Err(IpcError::crypto_locked("OAuth 会话代次已变更"));
        }
        if now_ms.saturating_sub(entry.created_at) > OAUTH_PENDING_TTL_MS {
            guard.remove(state);
            return Err(IpcError::conflict("OAuth 授权会话已超时"));
        }
        entry.callback_url = callback_url.map(Zeroizing::new);
        entry.loopback_error = error;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn peek_oauth_loopback_status(
        &self,
        state: &str,
        now_ms: i64,
    ) -> Result<(bool, Option<Zeroizing<String>>, Option<String>), IpcError> {
        if self.is_locked() {
            return Err(IpcError::crypto_locked("金库已锁定"));
        }
        let current_epoch = self.session_epoch();
        let mut guard = self
            .oauth_pending
            .lock()
            .map_err(|_| IpcError::storage("OAuth 挂起态锁已中毒"))?;
        let Some(entry) = guard.get(state) else {
            return Err(IpcError::not_found("OAuth state 不存在或已消费"));
        };
        if entry.session_epoch != current_epoch
            || now_ms.saturating_sub(entry.created_at) > OAUTH_PENDING_TTL_MS
        {
            guard.remove(state);
            return Err(IpcError::conflict("OAuth 授权会话已过期"));
        }
        let received = entry.callback_url.is_some() || entry.loopback_error.is_some();
        Ok((
            received,
            entry.callback_url.clone(),
            entry.loopback_error.clone(),
        ))
    }

    #[allow(dead_code)]
    pub fn clear_oauth_pending(&self) {
        if let Ok(mut guard) = self.oauth_pending.lock() {
            guard.clear();
        }
    }

    #[allow(dead_code)]
    pub fn try_acquire_oauth_refresh(
        &self,
        channel_id: &str,
        cred_version: u64,
    ) -> Result<OAuthRefreshGuard, IpcError> {
        if self.is_locked() {
            return Err(IpcError::crypto_locked("金库已锁定，禁止刷新 OAuth 凭据"));
        }
        let epoch = self.session_epoch();
        let key = (channel_id.to_string(), cred_version);
        let mut guard = self
            .oauth_refresh_inflight
            .lock()
            .map_err(|_| IpcError::storage("OAuth 刷新单飞锁已中毒"))?;
        if guard.contains_key(&key) {
            return Err(IpcError::conflict(
                "该通道当前凭据版本已有进行中的 OAuth 刷新",
            ));
        }
        guard.insert(key.clone(), epoch);
        Ok(OAuthRefreshGuard {
            inflight: Arc::clone(&self.oauth_refresh_inflight),
            key,
            epoch,
        })
    }

    #[allow(dead_code)]
    pub fn put_paste_slot(
        &self,
        slot_id: String,
        format_kind: String,
        payload_bytes: Vec<u8>,
        now_ms: i64,
    ) -> Result<i64, IpcError> {
        if self.is_locked() {
            return Err(IpcError::crypto_locked("金库已锁定，禁止暂存粘贴凭据"));
        }
        if slot_id.trim().is_empty() {
            return Err(IpcError::invalid_argument("slot_id 不得为空"));
        }
        let session_epoch = self.session_epoch();
        let expires_at = now_ms.saturating_add(PASTE_TRANSIENT_TTL_MS);
        let mut guard = self
            .paste_slots
            .lock()
            .map_err(|_| IpcError::storage("粘贴瞬态槽锁已中毒"))?;
        guard.retain(|_, slot| slot.session_epoch == session_epoch && now_ms <= slot.expires_at);
        if guard.len() >= MAX_PASTE_TRANSIENT_SLOTS {
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, slot)| slot.created_at)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(
            slot_id.clone(),
            PasteTransientSlot {
                slot_id,
                format_kind,
                payload_bytes: Zeroizing::new(payload_bytes),
                session_epoch,
                created_at: now_ms,
                expires_at,
            },
        );
        Ok(expires_at)
    }

    #[allow(dead_code)]
    pub fn take_paste_slot(
        &self,
        slot_id: &str,
        now_ms: i64,
    ) -> Result<PasteTransientSlot, IpcError> {
        if self.is_locked() {
            return Err(IpcError::crypto_locked("金库已锁定，粘贴瞬态槽已清零"));
        }
        let current_epoch = self.session_epoch();
        let slot = {
            let mut guard = self
                .paste_slots
                .lock()
                .map_err(|_| IpcError::storage("粘贴瞬态槽锁已中毒"))?;
            guard.remove(slot_id)
        }
        .ok_or_else(|| IpcError::not_found("粘贴槽位不存在或已消费"))?;

        if slot.session_epoch != current_epoch {
            drop(slot);
            return Err(IpcError::crypto_locked(
                "粘贴槽位所属会话已锁定/过期，请重新粘贴",
            ));
        }
        if now_ms < slot.created_at || now_ms > slot.expires_at {
            drop(slot);
            return Err(IpcError::conflict(
                "粘贴瞬态槽位已超过 120 秒有效期，请重新粘贴",
            ));
        }
        Ok(slot)
    }

    /// 在已持有 `state` 会话锁期间原子消费槽位，并复核槽位所属代次。
    /// 锁序必须保持 `self.state` -> `self.paste_slots`，绝不反向嵌套。
    pub fn take_paste_slot_for_epoch(
        &self,
        slot_id: &str,
        now_ms: i64,
        expected_session_epoch: u64,
    ) -> Result<PasteTransientSlot, IpcError> {
        let slot = self
            .paste_slots
            .lock()
            .map_err(|_| IpcError::storage("粘贴瞬态槽锁已中毒"))?
            .remove(slot_id)
            .ok_or_else(|| IpcError::not_found("粘贴槽位不存在或已消费"))?;
        if slot.session_epoch != expected_session_epoch {
            drop(slot);
            return Err(IpcError::crypto_locked(
                "粘贴槽位所属会话代次已变化，已拒绝提交",
            ));
        }
        if now_ms < slot.created_at || now_ms > slot.expires_at {
            drop(slot);
            return Err(IpcError::conflict(
                "粘贴瞬态槽位已超过 120 秒有效期，请重新粘贴",
            ));
        }
        Ok(slot)
    }

    #[allow(dead_code)]
    pub fn clear_paste_slots(&self) {
        if let Ok(mut guard) = self.paste_slots.lock() {
            guard.clear();
        }
    }

    #[allow(dead_code)]
    pub fn acquire_ssh_keygen_guard(&self) -> Result<SshKeygenGuard, IpcError> {
        if self.is_locked() {
            return Err(IpcError::crypto_locked("金库已锁定，禁止生成 SSH 密钥"));
        }
        if self
            .ssh_keygen_busy
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(IpcError::conflict(
                "已有 SSH 密钥正在生成中（并发上限 1），请等待完成",
            ));
        }
        Ok(SshKeygenGuard {
            busy: Arc::clone(&self.ssh_keygen_busy),
        })
    }
    /// 数据命令统一入口：`Locked` 态一律 `crypto_locked`，绝不触达 SQLCipher。
    pub fn with_session<T>(
        &self,
        f: impl FnOnce(&mut VaultSession) -> Result<T, IpcError>,
    ) -> Result<T, IpcError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| IpcError::storage("SQLCipher 会话锁已中毒"))?;
        match &mut *guard {
            VaultSessionState::Locked => Err(IpcError::crypto_locked("金库已锁定，请先解锁")),
            VaultSessionState::Unlocked(session) => f(session),
        }
    }

    /// 与 `with_session` 相同，但在持有会话锁时读取并回传当前代次，
    /// 供调用方在同一临界区内原子复核槽位代次，消除两锁间隙。
    pub fn with_session_epoch<T>(
        &self,
        f: impl FnOnce(&mut VaultSession, u64) -> Result<T, IpcError>,
    ) -> Result<T, IpcError> {
        self.with_session_epoch_checked(self.session_epoch(), f)
    }

    /// B-B10：先采预期代次，进入会话锁后再次核验；代次变化立即拒绝。
    pub fn with_session_epoch_checked<T>(
        &self,
        expected_epoch: u64,
        f: impl FnOnce(&mut VaultSession, u64) -> Result<T, IpcError>,
    ) -> Result<T, IpcError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| IpcError::storage("SQLCipher 会话锁已中毒"))?;
        let epoch = self.session_epoch.load(Ordering::SeqCst);
        if epoch != expected_epoch {
            return Err(IpcError::crypto_locked(
                "金库会话代次已变更，请重试当前操作",
            ));
        }
        match &mut *guard {
            VaultSessionState::Locked => Err(IpcError::crypto_locked("金库已锁定，请先解锁")),
            VaultSessionState::Unlocked(session) => f(session, epoch),
        }
    }

    pub fn reset_locked_state(&self) {
        if let Ok(mut guard) = self.state.lock() {
            *guard = VaultSessionState::Locked;
        }
        if let Ok(mut secrets) = self.session_secrets.lock() {
            *secrets = None;
        }
        if let Ok(mut active) = self.active_envelope.lock() {
            *active = None;
        }
    }

    pub fn install_unlocked(
        &self,
        expected_epoch: u64,
        prepared: PreparedUnlock,
    ) -> Result<(), IpcError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| IpcError::storage("SQLCipher 会话锁已中毒"))?;
        if self.session_epoch.load(Ordering::SeqCst) != expected_epoch {
            drop(prepared);
            return Err(IpcError::crypto_locked(
                "解锁期间金库已锁定，已丢弃本次解锁会话",
            ));
        }
        // PRD-V1-DAY1-BE 支撑 1：冷启建库/解锁即保证系统内存在唯一且有效的默认主档案
        let _ = crate::commands::ensure_default_primary_profile(prepared.session.db.conn());
        // PRD-R5-1-BE 需求 1：每次打开金库自动校验防篡改审计链完整性；
        // 校验过程自身出错也必须 fail-closed 记录为 broken，不能静默放过。
        let audit_now_ms = envelope::now_millis();
        let audit_alert =
            crate::core::audit_chain::verify_audit_chain(prepared.session.db.conn(), audit_now_ms)
                .unwrap_or_else(|_| {
                    crate::core::audit_chain::verification_error_alert(audit_now_ms)
                });
        if let Ok(mut slot) = self.last_audit_integrity.lock() {
            *slot = Some(audit_alert);
        }
        *guard = VaultSessionState::Unlocked(prepared.session);
        if let Ok(mut secrets) = self.session_secrets.lock() {
            *secrets = Some(prepared.session_keys);
        }
        // 在仍持有 state 锁时写入活动信封，确保并发 lock() 一定在其后清空。
        if let Ok(mut active) = self.active_envelope.lock() {
            *active = Some(prepared.envelope);
        }
        drop(guard);
        let _ = self.touch_activity();
        Ok(())
    }

    pub fn last_audit_integrity(
        &self,
    ) -> Option<crate::core::audit_chain::AuditIntegrityAlertDto> {
        self.last_audit_integrity
            .lock()
            .ok()
            .and_then(|g| g.clone())
    }

    pub fn replace_envelope(
        &self,
        expected_epoch: u64,
        envelope: VaultEnvelope,
    ) -> Result<(), IpcError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| IpcError::storage("SQLCipher 会话锁已中毒"))?;
        if self.session_epoch.load(Ordering::SeqCst) != expected_epoch {
            drop(envelope);
            return Err(IpcError::crypto_locked(
                "口令轮换期间金库已锁定，已丢弃本次信封更新",
            ));
        }
        if let Ok(mut secrets) = self.session_secrets.lock() {
            if let Some(secrets) = secrets.as_mut() {
                secrets.envelope = Some(envelope.clone());
            }
        }
        let mut active = self
            .active_envelope
            .lock()
            .map_err(|_| IpcError::storage("信封状态锁已中毒"))?;
        *active = Some(envelope);
        drop(active);
        drop(guard);
        Ok(())
    }

    /// 当前活动信封；锁定时回退到磁盘 `vault.envelope`（优先主文件，损坏时
    /// 从同代 `.bak` 恢复），只读 JSON，不开库。
    pub fn envelope_snapshot(&self) -> Result<Option<VaultEnvelope>, IpcError> {
        let io_lock = self.envelope_io_lock();
        let _guard = io_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.envelope_snapshot_locked()
    }

    fn envelope_snapshot_locked(&self) -> Result<Option<VaultEnvelope>, IpcError> {
        if let Ok(active) = self.active_envelope.lock() {
            if let Some(envelope) = active.as_ref() {
                return Ok(Some(envelope.clone()));
            }
        }
        let path = self.envelope_path();
        envelope::with_path_lock(&path, || {
            VaultEnvelope::load_optional_with_recovery_locked(&path).map_err(envelope_error)
        })
    }

    fn envelope_path(&self) -> PathBuf {
        envelope::envelope_path(&self.data_dir)
    }

    // -----------------------------------------------------------------------
    // 安全偏好与空闲活动
    // -----------------------------------------------------------------------

    pub fn security_prefs(&self) -> SecurityPrefs {
        self.security_prefs
            .lock()
            .map(|prefs| *prefs)
            .unwrap_or_default()
    }

    pub fn update_security_prefs(&self, prefs: SecurityPrefs) -> Result<SecurityPrefs, IpcError> {
        validate_security_prefs(&prefs)?;
        save_security_prefs(&self.data_dir, &prefs)?;
        let mut guard = self
            .security_prefs
            .lock()
            .map_err(|_| IpcError::storage("安全偏好锁已中毒"))?;
        *guard = prefs;
        Ok(prefs)
    }

    pub fn touch_activity(&self) -> i64 {
        let now = envelope::now_millis();
        self.last_activity_ms.store(now, Ordering::SeqCst);
        now
    }

    pub fn last_activity_ms(&self) -> i64 {
        self.last_activity_ms.load(Ordering::SeqCst)
    }

    pub fn should_idle_lock(&self, now_ms: i64) -> bool {
        if self.is_locked() {
            return false;
        }
        let idle_ms = i64::from(self.security_prefs().idle_lock_minutes) * 60_000;
        now_ms.saturating_sub(self.last_activity_ms()) >= idle_ms
    }

    /// 定时/锁前过期 OTP 冷块回收（不依赖查询触发）。
    pub fn purge_expired_mail_otp(&self, now_ms: i64) -> Result<u32, IpcError> {
        self.with_session(|session| {
            repo::purge_expired_otp(&session.db, &session.cold, None, now_ms)
                .map_err(IpcError::from)
        })
    }

    /// 后台空闲心跳：每 30 秒最多执行一次过期 OTP 回收，避免每秒扫库。
    pub fn maintenance_tick(&self, now_ms: i64) {
        if self.is_locked() {
            return;
        }
        let last = self.last_otp_purge_ms.load(Ordering::SeqCst);
        if now_ms.saturating_sub(last) < 30_000 {
            return;
        }
        self.last_otp_purge_ms.store(now_ms, Ordering::SeqCst);
        let _ = self.purge_expired_mail_otp(now_ms);
    }

    // -----------------------------------------------------------------------
    // 信封解锁 / 创建 / 轮换（CPU 密集，供 `spawn_blocking` 调用）
    // -----------------------------------------------------------------------

    pub fn default_argon2_params() -> Argon2Params {
        Argon2Params {
            memory_kib: DEFAULT_ARGON2_MEMORY_KIB,
            iterations: DEFAULT_ARGON2_ITERATIONS,
            parallelism: DEFAULT_ARGON2_PARALLELISM,
        }
    }

    /// 硬性口令强度闸：`confirm_weak_ack` 被显式忽略，弱口令永远拒绝。
    pub fn enforce_passphrase_strength(
        passphrase: &str,
        confirm_weak_ack: bool,
    ) -> Result<(), IpcError> {
        let _ = confirm_weak_ack;
        let assessment = crypto::assess_passphrase(passphrase);
        if !assessment.meets_minimum {
            return Err(IpcError::validation_failed(format!(
                "主口令强度不足：需要至少 12 字符且覆盖至少 3 类字符；{}",
                assessment.warnings.join("；")
            )));
        }
        Ok(())
    }

    /// 读取并校验候选信封，执行持久化退避与 Argon2id 解锁。
    ///
    /// 候选顺序：`vault.envelope` -> `vault.envelope.pending` -> `vault.envelope.bak`
    /// -> 最新 `PreRekey` 快照内信封。只有「信封可解密」且「实测验库成功」才采纳；
    /// 任何失败路径都严禁删除候选信封。
    pub fn prepare_unlock(data_dir: &Path, passphrase: &str) -> Result<PreparedUnlock, IpcError> {
        let envelope_path = data_dir.join(ENVELOPE_FILE);
        // A-B4：跨进程锁覆盖整个解锁探活/迁移/信封自愈生命周期。
        let _process_lock = VaultProcessLock::acquire(data_dir).map_err(|err| {
            IpcError::conflict(format!("无法获取金库进程锁（另一实例正在运行）: {err}"))
        })?;
        envelope::with_path_lock(&envelope_path, || {
            #[cfg(any(debug_assertions, test))]
            Self::resume_dev_cleanup_for_unlock(data_dir, &envelope_path)?;
            Self::prepare_unlock_locked(data_dir, passphrase, &envelope_path)
        })
    }

    fn prepare_unlock_locked(
        data_dir: &Path,
        passphrase: &str,
        envelope_path: &Path,
    ) -> Result<PreparedUnlock, IpcError> {
        let now_ms = envelope::now_millis();
        if let Ok(primary) = VaultEnvelope::load_with_recovery_locked(envelope_path) {
            if let Some(retry_after_secs) = primary.active_cooldown_secs(now_ms) {
                return Err(rate_limited_error(
                    primary.failed_attempts,
                    retry_after_secs,
                ));
            }
        }

        // A-B3：已有金库绝不允许回退空建库；主库缺失由候选探活以显式
        // “无法打开当前库”错误上报，绝不在此处新建空库。
        let mut candidates = Self::collect_unlock_candidates(data_dir);
        if candidates.is_empty() {
            return Err(envelope_error(EnvelopeError::NotFound));
        }
        // A-B9：同一 vault_id 已存在更高代次的非快照信封时，旧快照目录中的
        // 低代次信封一律视为已退役，禁止旧口令经其回流解锁。
        let mut max_non_snapshot_generation: HashMap<String, u64> = HashMap::new();
        for candidate in &candidates {
            if candidate.kind == UnlockCandidateKind::Snapshot {
                continue;
            }
            if let Some(vault_id) = candidate.envelope.vault_id.as_ref() {
                let entry = max_non_snapshot_generation
                    .entry(vault_id.clone())
                    .or_insert(candidate.envelope.generation);
                *entry = (*entry).max(candidate.envelope.generation);
            }
        }
        candidates.retain(|candidate| {
            if candidate.kind != UnlockCandidateKind::Snapshot {
                return true;
            }
            match candidate.envelope.vault_id.as_ref() {
                Some(vault_id) => max_non_snapshot_generation
                    .get(vault_id)
                    .map(|max| candidate.envelope.generation >= *max)
                    .unwrap_or(true),
                None => true,
            }
        });

        let mut decrypted_any = false;
        let mut last_error: Option<IpcError> = None;
        for mut candidate in candidates {
            let opened = match candidate
                .envelope
                .open_master_keys_with_passphrase_detailed(passphrase.as_bytes())
            {
                Ok(opened) => opened,
                Err(_) => continue,
            };
            decrypted_any = true;
            if opened.legacy_aad {
                // A-B10：历史 v2 AAD 解锁成功后立即升级为绑定 hkdf_salt 与槽配置的新 AAD。
                candidate.envelope = match candidate.envelope.upgrade_passphrase_slot_aad(
                    &opened.keys,
                    passphrase.as_bytes(),
                ) {
                    Ok(upgraded) => upgraded,
                    Err(err) => {
                        last_error = Some(IpcError::storage(format!(
                            "历史 v2 信封自动升级失败: {err}"
                        )));
                        continue;
                    }
                };
            }
            match Self::adopt_candidate(data_dir, candidate, opened.keys) {
                Ok(prepared) => return Ok(prepared),
                Err(err) if Self::is_fatal_pre_migration_error(&err) => return Err(err),
                Err(err) => last_error = Some(err),
            }
        }

        if !decrypted_any {
            let (failed_attempts, retry_after_secs) =
                Self::record_primary_failure(envelope_path, now_ms)?;
            return Err(if retry_after_secs > 0 {
                rate_limited_error(failed_attempts, retry_after_secs)
            } else {
                wrong_passphrase_error(failed_attempts)
            });
        }
        if let Some(err) = last_error {
            return Err(err);
        }
        Err(IpcError::storage(
            "没有任何候选信封能打开当前 vault.db；全部候选信封均已保留未删除",
        ))
    }

    fn collect_unlock_candidates(data_dir: &Path) -> Vec<UnlockCandidate> {
        let primary_path = envelope::envelope_path(data_dir);
        let mut candidates = Vec::new();
        if let Ok(envelope) = VaultEnvelope::load_with_recovery_locked(&primary_path) {
            candidates.push(UnlockCandidate {
                kind: UnlockCandidateKind::Primary,
                envelope,
                path: primary_path.clone(),
            });
        }
        if let Ok(Some(envelope)) = VaultEnvelope::load_pending(data_dir) {
            candidates.push(UnlockCandidate {
                kind: UnlockCandidateKind::Pending,
                envelope,
                path: envelope::pending_envelope_path(data_dir),
            });
        }
        let backup_path = envelope::envelope_backup_path(data_dir);
        if let Ok(envelope) = VaultEnvelope::load(&backup_path) {
            candidates.push(UnlockCandidate {
                kind: UnlockCandidateKind::Backup,
                envelope,
                path: backup_path,
            });
        }
        for path in snapshot::latest_snapshot_envelopes(data_dir, SnapshotKind::PreRekey) {
            if let Ok(envelope) = VaultEnvelope::load(&path) {
                candidates.push(UnlockCandidate {
                    kind: UnlockCandidateKind::Snapshot,
                    envelope,
                    path,
                });
            }
        }
        candidates.sort_by(|left, right| {
            right
                .envelope
                .generation
                .cmp(&left.envelope.generation)
                .then_with(|| {
                    Self::candidate_kind_priority(left.kind)
                        .cmp(&Self::candidate_kind_priority(right.kind))
                })
        });
        candidates
    }

    fn candidate_kind_priority(kind: UnlockCandidateKind) -> u8 {
        match kind {
            // `.pending` 优先匹配换钥后的新 vault.db，其次才是主/备/快照。
            UnlockCandidateKind::Pending => 0,
            UnlockCandidateKind::Primary => 1,
            UnlockCandidateKind::Backup => 2,
            UnlockCandidateKind::Snapshot => 3,
        }
    }

    fn adopt_candidate(
        data_dir: &Path,
        candidate: UnlockCandidate,
        keys: VaultMasterKeys,
    ) -> Result<PreparedUnlock, IpcError> {
        #[cfg(test)]
        note_unlock_adopt_attempt();
        let db_path = data_dir.join("vault.db");
        // A-B3：生产路径绝不空建库；仅 `cfg(test)` 下兼容历史 v1 无库夹具。
        let allow_legacy_test_create = cfg!(test)
            && !db_path.is_file()
            && candidate.envelope.version == envelope::ENVELOPE_VERSION
            && candidate.envelope.vault_id.is_none();
        if !db_path.is_file() && !allow_legacy_test_create {
            return Err(IpcError::storage(format!(
                "主库文件缺失: {}（检测到金库信封，拒绝新建空库）",
                db_path.display()
            )));
        }
        if db_path.is_file() {
            let probe = SqlCipherDb::open_existing_no_create(&db_path, &keys.db_key[..])
                .map_err(|err| IpcError::storage(format!("候选信封无法打开当前库: {err}")))?;
            drop(probe);
        }

        let hkdf_salt = candidate
            .envelope
            .hkdf_salt()
            .map_err(envelope_error)?;
        let primary_path = envelope::envelope_path(data_dir);
        let mut adopted = candidate.envelope.clone();
        adopted.clear_failures();
        let previous_verified = candidate.kind == UnlockCandidateKind::Primary;

        // A-B3：先完成全部会话初始化（迁移、冷块、回填、预快照门），
        // 成功后才允许提交/删除任何候选信封。
        let session = Self::open_session(
            data_dir,
            &keys,
            &hkdf_salt,
            Some(&adopted),
            allow_legacy_test_create,
        )?;

        match candidate.kind {
            UnlockCandidateKind::Primary => {
                adopted
                    .save_atomic_verified_locked(&primary_path, previous_verified)
                    .map_err(envelope_error)?;
                if VaultEnvelope::exists(&envelope::pending_envelope_path(data_dir)) {
                    VaultEnvelope::remove_pending_synced(data_dir).map_err(envelope_error)?;
                }
            }
            UnlockCandidateKind::Pending => {
                adopted
                    .save_primary_only_locked(&primary_path)
                    .map_err(envelope_error)?;
                envelope::destroy_backup_locked(&primary_path).map_err(envelope_error)?;
                adopted
                    .save_backup_only_locked(&primary_path)
                    .map_err(envelope_error)?;
                VaultEnvelope::remove_pending_synced(data_dir).map_err(envelope_error)?;
            }
            UnlockCandidateKind::Backup => {
                adopted
                    .save_atomic_verified_locked(&primary_path, false)
                    .map_err(envelope_error)?;
            }
            UnlockCandidateKind::Snapshot => {
                // 只有该快照信封能打开当前库时才晋升为主信封，避免下次解锁再次漂移。
                adopted
                    .save_atomic_verified_locked(&primary_path, false)
                    .map_err(envelope_error)?;
                let _ = &candidate.path;
            }
        }

        let session_keys =
            SessionKeySnapshot::from_master_keys(&keys, hkdf_salt, adopted.clone());
        Ok(PreparedUnlock {
            envelope: adopted,
            session,
            session_keys,
            recovery_phrase_words: Zeroizing::new(Vec::new()),
        })
    }

    fn is_fatal_pre_migration_error(err: &IpcError) -> bool {
        err.message.starts_with("迁移前强制快照失败")
            || err.message.starts_with("清理快照暂存目录失败")
    }

    fn record_primary_failure(
        envelope_path: &Path,
        now_ms: i64,
    ) -> Result<(u32, u64), IpcError> {
        let Ok(mut envelope) = VaultEnvelope::load_with_recovery_locked(envelope_path) else {
            return Ok((0, 0));
        };
        envelope.record_failure(now_ms);
        let failed_attempts = envelope.failed_attempts;
        let retry_after_secs = envelope.active_cooldown_secs(now_ms).unwrap_or(0);
        // A-B3：失败计数只更新主信封，绝不触碰唯一有效 `.bak`。
        envelope
            .save_primary_only_locked(envelope_path)
            .map_err(envelope_error)?;
        Ok((failed_attempts, retry_after_secs))
    }

    /// 创建新信封；`migrate_dev_vault` 仅 debug/test 可编译。
    pub fn prepare_forge(
        data_dir: &Path,
        passphrase: &str,
        params: Argon2Params,
        recovery_slots: &[RecoverySlot],
        migrate_dev_vault: bool,
        confirm_weak_ack: bool,
    ) -> Result<PreparedUnlock, IpcError> {
        Self::enforce_passphrase_strength(passphrase, confirm_weak_ack)?;
        let envelope_path = data_dir.join(ENVELOPE_FILE);
        envelope::with_path_lock(&envelope_path, || {
            #[cfg(any(debug_assertions, test))]
            {
                if migrate_dev_vault {
                    return Self::prepare_dev_migration_locked(
                        data_dir,
                        passphrase,
                        params,
                        recovery_slots,
                    );
                }
            }
            #[cfg(not(any(debug_assertions, test)))]
            {
                if migrate_dev_vault {
                    return Err(IpcError::invalid_argument(
                        "Release 构建禁止迁移开发态遗留密钥",
                    ));
                }
            }
            Self::prepare_forge_fresh_locked(
                data_dir,
                passphrase,
                params,
                recovery_slots,
                &envelope_path,
            )
        })
    }

    fn prepare_forge_fresh_locked(
        data_dir: &Path,
        passphrase: &str,
        params: Argon2Params,
        recovery_slots: &[RecoverySlot],
        envelope_path: &Path,
    ) -> Result<PreparedUnlock, IpcError> {
        if VaultEnvelope::exists(envelope_path) {
            return Err(IpcError::conflict(
                "vault.envelope 已存在；请使用解锁或口令轮换，禁止覆盖",
            ));
        }
        if VaultEnvelope::load_optional_with_recovery_locked(envelope_path)
            .map_err(envelope_error)?
            .is_some()
        {
            return Err(IpcError::conflict(
                "vault.envelope.bak 可恢复；请使用解锁恢复，禁止覆盖",
            ));
        }
        let _ = recovery_slots; // v2 双槽信封取代 v1 恢复槽。
        envelope::validate_production_params(&params).map_err(envelope_error)?;
        let master_keys = VaultMasterKeys::from_parts(
            crypto::random_bytes::<KEY_LEN>()
                .map_err(|err| IpcError::storage(format!("DbKey 随机源不可用: {err}")))?,
            crypto::random_bytes::<KEY_LEN>()
                .map_err(|err| IpcError::storage(format!("ColdRootKey 随机源不可用: {err}")))?,
        );
        let hkdf_salt = crypto::random_bytes::<SALT_LEN>()
            .map_err(|err| IpcError::storage(format!("HKDF 盐随机源不可用: {err}")))?;
        let words = crate::core::bip39::generate_mnemonic_24()
            .map_err(|err| IpcError::storage(format!("24 词恢复短语生成失败: {err}")))?;
        let word_refs: Vec<&str> = words.iter().map(String::as_str).collect();
        let envelope = VaultEnvelope::forge_v2(
            passphrase.as_bytes(),
            Some(&word_refs),
            params,
            &master_keys,
            &hkdf_salt,
            1,
            None,
        )
        .map_err(envelope_error)?;
        let opened = envelope
            .open_master_keys_with_passphrase(passphrase.as_bytes())
            .map_err(envelope_error)?;
        if opened.encode_pair_bytes()[..] != master_keys.encode_pair_bytes()[..] {
            return Err(IpcError::storage("v2 信封创建后自检失败：主密钥不一致"));
        }

        let artifacts = DbArtifacts::capture(data_dir);
        // 先原子落盘信封，再打开会话；任一步失败都必须回滚本轮半成品。
        if let Err(err) = envelope.save_atomic_locked(envelope_path) {
            rollback_forge_attempt(data_dir, &artifacts);
            return Err(envelope_error(err));
        }
        let session = match Self::open_session(
            data_dir,
            &master_keys,
            &hkdf_salt,
            Some(&envelope),
            true,
        ) {
            Ok(session) => session,
            Err(err) => {
                rollback_forge_attempt(data_dir, &artifacts);
                return Err(err);
            }
        };
        let session_keys =
            SessionKeySnapshot::from_master_keys(&master_keys, hkdf_salt, envelope.clone());
        Ok(PreparedUnlock {
            envelope,
            session,
            session_keys,
            recovery_phrase_words: words,
        })
    }

    #[cfg(any(debug_assertions, test))]
    fn prepare_dev_migration_locked(
        data_dir: &Path,
        passphrase: &str,
        params: Argon2Params,
        recovery_slots: &[RecoverySlot],
    ) -> Result<PreparedUnlock, IpcError> {
        let envelope_path = data_dir.join(ENVELOPE_FILE);
        let has_envelope = VaultEnvelope::exists(&envelope_path)
            || VaultEnvelope::exists(&envelope::envelope_backup_path(data_dir));
        if has_envelope {
            return Self::resume_dev_migration_locked(data_dir, passphrase, &envelope_path);
        }
        if envelope::dev_migration_pending(data_dir) {
            // 上一次迁移在信封落盘前中断：保留 legacy 材料并清除孤儿标记后重试。
            envelope::clear_dev_migration_marker(data_dir).map_err(envelope_error)?;
        }

        let artifacts = DbArtifacts::capture(data_dir);
        let envelope =
            envelope::forge_from_dev(data_dir, passphrase.as_bytes(), params, recovery_slots)
                .map_err(envelope_error)?;
        let root_key = envelope
            .open_root_key(passphrase.as_bytes())
            .map_err(envelope_error)?;
        let hkdf_salt = envelope.hkdf_salt().map_err(envelope_error)?;
        let master_keys = VaultMasterKeys::from_v1_root_key(&root_key, &hkdf_salt)
            .map_err(|err| IpcError::storage(format!("子密钥派生失败: {err}")))?;
        // v1 兼容守卫：legacy `VaultKeys` 映射必须与 v2 主密钥对的 DbKey 完全一致。
        let legacy = VaultKeys::from_root_key(&root_key, &hkdf_salt)
            .map_err(|err| IpcError::storage(format!("v1 子密钥派生失败: {err}")))?;
        if legacy.subkeys().db()[..] != master_keys.db_key[..] {
            return Err(IpcError::storage("v1 RootKey 映射与 v2 主密钥对不一致"));
        }
        let session = match Self::open_session(
            data_dir,
            &master_keys,
            &hkdf_salt,
            Some(&envelope),
            false,
        ) {
            Ok(session) => session,
            Err(err) => {
                rollback_db_artifacts(data_dir, &artifacts);
                return Err(err);
            }
        };
        if let Err(err) = envelope::write_dev_migration_marker(data_dir) {
            drop(session);
            rollback_db_artifacts(data_dir, &artifacts);
            return Err(envelope_error(err));
        }
        if let Err(err) = envelope.save_atomic_locked(&envelope_path) {
            drop(session);
            let _ = envelope::clear_dev_migration_marker(data_dir);
            rollback_forge_attempt(data_dir, &artifacts);
            return Err(envelope_error(err));
        }
        if let Err(err) = envelope::destroy_legacy_dev_material(data_dir) {
            // 严禁开放会话；保留标记与已落盘信封，等待下一次续办。
            return Err(envelope_error(err));
        }
        if let Err(err) = envelope::clear_dev_migration_marker(data_dir) {
            return Err(envelope_error(err));
        }
        let session_keys =
            SessionKeySnapshot::from_master_keys(&master_keys, hkdf_salt, envelope.clone());
        Ok(PreparedUnlock {
            envelope,
            session,
            session_keys,
            recovery_phrase_words: Zeroizing::new(Vec::new()),
        })
    }

    #[cfg(any(debug_assertions, test))]
    fn resume_dev_migration_locked(
        data_dir: &Path,
        passphrase: &str,
        envelope_path: &Path,
    ) -> Result<PreparedUnlock, IpcError> {
        let mut envelope =
            VaultEnvelope::load_with_recovery_locked(envelope_path).map_err(envelope_error)?;
        let now_ms = envelope::now_millis();
        let root_key = match envelope.open_root_key(passphrase.as_bytes()) {
            Ok(root_key) => root_key,
            Err(_) => {
                envelope.record_failure(now_ms);
                let failed_attempts = envelope.failed_attempts;
                envelope
                    .save_primary_only_locked(envelope_path)
                    .map_err(envelope_error)?;
                return Err(wrong_passphrase_error(failed_attempts));
            }
        };
        envelope.clear_failures();
        envelope
            .save_atomic_locked(envelope_path)
            .map_err(envelope_error)?;
        envelope::destroy_legacy_dev_material(data_dir).map_err(envelope_error)?;
        envelope::clear_dev_migration_marker(data_dir).map_err(envelope_error)?;
        let hkdf_salt = envelope.hkdf_salt().map_err(envelope_error)?;
        let master_keys = VaultMasterKeys::from_v1_root_key(&root_key, &hkdf_salt)
            .map_err(|err| IpcError::storage(format!("子密钥派生失败: {err}")))?;
        let session = Self::open_session(data_dir, &master_keys, &hkdf_salt, Some(&envelope), false)?;
        let session_keys =
            SessionKeySnapshot::from_master_keys(&master_keys, hkdf_salt, envelope.clone());
        Ok(PreparedUnlock {
            envelope,
            session,
            session_keys,
            recovery_phrase_words: Zeroizing::new(Vec::new()),
        })
    }

    #[cfg(any(debug_assertions, test))]
    fn resume_dev_cleanup_for_unlock(
        data_dir: &Path,
        envelope_path: &Path,
    ) -> Result<(), IpcError> {
        let pending = envelope::dev_migration_pending(data_dir);
        let legacy = envelope::legacy_dev_material_present(data_dir);
        if !pending && !legacy {
            return Ok(());
        }
        let has_envelope = VaultEnvelope::exists(envelope_path)
            || VaultEnvelope::exists(&envelope::envelope_backup_path(data_dir));
        if pending && !has_envelope {
            // 信封尚未落盘：保留 legacy 材料，清掉孤儿标记后交给正常解锁报错。
            envelope::clear_dev_migration_marker(data_dir).map_err(envelope_error)?;
            return Ok(());
        }
        if has_envelope {
            envelope::destroy_legacy_dev_material(data_dir).map_err(envelope_error)?;
            envelope::clear_dev_migration_marker(data_dir).map_err(envelope_error)?;
        }
        Ok(())
    }

    /// 仅重包裹同一 RootKey + `hkdf_salt`；`vault.db` 与 `.blob` 完全不动。
    pub fn rotate_envelope(
        data_dir: &Path,
        current_passphrase: &str,
        new_passphrase: &str,
        confirm_weak_ack: bool,
    ) -> Result<VaultEnvelope, IpcError> {
        Self::enforce_passphrase_strength(new_passphrase, confirm_weak_ack)?;
        let envelope_path = data_dir.join(ENVELOPE_FILE);
        let _process_lock = VaultProcessLock::acquire(data_dir).map_err(|err| {
            IpcError::conflict(format!("无法获取金库进程锁（另一实例正在运行）: {err}"))
        })?;
        envelope::with_path_lock(&envelope_path, || {
            Self::rotate_envelope_locked(current_passphrase, new_passphrase, &envelope_path)
        })
    }

    fn rotate_envelope_locked(
        current_passphrase: &str,
        new_passphrase: &str,
        envelope_path: &Path,
    ) -> Result<VaultEnvelope, IpcError> {
        let mut envelope = match VaultEnvelope::load(envelope_path) {
            Ok(envelope) => envelope,
            Err(_) => {
                VaultEnvelope::load_with_recovery_locked(envelope_path).map_err(envelope_error)?
            }
        };
        let now_ms = envelope::now_millis();

        if let Some(retry_after_secs) = envelope.active_cooldown_secs(now_ms) {
            return Err(rate_limited_error(
                envelope.failed_attempts,
                retry_after_secs,
            ));
        }

        let root_key = match envelope.open_root_key(current_passphrase.as_bytes()) {
            Ok(root_key) => root_key,
            Err(_) => {
                envelope.record_failure(now_ms);
                let failed_attempts = envelope.failed_attempts;
                envelope
                    .save_primary_only_locked(envelope_path)
                    .map_err(envelope_error)?;
                let retry_after_secs = envelope.active_cooldown_secs(now_ms).unwrap_or(0);
                return Err(if retry_after_secs > 0 {
                    rate_limited_error(failed_attempts, retry_after_secs)
                } else {
                    wrong_passphrase_error(failed_attempts)
                });
            }
        };

        let next = envelope
            .rewrap(&root_key, new_passphrase.as_bytes())
            .map_err(envelope_error)?;
        // 先提交新主信封，再以全文件零覆写销毁旧口令 .bak，最后写同代新副本。
        next.save_primary_only_locked(envelope_path)
            .map_err(envelope_error)?;
        envelope::destroy_backup_locked(envelope_path).map_err(envelope_error)?;
        next.save_backup_only_locked(envelope_path)
            .map_err(envelope_error)?;
        Ok(next)
    }

    /// 只读探测：绝不打开 `vault.db`，也不运行 Argon2id。
    pub fn probe_envelope(&self) -> Result<VaultEnvelopeProbeResponse, IpcError> {
        let locked = self.is_locked();
        let envelope_path = self.envelope_path();
        let backup_path = envelope::envelope_backup_path(&self.data_dir);
        let envelope_file_exists = VaultEnvelope::exists(&envelope_path);
        let backup_file_exists = VaultEnvelope::exists(&backup_path);
        let db_exists = self.db_path().is_file();
        #[cfg(any(debug_assertions, test))]
        let dev_material_exists = envelope::legacy_dev_material_present(&self.data_dir)
            || envelope::dev_migration_pending(&self.data_dir);
        #[cfg(not(any(debug_assertions, test)))]
        let dev_material_exists = false;

        let envelope = {
            let io_lock = self.envelope_io_lock();
            let _guard = io_lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.envelope_snapshot_locked()?
        };
        let envelope_exists = envelope.is_some() || envelope_file_exists || backup_file_exists;

        let envelope_status = if !locked {
            EnvelopeStatus::Unlocked
        } else if envelope_exists {
            EnvelopeStatus::Locked
        } else if dev_material_exists {
            EnvelopeStatus::DevMigrationNeeded
        } else {
            EnvelopeStatus::Uninitialized
        };

        let (
            envelope_version,
            argon2_params,
            recovery_slot_kinds,
            failed_attempts,
            retry_after_secs,
        ) = match envelope {
            Some(envelope) => {
                let retry = if locked {
                    envelope
                        .active_cooldown_secs(envelope::now_millis())
                        .unwrap_or(0)
                } else {
                    0
                };
                (
                    Some(envelope.version),
                    Some(envelope.argon2_params),
                    envelope.recovery_slot_kinds(),
                    envelope.failed_attempts,
                    retry,
                )
            }
            None => (None, None, Vec::new(), 0, 0),
        };

        Ok(VaultEnvelopeProbeResponse {
            envelope_status,
            locked,
            dev_mode: self.dev_mode || envelope_status == EnvelopeStatus::DevMigrationNeeded,
            db_exists,
            envelope_exists,
            envelope_version,
            argon2_params,
            recovery_slot_kinds,
            failed_attempts,
            retry_after_secs,
            cipher_integrity_checked: !locked,
            integrity_detail: if locked {
                Some("locked: cipher_integrity_check deferred until unlock".to_string())
            } else {
                None
            },
        })
    }

    fn current_schema_version(db: &SqlCipherDb) -> Result<i64, IpcError> {
        let has_meta = db
            .query_i64(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = '_meta';",
            )
            .map_err(|err| IpcError::storage(format!("探测 _meta 失败: {err}")))?;
        if has_meta == 0 {
            return Ok(0);
        }
        db.query_i64(
            "SELECT COALESCE(MAX(CAST(value AS INTEGER)), 0) FROM _meta WHERE key = 'schema_version';",
        )
        .map_err(|err| IpcError::storage(format!("读取 schema_version 失败: {err}")))
    }

    /// 打开/迁移会话。迁移前强制快照门：`0 < current < LATEST` 时必须先落盘
    /// 并通过四重取证的 `PreMigration` 快照，任何一步失败都绝不调用
    /// `db.initialize()`，磁盘 `schema_version` 保持原值。
    fn open_session(
        data_dir: &Path,
        master_keys: &VaultMasterKeys,
        hkdf_salt: &[u8; SALT_LEN],
        envelope_snapshot: Option<&VaultEnvelope>,
        allow_create: bool,
    ) -> Result<VaultSession, IpcError> {
        use crate::core::storage::sqlcipher::LATEST_SCHEMA_VERSION;

        // A-B2：打开会话前清理任何残留 `.staging-*` 快照目录，失败即中止。
        snapshot::cleanup_staging_dirs(data_dir).map_err(|err| {
            IpcError::storage(format!("清理快照暂存目录失败，已中止打开会话: {err}"))
        })?;

        let db_path = data_dir.join("vault.db");
        let mut db = if allow_create {
            SqlCipherDb::open(&db_path, &master_keys.db_key[..])
        } else {
            SqlCipherDb::open_existing_no_create(&db_path, &master_keys.db_key[..])
        }
        .map_err(|err| IpcError::storage(format!("SQLCipher 打开失败: {err}")))?;
        let current_version = Self::current_schema_version(&db)?;

        let subkeys = master_keys
            .derive_subkeys(hkdf_salt)
            .map_err(|err| IpcError::storage(format!("子密钥派生失败: {err}")))?;
        let cold = ColdStore::new(data_dir, *subkeys.cold())
            .map_err(|err| IpcError::storage(format!("冷块存储初始化失败: {err}")))?;

        if current_version > 0 && current_version < LATEST_SCHEMA_VERSION {
            let record = snapshot::create_snapshot_artifacts(
                &db,
                &cold,
                data_dir,
                &master_keys,
                hkdf_salt,
                envelope_snapshot,
                SnapshotKind::PreMigration,
                Some("pre-migration"),
                envelope::now_millis(),
            )
            .map_err(|err| {
                IpcError::storage(format!("迁移前强制快照失败（已中止升级，库保持 v{current_version}）: {err}"))
            })?;
            let snapshot_dir = snapshot::snapshot_dir(data_dir, &record.id);
            let record_for_hook = record.clone();
            // B-B2：`snapshot_records` 写入与 v6 DDL 必须同事务提交；钩子或迁移
            // 任一失败都回滚到 v5，并严格清理未登记快照目录（清理失败必须传播）。
            let init_result = db.initialize_with_0006_hook(move |db| {
                #[cfg(test)]
                {
                    if take_pre_migration_record_insert_fault() {
                        return Err(DbError::Migration(
                            "注入：迁移前快照记录写入失败".to_string(),
                        ));
                    }
                }
                repo::snapshots::insert_snapshot_record(db, &record_for_hook)
                    .map_err(DbError::Migration)
            });
            if let Err(err) = init_result {
                let cleanup_result = cleanup_unregistered_snapshot_dir(&snapshot_dir);
                if let Err(cleanup_err) = cleanup_result {
                    return Err(IpcError::storage(format!(
                        "SQLCipher 迁移失败（已回滚，库保持 v{current_version}）: {err}；\
                         清理未登记快照目录 {} 失败: {cleanup_err}",
                        snapshot_dir.display()
                    )));
                }
                return Err(IpcError::storage(format!(
                    "SQLCipher 迁移失败（已回滚，库保持 v{current_version}）: {err}"
                )));
            }
            let (pruned, _retained) =
                repo::snapshots::prune_snapshot_records(&db, snapshot::DEFAULT_MAX_RETAINED)
                    .map_err(|err| {
                        IpcError::storage(format!("裁剪迁移前快照记录失败: {err}"))
                    })?;
            for pruned_record in pruned {
                let dir = snapshot::snapshot_dir(data_dir, &pruned_record.id);
                if dir.exists() {
                    fs::remove_dir_all(&dir).map_err(|err| {
                        IpcError::storage(format!(
                            "裁剪迁移前快照目录 {} 失败: {err}",
                            dir.display()
                        ))
                    })?;
                }
            }
        } else {
            db.initialize()
                .map_err(|err| IpcError::storage(format!("SQLCipher 迁移失败: {err}")))?;
        }

        let index = AdjacencyIndex::build(&db)
            .map_err(|err| IpcError::storage(format!("邻接索引构建失败: {err}")))?;
        let pwd_hmac = PwdHmacKey::from_bytes(*subkeys.pwd_hmac());
        let mail_key = MailCredentialKey::from_bytes(*subkeys.mail());
        drop(subkeys);
        let session = VaultSession {
            db,
            cold,
            index,
            pwd_hmac,
            mail_key,
        };
        repo::backfill_if_needed(&session.db, &session.cold, &session.pwd_hmac)
            .map_err(|err| IpcError::storage(format!("密码指纹回填失败: {err}")))?;
        crate::mail::ingest::repair_legacy_mail_redaction(&session.db, &session.cold)?;
        repo::fail_orphaned_shredding_receipts(
            &session.db,
            "SHRED_INTERRUPTED_BY_LOCK_OR_CRASH",
            envelope::now_millis(),
        )
        .map_err(|err| IpcError::storage(format!("滞留粉碎回执收口失败: {err}")))?;
        Ok(session)
    }

    // -----------------------------------------------------------------------
    // Phase 3A · 信封信息 / 轮换挑战 / 两阶段换钥 / 解锁自愈
    // -----------------------------------------------------------------------

    fn build_envelope_info(
        &self,
        envelope: Option<&VaultEnvelope>,
        pending: Option<&VaultEnvelope>,
    ) -> VaultEnvelopeInfo {
        let format_version = match envelope.map(|item| item.version) {
            Some(2) => EnvelopeFormatVersion::V2,
            _ => EnvelopeFormatVersion::V1,
        };
        let bio = crate::core::biometric::probe_biometric_status(
            &self.data_dir,
            envelope,
            crate::core::biometric::default_biometric_backend(),
        );
        VaultEnvelopeInfo {
            format_version,
            generation: envelope.map(|item| item.generation).unwrap_or(1),
            has_recovery_slot: envelope.map(|item| item.has_recovery_slot()).unwrap_or(false),
            has_pending_rekey: pending.is_some(),
            pending_generation: pending.map(|item| item.generation),
            biometric_status: bio.status,
            argon2_params: envelope.map(|item| item.argon2_params),
        }
    }

    /// 只读探测：不运行 Argon2id，也不打开 `vault.db`。
    pub fn envelope_info(&self) -> Result<VaultEnvelopeInfo, IpcError> {
        let io_lock = self.envelope_io_lock();
        let _guard = io_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let primary = envelope::envelope_path(&self.data_dir);
        let envelope = VaultEnvelope::load_with_recovery_locked(&primary).ok();
        let pending = VaultEnvelope::load_pending(&self.data_dir)
            .ok()
            .flatten();
        Ok(self.build_envelope_info(envelope.as_ref(), pending.as_ref()))
    }

    /// 只读探测 PC 硬件生物识别（Windows Hello + TPM KSP）状态。
    pub fn biometric_status(&self) -> crate::ipc::BiometricStatusDto {
        let envelope = self.envelope_snapshot().ok().flatten();
        crate::core::biometric::probe_biometric_status(
            &self.data_dir,
            envelope.as_ref(),
            crate::core::biometric::default_biometric_backend(),
        )
    }

    /// 为当前已解锁金库绑定硬件生物识别槽（Windows Hello + TPM KSP，严禁裸 DPAPI）。
    pub fn enroll_biometric(
        &self,
        hwnd: Option<isize>,
    ) -> Result<crate::ipc::BiometricStatusDto, IpcError> {
        self.enroll_biometric_with_backend(
            hwnd,
            crate::core::biometric::default_biometric_backend(),
        )
    }

    pub fn enroll_biometric_with_backend(
        &self,
        hwnd: Option<isize>,
        backend: &dyn crate::core::biometric::BiometricBackend,
    ) -> Result<crate::ipc::BiometricStatusDto, IpcError> {
        let snapshot = self.with_session(|_| self.session_key_snapshot())?;
        let envelope = snapshot
            .envelope
            .as_ref()
            .ok_or_else(|| IpcError::storage("当前会话缺少活动信封，无法绑定生物识别"))?;
        let master_keys = snapshot.master_keys();
        crate::core::biometric::enroll_biometric_slot_with_backend(
            &self.data_dir,
            envelope,
            &master_keys,
            hwnd,
            backend,
        )
    }

    /// 解除硬件生物识别绑定并销毁 TPM KSP 密钥与磁盘槽。
    pub fn disable_biometric(&self) -> crate::ipc::BiometricStatusDto {
        let envelope = self.envelope_snapshot().ok().flatten();
        crate::core::biometric::disable_biometric_slot_with_backend(
            &self.data_dir,
            envelope.as_ref(),
            crate::core::biometric::default_biometric_backend(),
        )
    }

    /// 通过硬件生物识别（Windows Hello + TPM KSP）解封主密钥并打开 SQLCipher 会话。
    pub fn prepare_unlock_with_biometric(
        &self,
        hwnd: Option<isize>,
    ) -> Result<PreparedUnlock, IpcError> {
        self.prepare_unlock_with_biometric_backend(
            hwnd,
            crate::core::biometric::default_biometric_backend(),
        )
    }

    pub fn prepare_unlock_with_biometric_backend(
        &self,
        hwnd: Option<isize>,
        backend: &dyn crate::core::biometric::BiometricBackend,
    ) -> Result<PreparedUnlock, IpcError> {
        let io_lock = self.envelope_io_lock();
        let _guard = io_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let primary = envelope::envelope_path(&self.data_dir);
        let mut envelope =
            VaultEnvelope::load_with_recovery_locked(&primary).map_err(envelope_error)?;
        let master_keys = crate::core::biometric::unseal_master_keys_with_backend(
            &self.data_dir,
            &envelope,
            hwnd,
            backend,
        )?;
        envelope.clear_failures();
        let _ = envelope.save_atomic_locked(&primary);
        let hkdf_salt = envelope.hkdf_salt().map_err(envelope_error)?;
        let session = Self::open_session(
            &self.data_dir,
            &master_keys,
            &hkdf_salt,
            Some(&envelope),
            false,
        )?;
        let session_keys =
            SessionKeySnapshot::from_master_keys(&master_keys, hkdf_salt, envelope.clone());
        Ok(PreparedUnlock {
            envelope,
            session,
            session_keys,
            recovery_phrase_words: Zeroizing::new(Vec::new()),
        })
    }

    /// 高敏二次身份核验（查看 24 词助记词、导出恢复码等）：支持 `passphrase` 或 `biometric`。
    pub fn verify_reauth(
        &self,
        request: &crate::ipc::VerifyReauthRequest,
        hwnd: Option<isize>,
    ) -> Result<crate::ipc::VerifyReauthResponse, IpcError> {
        self.verify_reauth_with_backend(
            request,
            hwnd,
            crate::core::biometric::default_biometric_backend(),
        )
    }

    pub fn verify_reauth_with_backend(
        &self,
        request: &crate::ipc::VerifyReauthRequest,
        hwnd: Option<isize>,
        backend: &dyn crate::core::biometric::BiometricBackend,
    ) -> Result<crate::ipc::VerifyReauthResponse, IpcError> {
        // 必须在已解锁状态下执行二次核验（同时取出当前会话密钥快照，随后释放 state 锁再执行重计算/弹窗）。
        let snapshot = self.with_session(|_| self.session_key_snapshot())?;
        let method = request.method.trim().to_ascii_lowercase();
        match method.as_str() {
            "passphrase" => {
                let passphrase = request
                    .passphrase
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| IpcError::validation_failed("请输入主口令以完成二次身份核验"))?;
                Self::verify_session_password(&snapshot, passphrase)?;
                Ok(crate::ipc::VerifyReauthResponse {
                    ok: true,
                    method: "passphrase".to_string(),
                    verified_at_ms: envelope::now_millis(),
                    error_code: None,
                })
            }
            "biometric" => {
                crate::core::biometric::verify_biometric_consent_with_backend(
                    hwnd,
                    request.reason.as_deref(),
                    backend,
                )?;
                Ok(crate::ipc::VerifyReauthResponse {
                    ok: true,
                    method: "biometric".to_string(),
                    verified_at_ms: envelope::now_millis(),
                    error_code: None,
                })
            }
            _ => Err(IpcError::validation_failed(
                "二次身份核验方式必须是 passphrase 或 biometric",
            )),
        }
    }

    pub fn prepare_rotation_challenge(
        &self,
        now_ms: i64,
    ) -> Result<PrepareRotationChallengeResponse, IpcError> {
        self.with_session(|_| Ok(()))?;
        let words = crate::core::bip39::generate_mnemonic_24()
            .map_err(|err| IpcError::storage(format!("24 词恢复短语生成失败: {err}")))?;
        let mut positions: Vec<u8> = Vec::with_capacity(3);
        while positions.len() < 3 {
            let byte = crypto::random_bytes::<1>()
                .map_err(|err| IpcError::storage(format!("随机源不可用: {err}")))?[0];
            let position = (byte % 24) + 1;
            if !positions.contains(&position) {
                positions.push(position);
            }
        }
        positions.sort_unstable();
        let challenge_id = format!(
            "rot_{now_ms}_{}",
            crypto::hex_encode(
                &crypto::random_bytes::<8>()
                    .map_err(|err| IpcError::storage(format!("随机源不可用: {err}")))?
            )
        );
        let expires_at_ms = now_ms + ROTATION_CHALLENGE_TTL_MS;
        let response = PrepareRotationChallengeResponse {
            challenge_id: challenge_id.clone(),
            word_positions: positions.clone(),
            min_display_secs: ROTATION_MIN_DISPLAY_SECS,
            expires_at_ms,
            recovery_phrase_words: words.to_vec(),
        };
        let state = RotationChallengeState {
            challenge_id,
            word_positions: positions,
            words: words.to_vec(),
            created_at_ms: now_ms,
            min_display_secs: ROTATION_MIN_DISPLAY_SECS,
            expires_at_ms,
            session_epoch: self.session_epoch(),
        };
        let mut guard = self
            .rotation_challenge
            .lock()
            .map_err(|_| IpcError::storage("轮换挑战锁已中毒"))?;
        *guard = Some(state);
        Ok(response)
    }

    fn verify_session_password(
        snapshot: &SessionKeySnapshot,
        password: &str,
    ) -> Result<(), IpcError> {
        let envelope = snapshot
            .envelope
            .as_ref()
            .ok_or_else(|| IpcError::storage("当前会话缺少活动信封，无法二次鉴权"))?;
        let keys = envelope
            .open_master_keys_with_passphrase(password.as_bytes())
            .map_err(|_| IpcError::validation_failed("主口令校验失败"))?;
        if keys.db_key[..] != snapshot.db_key[..]
            || keys.cold_root_key[..] != snapshot.cold_root_key[..]
        {
            return Err(IpcError::validation_failed("主口令与当前会话密钥不匹配"));
        }
        Ok(())
    }

    fn session_key_snapshot(&self) -> Result<SessionKeySnapshot, IpcError> {
        self.session_secrets
            .lock()
            .map_err(|_| IpcError::storage("会话密钥锁已中毒"))?
            .clone()
            .ok_or_else(|| IpcError::crypto_locked("金库已锁定，请先解锁"))
    }

    /// 供 Phase 3B 增量同步派生 `HKDF_DOMAIN_SYNC` 密钥与解析金库稳定 ID；
    /// 必须仅在持有 `with_session` 时调用以保持 `state -> session_secrets` 锁序。
    #[allow(dead_code)]
    pub fn derive_sync_context(
        &self,
        db: &SqlCipherDb,
    ) -> Result<(Zeroizing<[u8; KEY_LEN]>, String), IpcError> {
        let secrets = self.session_key_snapshot()?;
        let sync_key = secrets
            .master_keys()
            .derive_sync_key(&secrets.hkdf_salt)
            .map_err(|err| IpcError::storage(format!("派生同步密钥失败: {err}")))?;
        let env_vault_id = secrets
            .envelope
            .as_ref()
            .and_then(|env| env.vault_id.clone())
            .filter(|id| !id.trim().is_empty());
        let db_vault_id = db
            .query_optional_text("SELECT value FROM _meta WHERE key = 'vault_id';")
            .map_err(|err| IpcError::storage(format!("读取 _meta.vault_id 失败: {err}")))?
            .filter(|id| !id.trim().is_empty());
        let vault_id = match (env_vault_id, db_vault_id) {
            (Some(id), _) => {
                db.conn()
                    .execute(
                        "INSERT OR IGNORE INTO _meta (key, value) VALUES ('vault_id', ?1);",
                        [id.as_str()],
                    )
                    .map_err(|err| IpcError::storage(format!("持久化 _meta.vault_id 失败: {err}")))?;
                id
            }
            (None, Some(id)) => id,
            (None, None) => {
                let mut bytes = crypto::random_bytes::<16>()
                    .map_err(|err| IpcError::storage(format!("生成 vault_id 失败: {err}")))?;
                bytes[6] = (bytes[6] & 0x0f) | 0x40;
                bytes[8] = (bytes[8] & 0x3f) | 0x80;
                let hex = crypto::hex_encode(&bytes);
                let generated = format!(
                    "{}-{}-{}-{}-{}",
                    &hex[0..8],
                    &hex[8..12],
                    &hex[12..16],
                    &hex[16..20],
                    &hex[20..32]
                );
                db.conn()
                    .execute(
                        "INSERT INTO _meta (key, value) VALUES ('vault_id', ?1) \
                         ON CONFLICT(key) DO NOTHING;",
                        [generated.as_str()],
                    )
                    .map_err(|err| IpcError::storage(format!("写入 _meta.vault_id 失败: {err}")))?;
                db.query_optional_text("SELECT value FROM _meta WHERE key = 'vault_id';")
                    .map_err(|err| IpcError::storage(format!("回读 _meta.vault_id 失败: {err}")))?
                    .unwrap_or(generated)
            }
        };
        Ok((sync_key, vault_id))
    }

    /// 供 Wave R3 移动端 `< 10 MiB` AutoFill 加密索引派生 `HKDF_DOMAIN_AUTOFILL` 密钥与金库稳定 ID；
    /// 必须仅在持有 `with_session` 时调用以保持 `state -> session_secrets` 锁序。
    pub fn derive_autofill_context(
        &self,
        db: &SqlCipherDb,
    ) -> Result<(Zeroizing<[u8; KEY_LEN]>, String), IpcError> {
        let secrets = self.session_key_snapshot()?;
        let autofill_key = secrets
            .master_keys()
            .derive_autofill_key(&secrets.hkdf_salt)
            .map_err(|err| IpcError::storage(format!("派生 AutoFill 索引密钥失败: {err}")))?;
        let (_, vault_id) = self.derive_sync_context(db)?;
        Ok((autofill_key, vault_id))
    }

    #[allow(dead_code)]
    pub fn validate_export_output_path(&self, output: &str) -> Result<PathBuf, IpcError> {
        Self::validated_export_path(self.data_dir(), output)
    }

    fn rotation_answers_match(
        challenge: &RotationChallengeState,
        answers: &RecoveryPhraseChallenge,
    ) -> bool {
        if answers.challenge_id != challenge.challenge_id {
            return false;
        }
        if challenge.word_positions.len() != answers.answers.len() {
            return false;
        }
        for position in &challenge.word_positions {
            let Some(answer) = answers
                .answers
                .iter()
                .find(|answer| answer.position == *position)
            else {
                return false;
            };
            let expected = challenge
                .words
                .get((*position as usize).saturating_sub(1))
                .map(|word| word.trim().to_lowercase())
                .unwrap_or_default();
            if answer.word.trim().to_lowercase() != expected {
                return false;
            }
        }
        true
    }

    /// 两阶段 `.pending` 防变砖换钥。
    pub fn rotate_master_key_with_clock(
        &self,
        request: VaultRotateMasterKeyRequest,
        now_ms: i64,
        fault_point: Option<RekeyFaultPoint>,
    ) -> Result<VaultRotateMasterKeyResponse, IpcError> {
        Self::enforce_passphrase_strength(&request.new_passphrase, request.confirm_weak_ack)?;
        let data_dir = self.data_dir().to_path_buf();
        let envelope_path = envelope::envelope_path(&data_dir);
        let io_lock = self.envelope_io_lock();
        let _io_guard = io_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _process_lock = VaultProcessLock::acquire(&data_dir).map_err(|err| {
            IpcError::conflict(format!("无法获取金库进程锁（另一实例正在运行）: {err}"))
        })?;
        let epoch = self.session_epoch();
        let challenge = {
            let mut guard = self
                .rotation_challenge
                .lock()
                .map_err(|_| IpcError::storage("轮换挑战锁已中毒"))?;
            guard
                .take()
                .ok_or_else(|| IpcError::invalid_argument("缺少一次性恢复词挑战；请先请求展示"))?
        };
        if challenge.session_epoch != epoch {
            return Err(IpcError::crypto_locked(
                "恢复词挑战对应的会话已变更（已锁定），请重新请求",
            ));
        }
        if now_ms > challenge.expires_at_ms {
            return Err(IpcError::validation_failed("恢复词挑战已过期，请重新请求"));
        }
        if now_ms < challenge.created_at_ms + i64::from(challenge.min_display_secs) * 1000 {
            return Err(IpcError::validation_failed(
                "恢复词展示不足 10 秒，已拒绝提前提交",
            ));
        }
        let answers = request
            .recovery_challenge
            .as_ref()
            .ok_or_else(|| IpcError::validation_failed("缺少恢复词回答"))?;
        if !Self::rotation_answers_match(&challenge, answers) {
            return Err(IpcError::validation_failed(
                "恢复词校验失败，已拒绝换钥",
            ));
        }

        let secrets = self.session_key_snapshot()?;
        let master_keys = secrets.master_keys();
        let baseline = self.with_session(|session| {
            Self::verify_session_password(&secrets, &request.current_passphrase)?;
            let env = secrets
                .envelope
                .clone()
                .ok_or_else(|| IpcError::storage("当前会话缺少活动 v2 信封"))?;
            if env.version != envelope::ENVELOPE_VERSION_V2 {
                return Err(IpcError::invalid_argument(
                    "当前为 v1 信封；请先完成 v2 双槽迁移再执行换钥",
                ));
            }
            let vault_id = env
                .vault_id
                .clone()
                .ok_or_else(|| IpcError::storage("v2 信封缺少 vault_id"))?;
            let params = env
                .passphrase_slot
                .as_ref()
                .map(|slot| slot.argon2_params)
                .ok_or_else(|| IpcError::storage("v2 信封缺少口令槽"))?;
            let record = snapshot::create_snapshot_artifacts(
                &session.db,
                &session.cold,
                &data_dir,
                &master_keys,
                &secrets.hkdf_salt,
                Some(&env),
                SnapshotKind::PreRekey,
                Some("pre-rekey"),
                now_ms,
            )
            .map_err(|err| IpcError::storage(format!("换钥前强制快照失败，已中止: {err}")))?;
            snapshot::insert_and_prune_snapshots(
                &session.db,
                &record,
                &data_dir,
                snapshot::DEFAULT_MAX_RETAINED,
            )
            .map_err(|err| IpcError::storage(format!("写入换钥前快照记录失败: {err}")))?;
            Ok(RotationBaseline {
                cold_root_key: Zeroizing::new(secrets.cold_root_key),
                hkdf_salt: Zeroizing::new(secrets.hkdf_salt),
                generation: env.generation,
                vault_id,
                params,
                pre_snapshot_id: record.id,
            })
        })?;

        let new_db_key = Zeroizing::new(
            crypto::random_bytes::<KEY_LEN>()
                .map_err(|err| IpcError::storage(format!("新 DbKey 随机源不可用: {err}")))?,
        );
        let new_keys = VaultMasterKeys::from_parts(*new_db_key, *baseline.cold_root_key);
        let word_refs: Vec<&str> = challenge.words.iter().map(String::as_str).collect();
        let new_envelope = VaultEnvelope::forge_v2(
            request.new_passphrase.as_bytes(),
            Some(&word_refs),
            baseline.params,
            &new_keys,
            &baseline.hkdf_salt,
            baseline.generation + 1,
            Some(baseline.vault_id.clone()),        )
        .map_err(envelope_error)?;

        if fault_point == Some(RekeyFaultPoint::BeforePendingWrite) {
            return Err(IpcError::storage("故障注入：BeforePendingWrite"));
        }
        new_envelope
            .save_pending_synced(&data_dir)
            .map_err(envelope_error)?;
        if fault_point == Some(RekeyFaultPoint::AfterPendingBeforeRekey) {
            return Err(IpcError::storage("故障注入：AfterPendingBeforeRekey"));
        }

        let session = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| IpcError::storage("SQLCipher 会话锁已中毒"))?;
            match std::mem::replace(&mut *guard, VaultSessionState::Locked) {
                VaultSessionState::Unlocked(session) => session,
                VaultSessionState::Locked => {
                    return Err(IpcError::crypto_locked("金库已锁定，无法换钥"))
                }
            }
        };
        if self.session_epoch() != epoch {
            drop(session);
            return Err(IpcError::crypto_locked("换钥期间金库已锁定，已中止"));
        }

        struct RotationCleanup<'a> {
            runtime: &'a VaultRuntime,
            armed: bool,
        }
        impl Drop for RotationCleanup<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.runtime.reset_locked_state();
                }
            }
        }
        let mut cleanup_guard = RotationCleanup {
            runtime: self,
            armed: true,
        };

        if let Ok(mut secrets) = self.session_secrets.lock() {
            *secrets = None;
        }

        let db_key_hex = Zeroizing::new(crypto::hex_encode(&new_db_key[..]));
        session
            .db
            .exit_wal_and_rekey(db_key_hex.as_str())
            .map_err(|err| IpcError::storage(format!("数据库换钥失败: {err}")))?;
        if fault_point == Some(RekeyFaultPoint::AfterRekeyBeforePrimaryReplace) {
            return Err(IpcError::storage("故障注入：AfterRekeyBeforePrimaryReplace"));
        }
        SqlCipherDb::open_existing_no_create(&self.db_path, &new_db_key[..])
            .map_err(|err| IpcError::storage(format!("换钥后复验失败: {err}")))?;

        new_envelope
            .save_primary_only_locked(&envelope_path)
            .map_err(envelope_error)?;
        envelope::destroy_backup_locked(&envelope_path).map_err(envelope_error)?;
        new_envelope
            .save_backup_only_locked(&envelope_path)
            .map_err(envelope_error)?;
        if fault_point == Some(RekeyFaultPoint::AfterPrimaryReplaceBeforePendingDelete) {
            return Err(IpcError::storage(
                "故障注入：AfterPrimaryReplaceBeforePendingDelete",
            ));
        }
        VaultEnvelope::remove_pending_synced(&data_dir).map_err(envelope_error)?;
        session
            .db
            .restore_wal_mode()
            .map_err(|err| IpcError::storage(format!("恢复 WAL 模式失败: {err}")))?;

        if self.session_epoch() != epoch {
            drop(session);
            return Err(IpcError::crypto_locked(
                "换钥期间金库已锁定，已丢弃新会话（磁盘已安全升级）",
            ));
        }

        let new_session_keys = SessionKeySnapshot::from_master_keys(
            &new_keys,
            *baseline.hkdf_salt,
            new_envelope.clone(),
        );
        drop(new_keys);
        {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| IpcError::storage("SQLCipher 会话锁已中毒"))?;
            if self.session_epoch() != epoch {
                drop(session);
                drop(guard);
                return Err(IpcError::crypto_locked("换钥期间金库已锁定，已丢弃新会话"));
            }
            // A-B11：在同一状态锁内推进 session_epoch，使旧代次迟到写回全部失效。
            self.session_epoch.fetch_add(1, Ordering::SeqCst);
            *guard = VaultSessionState::Unlocked(session);
            if let Ok(mut secrets) = self.session_secrets.lock() {
                *secrets = Some(new_session_keys);
            }
            if let Ok(mut active) = self.active_envelope.lock() {
                *active = Some(new_envelope.clone());
            }
        }
        cleanup_guard.armed = false;
        crate::core::biometric::remove_bio_slot_file(&data_dir);
        let _ = self.touch_activity();
        let pending_probe = VaultEnvelope::load_pending(&data_dir).ok().flatten();
        let info = self.build_envelope_info(Some(&new_envelope), pending_probe.as_ref());
        Ok(VaultRotateMasterKeyResponse {
            rotated: true,
            envelope_info: info,
            envelope_status: EnvelopeStatus::Unlocked,
            pre_snapshot_id: Some(baseline.pre_snapshot_id.clone()),
            recovery_phrase_words: challenge.words.to_vec(),
        })
    }

    /// 24 词恢复解锁（可选安全重包裹口令槽），失败时绝不删除任何候选信封。
    pub fn unlock_with_recovery(
        data_dir: &Path,
        request: &VaultUnlockWithRecoveryRequest,
    ) -> Result<PreparedUnlock, IpcError> {
        if let Some(new_passphrase) = &request.new_passphrase {
            Self::enforce_passphrase_strength(
                new_passphrase,
                request.confirm_weak_ack.unwrap_or(false),
            )?;
        }
        let words: Zeroizing<Vec<String>> = Zeroizing::new(
            request
                .recovery_phrase
                .split_whitespace()
                .map(|word| word.to_string())
                .collect(),
        );
        if words.len() != 24 {
            return Err(IpcError::validation_failed("恢复短语必须为 24 个单词"));
        }
        let word_refs: Vec<&str> = words.iter().map(String::as_str).collect();
        crate::core::bip39::mnemonic_24_to_entropy(&word_refs)
            .map_err(|_| IpcError::validation_failed("恢复短语词表校验失败"))?;

        let primary_path = envelope::envelope_path(data_dir);
        // A-B4：24 词解锁同样纳入跨进程锁全生命周期。
        let _process_lock = VaultProcessLock::acquire(data_dir).map_err(|err| {
            IpcError::conflict(format!("无法获取金库进程锁（另一实例正在运行）: {err}"))
        })?;
        envelope::with_path_lock(&primary_path, || {
            let db_path = data_dir.join("vault.db");
            let mut candidates = Self::collect_unlock_candidates(data_dir);
            if candidates.is_empty() {
                return Err(envelope_error(EnvelopeError::NotFound));
            }
            let mut max_non_snapshot_generation: HashMap<String, u64> = HashMap::new();
            for candidate in &candidates {
                if candidate.kind == UnlockCandidateKind::Snapshot {
                    continue;
                }
                if let Some(vault_id) = candidate.envelope.vault_id.as_ref() {
                    let entry = max_non_snapshot_generation
                        .entry(vault_id.clone())
                        .or_insert(candidate.envelope.generation);
                    *entry = (*entry).max(candidate.envelope.generation);
                }
            }
            candidates.retain(|candidate| {
                if candidate.kind != UnlockCandidateKind::Snapshot {
                    return true;
                }
                match candidate.envelope.vault_id.as_ref() {
                    Some(vault_id) => max_non_snapshot_generation
                        .get(vault_id)
                        .map(|max| candidate.envelope.generation >= *max)
                        .unwrap_or(true),
                    None => true,
                }
            });

            for mut candidate in candidates {
                let opened = match candidate
                    .envelope
                    .open_master_keys_with_recovery_detailed(&word_refs)
                {
                    Ok(opened) => opened,
                    Err(_) => continue,
                };
                let keys = opened.keys;
                if SqlCipherDb::open_existing_no_create(&db_path, &keys.db_key[..]).is_err() {
                    continue;
                }
                if opened.legacy_aad {
                    candidate.envelope = match candidate
                        .envelope
                        .upgrade_recovery_slot_aad(&keys, &word_refs)
                    {
                        Ok(upgraded) => upgraded,
                        Err(_) => continue,
                    };
                }
                let hkdf_salt = candidate.envelope.hkdf_salt().map_err(envelope_error)?;
                let mut adopted = candidate.envelope.clone();
                adopted.clear_failures();
                if let Some(new_passphrase) = &request.new_passphrase {
                    // A-B9：重设口令必须推进 generation，保持同一 DbKey / ColdRootKey /
                    // hkdf_salt 与原 24 词不变，使旧代次（含旧 .bak）彻底退役。
                    adopted = adopted
                        .rewrap_v2(
                            &keys,
                            new_passphrase.as_bytes(),
                            Some(&word_refs),
                            adopted.generation.saturating_add(1),
                        )
                        .map_err(envelope_error)?;
                }

                // A-B3：先完成会话初始化与迁移门，再提交新信封并删除 `.pending`。
                let session = match Self::open_session(
                    data_dir,
                    &keys,
                    &hkdf_salt,
                    Some(&adopted),
                    false,
                ) {
                    Ok(session) => session,
                    Err(err) if Self::is_fatal_pre_migration_error(&err) => return Err(err),
                    Err(err) => return Err(err),
                };

                match candidate.kind {
                    UnlockCandidateKind::Pending => {
                        adopted
                            .save_primary_only_locked(&primary_path)
                            .map_err(envelope_error)?;
                        envelope::destroy_backup_locked(&primary_path)
                            .map_err(envelope_error)?;
                        adopted
                            .save_backup_only_locked(&primary_path)
                            .map_err(envelope_error)?;
                        VaultEnvelope::remove_pending_synced(data_dir)
                            .map_err(envelope_error)?;
                    }
                    UnlockCandidateKind::Primary
                    | UnlockCandidateKind::Backup
                    | UnlockCandidateKind::Snapshot => {
                        adopted
                            .save_atomic_verified_locked(&primary_path, false)
                            .map_err(envelope_error)?;
                        if request.new_passphrase.is_some() {
                            // A-B9：24 词重设口令必须同步刷新 `.bak` 为新代次，
                            // 确保旧代次不残留在任何候选信封中。
                            envelope::destroy_backup_locked(&primary_path)
                                .map_err(envelope_error)?;
                            adopted
                                .save_backup_only_locked(&primary_path)
                                .map_err(envelope_error)?;
                        }
                        if VaultEnvelope::exists(&envelope::pending_envelope_path(data_dir)) {
                            VaultEnvelope::remove_pending_synced(data_dir)
                                .map_err(envelope_error)?;
                        }
                    }
                }
                let session_keys =
                    SessionKeySnapshot::from_master_keys(&keys, hkdf_salt, adopted.clone());
                return Ok(PreparedUnlock {
                    envelope: adopted,
                    session,
                    session_keys,
                    recovery_phrase_words: Zeroizing::new(Vec::new()),
                });
            }
            Err(IpcError::storage(
                "24 词恢复短语无法解锁任何候选信封；全部候选信封均已保留未删除",
            ))
        })
    }

    // -----------------------------------------------------------------------
    // Phase 3A · 快照 / 备份 / 便携导出 / 冷块 GC
    // -----------------------------------------------------------------------

    fn snapshot_dto(record: &repo::snapshots::SnapshotRecord) -> SnapshotRecordDto {
        SnapshotRecordDto {
            id: record.id.clone(),
            generation: record.generation,
            kind: record.kind,
            schema_version: record.schema_version,
            file_name: record.file_name.clone(),
            db_sha256: record.db_sha256.clone(),
            referenced_blob_count: record.referenced_blobs.len() as u64,
            envelope_path: record.envelope_path.clone(),
            size_bytes: record.size_bytes,
            created_at: record.created_at,
        }
    }

    pub fn create_snapshot(
        &self,
        request: CreateSnapshotRequest,
        now_ms: i64,
    ) -> Result<CreateSnapshotResponse, IpcError> {
        let data_dir = self.data_dir().to_path_buf();
        // A-B4：快照创建从 WAL 静默截断到根集读取、库复制与记录写入全程持进程锁。
        let _process_lock = VaultProcessLock::acquire(&data_dir).map_err(|err| {
            IpcError::conflict(format!("无法获取金库进程锁（另一实例正在运行）: {err}"))
        })?;
        // A-B11：活动密钥与信封必须在同一 `with_session` 临界区内读取，
        // 禁止先抓 `session_key_snapshot()` 再进锁导致密钥/DB 跨代错配。
        self.with_session(|session| {
            let secrets = self.session_key_snapshot()?;
            let master_keys = secrets.master_keys();
            let kind = request.kind;
            let record = snapshot::create_snapshot_artifacts(
                &session.db,
                &session.cold,
                &data_dir,
                &master_keys,
                &secrets.hkdf_salt,
                secrets.envelope.as_ref(),
                kind,
                request.label.as_deref(),
                now_ms,
            )
            .map_err(IpcError::storage)?;
            let (pruned, retained) = snapshot::insert_and_prune_snapshots(
                &session.db,
                &record,
                &data_dir,
                snapshot::DEFAULT_MAX_RETAINED,
            )
            .map_err(IpcError::storage)?;
            Ok(CreateSnapshotResponse {
                snapshot: Self::snapshot_dto(&record),
                pruned_snapshot_ids: pruned,
                retained_count: retained,
                cipher_integrity_ok: true,
            })
        })
    }

    pub fn list_snapshots(&self) -> Result<ListSnapshotsResponse, IpcError> {
        self.with_session(|session| {
            let records = repo::snapshots::list_snapshot_records(&session.db)
                .map_err(IpcError::storage)?;
            Ok(ListSnapshotsResponse {
                snapshots: records.iter().map(Self::snapshot_dto).collect(),
                max_retained: snapshot::DEFAULT_MAX_RETAINED,
            })
        })
    }

    /// 回滚到指定快照：先写 `safety_pre_snapshot`，再原子换回同代 `vault.db`
    /// 与 `vault.envelope`，最后重新安装会话。
    pub fn rollback_snapshot(
        &self,
        request: RollbackSnapshotRequest,
        now_ms: i64,
    ) -> Result<RollbackSnapshotResponse, IpcError> {
        if !request.confirm_overwrite {
            return Err(IpcError::validation_failed(
                "回滚会覆盖当前主库；必须显式 confirm_overwrite",
            ));
        }
        let data_dir = self.data_dir().to_path_buf();
        let db_path = self.db_path.clone();
        let envelope_path = envelope::envelope_path(&data_dir);
        let _process_lock = VaultProcessLock::acquire(&data_dir).map_err(|err| {
            IpcError::conflict(format!("无法获取金库进程锁（另一实例正在运行）: {err}"))
        })?;
        let io_lock = self.envelope_io_lock();
        let _io_guard = io_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        struct RollbackPlan {
            record: repo::snapshots::SnapshotRecord,
            snapshot_db_key: [u8; KEY_LEN],
            snapshot_dir: PathBuf,
            safety_record: repo::snapshots::SnapshotRecord,
        }

        let secrets = self.session_key_snapshot()?;
        let master_keys = secrets.master_keys();

        let plan = self.with_session(|session| {
            Self::verify_session_password(&secrets, &request.master_password)?;
            let record = repo::snapshots::get_snapshot_record(&session.db, &request.snapshot_id)
                .map_err(IpcError::storage)?
                .ok_or_else(|| IpcError::not_found("指定快照不存在"))?;
            let dir = snapshot::snapshot_dir(&data_dir, &record.id);
            let snap_db = dir.join(&record.file_name);
            let actual_sha = sha256_file_hex(&snap_db).map_err(IpcError::storage)?;
            if actual_sha != record.db_sha256 {
                return Err(IpcError::storage("快照数据库 SHA-256 与记录不一致，拒绝回滚"));
            }
            let snap_envelope = VaultEnvelope::load(&dir.join(snapshot::SNAPSHOT_ENVELOPE_FILE))
                .map_err(envelope_error)?;
            let current_backup_key = master_keys
                .derive_backup_key(&secrets.hkdf_salt)
                .map_err(|err| IpcError::storage(format!("派生备份密钥失败: {err}")))?;
            let manifest = snapshot::verify_snapshot_dir(&dir, &current_backup_key)
                .map_err(IpcError::storage)?;
            if manifest.id != record.id {
                return Err(IpcError::storage("快照清单 ID 与数据库记录不一致"));
            }
            // B-B3：回滚前对全部引用冷块做真验密。
            for blob_id in &manifest.referenced_blobs {
                session.cold.verify_blob_integrity(blob_id).map_err(|err| {
                    IpcError::storage(format!(
                        "回滚目标快照引用冷块 {blob_id} 验真失败，拒绝回滚: {err}"
                    ))
                })?;
            }
            // 目标快照数据库密钥：优先使用 manifest 内备份密钥封签；旧快照退回
            // 同代口令（必须保证冷块根一致，否则回滚后冷块不可解封）。
            let snapshot_db_key = if manifest.db_key_sealed_b64.is_empty() {
                let keys = snap_envelope
                    .open_master_keys_with_passphrase(request.master_password.as_bytes())
                    .map_err(|_| {
                        IpcError::validation_failed("快照同代口令校验失败，拒绝回滚")
                    })?;
                if keys.cold_root_key[..] != secrets.cold_root_key[..] {
                    return Err(IpcError::validation_failed(
                        "快照信封冷块根与当前金库不一致，拒绝回滚",
                    ));
                }
                *keys.db_key
            } else {
                snapshot::unwrap_snapshot_db_key(&manifest, &current_backup_key)
                    .map_err(IpcError::storage)?
            };
            SqlCipherDb::verify_encrypted_sqlite_file(&snap_db, &snapshot_db_key)
                .map_err(|err| IpcError::storage(format!("目标快照验密失败: {err}")))?;

            let safety = snapshot::create_snapshot_artifacts(
                &session.db,
                &session.cold,
                &data_dir,
                &master_keys,
                &secrets.hkdf_salt,
                secrets.envelope.as_ref(),
                SnapshotKind::Manual,
                Some("safety-pre-rollback"),
                now_ms,
            )
            .map_err(|err| IpcError::storage(format!("回滚前安全快照失败，已中止: {err}")))?;

            Ok(RollbackPlan {
                record,
                snapshot_db_key,
                snapshot_dir: dir,
                safety_record: safety,
            })
        })?;

        // 取走并丢弃旧会话，关闭 SQLCipher 连接；同时推进代次阻断迟到提交。
        let new_epoch = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| IpcError::storage("SQLCipher 会话锁已中毒"))?;
            let session = std::mem::replace(&mut *guard, VaultSessionState::Locked);
            // A-B1：换库前在状态锁内再次静默截断 WAL，消除 `with_session` 释放
            // 状态锁后到 `drop(session)` 之间插入 WAL 写的回滚间隙。
            if let VaultSessionState::Unlocked(session_ref) = &session {
                session_ref.db.checkpoint_truncate_quiesced().map_err(|err| {
                    IpcError::storage(format!("回滚前 WAL 静默失败，已中止: {err}"))
                })?;
            }
            drop(session);
            let epoch = self.session_epoch.fetch_add(1, Ordering::SeqCst) + 1;
            if let Ok(mut active) = self.active_envelope.lock() {
                *active = None;
            }
            if let Ok(mut secrets) = self.session_secrets.lock() {
                *secrets = None;
            }
            epoch
        };

        for suffix in ["-wal", "-shm"] {
            let sidecar = format!("{}{}", db_path.display(), suffix);
            if let Ok(metadata) = fs::metadata(&sidecar) {
                if metadata.len() > 0 {
                    return Err(IpcError::storage(format!(
                        "目标主库存在未排空的 WAL 旁路文件 {sidecar}，拒绝回滚"
                    )));
                }
            }
        }
        let snap_db = plan.snapshot_dir.join(&plan.record.file_name);
        let staged = data_dir.join(".vault.db.rollback");
        fs::copy(&snap_db, &staged)
            .map_err(|err| IpcError::storage(format!("复制快照数据库失败: {err}")))?;
        // A-B2/B-B4：用当前活跃 DbKey 重加密暂存快照库，保留当前凭据体系。
        {
            let rekey_hex = Zeroizing::new(crypto::hex_encode(&master_keys.db_key[..]));
            let staged_db = SqlCipherDb::open_existing_no_create(&staged, &plan.snapshot_db_key)
                .map_err(|err| IpcError::storage(format!("打开暂存快照数据库失败: {err}")))?;
            staged_db
                .exit_wal_and_rekey(rekey_hex.as_str())
                .map_err(|err| {
                    IpcError::storage(format!("回滚快照库重加密失败: {err}"))
                })?;
        }
        SqlCipherDb::verify_encrypted_sqlite_file(&staged, &master_keys.db_key[..])
            .map_err(|err| IpcError::storage(format!("回滚快照库重加密后验密失败: {err}")))?;
        {
            let file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&staged)
                .map_err(|err| IpcError::storage(format!("打开暂存数据库失败: {err}")))?;
            file.sync_all()
                .map_err(|err| IpcError::storage(format!("刷盘暂存数据库失败: {err}")))?;
        }

        // 两阶段换库：保留当前已验证的活跃信封（当前口令 + 当前 24 词 +
        // 当前 ColdRootKey），绝不静默恢复旧口令。
        let current_envelope = secrets
            .envelope
            .clone()
            .ok_or_else(|| IpcError::storage("当前会话缺少活动信封，拒绝回滚"))?;
        let mut envelope_bytes = serde_json::to_vec_pretty(&current_envelope)
            .map_err(|err| IpcError::storage(format!("序列化当前信封失败: {err}")))?;
        envelope_bytes.push(b'\n');
        #[cfg(test)]
        {
            inject_snapshot_swap_fault(SnapshotSwapFaultPoint::BeforePendingWrite)?;
        }
        envelope::write_atomic_synced(
            &envelope::pending_envelope_path(&data_dir),
            &envelope_bytes,
        )
        .map_err(envelope_error)?;
        #[cfg(test)]
        {
            inject_snapshot_swap_fault(SnapshotSwapFaultPoint::AfterPendingWrite)?;
        }
        envelope::replace_file_atomic_synced(&staged, &db_path)
            .map_err(|err| IpcError::storage(format!("原子换回快照数据库失败: {err}")))?;
        for suffix in ["-wal", "-shm"] {
            fs::remove_file(format!("{}{}", db_path.display(), suffix))
                .or_else(|err| {
                    if err.kind() == std::io::ErrorKind::NotFound {
                        Ok(())
                    } else {
                        Err(err)
                    }
                })
                .map_err(|err| IpcError::storage(format!("清理旧 WAL 旁路失败: {err}")))?;
        }
        #[cfg(test)]
        {
            inject_snapshot_swap_fault(SnapshotSwapFaultPoint::AfterDbReplaceBeforeEnvelopeWrite)?;
        }
        envelope::write_atomic_synced(&envelope_path, &envelope_bytes)
            .map_err(envelope_error)?;
        envelope::destroy_backup_locked(&envelope_path).map_err(envelope_error)?;
        envelope::write_atomic_synced(
            &envelope::envelope_backup_path(&data_dir),
            &envelope_bytes,
        )
        .map_err(envelope_error)?;
        #[cfg(test)]
        {
            inject_snapshot_swap_fault(SnapshotSwapFaultPoint::AfterEnvelopeBeforePendingDelete)?;
        }
        VaultEnvelope::remove_pending_synced(&data_dir).map_err(envelope_error)?;

        let hkdf_salt = current_envelope.hkdf_salt().map_err(envelope_error)?;
        let final_keys = SessionKeySnapshot::from_master_keys(
            &master_keys,
            hkdf_salt,
            current_envelope.clone(),
        );
        {
            let check = SqlCipherDb::open_existing_no_create(&db_path, &master_keys.db_key[..])
                .map_err(|err| IpcError::storage(format!("回滚后打开验证失败: {err}")))?;
            check
                .restore_wal_mode()
                .map_err(|err| IpcError::storage(format!("回滚后恢复 WAL 失败: {err}")))?;
            if !check
                .cipher_integrity_ok()
                .map_err(|err| IpcError::storage(format!("回滚后完整性检查失败: {err}")))?
            {
                return Err(IpcError::storage("回滚后 SQLCipher 完整性检查未通过"));
            }
        }
        let session = Self::open_session(
            &data_dir,
            &master_keys,
            &hkdf_salt,
            Some(&current_envelope),
            false,
        )?;
        // A-B13：恢复历史库后以磁盘已验真快照重建 snapshot_records。
        let backup_key = master_keys
            .derive_backup_key(&hkdf_salt)
            .map_err(|err| IpcError::storage(format!("派生快照验签密钥失败: {err}")))?;
        let vault_id = current_envelope
            .vault_id
            .as_deref()
            .ok_or_else(|| IpcError::storage("当前 v2 信封缺少 vault_id"))?;
        snapshot::resync_snapshot_records(
            &session.db,
            &data_dir,
            &backup_key,
            vault_id,
            snapshot::DEFAULT_MAX_RETAINED,
        )
        .map_err(|err| IpcError::storage(format!("回滚后重建快照目录表失败: {err}")))?;
        let safety_snapshot_id = plan.safety_record.id.clone();
        {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| IpcError::storage("SQLCipher 会话锁已中毒"))?;
            if self.session_epoch() != new_epoch {
                drop(session);
                return Err(IpcError::crypto_locked(
                    "回滚期间金库已锁定，新会话已丢弃（磁盘快照已就位）",
                ));
            }
            *guard = VaultSessionState::Unlocked(session);
            if let Ok(mut secrets) = self.session_secrets.lock() {
                *secrets = Some(final_keys);
            }
            if let Ok(mut active) = self.active_envelope.lock() {
                *active = Some(current_envelope.clone());
            }
        }
        let _ = self.touch_activity();
        Ok(RollbackSnapshotResponse {
            rolled_back: true,
            snapshot_id: plan.record.id,
            restored_generation: plan.record.generation,
            restored_schema_version: plan.record.schema_version,
            safety_pre_snapshot_id: Some(safety_snapshot_id),
            cipher_integrity_ok: true,
        })
    }

    pub fn run_cold_gc(
        &self,
        grace_ms: u64,
        now_ms: i64,
    ) -> Result<RunColdGcResponse, IpcError> {
        let data_dir = self.data_dir().to_path_buf();
        // A-B4/A-B7：GC 必须与业务写引用及跨进程实例严格串行化。
        let _process_lock = VaultProcessLock::acquire(&data_dir).map_err(|err| {
            IpcError::conflict(format!("无法获取金库进程锁（另一实例正在运行）: {err}"))
        })?;
        let secrets = self.session_key_snapshot()?;
        let master_keys = secrets.master_keys();
        self.with_session(|session| {
            let backup_key = master_keys
                .derive_backup_key(&secrets.hkdf_salt)
                .map_err(|err| IpcError::storage(format!("派生备份密钥失败: {err}")))?;
            let stats = session.cold.run_orphan_gc(
                || {
                    snapshot::collect_full_cold_root_set_verified(
                        &session.db,
                        &session.cold,
                        &data_dir,
                        &backup_key,
                    )
                },
                grace_ms,
                now_ms,
            );
            Ok(RunColdGcResponse {
                scanned_blobs: stats.scanned_blobs,
                kept_by_root_set: stats.kept_by_root_set,
                kept_by_grace_24h: stats.kept_by_grace_24h,
                deleted_blobs: stats.deleted_blobs,
                aborted_reason: stats.aborted_reason,
                reclaimed_bytes: stats.reclaimed_bytes,
            })
        })
    }

    /// Phase 3B：解锁完成后后台异步静默执行的 24h 冷块 GC。
    /// 失败仅记录诊断日志并安静退出，绝不阻塞解锁、绝不锁定会话。
    pub fn spawn_background_cold_gc(app: tauri::AppHandle, expected_epoch: u64) {
        let _ = tauri::async_runtime::spawn_blocking(move || {
            std::thread::yield_now();
            let Some(runtime) = tauri::Manager::try_state::<VaultRuntime>(&app) else {
                return;
            };
            let now_ms = envelope::now_millis();
            let _ = runtime.run_silent_background_cold_gc(expected_epoch, now_ms);
        });
    }

    pub fn run_silent_background_cold_gc(
        &self,
        expected_epoch: u64,
        now_ms: i64,
    ) -> Option<RunColdGcResponse> {
        const GRACE_24H_MS: u64 = 24 * 60 * 60 * 1000;
        if self.session_epoch() != expected_epoch {
            return None;
        }
        let data_dir = self.data_dir().to_path_buf();
        let _process_lock = match VaultProcessLock::acquire(&data_dir) {
            Ok(guard) => guard,
            Err(EnvelopeError::Busy(_)) => return None,
            Err(err) => {
                eprintln!("[anchor-vault] background cold gc skipped (process lock): {err}");
                return None;
            }
        };
        let secrets = match self.session_key_snapshot() {
            Ok(secrets) => secrets,
            Err(_) => return None,
        };
        let master_keys = secrets.master_keys();
        let backup_key = match master_keys.derive_backup_key(&secrets.hkdf_salt) {
            Ok(key) => key,
            Err(err) => {
                eprintln!("[anchor-vault] background cold gc skipped (derive backup key): {err}");
                return None;
            }
        };
        match self.with_session_epoch_checked(expected_epoch, |session, _| {
            let stats = session.cold.run_orphan_gc(
                || {
                    snapshot::collect_full_cold_root_set_verified(
                        &session.db,
                        &session.cold,
                        &data_dir,
                        &backup_key,
                    )
                },
                GRACE_24H_MS,
                now_ms,
            );
            if let Some(reason) = &stats.aborted_reason {
                eprintln!("[anchor-vault] background cold gc aborted: {reason}");
            }
            Ok(RunColdGcResponse {
                scanned_blobs: stats.scanned_blobs,
                kept_by_root_set: stats.kept_by_root_set,
                kept_by_grace_24h: stats.kept_by_grace_24h,
                deleted_blobs: stats.deleted_blobs,
                aborted_reason: stats.aborted_reason,
                reclaimed_bytes: stats.reclaimed_bytes,
            })
        }) {
            Ok(result) => Some(result),
            Err(err) => {
                eprintln!("[anchor-vault] background cold gc skipped: {}", err.message);
                None
            }
        }
    }

    /// B-B9：规范化导出目标路径（剥离 `\\?\`、大小写归一、解析别名/符号链接），
    /// 硬拒落入金库数据目录内部。
    fn validated_export_path(data_dir: &Path, output: &str) -> Result<PathBuf, IpcError> {
        let requested = PathBuf::from(output);
        let file_name = requested
            .file_name()
            .ok_or_else(|| IpcError::validation_failed("导出路径缺少文件名"))?
            .to_os_string();
        let parent = requested
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)
            .map_err(|err| IpcError::storage(format!("创建导出目录失败: {err}")))?;
        let canonical_parent = fs::canonicalize(parent)
            .map_err(|err| IpcError::storage(format!("规范化导出目录失败: {err}")))?;
        let vault_root = fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
        let parent_key = normalized_path_key(&canonical_parent);
        let vault_key = normalized_path_key(&vault_root);
        if parent_key == vault_key || parent_key.starts_with(&format!("{vault_key}\\")) {
            return Err(IpcError::validation_failed(
                "导出目标不得位于金库数据目录内部（vault.db / vault.envelope / cold / snapshots）",
            ));
        }
        let resolved = canonical_parent.join(file_name);
        if let Ok(existing) = fs::canonicalize(&resolved) {
            let existing_key = normalized_path_key(&existing);
            if existing_key == vault_key || existing_key.starts_with(&format!("{vault_key}\\")) {
                return Err(IpcError::validation_failed(
                    "导出目标经符号链接/路径别名落入金库数据目录，已拒绝",
                ));
            }
        }
        Ok(resolved)
    }

    pub fn export_avbackup(
        &self,
        request: ExportAvBackupRequest,
        now_ms: i64,
    ) -> Result<ExportAvBackupResponse, IpcError> {
        let data_dir = self.data_dir().to_path_buf();
        let output = Self::validated_export_path(&data_dir, &request.output_path)?;
        let _process_lock = VaultProcessLock::acquire(&data_dir).map_err(|err| {
            IpcError::conflict(format!("无法获取金库进程锁（另一实例正在运行）: {err}"))
        })?;
        let expected_epoch = self.session_epoch();
        self.with_session_epoch_checked(expected_epoch, |session, epoch| {
            if epoch != expected_epoch {
                return Err(IpcError::crypto_locked("导出期间金库代次已变更，已拒绝"));
            }
            let secrets = self.session_key_snapshot()?;
            let master_keys = secrets.master_keys();
            Self::verify_session_password(&secrets, &request.master_password)?;
            let envelope = secrets
                .envelope
                .as_ref()
                .ok_or_else(|| IpcError::storage("当前会话缺少活动信封"))?;
            let outcome = avbackup::export_avbackup(
                &data_dir,
                &session.db,
                &session.cold,
                &master_keys,
                &secrets.hkdf_salt,
                envelope,
                &output,
                request.include_cold_blobs,
                now_ms,
            )
            .map_err(IpcError::storage)?;
            Ok(ExportAvBackupResponse {
                output_path: outcome.output_path,
                generation: outcome.generation,
                schema_version: outcome.schema_version,
                db_sha256: outcome.db_sha256,
                blob_count: outcome.blob_count,
                total_bytes: outcome.total_bytes,
                cipher_integrity_ok: outcome.cipher_integrity_ok,
            })
        })
    }

    pub fn restore_avbackup(
        &self,
        request: RestoreAvBackupRequest,
        now_ms: i64,
    ) -> Result<RestoreAvBackupResponse, IpcError> {
        let target = match request.target_vault_dir.as_deref() {
            Some(value) if !value.trim().is_empty() => PathBuf::from(value),
            _ => self.data_dir().to_path_buf(),
        };
        if target == self.data_dir() && !self.is_locked() {
            return Err(IpcError::conflict(
                "恢复备份会替换 vault.db；请先锁定当前金库再执行",
            ));
        }
        let _process_lock = VaultProcessLock::acquire(&target).map_err(|err| {
            IpcError::conflict(format!("无法获取目标金库进程锁（另一实例正在运行）: {err}"))
        })?;
        let backup_path = PathBuf::from(&request.backup_path);
        let outcome = avbackup::restore_avbackup(
            &target,
            &backup_path,
            request.passphrase.as_deref(),
            request.recovery_phrase.as_deref(),
            request.confirm_replace,
            now_ms,
        )
        .map_err(IpcError::storage)?;
        Ok(RestoreAvBackupResponse {
            restored: true,
            generation: outcome.generation,
            schema_version: outcome.schema_version,
            restored_blob_count: outcome.restored_blob_count,
            recast_device_id: outcome.recast_device_id,
            cipher_integrity_ok: outcome.cipher_integrity_ok,
        })
    }

    pub fn export_portable_archive(
        &self,
        request: ExportPortableArchiveRequest,
        now_ms: i64,
    ) -> Result<ExportPortableArchiveResponse, IpcError> {
        let data_dir = self.data_dir().to_path_buf();
        let output = Self::validated_export_path(&data_dir, &request.output_path)?;
        let expected_epoch = self.session_epoch();
        self.with_session_epoch_checked(expected_epoch, |session, epoch| {
            if epoch != expected_epoch {
                return Err(IpcError::crypto_locked("导出期间金库代次已变更，已拒绝"));
            }
            let secrets = self.session_key_snapshot()?;
            Self::verify_session_password(&secrets, &request.master_password)?;
            let outcome = capsule_export::export_portable_archive(
                &session.db,
                &session.cold,
                &output,
                request.format,
                request.include_secrets,
                request.include_archived,
                &request.group_ids,
                now_ms,
            )
            .map_err(IpcError::storage)?;
            Ok(ExportPortableArchiveResponse {
                output_path: outcome.output_path,
                format: request.format,
                entity_count: outcome.entity_count,
                edge_count: outcome.edge_count,
                secret_fields_exported: outcome.secret_fields_exported,
                size_bytes: outcome.size_bytes,
                sha256: outcome.sha256,
            })
        })
    }

    pub fn export_offline_capsule(
        &self,
        request: ExportOfflineCapsuleRequest,
        now_ms: i64,
    ) -> Result<ExportOfflineCapsuleResponse, IpcError> {
        let data_dir = self.data_dir().to_path_buf();
        let output = Self::validated_export_path(&data_dir, &request.output_path)?;
        let expected_epoch = self.session_epoch();
        self.with_session_epoch_checked(expected_epoch, |session, epoch| {
            if epoch != expected_epoch {
                return Err(IpcError::crypto_locked("导出期间金库代次已变更，已拒绝"));
            }
            let secrets = self.session_key_snapshot()?;
            Self::verify_session_password(&secrets, &request.master_password)?;
            let outcome = capsule_export::export_offline_capsule(
                &session.db,
                &session.cold,
                &output,
                &request.capsule_passphrase,
                request.include_totp_seeds,
                &request.allowed_fields_preview,
                &request.group_ids,
                request.preview_only,
                now_ms,
            )
            .map_err(IpcError::storage)?;
            Ok(ExportOfflineCapsuleResponse {
                output_path: outcome.output_path,
                size_bytes: outcome.size_bytes,
                entity_count: outcome.entity_count,
                totp_included: outcome.totp_included,
                excluded_sensitive_counts: CapsuleExcludedSensitiveCounts {
                    mail_messages: outcome.excluded.mail_messages,
                    mail_otp_codes: outcome.excluded.mail_otp_codes,
                    ssh_private_keys: outcome.excluded.ssh_private_keys,
                    session_states: outcome.excluded.session_states,
                    totp_seeds_omitted: outcome.excluded.totp_seeds_omitted,
                    other_restricted_blobs: outcome.excluded.other_restricted_blobs,
                },
                csp_script_sha256: outcome.csp_script_sha256,
                allowed_fields_applied: outcome.allowed_fields_applied,
                under_300kb_budget: outcome.under_300kb_budget,
            })
        })
    }
}

fn normalized_path_key(path: &Path) -> String {
    let text = path.to_string_lossy();
    let stripped = text.strip_prefix(r"\\?\").unwrap_or(&text);
    stripped.replace('/', "\\").to_ascii_lowercase()
}

fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let mut file = fs::File::open(path)
        .map_err(|err| format!("读取 {} 失败: {err}", path.display()))?;
    let mut hasher = sha2::Sha256::new();
    use sha2::Digest;
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|err| format!("读取 {} 失败: {err}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(crypto::hex_encode(&hasher.finalize()))
}

fn envelope_error(err: EnvelopeError) -> IpcError {
    match err {
        EnvelopeError::NotFound => {
            IpcError::invalid_argument("vault.envelope 不存在；请先创建主口令或完成开发密钥迁移")
        }
        other => IpcError::storage(other.to_string()),
    }
}

struct DbArtifacts {
    db: bool,
    wal: bool,
    shm: bool,
}

impl DbArtifacts {
    fn capture(data_dir: &Path) -> Self {
        Self {
            db: data_dir.join("vault.db").exists(),
            wal: data_dir.join("vault.db-wal").exists(),
            shm: data_dir.join("vault.db-shm").exists(),
        }
    }
}

fn rollback_db_artifacts(data_dir: &Path, artifacts: &DbArtifacts) {
    for (name, existed) in [
        ("vault.db", artifacts.db),
        ("vault.db-wal", artifacts.wal),
        ("vault.db-shm", artifacts.shm),
    ] {
        if !existed {
            let _ = fs::remove_file(data_dir.join(name));
        }
    }
}

fn rollback_forge_attempt(data_dir: &Path, artifacts: &DbArtifacts) {
    envelope::cleanup_temp_artifacts(data_dir);
    let _ = fs::remove_file(data_dir.join(ENVELOPE_FILE));
    let _ = fs::remove_file(envelope::envelope_backup_path(data_dir));
    rollback_db_artifacts(data_dir, artifacts);
}

fn rate_limited_error(failed_attempts: u32, retry_after_secs: u64) -> IpcError {
    let mut error = IpcError::rate_limited(format!(
        "连续解锁失败 {failed_attempts} 次，请在 {retry_after_secs} 秒后重试"
    ));
    error.detail = Some(
        json!({
            "failed_attempts": failed_attempts,
            "retry_after_secs": retry_after_secs,
        })
        .to_string(),
    );
    error
}

fn wrong_passphrase_error(failed_attempts: u32) -> IpcError {
    let mut error = IpcError::crypto_locked("主口令错误，请重试");
    error.detail = Some(json!({ "failed_attempts": failed_attempts }).to_string());
    error
}

fn validate_security_prefs(prefs: &SecurityPrefs) -> Result<(), IpcError> {
    if !IDLE_LOCK_MINUTES_CHOICES.contains(&prefs.idle_lock_minutes) {
        return Err(IpcError::invalid_argument(
            "idle_lock_minutes 必须是 5 / 15 / 30 / 60",
        ));
    }
    if !CLIPBOARD_TTL_SECS_CHOICES.contains(&prefs.clipboard_ttl_secs) {
        return Err(IpcError::invalid_argument(
            "clipboard_ttl_secs 必须是 15 / 30 / 60",
        ));
    }
    Ok(())
}

fn load_security_prefs(data_dir: &Path) -> SecurityPrefs {
    let path = data_dir.join(SECURITY_PREFS_FILE);
    let Ok(bytes) = fs::read(&path) else {
        return SecurityPrefs::default();
    };
    let Ok(prefs) = serde_json::from_slice::<SecurityPrefs>(&bytes) else {
        return SecurityPrefs::default();
    };
    if validate_security_prefs(&prefs).is_err() {
        return SecurityPrefs::default();
    }
    prefs
}

fn save_security_prefs(data_dir: &Path, prefs: &SecurityPrefs) -> Result<(), IpcError> {
    fs::create_dir_all(data_dir)
        .map_err(|err| IpcError::storage(format!("创建数据目录失败: {err}")))?;
    let path = data_dir.join(SECURITY_PREFS_FILE);
    let tmp = data_dir.join(format!("{SECURITY_PREFS_FILE}.tmp"));
    let bytes = serde_json::to_vec(prefs)
        .map_err(|err| IpcError::storage(format!("序列化安全偏好失败: {err}")))?;
    let write_result = (|| {
        let mut file = fs::File::create(&tmp)
            .map_err(|err| IpcError::storage(format!("创建安全偏好临时文件失败: {err}")))?;
        file.write_all(&bytes)
            .map_err(|err| IpcError::storage(format!("写入安全偏好失败: {err}")))?;
        file.sync_all()
            .map_err(|err| IpcError::storage(format!("刷盘安全偏好失败: {err}")))
    })();
    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        IpcError::storage(format!("原子替换安全偏好失败: {err}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::crypto::MasterKey;
    use crate::ipc::IpcErrorCode;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-runtime-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_params() -> Argon2Params {
        Argon2Params {
            memory_kib: 8 * 1024,
            iterations: 1,
            parallelism: 1,
        }
    }

    fn write_test_envelope(data_dir: &Path, passphrase: &str, root: [u8; KEY_LEN]) {
        let envelope = envelope::forge_with_test_params(
            passphrase.as_bytes(),
            test_params(),
            &[],
            &MasterKey::from_bytes(root),
        )
        .unwrap();
        envelope.save_atomic(&data_dir.join(ENVELOPE_FILE)).unwrap();
    }

    /// 构造带真实加密库的测试金库（A-B3 后解锁绝不允许空建库）。
    fn write_test_vault_files(data_dir: &Path, passphrase: &str, root: [u8; KEY_LEN]) {
        write_test_envelope(data_dir, passphrase, root);
        let env = VaultEnvelope::load(&data_dir.join(ENVELOPE_FILE)).unwrap();
        let root_key = env.open_root_key(passphrase.as_bytes()).unwrap();
        let salt = env.hkdf_salt().unwrap();
        let keys = VaultMasterKeys::from_v1_root_key(&root_key, &salt).unwrap();
        let mut db = SqlCipherDb::open(&data_dir.join("vault.db"), &keys.db_key[..]).unwrap();
        db.initialize().unwrap();
    }

    #[test]
    fn locked_runtime_never_opens_database() {
        let dir = temp_dir("locked");
        let runtime = VaultRuntime::new_locked(&dir, true);
        assert!(runtime.is_locked());
        assert!(!dir.join("vault.db").exists());
        let err = runtime
            .with_session(|_| Ok(()))
            .expect_err("锁定态不得执行会话闭包");
        assert_eq!(err.code, IpcErrorCode::CryptoLocked);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_dev_initializes_empty_truth_tables_and_lock_drops_session() {
        let dir = temp_dir("open");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        assert!(!runtime.is_locked());
        let count = runtime
            .with_session(|session| {
                Ok(session
                    .db
                    .query_i64("SELECT COUNT(*) FROM entities;")
                    .unwrap())
            })
            .unwrap();
        assert_eq!(count, 0, "空数据目录首次启动实体数必须严格为 0");
        let result = runtime.lock();
        assert!(result.locked && result.zeroized);
        assert!(runtime.is_locked());
        let err = runtime.with_session(|_| Ok(())).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::CryptoLocked);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unlock_time_backfill_populates_password_hmac_fingerprints() {
        use crate::core::entities::{
            EntityAttributes, PlatformAccountAttributes, PlatformAccountStatus, SecretKind,
            SecretRef, ServiceType,
        };
        use crate::core::storage::sqlcipher::repo;
        use crate::ipc::UpsertEntityRequest;
        use rusqlite::params;

        let dir = temp_dir("pwd-backfill");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let entity_id = runtime
            .with_session(|session| {
                let blob = session
                    .cold
                    .put(b"UnlockTimeSecret#2026", Some("text/plain"))
                    .unwrap();
                let secret_ref = SecretRef {
                    kind: SecretKind::Password,
                    cold_blob_id: blob.blob_id,
                    hint: None,
                };
                let entity = repo::upsert_entity(
                    &session.db,
                    &session.cold,
                    &UpsertEntityRequest {
                        id: None,
                        display_name: "Backfill Platform".to_string(),
                        region_code: None,
                        group_ids: Vec::new(),
                        status: None,
                        tags: Vec::new(),
                        attributes: EntityAttributes::PlatformAccount(
                            PlatformAccountAttributes {
                                platform_name: "Backfill".to_string(),
                                service_type: ServiceType::SocialCustom,
                                login_url: None,
                                login_method: None,
                                primary_email_id: None,
                                handle: None,
                                password_ref: Some(secret_ref),
                                password_hint: None,
                                totp_secret_ref: None,
                                backup_codes_ref: None,
                                security_questions: Vec::new(),
                                registration_identity_id: None,
                                registration_address_snapshot: None,
                                registration_postal_code: None,
                                registration_ip_snapshot_id: None,
                                registered_at: None,
                                container_id: None,
                                status: Some(PlatformAccountStatus::Active),
                                subscription: None,
                                session_state_ref: None,
                                cookie_ttl_summary: None,
                                notes: None,
                            },
                        ),
                        change_source: None,
                        note: None,
                    },
                )
                .unwrap();
                // 模拟旧库：清空指纹与完成标记，下次解锁必须幂等回填。
                session
                    .db
                    .conn()
                    .execute("DELETE FROM password_fingerprints;", [])
                    .unwrap();
                session
                    .db
                    .conn()
                    .execute(
                        "DELETE FROM _meta WHERE key = ?1;",
                        params![crate::password_pattern::BACKFILL_META_KEY],
                    )
                    .unwrap();
                Ok(entity.id)
            })
            .unwrap();
        drop(runtime);

        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let (fingerprints, version) = runtime
            .with_session(|session| {
                let count = session
                    .db
                    .query_i64("SELECT COUNT(*) FROM password_fingerprints;")
                    .unwrap();
                let version = session
                    .db
                    .query_text(
                        "SELECT hmac_version FROM password_fingerprints LIMIT 1;",
                    )
                    .unwrap();
                Ok((count, version))
            })
            .unwrap();
        assert!(fingerprints >= 1);
        assert_eq!(version, crate::password_pattern::HMAC_VERSION);
        let completed = runtime
            .with_session(|session| {
                Ok(session
                    .db
                    .query_optional_text(
                        "SELECT value FROM _meta WHERE key = 'password_hmac_backfill_v1';",
                    )
                    .unwrap())
            })
            .unwrap();
        assert_eq!(completed.as_deref(), Some("1"));
        assert!(entity_id.starts_with("ent_"));
        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_unlocks_persist_backoff_across_fresh_runtime_instances() {
        let dir = temp_dir("backoff");
        let passphrase = "correct horse battery staple";
        write_test_vault_files(&dir, passphrase, [11u8; KEY_LEN]);

        for attempt in 1..=5 {
            let runtime = VaultRuntime::new_locked(&dir, true);
            assert!(runtime.is_locked());
            let err = VaultRuntime::prepare_unlock(&dir, "wrong passphrase 1!").unwrap_err();
            if attempt < 5 {
                assert_eq!(err.code, IpcErrorCode::CryptoLocked);
            } else {
                assert_eq!(err.code, IpcErrorCode::RateLimited);
            }
        }

        let envelope = VaultEnvelope::load(&dir.join(ENVELOPE_FILE)).unwrap();
        assert_eq!(envelope.failed_attempts, 5);
        assert!(envelope.cooldown_until_ms.is_some());

        // 第 6 次：冷却期内直接 RateLimited，且持久化 TTL 15s。
        let err = VaultRuntime::prepare_unlock(&dir, passphrase).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::RateLimited);
        expire_cooldown(&dir);
        let before_ms = envelope::now_millis();
        let err = VaultRuntime::prepare_unlock(&dir, "wrong passphrase 2!").unwrap_err();
        let after_ms = envelope::now_millis();
        assert_eq!(err.code, IpcErrorCode::RateLimited);
        let envelope = VaultEnvelope::load(&dir.join(ENVELOPE_FILE)).unwrap();
        assert_eq!(envelope.failed_attempts, 6);
        assert!(envelope.active_cooldown_secs(after_ms).is_some());
        // 毫秒夹逼：冷却时间戳由 prepare_unlock 入口时刻（Argon2id 之前捕获）
        // 写入，必落在调用窗口内，与并发负载无关。
        let until = envelope
            .cooldown_until_ms
            .expect("第 6 次应持久化冷却时间戳");
        assert!(
            until >= before_ms + 15_000 && until <= after_ms + 15_000,
            "第 6 次冷却窗口应为 15s: until={until} before={before_ms} after={after_ms}"
        );
        assert_eq!(envelope.active_cooldown_secs(until - 15_000), Some(15));
        assert!(envelope
            .active_cooldown_secs(before_ms)
            .is_some_and(|s| s >= 15));
        assert!(envelope
            .active_cooldown_secs(after_ms)
            .is_some_and(|s| s <= 15));

        // 第 7 次：提升到 60s。
        expire_cooldown(&dir);
        let before_ms = envelope::now_millis();
        let err = VaultRuntime::prepare_unlock(&dir, "wrong passphrase 3!").unwrap_err();
        let after_ms = envelope::now_millis();
        assert_eq!(err.code, IpcErrorCode::RateLimited);
        let envelope = VaultEnvelope::load(&dir.join(ENVELOPE_FILE)).unwrap();
        assert_eq!(envelope.failed_attempts, 7);
        let until = envelope
            .cooldown_until_ms
            .expect("第 7 次应持久化冷却时间戳");
        assert!(
            until >= before_ms + 60_000 && until <= after_ms + 60_000,
            "第 7 次冷却窗口应为 60s: until={until} before={before_ms} after={after_ms}"
        );
        assert_eq!(envelope.active_cooldown_secs(until - 60_000), Some(60));
        assert!(envelope
            .active_cooldown_secs(before_ms)
            .is_some_and(|s| s >= 60));
        assert!(envelope
            .active_cooldown_secs(after_ms)
            .is_some_and(|s| s <= 60));

        // 正确口令解锁后清空计数。
        expire_cooldown(&dir);
        let runtime = VaultRuntime::new_locked(&dir, true);
        let prepared = VaultRuntime::prepare_unlock(&dir, passphrase).unwrap();
        let epoch = runtime.session_epoch();
        runtime.install_unlocked(epoch, prepared).unwrap();
        assert!(!runtime.is_locked());
        let envelope = VaultEnvelope::load(&dir.join(ENVELOPE_FILE)).unwrap();
        assert_eq!(envelope.failed_attempts, 0);
        assert_eq!(envelope.cooldown_until_ms, None);
        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn expire_cooldown(data_dir: &Path) {
        let path = data_dir.join(ENVELOPE_FILE);
        let mut envelope = VaultEnvelope::load(&path).unwrap();
        envelope.cooldown_until_ms = Some(0);
        envelope.save_atomic(&path).unwrap();
    }

    #[test]
    fn rotate_rewraps_only_envelope_and_preserves_db_and_blob_bytes() {
        let dir = temp_dir("rotate");
        let old_passphrase = "old rotate passphrase 1!";
        let new_passphrase = "new rotate passphrase 2!";
        write_test_vault_files(&dir, old_passphrase, [21u8; KEY_LEN]);

        let runtime = VaultRuntime::new_locked(&dir, true);
        let prepared = VaultRuntime::prepare_unlock(&dir, old_passphrase).unwrap();
        let epoch = runtime.session_epoch();
        runtime.install_unlocked(epoch, prepared).unwrap();

        let (blob_id, blob_path) = runtime
            .with_session(|session| {
                let blob = session
                    .cold
                    .put(b"rotation must not touch cold bytes", Some("text/plain"))
                    .map_err(IpcError::storage)?;
                session
                    .db
                    .execute_batch(
                        r#"INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at)
                           VALUES ('ent_rotate', 'email', 'rotate@example.com', 'normal', '{"kind":"email","address":"rotate@example.com"}', 1, 1);"#,
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                Ok((blob.blob_id.clone(), session.cold.path_for(&blob.blob_id)))
            })
            .unwrap();

        let before_hash = crypto::sha256_hex(&fs::read(&blob_path).unwrap());
        let before_envelope = fs::read(dir.join(ENVELOPE_FILE)).unwrap();

        let rotated =
            VaultRuntime::rotate_envelope(&dir, old_passphrase, new_passphrase, true).unwrap();
        let epoch = runtime.session_epoch();
        runtime.replace_envelope(epoch, rotated).unwrap();

        let rotated_main = VaultEnvelope::load(&dir.join(ENVELOPE_FILE)).unwrap();
        assert!(
            rotated_main
                .open_root_key(old_passphrase.as_bytes())
                .is_err(),
            "旧口令绝不能解开当前 vault.envelope"
        );
        let rotated_backup =
            VaultEnvelope::load(&dir.join(envelope::ENVELOPE_BACKUP_FILE)).unwrap();
        assert!(
            rotated_backup
                .open_root_key(old_passphrase.as_bytes())
                .is_err(),
            "旧口令绝不能解开同代 vault.envelope.bak"
        );
        assert!(
            rotated_backup
                .open_root_key(new_passphrase.as_bytes())
                .is_ok(),
            "同代 .bak 必须由新口令成功解锁"
        );

        assert_eq!(
            crypto::sha256_hex(&fs::read(&blob_path).unwrap()),
            before_hash,
            "轮换口令绝不能改写冷块字节"
        );
        assert_ne!(
            fs::read(dir.join(ENVELOPE_FILE)).unwrap(),
            before_envelope,
            "vault.envelope 必须被重写"
        );
        let count = runtime
            .with_session(|session| {
                Ok(session
                    .db
                    .query_i64("SELECT COUNT(*) FROM entities WHERE id = 'ent_rotate';")
                    .unwrap())
            })
            .unwrap();
        assert_eq!(count, 1, "轮换后现有 SQLCipher 会话仍必须可读");
        let cold_text = runtime
            .with_session(|session| {
                session
                    .cold
                    .get(&blob_id)
                    .map_err(IpcError::storage)
                    .map(|bytes| String::from_utf8(bytes).unwrap())
            })
            .unwrap();
        assert_eq!(cold_text, "rotation must not touch cold bytes");

        runtime.lock();
        let reopened = VaultRuntime::prepare_unlock(&dir, new_passphrase).unwrap();
        let count = reopened
            .session
            .db
            .query_i64("SELECT COUNT(*) FROM entities WHERE id = 'ent_rotate';")
            .unwrap();
        assert_eq!(count, 1);
        let cold = reopened
            .session
            .cold
            .get(&blob_id)
            .map_err(IpcError::storage)
            .unwrap();
        assert_eq!(cold, b"rotation must not touch cold bytes");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrate_dev_vault_preserves_data_and_destroys_legacy_material() {
        let dir = temp_dir("migrate");
        let new_passphrase = "migrated passphrase 7!";

        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let blob_id = runtime
            .with_session(|session| {
                session
                    .db
                    .execute_batch(
                        r#"INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at)
                           VALUES ('ent_legacy', 'email', 'legacy@example.com', 'normal', '{"kind":"email","address":"legacy@example.com"}', 1, 1);"#,
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                let blob = session
                    .cold
                    .put(b"legacy cold secret", Some("text/plain"))
                    .map_err(IpcError::storage)?;
                Ok(blob.blob_id)
            })
            .unwrap();
        runtime.lock();
        assert!(dir.join("vault.master").is_file());
        assert!(dir.join("vault.kdf-salt").is_file());

        let prepared = VaultRuntime::prepare_forge(
            &dir,
            new_passphrase,
            VaultRuntime::default_argon2_params(),
            &[],
            true,
            true,
        )
        .unwrap();
        assert!(
            !dir.join("vault.master").exists(),
            "迁移成功后必须零覆盖并删除 vault.master"
        );
        assert!(
            !dir.join("vault.kdf-salt").exists(),
            "迁移成功后必须零覆盖并删除 vault.kdf-salt"
        );
        assert!(dir.join(ENVELOPE_FILE).is_file());

        let migrated = VaultRuntime::new_locked(&dir, true);
        let epoch = migrated.session_epoch();
        migrated.install_unlocked(epoch, prepared).unwrap();
        let count = migrated
            .with_session(|session| {
                Ok(session
                    .db
                    .query_i64("SELECT COUNT(*) FROM entities WHERE id = 'ent_legacy';")
                    .unwrap())
            })
            .unwrap();
        assert_eq!(count, 1, "迁移后旧 SQLCipher 实体必须保持可读");
        let cold = migrated
            .with_session(|session| session.cold.get(&blob_id).map_err(IpcError::storage))
            .unwrap();
        assert_eq!(cold, b"legacy cold secret", "迁移后旧冷块必须保持可读");
        migrated.lock();

        let reopened = VaultRuntime::prepare_unlock(&dir, new_passphrase).unwrap();
        assert_eq!(
            reopened
                .session
                .db
                .query_i64("SELECT COUNT(*) FROM entities;")
                .unwrap(),
            1
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn strength_gate_rejects_weak_even_with_confirm_ack() {
        for weak in ["short1!", "password123456!", "qwerty12345!A"] {
            let err = VaultRuntime::enforce_passphrase_strength(weak, true).unwrap_err();
            assert_eq!(err.code, IpcErrorCode::ValidationFailed, "弱口令 {weak}");
        }
        assert!(VaultRuntime::enforce_passphrase_strength("Vault-Master-9!", true).is_ok());
    }

    #[test]
    fn probe_and_status_metadata_never_create_database() {
        let dir = temp_dir("probe");
        write_test_envelope(&dir, "probe passphrase 1!", [31u8; KEY_LEN]);
        let runtime = VaultRuntime::new_locked(&dir, true);
        let probe = runtime.probe_envelope().unwrap();
        assert!(probe.locked);
        assert_eq!(probe.envelope_status, EnvelopeStatus::Locked);
        assert_eq!(probe.envelope_version, Some(1));
        assert!(probe.argon2_params.is_some());
        assert!(!dir.join("vault.db").exists(), "探测绝不能创建 vault.db");
        assert!(runtime.security_prefs().lock_on_suspend);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn security_prefs_roundtrip_and_validation() {
        let dir = temp_dir("prefs");
        let runtime = VaultRuntime::new_locked(&dir, true);
        assert_eq!(runtime.security_prefs(), SecurityPrefs::default());

        let updated = SecurityPrefs {
            idle_lock_minutes: 5,
            clipboard_ttl_secs: 15,
            lock_on_suspend: false,
        };
        runtime.update_security_prefs(updated).unwrap();
        assert_eq!(runtime.security_prefs(), updated);
        let reloaded = VaultRuntime::new_locked(&dir, true);
        assert_eq!(reloaded.security_prefs(), updated);

        let invalid = SecurityPrefs {
            idle_lock_minutes: 7,
            ..updated
        };
        assert_eq!(
            runtime.update_security_prefs(invalid).unwrap_err().code,
            IpcErrorCode::InvalidArgument
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn idle_lock_respects_prefs_and_activity() {
        let dir = temp_dir("idle");
        write_test_vault_files(&dir, "idle passphrase 1!", [41u8; KEY_LEN]);
        let runtime = VaultRuntime::new_locked(&dir, true);
        let prepared = VaultRuntime::prepare_unlock(&dir, "idle passphrase 1!").unwrap();
        let epoch = runtime.session_epoch();
        runtime.install_unlocked(epoch, prepared).unwrap();
        runtime
            .update_security_prefs(SecurityPrefs {
                idle_lock_minutes: 5,
                clipboard_ttl_secs: 30,
                lock_on_suspend: true,
            })
            .unwrap();

        let now = runtime.last_activity_ms();
        assert!(!runtime.should_idle_lock(now + 4 * 60_000));
        assert!(runtime.should_idle_lock(now + 5 * 60_000));
        runtime.lock();
        assert!(!runtime.should_idle_lock(now + 60 * 60_000));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_wrong_unlocks_serialize_backoff_without_temp_residue() {
        let dir = temp_dir("concurrent-unlock");
        write_test_vault_files(&dir, "correct concurrent 1!", [81u8; KEY_LEN]);
        let attempts = 4u32;
        let mut handles = Vec::new();
        for _ in 0..attempts {
            let data_dir = dir.clone();
            handles.push(std::thread::spawn(move || {
                VaultRuntime::prepare_unlock(&data_dir, "wrong concurrent 1!")
                    .unwrap_err()
                    .code
            }));
        }
        for handle in handles {
            assert_eq!(handle.join().unwrap(), IpcErrorCode::CryptoLocked);
        }

        let envelope = VaultEnvelope::load(&dir.join(ENVELOPE_FILE)).unwrap();
        assert_eq!(
            envelope.failed_attempts, attempts,
            "并发错误解锁的退避计数绝不能丢失"
        );
        let leftovers = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(leftovers, 0, "并发解锁不得残留 .tmp");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_and_unlock_recover_corrupt_primary_from_same_generation_backup() {
        let dir = temp_dir("recover-unlock");
        let first_pass = "backup recovery pass 1!";
        let second_pass = "backup recovery pass 2!";
        let first = envelope::forge_with_test_params(
            first_pass.as_bytes(),
            test_params(),
            &[],
            &MasterKey::from_bytes([91u8; KEY_LEN]),
        )
        .unwrap();
        first.save_atomic(&dir.join(ENVELOPE_FILE)).unwrap();
        let second = envelope::forge_with_test_params(
            second_pass.as_bytes(),
            test_params(),
            &[],
            &MasterKey::from_bytes([92u8; KEY_LEN]),
        )
        .unwrap();
        second.save_atomic(&dir.join(ENVELOPE_FILE)).unwrap();
        assert!(dir.join(envelope::ENVELOPE_BACKUP_FILE).is_file());
        fs::write(dir.join(ENVELOPE_FILE), b"{ corrupt").unwrap();

        let runtime = VaultRuntime::new_locked(&dir, true);
        let probe = runtime.probe_envelope().unwrap();
        assert!(probe.locked);
        assert_eq!(probe.envelope_status, EnvelopeStatus::Locked);
        assert_eq!(probe.envelope_version, Some(1));
        assert!(probe.argon2_params.is_some());
        assert!(probe.envelope_exists);
        assert!(!dir.join("vault.db").exists(), "探测绝不能创建 vault.db");
        // A-B3 后解锁绝不允许空建库：显式创建与 first 信封匹配的真实加密库。
        {
            let root_key = first.open_root_key(first_pass.as_bytes()).unwrap();
            let salt = first.hkdf_salt().unwrap();
            let keys = VaultMasterKeys::from_v1_root_key(&root_key, &salt).unwrap();
            let mut db =
                SqlCipherDb::open(&dir.join("vault.db"), &keys.db_key[..]).unwrap();
            db.initialize().unwrap();
        }

        let snapshot = runtime.envelope_snapshot().unwrap().unwrap();
        assert!(snapshot.open_root_key(first_pass.as_bytes()).is_ok());
        assert!(snapshot.open_root_key(second_pass.as_bytes()).is_err());

        let err = VaultRuntime::prepare_unlock(&dir, "wrong recovery pass 1!").unwrap_err();
        assert_eq!(err.code, IpcErrorCode::CryptoLocked);
        assert!(
            VaultEnvelope::load(&dir.join(ENVELOPE_FILE)).is_ok(),
            "错误口令也必须把恢复出的同代信封写回修复主文件"
        );
        let prepared = VaultRuntime::prepare_unlock(&dir, first_pass).unwrap();
        let repaired = VaultEnvelope::load(&dir.join(ENVELOPE_FILE)).unwrap();
        assert!(repaired.open_root_key(first_pass.as_bytes()).is_ok());
        assert_eq!(repaired.failed_attempts, 0);
        let runtime = VaultRuntime::new_locked(&dir, true);
        let epoch = runtime.session_epoch();
        runtime.install_unlocked(epoch, prepared).unwrap();
        assert!(!runtime.is_locked());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn first_forge_rolls_back_orphans_and_rejects_late_install_after_lock() {
        let dir = temp_dir("forge-retry");
        let passphrase = "Forge-Retry-9!";
        fs::create_dir(dir.join("vault.db")).unwrap();
        let err = VaultRuntime::prepare_forge(
            &dir,
            passphrase,
            VaultRuntime::default_argon2_params(),
            &[],
            false,
            true,
        )
        .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::Storage);
        assert!(!dir.join(ENVELOPE_FILE).exists());
        assert!(!dir.join(envelope::ENVELOPE_BACKUP_FILE).exists());
        assert!(dir.join("vault.db").is_dir(), "不得删除原本已存在的库路径");
        assert!(!dir.join("vault.db-wal").exists());
        assert!(!dir.join("vault.db-shm").exists());

        fs::remove_dir(dir.join("vault.db")).unwrap();
        let prepared = VaultRuntime::prepare_forge(
            &dir,
            passphrase,
            VaultRuntime::default_argon2_params(),
            &[],
            false,
            true,
        )
        .unwrap();
        assert!(dir.join(ENVELOPE_FILE).is_file());
        assert!(dir.join("vault.db").is_file());

        let runtime = VaultRuntime::new_locked(&dir, true);
        let epoch = runtime.session_epoch();
        runtime.lock();
        assert_eq!(runtime.session_epoch(), epoch + 1);
        let err = runtime.install_unlocked(epoch, prepared).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::CryptoLocked);
        assert!(runtime.is_locked());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prepare_unlock_resumes_pending_cleanup_and_refuses_until_legacy_is_gone() {
        let dir = temp_dir("pending-cleanup");
        let passphrase = "Pending-Cleanup-9!";
        write_test_vault_files(&dir, passphrase, [101u8; KEY_LEN]);
        fs::write(dir.join(envelope::DEV_MIGRATION_PENDING_FILE), b"pending\n").unwrap();
        fs::create_dir(dir.join("vault.master")).unwrap();

        let err = VaultRuntime::prepare_unlock(&dir, passphrase).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::Storage);
        assert!(dir.join(envelope::DEV_MIGRATION_PENDING_FILE).exists());
        assert!(dir.join("vault.master").exists());

        fs::remove_dir(dir.join("vault.master")).unwrap();
        let prepared = VaultRuntime::prepare_unlock(&dir, passphrase).unwrap();
        assert!(!dir.join("vault.master").exists());
        assert!(!dir.join(envelope::DEV_MIGRATION_PENDING_FILE).exists());
        let runtime = VaultRuntime::new_locked(&dir, true);
        let epoch = runtime.session_epoch();
        runtime.install_unlocked(epoch, prepared).unwrap();
        assert!(!runtime.is_locked());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn migrate_cleanup_failure_blocks_session_and_resumes_after_unblock() {
        let dir = temp_dir("migrate-resume");
        let passphrase = "Migrate-Resume-9!";
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        runtime.lock();

        let salt_path = dir.join("vault.kdf-salt");
        let mut permissions = fs::metadata(&salt_path).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&salt_path, permissions).unwrap();

        let err = VaultRuntime::prepare_forge(
            &dir,
            passphrase,
            VaultRuntime::default_argon2_params(),
            &[],
            true,
            true,
        )
        .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::Storage);
        assert!(dir.join(ENVELOPE_FILE).is_file());
        assert!(dir.join(envelope::DEV_MIGRATION_PENDING_FILE).exists());
        assert!(salt_path.exists(), "清理失败时必须保留待续办材料");
        assert!(!dir.join("vault.master").exists());

        let err = VaultRuntime::prepare_unlock(&dir, passphrase).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::Storage);
        assert!(dir.join(envelope::DEV_MIGRATION_PENDING_FILE).exists());

        let mut permissions = fs::metadata(&salt_path).unwrap().permissions();
        permissions.set_readonly(false);
        fs::set_permissions(&salt_path, permissions).unwrap();
        let prepared = VaultRuntime::prepare_forge(
            &dir,
            passphrase,
            VaultRuntime::default_argon2_params(),
            &[],
            true,
            true,
        )
        .unwrap();
        assert!(!dir.join("vault.master").exists());
        assert!(!salt_path.exists());
        assert!(!dir.join(envelope::DEV_MIGRATION_PENDING_FILE).exists());
        let runtime = VaultRuntime::new_locked(&dir, true);
        let epoch = runtime.session_epoch();
        runtime.install_unlocked(epoch, prepared).unwrap();
        assert!(!runtime.is_locked());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lock_advances_epoch_even_when_already_locked_and_rejects_late_updates() {
        let dir = temp_dir("epoch");
        let passphrase = "Epoch-Guard-9!";
        write_test_vault_files(&dir, passphrase, [111u8; KEY_LEN]);
        let runtime = VaultRuntime::new_locked(&dir, true);
        let epoch = runtime.session_epoch();
        let prepared = VaultRuntime::prepare_unlock(&dir, passphrase).unwrap();

        runtime.lock();
        assert_eq!(
            runtime.session_epoch(),
            epoch + 1,
            "即使原本已 Locked，lock() 也必须推进代次"
        );
        let err = runtime.install_unlocked(epoch, prepared).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::CryptoLocked);
        assert!(runtime.is_locked());

        let envelope = VaultEnvelope::load(&dir.join(ENVELOPE_FILE)).unwrap();
        let epoch = runtime.session_epoch();
        runtime.lock();
        assert_eq!(runtime.session_epoch(), epoch + 1);
        let err = runtime.replace_envelope(epoch, envelope).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::CryptoLocked);

        let prepared = VaultRuntime::prepare_unlock(&dir, passphrase).unwrap();
        let epoch = runtime.session_epoch();
        runtime.install_unlocked(epoch, prepared).unwrap();
        assert!(!runtime.is_locked());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase2b_runtime_slots_enforce_ttl_single_use_epoch_concurrency_and_lock_zeroize() {
        let dir = temp_dir("p2b-slots");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let epoch = runtime.session_epoch();
        let now = 1_760_000_000_000i64;

        // 1. OAuth 挂起态：单次消费 + 10 分钟 TTL + 锁屏清零。
        runtime
            .insert_oauth_pending(
                "state_1".to_string(),
                OAuthPendingEntry {
                    redirect_uri: "http://127.0.0.1:43821/cb".to_string(),
                    pkce_verifier: Zeroizing::new("verifier-secret".to_string()),
                    provider: MailChannelProtocol::GmailOauth2,
                    channel_id: Some("mch_1".to_string()),
                    mailbox_entity_id: "ent_m1".to_string(),
                    client_id: "cid_1".to_string(),
                    client_secret: Some(Zeroizing::new("csec_1".to_string())),
                    proxy_node_id: Some("ent_p1".to_string()),
                    folder: None,
                    cache_days: None,
                    session_epoch: epoch,
                    created_at: now,
                    callback_url: None,
                    loopback_error: None,
                },
            )
            .unwrap();
        runtime
            .attach_oauth_loopback_callback(
                "state_1",
                epoch,
                Some("http://127.0.0.1:43821/cb?code=abc&state=state_1".to_string()),
                None,
                now + 1_000,
            )
            .unwrap();
        let (received, cb, err) = runtime
            .peek_oauth_loopback_status("state_1", now + 1_500)
            .unwrap();
        assert!(received);
        assert!(err.is_none());
        assert!(cb.unwrap().contains("code=abc"));
        let taken = runtime.take_oauth_pending("state_1", now + 2_000).unwrap();
        assert_eq!(taken.pkce_verifier.as_str(), "verifier-secret");
        assert!(runtime.take_oauth_pending("state_1", now + 2_000).is_err());

        runtime
            .insert_oauth_pending(
                "state_expired".to_string(),
                OAuthPendingEntry {
                    redirect_uri: "http://127.0.0.1:43821/cb".to_string(),
                    pkce_verifier: Zeroizing::new("v2".to_string()),
                    provider: MailChannelProtocol::OutlookOauth2,
                    channel_id: None,
                    mailbox_entity_id: "ent_m1".to_string(),
                    client_id: "cid_2".to_string(),
                    client_secret: None,
                    proxy_node_id: None,
                    folder: None,
                    cache_days: None,
                    session_epoch: epoch,
                    created_at: now,
                    callback_url: None,
                    loopback_error: None,
                },
            )
            .unwrap();
        assert!(runtime
            .take_oauth_pending("state_expired", now + OAUTH_PENDING_TTL_MS + 1)
            .is_err());

        // 2. OAuth 单飞刷新锁 + SSH 并发上限 1 RAII 释放。
        let refresh_guard = runtime.try_acquire_oauth_refresh("mch_1", 1).unwrap();
        assert_eq!(
            runtime.try_acquire_oauth_refresh("mch_1", 1).unwrap_err().code,
            IpcErrorCode::Conflict
        );
        assert!(runtime.try_acquire_oauth_refresh("mch_1", 2).is_ok());
        drop(refresh_guard);
        assert!(runtime.try_acquire_oauth_refresh("mch_1", 1).is_ok());

        let ssh_guard = runtime.acquire_ssh_keygen_guard().unwrap();
        assert_eq!(
            runtime.acquire_ssh_keygen_guard().unwrap_err().code,
            IpcErrorCode::Conflict
        );
        drop(ssh_guard);
        assert!(runtime.acquire_ssh_keygen_guard().is_ok());

        // 3. PasteTransientSlot：120s TTL + 单次消费 + lock() 清零。
        let exp = runtime
            .put_paste_slot(
                "slot_1".to_string(),
                "env_secrets".to_string(),
                b"API_KEY=secret".to_vec(),
                now,
            )
            .unwrap();
        assert_eq!(exp, now + PASTE_TRANSIENT_TTL_MS);
        let slot = runtime.take_paste_slot("slot_1", now + 5_000).unwrap();
        assert_eq!(slot.payload_bytes.as_slice(), b"API_KEY=secret");
        assert!(runtime.take_paste_slot("slot_1", now + 5_000).is_err());

        runtime
            .put_paste_slot(
                "slot_exp".to_string(),
                "env_secrets".to_string(),
                b"expired".to_vec(),
                now,
            )
            .unwrap();
        assert!(runtime
            .take_paste_slot("slot_exp", now + PASTE_TRANSIENT_TTL_MS + 1)
            .is_err());

        runtime
            .put_paste_slot(
                "slot_lock".to_string(),
                "storage_state".to_string(),
                b"cookie=1".to_vec(),
                now,
            )
            .unwrap();
        runtime.lock();
        assert_eq!(
            runtime
                .take_paste_slot("slot_lock", now + 100)
                .unwrap_err()
                .code,
            IpcErrorCode::CryptoLocked
        );
        assert_eq!(
            runtime
                .acquire_ssh_keygen_guard()
                .err()
                .unwrap()
                .code,
            IpcErrorCode::CryptoLocked
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn paste_slot_epoch_mismatch_is_rejected_before_any_storage_write() {
        let dir = temp_dir("paste-epoch");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let now = envelope::now_millis();
        let epoch = runtime.session_epoch();
        runtime
            .put_paste_slot(
                "slot_epoch".to_string(),
                "env_secrets".to_string(),
                b"API_KEY=epoch-secret".to_vec(),
                now,
            )
            .unwrap();

        let cold_files_before = fs::read_dir(dir.join("cold")).unwrap().count();
        let db_len_before = fs::metadata(dir.join("vault.db")).unwrap().len();
        let err = runtime
            .take_paste_slot_for_epoch("slot_epoch", now + 1, epoch + 1)
            .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::CryptoLocked);
        assert_eq!(
            fs::read_dir(dir.join("cold")).unwrap().count(),
            cold_files_before,
            "代次不匹配不得写入 ColdStore"
        );
        assert_eq!(
            fs::metadata(dir.join("vault.db")).unwrap().len(),
            db_len_before,
            "代次不匹配不得写入 SQLCipher"
        );
        assert!(
            runtime.take_paste_slot("slot_epoch", now + 2).is_err(),
            "拒绝时槽位必须已被单次消费"
        );

        runtime
            .put_paste_slot(
                "slot_ok".to_string(),
                "env_secrets".to_string(),
                b"API_KEY=epoch-ok".to_vec(),
                now,
            )
            .unwrap();
        let slot = runtime
            .take_paste_slot_for_epoch("slot_ok", now + 1, epoch)
            .unwrap();
        assert_eq!(slot.payload_bytes.as_slice(), b"API_KEY=epoch-ok");
        runtime.lock();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unlock_records_fail_closed_alert_when_audit_verification_errors() {
        let dir = temp_dir("audit_verify_fail_closed");
        let passphrase = "correct horse battery staple";
        write_test_vault_files(&dir, passphrase, [23u8; KEY_LEN]);
        let runtime = VaultRuntime::new_locked(&dir, true);
        let epoch = runtime.session_epoch();
        let prepared = VaultRuntime::prepare_unlock(&dir, passphrase).unwrap();
        runtime.install_unlocked(epoch, prepared).unwrap();
        let baseline = runtime
            .last_audit_integrity()
            .expect("startup verification must be recorded");
        assert_ne!(baseline.status, "broken");

        runtime
            .with_session(|session| {
                session
                    .db
                    .conn()
                    .execute_batch("DROP TABLE audit_chain_events;")
                    .map_err(|e| IpcError::storage(format!("drop audit table: {e}")))?;
                Ok(())
            })
            .unwrap();
        runtime.lock();

        let prepared = VaultRuntime::prepare_unlock(&dir, passphrase).unwrap();
        runtime
            .install_unlocked(runtime.session_epoch(), prepared)
            .unwrap();
        let alert = runtime
            .last_audit_integrity()
            .expect("failed verification must still record an alert");
        assert_eq!(alert.status, "broken");
        assert_eq!(alert.reason_code.as_deref(), Some("verification_error"));
        assert_eq!(alert.checked_count, 0);
        assert!(!alert.recommended_actions.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod p3a_tests {
    use super::*;

    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::core::backup::avbackup::{
        set_test_avbackup_fault, set_test_last_blob_publish_failure, AvbackupFaultPoint,
    };
    use crate::core::backup::capsule_export as capsule;
    use crate::core::backup::capsule_template as tmpl;
    use crate::core::backup::snapshot as snap;
    use crate::core::crypto::{VaultMasterKeys, KEY_LEN, SALT_LEN};
    use crate::ipc::PortableArchiveFormat;

    const TEST_PASS: &str = "Correct Horse Battery Staple 9!";
    const TEST_NEW_PASS: &str = "Another Correct Horse Staple 9!";
    const NOW: i64 = 1_900_000_000_000;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn test_dir(tag: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, AtomicOrdering::SeqCst);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "av_p3a_{tag}_{}_{seq}_{nanos}",
            std::process::id()
        ));
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_params() -> Argon2Params {
        Argon2Params {
            memory_kib: 8 * 1024,
            iterations: 1,
            parallelism: 1,
        }
    }

    fn make_envelope(
        master: &VaultMasterKeys,
        hkdf_salt: &[u8; SALT_LEN],
        words: &[String],
        passphrase: &str,
    ) -> VaultEnvelope {
        let refs: Vec<&str> = words.iter().map(String::as_str).collect();
        VaultEnvelope::forge_v2_with_test_params(
            passphrase.as_bytes(),
            Some(&refs),
            test_params(),
            master,
            hkdf_salt,
            1,
            None,
        )
        .unwrap()
    }

    struct TestVault {
        dir: PathBuf,
        master: VaultMasterKeys,
        hkdf_salt: [u8; SALT_LEN],
        envelope: VaultEnvelope,
        words: Vec<String>,
        runtime: VaultRuntime,
    }

    fn test_export_path(vault_dir: &Path, name: &str) -> PathBuf {
        let out_dir = std::env::temp_dir().join(format!(
            "anchor-vault-test-exports-{}",
            std::process::id()
        ));
        fs::create_dir_all(&out_dir).unwrap();
        let prefix = vault_dir
            .file_name()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_else(|| "vault".to_string());
        out_dir.join(format!("{prefix}-{name}"))
    }

    fn build_test_vault(tag: &str) -> TestVault {
        build_test_vault_seeded(tag, 0x11)
    }

    fn build_test_vault_seeded(tag: &str, seed: u8) -> TestVault {
        let dir = test_dir(tag);
        let master = VaultMasterKeys::from_parts(
            [seed; KEY_LEN],
            [seed.wrapping_add(0x11); KEY_LEN],
        );
        let hkdf_salt = [seed.wrapping_add(0x22); SALT_LEN];
        let words = crate::core::bip39::generate_mnemonic_24()
            .unwrap()
            .to_vec();
        let mut db = SqlCipherDb::open(&dir.join("vault.db"), &master.db_key[..]).unwrap();
        db.initialize().unwrap();
        drop(db);
        let envelope = make_envelope(&master, &hkdf_salt, &words, TEST_PASS);
        envelope
            .save_atomic(&dir.join(ENVELOPE_FILE))
            .unwrap();
        let session =
            VaultRuntime::open_session(&dir, &master, &hkdf_salt, Some(&envelope), true).unwrap();
        let session_keys = SessionKeySnapshot::from_master_keys(
            &master,
            hkdf_salt,
            envelope.clone(),
        );
        let runtime = VaultRuntime::new_locked(&dir, true);
        runtime
            .install_unlocked(
                runtime.session_epoch(),
                PreparedUnlock {
                    envelope: envelope.clone(),
                    session,
                    session_keys,
                    recovery_phrase_words: Zeroizing::new(Vec::new()),
                },
            )
            .unwrap();
        TestVault {
            dir,
            master,
            hkdf_salt,
            envelope,
            words,
            runtime,
        }
    }

    /// 真实执行 0001..0005 构造 v5 库，并写入一个引用冷块的实体。
    fn seed_v5_database_with_blob(
        dir: &Path,
        master: &VaultMasterKeys,
        hkdf_salt: &[u8; SALT_LEN],
        entity_id: &str,
        plaintext: &[u8],
    ) -> String {
        let db = SqlCipherDb::open(&dir.join("vault.db"), &master.db_key[..]).unwrap();
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS _meta (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL) STRICT;",
        )
        .unwrap();
        for sql in [
            include_str!("core/storage/migrations/0001_ch02.sql"),
            include_str!("core/storage/migrations/0002_staging.sql"),
            include_str!("core/storage/migrations/0003_monotonic_version_audit.sql"),
            include_str!("core/storage/migrations/0004_mail_channels_and_pattern.sql"),
        ] {
            db.execute_batch(sql).unwrap();
        }
        db.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
        db.execute_batch(include_str!(
            "core/storage/migrations/0005_phase2b_channels_whitelist.sql"
        ))
        .unwrap();
        db.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        db.execute_batch(
            "INSERT INTO _meta (key, value) VALUES ('schema_version', '5')\
             ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
        )
        .unwrap();
        let subkeys = master.derive_subkeys(hkdf_salt).unwrap();
        let cold = ColdStore::new(dir, *subkeys.cold()).unwrap();
        let blob = cold.put(plaintext, Some("text/plain")).unwrap();
        let attrs = format!(
            "{{\"kind\":\"email\",\"address\":\"v5@example.com\",\"totp_secret_ref\":{{\"kind\":\"totp_secret\",\"cold_blob_id\":\"{}\"}}}}",
            blob.blob_id
        );
        db.conn()
            .execute(
                "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at) \
                 VALUES (?1, 'email', 'V5 Mailbox', 'normal', ?2, 1, 1);",
                rusqlite::params![entity_id, attrs],
            )
            .unwrap();
        blob.blob_id
    }

    fn db_schema_version_at(path: &Path, db_key: &[u8]) -> i64 {
        let db = SqlCipherDb::open_existing_no_create(path, db_key).unwrap();
        db.query_i64(
            "SELECT COALESCE(MAX(CAST(value AS INTEGER)), 0) FROM _meta WHERE key = 'schema_version';",
        )
        .unwrap()
    }

    fn snapshot_dir_names(data_dir: &Path) -> Vec<String> {
        let root = snap::snapshots_root(data_dir);
        let Ok(entries) = fs::read_dir(&root) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn staging_snapshot_dirs(data_dir: &Path) -> Vec<String> {
        let Ok(entries) = fs::read_dir(data_dir) else {
            return Vec::new();
        };
        entries
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".staging-"))
            .collect()
    }

    fn schema_version(runtime: &VaultRuntime) -> i64 {
        runtime
            .with_session(|session| {
                session
                    .db
                    .query_i64(
                        "SELECT COALESCE(MAX(CAST(value AS INTEGER)), 0) FROM _meta WHERE key = 'schema_version';",
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))
            })
            .unwrap()
    }

    fn insert_entity(
        runtime: &VaultRuntime,
        id: &str,
        entity_type: &str,
        name: &str,
        attributes_json: &str,
    ) {
        runtime
            .with_session(|session| {
                session
                    .db
                    .conn()
                    .execute(
                        "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at) \
                         VALUES (?1, ?2, ?3, 'normal', ?4, 1, 1);",
                        rusqlite::params![id, entity_type, name, attributes_json],
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                Ok(())
            })
            .unwrap();
    }

    fn put_cold(runtime: &VaultRuntime, plaintext: &[u8]) -> String {
        runtime
            .with_session(|session| {
                session
                    .cold
                    .put(plaintext, Some("text/plain"))
                    .map(|item| item.blob_id)
                    .map_err(IpcError::storage)
            })
            .unwrap()
    }

    fn rotation_request(
        challenge: &PrepareRotationChallengeResponse,
    ) -> VaultRotateMasterKeyRequest {
        let answers = challenge
            .word_positions
            .iter()
            .map(|position| crate::ipc::RecoveryPhraseWordAnswer {
                position: *position,
                word: challenge.recovery_phrase_words
                    [(*position as usize).saturating_sub(1)]
                .clone(),
            })
            .collect();
        VaultRotateMasterKeyRequest {
            current_passphrase: TEST_PASS.to_string(),
            new_passphrase: TEST_NEW_PASS.to_string(),
            confirm_weak_ack: false,
            strength_check: None,
            recovery_challenge: Some(RecoveryPhraseChallenge {
                challenge_id: challenge.challenge_id.clone(),
                word_positions: challenge.word_positions.clone(),
                min_display_secs: challenge.min_display_secs,
                expires_at_ms: Some(challenge.expires_at_ms),
                answers,
            }),
            create_pre_snapshot: true,
        }
    }

    fn assert_no_plaintext_in_dir(dir: &Path, needles: &[String]) {
        fn visit(dir: &Path, needles: &[String]) {
            let Ok(entries) = fs::read_dir(dir) else { return };
            for entry in entries.filter_map(|item| item.ok()) {
                let path = entry.path();
                if path.is_dir() {
                    visit(&path, needles);
                    continue;
                }
                let Ok(bytes) = fs::read(&path) else { continue };
                for needle in needles {
                    if needle.is_empty() {
                        continue;
                    }
                    let needle_bytes = needle.as_bytes();
                    let found = bytes
                        .windows(needle_bytes.len())
                        .any(|window| window == needle_bytes);
                    assert!(
                        !found,
                        "明文敏感串落盘: {} 包含 {}",
                        path.display(),
                        "<redacted>"
                    );
                }
            }
        }
        visit(dir, needles);
    }

    /// 门禁 3：真实 v5 库 -> 迁移前强制快照 -> 独立可恢复 -> 升至 v6。
    #[test]
    fn pre_migration_gate_creates_recoverable_snapshot_before_v6() {
        let dir = test_dir("gate3_ok");
        let master = VaultMasterKeys::from_parts([0x41u8; KEY_LEN], [0x42u8; KEY_LEN]);
        let hkdf_salt = [0x43u8; SALT_LEN];
        let words = crate::core::bip39::generate_mnemonic_24()
            .unwrap()
            .to_vec();

        // 真实执行 0001..0005 构造 v5 库。
        {
            let db = SqlCipherDb::open(&dir.join("vault.db"), &master.db_key[..]).unwrap();
            db.execute_batch(
                "CREATE TABLE IF NOT EXISTS _meta (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL) STRICT;",
            )
            .unwrap();
            for sql in [
                include_str!("core/storage/migrations/0001_ch02.sql"),
                include_str!("core/storage/migrations/0002_staging.sql"),
                include_str!("core/storage/migrations/0003_monotonic_version_audit.sql"),
                include_str!("core/storage/migrations/0004_mail_channels_and_pattern.sql"),
            ] {
                db.execute_batch(sql).unwrap();
            }
            db.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
            db.execute_batch(include_str!(
                "core/storage/migrations/0005_phase2b_channels_whitelist.sql"
            ))
            .unwrap();
            db.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
            db.execute_batch(
                "INSERT INTO _meta (key, value) VALUES ('schema_version', '5')\
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
            )
            .unwrap();

            let subkeys = master.derive_subkeys(&hkdf_salt).unwrap();
            let cold = ColdStore::new(&dir, *subkeys.cold()).unwrap();
            let blob = cold.put(b"v5 cold secret", Some("text/plain")).unwrap();
            let attrs = format!(
                "{{\"kind\":\"email\",\"address\":\"v5@example.com\",\"totp_secret_ref\":{{\"kind\":\"totp_secret\",\"cold_blob_id\":\"{}\"}}}}",
                blob.blob_id
            );
            db.conn()
                .execute(
                    "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at) \
                     VALUES ('ent_v5', 'email', 'V5 Mailbox', 'normal', ?1, 1, 1);",
                    rusqlite::params![attrs],
                )
                .unwrap();
            assert_eq!(
                db.query_i64("SELECT COALESCE(MAX(CAST(value AS INTEGER)),0) FROM _meta WHERE key='schema_version';")
                    .unwrap(),
                5
            );
        }
        let envelope = make_envelope(&master, &hkdf_salt, &words, TEST_PASS);
        envelope
            .save_atomic(&dir.join(ENVELOPE_FILE))
            .unwrap();
        let direct = envelope
            .open_master_keys_with_passphrase(TEST_PASS.as_bytes())
            .unwrap();
        assert_eq!(&direct.db_key[..], &master.db_key[..]);
        SqlCipherDb::open_existing_no_create(&dir.join("vault.db"), &direct.db_key[..])
            .unwrap();

        let prepared = VaultRuntime::prepare_unlock(&dir, TEST_PASS).unwrap();
        let runtime = VaultRuntime::new_locked(&dir, true);
        let epoch = runtime.session_epoch();
        runtime.install_unlocked(epoch, prepared).unwrap();
        assert_eq!(schema_version(&runtime), 10);

        let listed = runtime.list_snapshots().unwrap();
        assert_eq!(listed.snapshots.len(), 1);
        let record = &listed.snapshots[0];
        assert_eq!(record.kind, SnapshotKind::PreMigration);
        assert_eq!(record.schema_version, 5);

        let backup_key = master.derive_backup_key(&hkdf_salt).unwrap();
        let snap_dir = snap::snapshot_dir(&dir, &record.id);
        let manifest = snap::verify_snapshot_dir(&snap_dir, &backup_key).unwrap();
        assert_eq!(manifest.kind, SnapshotKind::PreMigration);
        let snap_envelope =
            VaultEnvelope::load(&snap_dir.join(snap::SNAPSHOT_ENVELOPE_FILE)).unwrap();
        let snap_keys = snap_envelope
            .open_master_keys_with_passphrase(TEST_PASS.as_bytes())
            .unwrap();
        assert_eq!(&snap_keys.db_key[..], &master.db_key[..]);
        let unwrapped = snap::unwrap_snapshot_db_key(&manifest, &backup_key).unwrap();
        assert_eq!(&unwrapped[..], &master.db_key[..]);
        let snap_db = SqlCipherDb::open_existing_no_create(
            &snap_dir.join(snap::SNAPSHOT_DB_FILE),
            &snap_keys.db_key[..],
        )
        .unwrap();
        assert_eq!(
            snap_db
                .query_i64("SELECT COALESCE(MAX(CAST(value AS INTEGER)),0) FROM _meta WHERE key='schema_version';")
                .unwrap(),
            5
        );
        assert_eq!(
            snap_db
                .query_i64("SELECT COUNT(*) FROM entities;")
                .unwrap(),
            1
        );
        drop(snap_db);
        assert!(record.referenced_blob_count >= 1);
        runtime.lock();
        let _ = fs::remove_dir_all(&dir);
    }

    /// 门禁 3 反向：预快照失败必须中止迁移且 schema_version 保持 5。
    #[test]
    fn pre_migration_gate_aborts_on_missing_cold_blob_and_keeps_v5() {
        let dir = test_dir("gate3_fail");
        let master = VaultMasterKeys::from_parts([0x51u8; KEY_LEN], [0x52u8; KEY_LEN]);
        let hkdf_salt = [0x53u8; SALT_LEN];
        let words = crate::core::bip39::generate_mnemonic_24()
            .unwrap()
            .to_vec();
        {
            let db = SqlCipherDb::open(&dir.join("vault.db"), &master.db_key[..]).unwrap();
            db.execute_batch(
                "CREATE TABLE IF NOT EXISTS _meta (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL) STRICT;",
            )
            .unwrap();
            for sql in [
                include_str!("core/storage/migrations/0001_ch02.sql"),
                include_str!("core/storage/migrations/0002_staging.sql"),
                include_str!("core/storage/migrations/0003_monotonic_version_audit.sql"),
                include_str!("core/storage/migrations/0004_mail_channels_and_pattern.sql"),
            ] {
                db.execute_batch(sql).unwrap();
            }
            db.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
            db.execute_batch(include_str!(
                "core/storage/migrations/0005_phase2b_channels_whitelist.sql"
            ))
            .unwrap();
            db.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
            db.execute_batch(
                "INSERT INTO _meta (key, value) VALUES ('schema_version', '5')\
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
            )
            .unwrap();
            let missing = "a".repeat(64);
            let attrs = format!(
                "{{\"kind\":\"email\",\"address\":\"broken@example.com\",\"totp_secret_ref\":{{\"kind\":\"totp_secret\",\"cold_blob_id\":\"{missing}\"}}}}"
            );
            db.conn()
                .execute(
                    "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at) \
                     VALUES ('ent_v5_broken', 'email', 'Broken', 'normal', ?1, 1, 1);",
                    rusqlite::params![attrs],
                )
                .unwrap();
        }
        let envelope = make_envelope(&master, &hkdf_salt, &words, TEST_PASS);
        envelope
            .save_atomic(&dir.join(ENVELOPE_FILE))
            .unwrap();

        let error = VaultRuntime::prepare_unlock(&dir, TEST_PASS).unwrap_err();
        assert_eq!(error.code, crate::ipc::IpcErrorCode::Storage);
        let db = SqlCipherDb::open_existing_no_create(
            &dir.join("vault.db"),
            &master.db_key[..],
        )
        .unwrap();
        assert_eq!(
            db.query_i64("SELECT COALESCE(MAX(CAST(value AS INTEGER)),0) FROM _meta WHERE key='schema_version';")
                .unwrap(),
            5
        );
        assert_eq!(
            db.query_i64(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='snapshot_records';"
            )
            .unwrap(),
            0
        );
        drop(db);
        let snapshots = snap::snapshots_root(&dir);
        assert!(
            !snapshots.exists() || fs::read_dir(&snapshots).unwrap().next().is_none(),
            "预快照失败后不得残留半成品目录"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// B-B2：`snapshot_records` 写入失败必须与 v6 DDL 同事务回滚到 v5，
    /// 且未登记快照目录必须被严格清理。
    #[test]
    fn pre_migration_record_insert_failure_rolls_back_to_v5_and_cleans_dir() {
        let dir = test_dir("gate3_record_fail");
        let master = VaultMasterKeys::from_parts([0x61u8; KEY_LEN], [0x62u8; KEY_LEN]);
        let hkdf_salt = [0x63u8; SALT_LEN];
        let words = crate::core::bip39::generate_mnemonic_24()
            .unwrap()
            .to_vec();
        seed_v5_database_with_blob(
            &dir,
            &master,
            &hkdf_salt,
            "ent_v5_record",
            b"v5 record-failure cold secret",
        );
        let envelope = make_envelope(&master, &hkdf_salt, &words, TEST_PASS);
        envelope
            .save_atomic(&dir.join(ENVELOPE_FILE))
            .unwrap();
        assert_eq!(
            db_schema_version_at(&dir.join("vault.db"), &master.db_key[..]),
            5,
            "夹具必须真实停在 v5"
        );

        set_pre_migration_record_insert_fault(true);
        let error = VaultRuntime::prepare_unlock(&dir, TEST_PASS).unwrap_err();
        assert_eq!(error.code, crate::ipc::IpcErrorCode::Storage);
        assert!(
            error.message.contains("SQLCipher 迁移失败"),
            "unexpected error: {error:?}"
        );
        assert_eq!(
            db_schema_version_at(&dir.join("vault.db"), &master.db_key[..]),
            5,
            "记录写入失败必须回滚 v6，库保持 v5"
        );
        assert!(
            snapshot_dir_names(&dir).is_empty(),
            "未登记快照目录必须清理"
        );
        assert!(
            staging_snapshot_dirs(&dir).is_empty(),
            "不得残留 .staging-* 目录"
        );

        // 清除故障后重启再次解锁，必须重新走 v5 预快照门并成功升至 v6。
        set_pre_migration_record_insert_fault(false);
        let prepared = VaultRuntime::prepare_unlock(&dir, TEST_PASS).unwrap();
        assert_eq!(prepared.envelope().generation, 1);
        drop(prepared);
        assert_eq!(
            db_schema_version_at(&dir.join("vault.db"), &master.db_key[..]),
            10
        );
        let db = SqlCipherDb::open_existing_no_create(
            &dir.join("vault.db"),
            &master.db_key[..],
        )
        .unwrap();
        assert_eq!(
            db.query_i64("SELECT COUNT(*) FROM snapshot_records WHERE kind = 'pre_migration';")
                .unwrap(),
            1
        );
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    /// B-B2：主/备双候选 + 缺失冷块时必须立即致命退出，不得回退尝试 `.bak`；
    /// 另测清理失败必须逐字传播且库保持 v5。
    #[test]
    fn pre_migration_failure_with_multiple_candidates_aborts_without_fallback() {
        let dir = test_dir("gate3_no_fallback");
        let master = VaultMasterKeys::from_parts([0x71u8; KEY_LEN], [0x72u8; KEY_LEN]);
        let hkdf_salt = [0x73u8; SALT_LEN];
        let words = crate::core::bip39::generate_mnemonic_24()
            .unwrap()
            .to_vec();
        let blob = seed_v5_database_with_blob(
            &dir,
            &master,
            &hkdf_salt,
            "ent_v5_no_fallback",
            b"v5 missing cold secret",
        );
        let envelope = make_envelope(&master, &hkdf_salt, &words, TEST_PASS);
        let primary_path = dir.join(ENVELOPE_FILE);
        envelope.save_atomic(&primary_path).unwrap();
        let backup_path = envelope::envelope_backup_path(&dir);
        fs::copy(&primary_path, &backup_path).unwrap();
        let backup_before = fs::read(&backup_path).unwrap();
        fs::remove_file(dir.join("cold").join(format!("{blob}.blob"))).unwrap();

        reset_unlock_adopt_attempts();
        let error = VaultRuntime::prepare_unlock(&dir, TEST_PASS).unwrap_err();
        assert_eq!(error.code, crate::ipc::IpcErrorCode::Storage);
        assert!(
            error.message.contains("迁移前强制快照失败"),
            "unexpected error: {error:?}"
        );
        assert_eq!(
            unlock_adopt_attempts(),
            1,
            "迁移前门失败必须立即致命退出，不得尝试 .bak 候选"
        );
        assert_eq!(
            db_schema_version_at(&dir.join("vault.db"), &master.db_key[..]),
            5
        );
        assert_eq!(fs::read(&backup_path).unwrap(), backup_before);
        let _ = fs::remove_dir_all(&dir);

        // 清理失败必须传播为明确错误，且库仍为 v5、快照目录仍可被定位。
        let dir = test_dir("gate3_cleanup_fail");
        let master = VaultMasterKeys::from_parts([0x74u8; KEY_LEN], [0x75u8; KEY_LEN]);
        let hkdf_salt = [0x76u8; SALT_LEN];
        let words = crate::core::bip39::generate_mnemonic_24()
            .unwrap()
            .to_vec();
        seed_v5_database_with_blob(
            &dir,
            &master,
            &hkdf_salt,
            "ent_v5_cleanup",
            b"v5 cleanup-failure cold secret",
        );
        let envelope = make_envelope(&master, &hkdf_salt, &words, TEST_PASS);
        envelope
            .save_atomic(&dir.join(ENVELOPE_FILE))
            .unwrap();
        set_pre_migration_record_insert_fault(true);
        set_pre_migration_cleanup_fault(true);
        let error = VaultRuntime::prepare_unlock(&dir, TEST_PASS).unwrap_err();
        assert!(
            error.message.contains("清理未登记快照目录"),
            "清理失败必须逐字传播: {error:?}"
        );
        assert_eq!(
            db_schema_version_at(&dir.join("vault.db"), &master.db_key[..]),
            5
        );
        assert!(
            !snapshot_dir_names(&dir).is_empty(),
            "注入清理失败时目录应保留供诊断"
        );
        set_pre_migration_record_insert_fault(false);
        set_pre_migration_cleanup_fault(false);
        let _ = fs::remove_dir_all(&dir);
    }

    /// B-B2/B-B3：v1/v2 信封下“头完整、密文截断/破坏”的冷块必须在预快照
    /// 阶段被拦截，库保持 v5 且无 `.staging-*` 残留。
    #[test]
    fn pre_migration_rejects_header_valid_corrupt_ciphertext_blob_for_v1_and_v2() {
        for version in [1u32, 2u32] {
            let dir = test_dir(&format!("gate3_corrupt_v{version}"));
            let words = crate::core::bip39::generate_mnemonic_24()
                .unwrap()
                .to_vec();
            let envelope = if version == 1 {
                let root = crate::core::crypto::MasterKey::from_bytes(
                    [0x84u8; KEY_LEN],
                );
                envelope::forge_with_test_params(
                    TEST_PASS.as_bytes(),
                    test_params(),
                    &[],
                    &root,
                )
                .unwrap()
            } else {
                let master =
                    VaultMasterKeys::from_parts([0x81u8; KEY_LEN], [0x82u8; KEY_LEN]);
                make_envelope(&master, &[0x83u8; SALT_LEN], &words, TEST_PASS)
            };
            let master_keys = envelope
                .open_master_keys_with_passphrase(TEST_PASS.as_bytes())
                .unwrap();
            let hkdf_salt = envelope.hkdf_salt().unwrap();
            let blob = seed_v5_database_with_blob(
                &dir,
                &master_keys,
                &hkdf_salt,
                "ent_v5_corrupt",
                b"v5 header-valid corrupt ciphertext",
            );
            let blob_path = dir.join("cold").join(format!("{blob}.blob"));
            let mut raw = fs::read(&blob_path).unwrap();
            let last = raw.len() - 1;
            raw[last] ^= 0x01;
            fs::write(&blob_path, raw).unwrap();
            envelope
                .save_atomic(&dir.join(ENVELOPE_FILE))
                .unwrap();

            let error = VaultRuntime::prepare_unlock(&dir, TEST_PASS).unwrap_err();
            assert_eq!(error.code, crate::ipc::IpcErrorCode::Storage);
            assert!(
                error.message.contains("迁移前强制快照失败"),
                "v{version} unexpected error: {error:?}"
            );
            assert_eq!(
                db_schema_version_at(&dir.join("vault.db"), &master_keys.db_key[..]),
                5,
                "v{version} 预快照失败必须保持 v5"
            );
            assert!(
                snapshot_dir_names(&dir).is_empty(),
                "v{version} 不得残留半成品快照目录"
            );
            assert!(
                staging_snapshot_dirs(&dir).is_empty(),
                "v{version} 不得残留 .staging-* 目录"
            );
            let _ = fs::remove_dir_all(&dir);
        }
    }

    fn build_prod_vault(tag: &str) -> TestVault {
        let dir = test_dir(tag);
        let params = VaultRuntime::default_argon2_params();
        let prepared =
            VaultRuntime::prepare_forge(&dir, TEST_PASS, params, &[], false, false).unwrap();
        let words = prepared.recovery_phrase_words().to_vec();
        let envelope = prepared.envelope().clone();
        let hkdf_salt = envelope.hkdf_salt().unwrap();
        let runtime = VaultRuntime::new_locked(&dir, true);
        let epoch = runtime.session_epoch();
        runtime.install_unlocked(epoch, prepared).unwrap();
        // 从运行时真实会话取回生产 forge 随机生成的主密钥。
        let secrets = runtime.session_key_snapshot().unwrap();
        TestVault {
            dir,
            master: secrets.master_keys(),
            hkdf_salt,
            envelope,
            words,
            runtime,
        }
    }

    /// 门禁 1：4 处故障点崩溃后，新/旧任一信封必须完整打开库且 0 明文落盘。
    #[test]
    fn two_phase_rekey_survives_all_four_crash_points() {
        for fault in [
            RekeyFaultPoint::BeforePendingWrite,
            RekeyFaultPoint::AfterPendingBeforeRekey,
            RekeyFaultPoint::AfterRekeyBeforePrimaryReplace,
            RekeyFaultPoint::AfterPrimaryReplaceBeforePendingDelete,
        ] {
            let vault = build_prod_vault(&format!("gate1_{fault:?}"));
            let TestVault {
                dir,
                master,
                words: old_words,
                runtime,
                ..
            } = vault;

            let challenge = runtime.prepare_rotation_challenge(NOW).unwrap();
            let request = rotation_request(&challenge);
            let error = runtime
                .rotate_master_key_with_clock(
                    request,
                    NOW + 10_001,
                    Some(fault),
                )
                .unwrap_err();
            assert_eq!(error.code, crate::ipc::IpcErrorCode::Storage);
            drop(runtime);

            let prepared = match VaultRuntime::prepare_unlock(&dir, TEST_PASS) {
                Ok(prepared) => prepared,
                Err(_) => VaultRuntime::prepare_unlock(&dir, TEST_NEW_PASS)
                    .unwrap_or_else(|err| panic!("故障 {fault:?} 后无法解锁: {err:?}")),
            };
            let reopened = VaultRuntime::new_locked(&dir, true);
            reopened
                .install_unlocked(reopened.session_epoch(), prepared)
                .unwrap();
            assert_eq!(schema_version(&reopened), 10);
            assert!(
                !dir.join("vault.envelope.pending").exists(),
                "故障 {fault:?} 自愈后不得残留 .pending"
            );

            assert_no_plaintext_in_dir(
                &dir,
                &[
                    TEST_PASS.to_string(),
                    TEST_NEW_PASS.to_string(),
                    challenge.recovery_phrase_words.join(" "),
                    old_words.join(" "),
                    crypto::hex_encode(&master.db_key[..]),
                    crypto::hex_encode(&master.cold_root_key[..]),
                ],
            );
            reopened.lock();
            let _ = fs::remove_dir_all(&dir);
        }
    }

    /// 门禁 1：24 词恢复解锁在 `.pending` 胜出场景可用，旧词必须被拒。
    #[test]
    fn recovery_unlock_heals_pending_rekey_and_rejects_old_words() {
        let vault = build_prod_vault("gate1_recovery");
        let TestVault {
            dir,
            words: old_words,
            runtime,
            ..
        } = vault;
        let challenge = runtime.prepare_rotation_challenge(NOW).unwrap();
        let request = rotation_request(&challenge);
        assert!(runtime
            .rotate_master_key_with_clock(
                request,
                NOW + 10_001,
                Some(RekeyFaultPoint::AfterRekeyBeforePrimaryReplace),
            )
            .is_err());
        drop(runtime);

        let old_request = VaultUnlockWithRecoveryRequest {
            recovery_phrase: old_words.join(" "),
            new_passphrase: None,
            confirm_weak_ack: None,
            strength_check: None,
        };
        assert!(
            VaultRuntime::unlock_with_recovery(&dir, &old_request).is_err(),
            "旧 24 词不得打开已换钥的新代数据库"
        );

        let new_request = VaultUnlockWithRecoveryRequest {
            recovery_phrase: challenge.recovery_phrase_words.join(" "),
            new_passphrase: None,
            confirm_weak_ack: None,
            strength_check: None,
        };
        let prepared = VaultRuntime::unlock_with_recovery(&dir, &new_request).unwrap();
        let reopened = VaultRuntime::new_locked(&dir, true);
        reopened
            .install_unlocked(reopened.session_epoch(), prepared)
            .unwrap();
        assert_eq!(schema_version(&reopened), 10);
        assert!(!dir.join("vault.envelope.pending").exists());
        reopened.lock();
        let _ = fs::remove_dir_all(&dir);
    }

    /// A-B1/A-B2/B-B4：回滚与 avbackup 恢复在 4 个崩溃边界后重启，
    /// 必须解锁完整旧代或完整新代（跨不同 DbKey），绝不允许半截库。
    #[test]
    fn rollback_and_avbackup_survive_all_four_crash_points_with_distinct_db_keys() {
        let faults = [
            SnapshotSwapFaultPoint::BeforePendingWrite,
            SnapshotSwapFaultPoint::AfterPendingWrite,
            SnapshotSwapFaultPoint::AfterDbReplaceBeforeEnvelopeWrite,
            SnapshotSwapFaultPoint::AfterEnvelopeBeforePendingDelete,
        ];
        let before_db_replace = |fault: SnapshotSwapFaultPoint| {
            matches!(
                fault,
                SnapshotSwapFaultPoint::BeforePendingWrite
                    | SnapshotSwapFaultPoint::AfterPendingWrite
            )
        };

        for (index, fault) in faults.iter().enumerate() {
            let seed = 0x90u8 + index as u8;
            let vault = build_test_vault_seeded(&format!("rollback_crash_{index}"), seed);
            let TestVault { dir, runtime, .. } = vault;
            insert_entity(
                &runtime,
                "ent_rollback_old",
                "email",
                "Rollback Old",
                "{\"kind\":\"email\",\"address\":\"old@example.com\"}",
            );
            let snapshot = runtime
                .create_snapshot(
                    CreateSnapshotRequest {
                        kind: SnapshotKind::Manual,
                        label: Some("rollback-target".to_string()),
                    },
                    NOW,
                )
                .unwrap();
            // 覆盖前在现库写入带 WAL 提交的新行（安全快照会静默截断 WAL）。
            insert_entity(
                &runtime,
                "ent_rollback_new",
                "email",
                "Rollback New",
                "{\"kind\":\"email\",\"address\":\"new@example.com\"}",
            );

            set_snapshot_swap_test_fault(Some(*fault));
            let error = runtime
                .rollback_snapshot(
                    RollbackSnapshotRequest {
                        snapshot_id: snapshot.snapshot.id.clone(),
                        master_password: TEST_PASS.to_string(),
                        confirm_overwrite: true,
                    },
                    NOW + 1,
                )
                .unwrap_err();
            assert_eq!(
                error.code,
                crate::ipc::IpcErrorCode::Storage,
                "fault {fault:?}: {error:?}"
            );

            let reopened = VaultRuntime::new_locked(&dir, true);
            let prepared = VaultRuntime::prepare_unlock(&dir, TEST_PASS).unwrap_or_else(|err| {
                panic!("故障 {fault:?} 后无法解锁完整代: {err:?}")
            });
            reopened
                .install_unlocked(reopened.session_epoch(), prepared)
                .unwrap();
            let (old_count, new_count) = reopened
                .with_session(|session| {
                    Ok((
                        session
                            .db
                            .query_i64("SELECT COUNT(*) FROM entities WHERE id = 'ent_rollback_old';")
                            .map_err(|err| IpcError::storage(err.to_string()))?,
                        session
                            .db
                            .query_i64("SELECT COUNT(*) FROM entities WHERE id = 'ent_rollback_new';")
                            .map_err(|err| IpcError::storage(err.to_string()))?,
                    ))
                })
                .unwrap();
            assert_eq!(old_count, 1, "故障 {fault:?} 必须保留快照旧代实体");
            assert_eq!(
                new_count,
                if before_db_replace(*fault) { 1 } else { 0 },
                "故障 {fault:?} 前后数据库必须完整一致"
            );
            reopened.lock();
            let _ = fs::remove_dir_all(&dir);
        }

        let faults = [
            AvbackupFaultPoint::BeforePendingWrite,
            AvbackupFaultPoint::AfterPendingWrite,
            AvbackupFaultPoint::AfterDbReplaceBeforeEnvelopeWrite,
            AvbackupFaultPoint::AfterEnvelopeBeforePendingDelete,
        ];
        let before_db_replace = |fault: AvbackupFaultPoint| {
            matches!(
                fault,
                AvbackupFaultPoint::BeforePendingWrite | AvbackupFaultPoint::AfterPendingWrite
            )
        };
        for (index, fault) in faults.iter().enumerate() {
            let seed = 0xa0u8 + index as u8;
            let vault = build_test_vault_seeded(&format!("avbackup_crash_{index}"), seed);
            let TestVault {
                dir,
                master,
                hkdf_salt,
                envelope,
                runtime,
                ..
            } = vault;
            let blob = put_cold(&runtime, b"avbackup crash cold secret");
            let attrs = format!(
                "{{\"kind\":\"email\",\"address\":\"avb-crash@example.com\",\"totp_secret_ref\":{{\"kind\":\"totp_secret\",\"cold_blob_id\":\"{blob}\"}}}}"
            );
            insert_entity(&runtime, "ent_avbackup_crash", "email", "AVB", &attrs);
            let backup_path = dir.join("vault.avbackup");
            runtime
                .with_session(|session| {
                    crate::core::backup::avbackup::export_avbackup(
                        &dir,
                        &session.db,
                        &session.cold,
                        &master,
                        &hkdf_salt,
                        &envelope,
                        &backup_path,
                        true,
                        NOW,
                    )
                    .map_err(IpcError::storage)
                })
                .unwrap();
            let target = test_dir(&format!("avbackup_crash_target_{index}"));
            crate::core::backup::avbackup::restore_avbackup(
                &target,
                &backup_path,
                Some(TEST_PASS),
                None,
                false,
                NOW,
            )
            .unwrap();
            {
                let db = SqlCipherDb::open_existing_no_create(
                    &target.join("vault.db"),
                    &master.db_key[..],
                )
                .unwrap();
                db.conn()
                    .execute(
                        "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at) \
                         VALUES ('ent_avbackup_marker', 'email', 'Marker', 'normal', '{}', 1, 1);",
                        [],
                    )
                    .unwrap();
                db.checkpoint_truncate_quiesced().unwrap();
            }

            set_test_avbackup_fault(Some(*fault));
            let error = crate::core::backup::avbackup::restore_avbackup(
                &target,
                &backup_path,
                Some(TEST_PASS),
                None,
                true,
                NOW + 1,
            )
            .unwrap_err();
            assert!(
                error.contains("故障注入"),
                "fault {fault:?} unexpected error: {error}"
            );

            let reopened = VaultRuntime::new_locked(&target, true);
            let prepared = VaultRuntime::prepare_unlock(&target, TEST_PASS).unwrap_or_else(|err| {
                panic!("avbackup 故障 {fault:?} 后无法解锁完整代: {err:?}")
            });
            reopened
                .install_unlocked(reopened.session_epoch(), prepared)
                .unwrap();
            let (original_count, marker_count) = reopened
                .with_session(|session| {
                    Ok((
                        session
                            .db
                            .query_i64("SELECT COUNT(*) FROM entities WHERE id = 'ent_avbackup_crash';")
                            .map_err(|err| IpcError::storage(err.to_string()))?,
                        session
                            .db
                            .query_i64("SELECT COUNT(*) FROM entities WHERE id = 'ent_avbackup_marker';")
                            .map_err(|err| IpcError::storage(err.to_string()))?,
                    ))
                })
                .unwrap();
            assert_eq!(original_count, 1, "故障 {fault:?} 必须保留备份实体");
            assert_eq!(
                marker_count,
                if before_db_replace(*fault) { 1 } else { 0 },
                "故障 {fault:?} 前后目标库必须完整一致"
            );
            reopened.lock();
            runtime.lock();
            let _ = fs::remove_dir_all(&dir);
            let _ = fs::remove_dir_all(&target);
        }
    }

    fn cold_file_bytes(dir: &Path) -> Vec<(String, Vec<u8>)> {
        let Ok(entries) = fs::read_dir(dir.join("cold")) else {
            return Vec::new();
        };
        let mut out: Vec<(String, Vec<u8>)> = entries
            .flatten()
            .filter(|entry| entry.path().is_file())
            .map(|entry| {
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    fs::read(entry.path()).unwrap(),
                )
            })
            .collect();
        out.sort_by(|left, right| left.0.cmp(&right.0));
        out
    }

    /// A-B6：目标冷块同哈希异密文必须在触动 `vault.db` / `vault.envelope` /
    /// 既有冷块之前被拒绝。
    #[test]
    fn avbackup_rejects_same_hash_different_ciphertext_conflict_without_touching_target() {
        let vault = build_test_vault_seeded("avb_hash_conflict", 0x31);
        let TestVault {
            dir,
            master,
            hkdf_salt,
            envelope,
            runtime,
            ..
        } = vault;
        let blob = put_cold(&runtime, b"same-hash conflict cold secret");
        let attrs = format!(
            "{{\"kind\":\"email\",\"address\":\"hash-conflict@example.com\",\"totp_secret_ref\":{{\"kind\":\"totp_secret\",\"cold_blob_id\":\"{blob}\"}}}}"
        );
        insert_entity(&runtime, "ent_hash_conflict", "email", "Hash", &attrs);
        let backup_path = dir.join("vault.avbackup");
        runtime
            .with_session(|session| {
                crate::core::backup::avbackup::export_avbackup(
                    &dir,
                    &session.db,
                    &session.cold,
                    &master,
                    &hkdf_salt,
                    &envelope,
                    &backup_path,
                    true,
                    NOW,
                )
                .map_err(IpcError::storage)
            })
            .unwrap();

        let target = test_dir("avb_hash_conflict_target");
        crate::core::backup::avbackup::restore_avbackup(
            &target,
            &backup_path,
            Some(TEST_PASS),
            None,
            false,
            NOW,
        )
        .unwrap();
        let target_db = target.join("vault.db");
        let target_envelope = target.join(ENVELOPE_FILE);
        let db_before = fs::read(&target_db).unwrap();
        let envelope_before = fs::read(&target_envelope).unwrap();
        let cold_before = cold_file_bytes(&target);
        assert!(!cold_before.is_empty());

        let conflict_path = target.join("cold").join(format!("{blob}.blob"));
        let mut tampered = fs::read(&conflict_path).unwrap();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        fs::write(&conflict_path, &tampered).unwrap();

        let error = crate::core::backup::avbackup::restore_avbackup(
            &target,
            &backup_path,
            Some(TEST_PASS),
            None,
            true,
            NOW + 1,
        )
        .unwrap_err();
        assert!(
            error.contains("不一致") && error.contains(&blob),
            "unexpected error: {error}"
        );
        assert_eq!(fs::read(&target_db).unwrap(), db_before);
        assert_eq!(fs::read(&target_envelope).unwrap(), envelope_before);
        let cold_after = cold_file_bytes(&target);
        assert_eq!(cold_before.len(), cold_after.len());
        for (name, expected) in &cold_before {
            let actual = fs::read(target.join("cold").join(name)).unwrap();
            if name == &format!("{blob}.blob") {
                assert_eq!(actual, tampered, "冲突块不得被覆盖");
            } else {
                assert_eq!(&actual, expected, "既有冷块 {name} 必须完好");
            }
        }
        runtime.lock();
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&target);
    }

    /// A-B6：末块发布失败必须保留目标原 `vault.db` / `vault.envelope` / 既有冷块。
    #[test]
    fn avbackup_last_blob_publish_failure_preserves_original_vault_and_blobs() {
        let source = build_test_vault_seeded("avb_publish_src", 0x32);
        let TestVault {
            dir: source_dir,
            master: source_master,
            hkdf_salt: source_salt,
            envelope: source_envelope,
            runtime: source_runtime,
            ..
        } = source;
        let source_blob = put_cold(&source_runtime, b"publish-failure source cold secret");
        let attrs = format!(
            "{{\"kind\":\"email\",\"address\":\"publish-fail@example.com\",\"totp_secret_ref\":{{\"kind\":\"totp_secret\",\"cold_blob_id\":\"{source_blob}\"}}}}"
        );
        insert_entity(
            &source_runtime,
            "ent_publish_fail",
            "email",
            "Publish",
            &attrs,
        );
        let backup_path = source_dir.join("vault.avbackup");
        source_runtime
            .with_session(|session| {
                crate::core::backup::avbackup::export_avbackup(
                    &source_dir,
                    &session.db,
                    &session.cold,
                    &source_master,
                    &source_salt,
                    &source_envelope,
                    &backup_path,
                    true,
                    NOW,
                )
                .map_err(IpcError::storage)
            })
            .unwrap();

        let target_vault = build_test_vault_seeded("avb_publish_target", 0x33);
        let TestVault {
            dir: target,
            master: target_master,
            hkdf_salt: target_salt,
            runtime: target_runtime,
            ..
        } = target_vault;
        let target_blob = put_cold(&target_runtime, b"target original cold secret");
        insert_entity(
            &target_runtime,
            "ent_target_original",
            "email",
            "Target",
            "{\"kind\":\"email\",\"address\":\"target@example.com\"}",
        );
        target_runtime.lock();
        let target_db = target.join("vault.db");
        let target_envelope = target.join(ENVELOPE_FILE);
        let db_before = fs::read(&target_db).unwrap();
        let envelope_before = fs::read(&target_envelope).unwrap();
        let cold_before = cold_file_bytes(&target);

        set_test_last_blob_publish_failure(true);
        let error = crate::core::backup::avbackup::restore_avbackup(
            &target,
            &backup_path,
            Some(TEST_PASS),
            None,
            true,
            NOW + 1,
        )
        .unwrap_err();
        assert!(
            error.contains("末块发布失败"),
            "unexpected error: {error}"
        );
        assert_eq!(fs::read(&target_db).unwrap(), db_before);
        assert_eq!(fs::read(&target_envelope).unwrap(), envelope_before);
        assert_eq!(cold_file_bytes(&target), cold_before);

        let db = SqlCipherDb::open_existing_no_create(&target_db, &target_master.db_key[..])
            .unwrap();
        assert_eq!(db.query_i64("SELECT COUNT(*) FROM entities;").unwrap(), 1);
        drop(db);
        let subkeys = target_master.derive_subkeys(&target_salt).unwrap();
        let cold = ColdStore::new(&target, *subkeys.cold()).unwrap();
        assert_eq!(
            cold.get(&target_blob).unwrap(),
            b"target original cold secret"
        );
        source_runtime.lock();
        let _ = fs::remove_dir_all(&source_dir);
        let _ = fs::remove_dir_all(&target);
    }

    #[test]
    fn recovery_new_passphrase_retires_old_generation_everywhere() {
        let vault = build_prod_vault("gate1_recovery_reset");
        let TestVault {
            dir,
            words,
            runtime,
            ..
        } = vault;
        runtime.lock();
        let before = VaultEnvelope::load(&dir.join(ENVELOPE_FILE)).unwrap();
        let request = VaultUnlockWithRecoveryRequest {
            recovery_phrase: words.join(" "),
            new_passphrase: Some("Brand-New-Master-9!".to_string()),
            confirm_weak_ack: Some(true),
            strength_check: None,
        };
        let prepared = VaultRuntime::unlock_with_recovery(&dir, &request).unwrap();
        let after = VaultEnvelope::load(&dir.join(ENVELOPE_FILE)).unwrap();
        assert_eq!(after.generation, before.generation + 1);
        let backup = VaultEnvelope::load(&envelope::envelope_backup_path(&dir)).unwrap();
        assert_eq!(
            backup.generation,
            before.generation + 1,
            "旧代次绝不能残留在 .bak"
        );
        assert!(VaultRuntime::prepare_unlock(&dir, TEST_PASS).is_err(), "旧口令必须被拒");
        let reopened = VaultRuntime::new_locked(&dir, true);
        reopened
            .install_unlocked(reopened.session_epoch(), prepared)
            .unwrap();
        let new_prepared = VaultRuntime::prepare_unlock(&dir, "Brand-New-Master-9!").unwrap();
        assert!(new_prepared
            .envelope()
            .open_master_keys_with_recovery(&words.iter().map(String::as_str).collect::<Vec<_>>())
            .is_ok(), "原 24 词必须仍可解锁");
        reopened.lock();
        let _ = fs::remove_dir_all(&dir);
    }

    /// A-B9：旧代次 PreRekey 快照信封即使可打开当前库，也必须随新代次退役，
    /// 旧口令不得经快照路径回流解锁。
    #[test]
    fn recovery_reset_rejects_old_passphrase_even_with_stale_snapshot_envelope() {
        let vault = build_prod_vault("gate1_stale_snapshot_envelope");
        let TestVault {
            dir,
            master,
            hkdf_salt,
            envelope,
            words,
            runtime,
        } = vault;
        let snapshot_record = runtime
            .with_session(|session| {
                snapshot::create_snapshot_artifacts(
                    &session.db,
                    &session.cold,
                    &dir,
                    &master,
                    &hkdf_salt,
                    Some(&envelope),
                    SnapshotKind::PreRekey,
                    Some("stale-prekek"),
                    NOW,
                )
                .map_err(IpcError::storage)
            })
            .unwrap();
        assert_eq!(snapshot_record.generation, 1);
        runtime.lock();

        let request = VaultUnlockWithRecoveryRequest {
            recovery_phrase: words.join(" "),
            new_passphrase: Some("Stale-Snapshot-New-Pass-9!".to_string()),
            confirm_weak_ack: Some(true),
            strength_check: None,
        };
        let prepared = VaultRuntime::unlock_with_recovery(&dir, &request).unwrap();
        drop(prepared);
        let primary = VaultEnvelope::load(&dir.join(ENVELOPE_FILE)).unwrap();
        assert_eq!(primary.generation, 2);
        let stale_envelope = VaultEnvelope::load(
            &snap::snapshot_dir(&dir, &snapshot_record.id).join(snap::SNAPSHOT_ENVELOPE_FILE),
        )
        .unwrap();
        assert_eq!(stale_envelope.generation, 1);

        let error = VaultRuntime::prepare_unlock(&dir, TEST_PASS).unwrap_err();
        assert!(
            matches!(
                error.code,
                crate::ipc::IpcErrorCode::ValidationFailed
                    | crate::ipc::IpcErrorCode::CryptoLocked
                    | crate::ipc::IpcErrorCode::Storage
            ),
            "旧口令必须被拒绝: {error:?}"
        );
        assert!(
            snap::snapshot_dir(&dir, &snapshot_record.id)
                .join(snap::SNAPSHOT_ENVELOPE_FILE)
                .is_file(),
            "退役判定不得删除旧快照目录"
        );
        let new_prepared =
            VaultRuntime::prepare_unlock(&dir, "Stale-Snapshot-New-Pass-9!").unwrap();
        drop(new_prepared);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A-B2/B-B4：换钥后仍可回滚到旧代次快照，但当前（新）口令 + 新 24 词
    /// 必须保留；被篡改的快照信封必须以 `envelope_sha256` 硬拒且现库完好。
    #[test]
    fn rollback_after_rotating_password_and_words_keeps_new_credentials_and_rejects_tampered_envelope()
    {
        let vault = build_prod_vault("gate2_rollback_after_rotate");
        let TestVault {
            dir,
            runtime,
            ..
        } = vault;
        insert_entity(
            &runtime,
            "ent_rotate_rollback",
            "email",
            "Rotate Rollback",
            "{\"kind\":\"email\",\"address\":\"rotate-rollback@example.com\"}",
        );
        let snapshot = runtime
            .create_snapshot(
                CreateSnapshotRequest {
                    kind: SnapshotKind::Manual,
                    label: Some("gen1".to_string()),
                },
                NOW,
            )
            .unwrap();
        let challenge = runtime.prepare_rotation_challenge(NOW).unwrap();
        let new_words = challenge.recovery_phrase_words.clone();
        let request = rotation_request(&challenge);
        runtime
            .rotate_master_key_with_clock(request, NOW + 10_001, None)
            .unwrap();
        assert_eq!(
            VaultEnvelope::load(&dir.join(ENVELOPE_FILE))
                .unwrap()
                .generation,
            2
        );

        let snapshot_dir = snap::snapshot_dir(&dir, &snapshot.snapshot.id);
        let snapshot_envelope_path = snapshot_dir.join(snap::SNAPSHOT_ENVELOPE_FILE);
        let original_envelope = fs::read(&snapshot_envelope_path).unwrap();
        let mut tampered = original_envelope.clone();
        tampered[0] ^= 0x01;
        fs::write(&snapshot_envelope_path, &tampered).unwrap();
        let error = runtime
            .rollback_snapshot(
                RollbackSnapshotRequest {
                    snapshot_id: snapshot.snapshot.id.clone(),
                    master_password: TEST_NEW_PASS.to_string(),
                    confirm_overwrite: true,
                },
                NOW + 11_000,
            )
            .unwrap_err();
        assert_eq!(error.code, crate::ipc::IpcErrorCode::Storage);
        assert!(
            error.message.contains("信封")
                || error.message.contains("sha256")
                || error.message.contains("SHA-256"),
            "篡改信封必须被硬拒: {error:?}"
        );
        assert_eq!(
            runtime
                .with_session(|session| {
                    session
                        .db
                        .query_i64("SELECT COUNT(*) FROM entities;")
                        .map_err(|err| IpcError::storage(err.to_string()))
                })
                .unwrap(),
            1,
            "篡改快照被拒后现库必须完好"
        );
        fs::write(&snapshot_envelope_path, &original_envelope).unwrap();

        let rolled = runtime
            .rollback_snapshot(
                RollbackSnapshotRequest {
                    snapshot_id: snapshot.snapshot.id.clone(),
                    master_password: TEST_NEW_PASS.to_string(),
                    confirm_overwrite: true,
                },
                NOW + 12_000,
            )
            .unwrap();
        assert!(rolled.rolled_back);
        runtime.lock();

        let reopened = VaultRuntime::new_locked(&dir, true);
        let prepared = VaultRuntime::prepare_unlock(&dir, TEST_NEW_PASS).unwrap();
        assert!(
            prepared
                .envelope()
                .open_master_keys_with_recovery(
                    &new_words.iter().map(String::as_str).collect::<Vec<_>>()
                )
                .is_ok(),
            "新 24 词必须 100% 可解锁"
        );
        reopened
            .install_unlocked(reopened.session_epoch(), prepared)
            .unwrap();
        assert!(
            VaultRuntime::prepare_unlock(&dir, TEST_PASS).is_err(),
            "旧口令必须 100% 被拒"
        );
        reopened.lock();
        let _ = fs::remove_dir_all(&dir);
    }

    /// 门禁 1：进程锁并发冲突 + 锁屏代次交叠 + 10 秒最短展示/过期拒收。
    #[test]
    fn rotation_guards_process_lock_epoch_and_display_window() {
        let dir = test_dir("gate1_guards");
        let first = VaultProcessLock::acquire(&dir).unwrap();
        // 同进程嵌套流程可重入（避免解锁->快照->换钥自死锁）；
        // 跨进程排他性由 envelope 模块真实子进程测试覆盖。
        let nested = VaultProcessLock::acquire(&dir).unwrap();
        drop(nested);
        drop(first);
        assert!(VaultProcessLock::acquire(&dir).is_ok());

        let vault = build_test_vault("gate1_epoch");
        let TestVault { dir: vault_dir, runtime, .. } = vault;
        let challenge = runtime.prepare_rotation_challenge(NOW).unwrap();
        let request = rotation_request(&challenge);
        runtime.lock();
        let error = runtime
            .rotate_master_key_with_clock(request, NOW + 10_001, None)
            .unwrap_err();
        assert!(
            matches!(
                error.code,
                crate::ipc::IpcErrorCode::CryptoLocked
                    | crate::ipc::IpcErrorCode::ValidationFailed
                    | crate::ipc::IpcErrorCode::InvalidArgument
            ),
            "锁屏后挑战必须失效: {error:?}"
        );
        drop(runtime);
        let _ = fs::remove_dir_all(&vault_dir);

        // 10 秒展示窗口与 10 分钟过期。
        let vault = build_test_vault("gate1_window");
        let TestVault { dir: vault_dir, runtime, .. } = vault;
        let challenge = runtime.prepare_rotation_challenge(NOW).unwrap();
        let too_early = runtime
            .rotate_master_key_with_clock(
                rotation_request(&challenge),
                NOW + 5_000,
                None,
            )
            .unwrap_err();
        assert_eq!(too_early.code, crate::ipc::IpcErrorCode::ValidationFailed);

        let challenge = runtime.prepare_rotation_challenge(NOW).unwrap();
        let too_late = runtime
            .rotate_master_key_with_clock(
                rotation_request(&challenge),
                NOW + 600_001,
                None,
            )
            .unwrap_err();
        assert_eq!(too_late.code, crate::ipc::IpcErrorCode::ValidationFailed);

        // 错误恢复词回答也必须拒收。
        let challenge = runtime.prepare_rotation_challenge(NOW).unwrap();
        let mut request = rotation_request(&challenge);
        if let Some(challenge_answer) = request.recovery_challenge.as_mut() {
            if let Some(first) = challenge_answer.answers.first_mut() {
                first.word = "definitely-wrong".to_string();
            }
        }
        let wrong = runtime
            .rotate_master_key_with_clock(request, NOW + 10_001, None)
            .unwrap_err();
        assert_eq!(wrong.code, crate::ipc::IpcErrorCode::ValidationFailed);
        runtime.lock();
        let _ = fs::remove_dir_all(&vault_dir);
    }

    /// 门禁 2：31 次快照滚动保留 30 份，逐份可独立验密，回滚先写安全快照。
    #[test]
    fn thirty_snapshots_prune_and_rollback_keeps_recoverable() {
        let vault = build_test_vault("gate2_snapshots");
        let TestVault { dir, master, runtime, .. } = vault;
        let blob = put_cold(&runtime, b"snapshot secret");
        let attrs = format!(
            "{{\"kind\":\"email\",\"address\":\"snap@example.com\",\"totp_secret_ref\":{{\"kind\":\"totp_secret\",\"cold_blob_id\":\"{blob}\"}}}}"
        );
        insert_entity(&runtime, "ent_snap", "email", "Snap", &attrs);

        for index in 0..31 {
            let response = runtime
                .create_snapshot(
                    CreateSnapshotRequest {
                        kind: SnapshotKind::Auto,
                        label: Some(format!("auto-{index}")),
                    },
                    NOW + index * 1_000,
                )
                .unwrap();
            assert!(response.retained_count <= 30);
            if index == 30 {
                assert_eq!(response.retained_count, 30);
                assert_eq!(response.pruned_snapshot_ids.len(), 1);
            }
        }
        let listed = runtime.list_snapshots().unwrap();
        assert_eq!(listed.snapshots.len(), 30);
        assert_eq!(
            fs::read_dir(snap::snapshots_root(&dir)).unwrap().count(),
            30
        );
        for record in &listed.snapshots {
            let path = snap::snapshot_dir(&dir, &record.id).join(snap::SNAPSHOT_DB_FILE);
            SqlCipherDb::verify_encrypted_sqlite_file(&path, &master.db_key[..]).unwrap();
        }

        let oldest = listed.snapshots.last().unwrap().clone();
        let rolled = runtime
            .rollback_snapshot(
                RollbackSnapshotRequest {
                    snapshot_id: oldest.id.clone(),
                    master_password: TEST_PASS.to_string(),
                    confirm_overwrite: true,
                },
                NOW + 900_000,
            )
            .unwrap();
        assert!(rolled.rolled_back);
        assert_eq!(rolled.restored_schema_version, 10);
        let safety_id = rolled.safety_pre_snapshot_id.expect("必须写安全快照");
        let after = runtime.list_snapshots().unwrap();
        assert!(after.snapshots.iter().any(|record| record.id == safety_id));
        assert_eq!(
            runtime
                .with_session(|session| {
                    session
                        .db
                        .query_i64("SELECT COUNT(*) FROM entities;")
                        .map_err(|err| IpcError::storage(err.to_string()))
                })
                .unwrap(),
            1
        );
        // B-B4/A-B2：回滚后当前口令必须仍可正常解锁（绝不恢复旧凭据）。
        runtime.lock();
        let prepared = VaultRuntime::prepare_unlock(&dir, TEST_PASS).unwrap();
        assert!(prepared
            .envelope()
            .open_master_keys_with_passphrase(TEST_PASS.as_bytes())
            .is_ok());
        drop(prepared);
        let _ = fs::remove_dir_all(&dir);
    }

    /// 门禁 2：缺冷块拒发 + WAL busy 拒发。
    #[test]
    fn snapshot_rejects_missing_cold_blob_and_busy_wal() {
        let vault = build_test_vault("gate2_reject");
        let TestVault { dir, master, runtime, .. } = vault;
        let missing = "b".repeat(64);
        let attrs = format!(
            "{{\"kind\":\"email\",\"address\":\"missing@example.com\",\"totp_secret_ref\":{{\"kind\":\"totp_secret\",\"cold_blob_id\":\"{missing}\"}}}}"
        );
        insert_entity(&runtime, "ent_missing", "email", "Missing", &attrs);
        let error = runtime
            .create_snapshot(
                CreateSnapshotRequest {
                    kind: SnapshotKind::Manual,
                    label: Some("missing-blob".to_string()),
                },
                NOW,
            )
            .unwrap_err();
        assert_eq!(error.code, crate::ipc::IpcErrorCode::Storage);
        assert_eq!(runtime.list_snapshots().unwrap().snapshots.len(), 0);

        runtime
            .with_session(|session| {
                session
                    .db
                    .conn()
                    .execute("DELETE FROM entities WHERE id = 'ent_missing';", [])
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                Ok(())
            })
            .unwrap();

        let second = SqlCipherDb::open(&dir.join("vault.db"), &master.db_key[..]).unwrap();
        second
            .conn()
            .execute_batch("BEGIN IMMEDIATE;")
            .unwrap();
        let error = runtime
            .create_snapshot(
                CreateSnapshotRequest {
                    kind: SnapshotKind::Manual,
                    label: Some("wal-busy".to_string()),
                },
                NOW + 1,
            )
            .unwrap_err();
        assert_eq!(error.code, crate::ipc::IpcErrorCode::Storage);
        second.conn().execute_batch("ROLLBACK;").unwrap();
        drop(second);
        runtime.lock();
        let _ = fs::remove_dir_all(&dir);
    }

    fn file_mtime_ms(path: &Path) -> i64 {
        fs::metadata(path)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64
    }

    /// 门禁 2：24h 边界 + 全根集活块保护 + 坏清单 fail-closed。
    #[test]
    fn cold_gc_24h_boundary_and_full_root_protection() {
        let vault = build_test_vault("gate2_gc");
        let TestVault { dir, runtime, .. } = vault;
        const HOUR: i64 = 60 * 60 * 1000;
        const DAY: i64 = 24 * HOUR;

        let orphan = put_cold(&runtime, b"orphan-24h");
        let orphan_path = runtime
            .with_session(|session| Ok(session.cold.path_for(&orphan)))
            .unwrap();
        let mtime = file_mtime_ms(&orphan_path);
        let kept = runtime
            .run_cold_gc(DAY as u64, mtime + DAY - 60_000)
            .unwrap();
        assert_eq!(kept.deleted_blobs, 0);
        assert!(kept.kept_by_grace_24h >= 1);
        assert!(orphan_path.exists());
        let deleted = runtime
            .run_cold_gc(DAY as u64, mtime + DAY + 60_000)
            .unwrap();
        assert!(deleted.deleted_blobs >= 1);
        assert!(!orphan_path.exists());

        // 快照独占引用 + password_fingerprints / import_batches / sync_pending_queue 活块。
        let blob_snapshot = put_cold(&runtime, b"snapshot-only-root");
        let attrs = format!(
            "{{\"kind\":\"email\",\"address\":\"gc@example.com\",\"totp_secret_ref\":{{\"kind\":\"totp_secret\",\"cold_blob_id\":\"{blob_snapshot}\"}}}}"
        );
        insert_entity(&runtime, "ent_gc", "email", "GC", &attrs);
        let snap_response = runtime
            .create_snapshot(
                CreateSnapshotRequest {
                    kind: SnapshotKind::Manual,
                    label: Some("protect".to_string()),
                },
                NOW,
            )
            .unwrap();
        runtime
            .with_session(|session| {
                session
                    .db
                    .conn()
                    .execute(
                        "UPDATE entities SET attributes_json = '{}' WHERE id = 'ent_gc';",
                        [],
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                Ok(())
            })
            .unwrap();

        let blob_fp = put_cold(&runtime, b"fingerprint-root");
        let blob_import = put_cold(&runtime, b"import-root");
        let blob_sync = put_cold(&runtime, b"sync-root");
        insert_entity(&runtime, "ent_fp", "email", "FP", "{}");
        runtime
            .with_session(|session| {
                session
                    .db
                    .conn()
                    .execute(
                        "INSERT INTO password_fingerprints (id, entity_id, source_kind, cold_blob_id, hmac_hex, created_at) \
                         VALUES ('fp1', 'ent_fp', 'entity_current', ?1, ?2, 1);",
                        rusqlite::params![blob_fp, "c".repeat(64)],
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                session
                    .db
                    .conn()
                    .execute(
                        "INSERT INTO import_batches (id, source_format, created_at, status, pre_images_json) \
                         VALUES ('batch1', 'json', 1, 'committed', ?1);",
                        rusqlite::params![serde_json::json!([blob_import]).to_string()],
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                session
                    .db
                    .conn()
                    .execute(
                        "INSERT INTO sync_peers (device_id, device_name, public_key_b64, updated_at) \
                         VALUES ('peer1', 'Peer', 'cGVlci1rZXk=', 1);",
                        [],
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                session
                    .db
                    .conn()
                    .execute(
                        "INSERT INTO sync_pending_queue (id, device_id, seq_no, delta_hash, missing_reason, referenced_blob_hashes_json, received_at) \
                         VALUES ('q1', 'peer1', 1, 'delta-hash', 'missing', ?1, 1);",
                        rusqlite::params![serde_json::json!([blob_sync]).to_string()],
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                Ok(())
            })
            .unwrap();

        let far_future = mtime + 365 * DAY;
        let protected = runtime
            .run_cold_gc(DAY as u64, far_future)
            .unwrap();
        assert_eq!(protected.deleted_blobs, 0);
        assert!(protected.aborted_reason.is_none());
        for blob in [&blob_snapshot, &blob_fp, &blob_import, &blob_sync] {
            let path = runtime
                .with_session(|session| Ok(session.cold.path_for(blob)))
                .unwrap();
            assert!(path.exists(), "活块被误删: {blob}");
        }
        let full_roots = runtime
            .with_session(|session| {
                snap::collect_full_cold_root_set(&session.db, &session.cold, &dir)
                    .map_err(IpcError::storage)
            })
            .unwrap();
        for blob in [&blob_snapshot, &blob_fp, &blob_import, &blob_sync] {
            assert!(full_roots.contains(blob), "全根集遗漏：{blob}");
        }

        // 坏清单必须 fail-closed，连孤儿块也不得删除。
        let orphan2 = put_cold(&runtime, b"orphan-before-corrupt-manifest");
        let orphan2_path = runtime
            .with_session(|session| Ok(session.cold.path_for(&orphan2)))
            .unwrap();
        let snap_dir = snap::snapshot_dir(&dir, &snap_response.snapshot.id);
        let seal_path = snap_dir.join(snap::SNAPSHOT_MANIFEST_SEAL_FILE);
        let mut seal = fs::read(&seal_path).unwrap();
        seal.push(0);
        fs::write(&seal_path, seal).unwrap();
        let aborted = runtime
            .run_cold_gc(DAY as u64, far_future)
            .unwrap();
        assert!(aborted.aborted_reason.is_some());
        assert_eq!(aborted.deleted_blobs, 0);
        assert!(orphan2_path.exists());
        runtime.lock();
        let _ = fs::remove_dir_all(&dir);
    }

    /// 门禁 2：`.avbackup` 导出 -> 24 词异机恢复 + device_id 重铸 + Zip Slip/验密拒绝。
    #[test]
    fn avbackup_export_restore_and_zip_slip_rejection() {
        let vault = build_test_vault("gate2_avbackup");
        let TestVault {
            dir,
            master,
            hkdf_salt,
            envelope,
            words,
            runtime,
        } = vault;
        let blob = put_cold(&runtime, b"backup cold secret");
        let attrs = format!(
            "{{\"kind\":\"email\",\"address\":\"backup@example.com\",\"totp_secret_ref\":{{\"kind\":\"totp_secret\",\"cold_blob_id\":\"{blob}\"}}}}"
        );
        insert_entity(&runtime, "ent_backup", "email", "Backup", &attrs);
        runtime
            .with_session(|session| {
                session
                    .db
                    .execute_batch(
                        "INSERT INTO _meta (key, value) VALUES ('device_id', 'orig-device')\
                         ON CONFLICT(key) DO UPDATE SET value = excluded.value;\
                         INSERT INTO sync_peers (device_id, device_name, public_key_b64, updated_at) \
                         VALUES ('peer_backup', 'Peer', 'cGVlci1rZXk=', 1);",
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                Ok(())
            })
            .unwrap();

        let backup_path = dir.join("vault.avbackup");
        let export = runtime
            .with_session(|session| {
                crate::core::backup::avbackup::export_avbackup(
                    &dir,
                    &session.db,
                    &session.cold,
                    &master,
                    &hkdf_salt,
                    &envelope,
                    &backup_path,
                    true,
                    NOW,
                )
                .map_err(IpcError::storage)
            })
            .unwrap();
        assert!(export.cipher_integrity_ok);
        assert!(export.blob_count >= 1);

        {
            let file = fs::File::open(&backup_path).unwrap();
            let mut archive = zip::ZipArchive::new(file).unwrap();
            let names: Vec<String> = (0..archive.len())
                .map(|index| archive.by_index(index).unwrap().name().to_string())
                .collect();
            assert!(names.contains(&"vault.db".to_string()));
            assert!(names.contains(&format!("blobs/{blob}.blob")));
            assert!(names.contains(&"manifest.seal".to_string()));
        }

        let target = test_dir("gate2_restore");
        let restored = crate::core::backup::avbackup::restore_avbackup(
            &target,
            &backup_path,
            None,
            Some(&words.join(" ")),
            false,
            NOW,
        )
        .unwrap();
        assert_eq!(restored.schema_version, 10);
        assert!(restored.restored_blob_count >= 1);
        let new_device = restored.recast_device_id.clone().unwrap();
        assert_ne!(new_device, "orig-device");
        let db = SqlCipherDb::open_existing_no_create(
            &target.join("vault.db"),
            &master.db_key[..],
        )
        .unwrap();
        assert_eq!(
            db.query_optional_text("SELECT value FROM _meta WHERE key = 'device_id';")
                .unwrap()
                .unwrap(),
            new_device
        );
        assert_eq!(db.query_i64("SELECT COUNT(*) FROM sync_peers;").unwrap(), 1);
        assert_eq!(db.query_i64("SELECT COUNT(*) FROM entities;").unwrap(), 1);
        drop(db);
        assert!(target.join("vault.envelope").is_file());
        assert!(target
            .join("cold")
            .join(format!("{blob}.blob"))
            .is_file());

        // Zip Slip 拒绝。
        let evil_dir = test_dir("gate2_evil");
        let evil_zip = evil_dir.join("evil.avbackup");
        {
            let file = fs::File::create(&evil_zip).unwrap();
            let mut writer = zip::ZipWriter::new(file);
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            writer.start_file("../av_zip_slip_escape.txt", options).unwrap();
            writer.write_all(b"escaped").unwrap();
            writer.finish().unwrap();
        }
        let evil_target = test_dir("gate2_evil_target");
        let error = crate::core::backup::avbackup::restore_avbackup(
            &evil_target,
            &evil_zip,
            Some(TEST_PASS),
            None,
            false,
            NOW,
        )
        .unwrap_err();
        assert!(error.contains("路径穿越") || error.contains("不安全"));
        assert!(!evil_target
            .parent()
            .unwrap()
            .join("av_zip_slip_escape.txt")
            .exists());

        // 明文头 / 无钥 / 错钥 / 正确备份钥 四重取证。
        let plain_path = dir.join("plain.db");
        let mut plain = b"SQLite format 3\0".to_vec();
        plain.extend_from_slice(&[0u8; 64]);
        fs::write(&plain_path, plain).unwrap();
        assert!(
            SqlCipherDb::verify_encrypted_sqlite_file(&plain_path, &master.db_key[..])
                .is_err()
        );
        let extracted = dir.join("exported.db");
        {
            let file = fs::File::open(&backup_path).unwrap();
            let mut archive = zip::ZipArchive::new(file).unwrap();
            let mut entry = archive.by_name("vault.db").unwrap();
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(&mut entry, &mut bytes).unwrap();
            fs::write(&extracted, bytes).unwrap();
        }
        assert!(SqlCipherDb::verify_encrypted_sqlite_file(&extracted, &[]).is_err());
        assert!(
            SqlCipherDb::verify_encrypted_sqlite_file(&extracted, &master.db_key[..])
                .is_err()
        );
        let backup_key = master.derive_backup_key(&hkdf_salt).unwrap();
        assert!(
            SqlCipherDb::verify_encrypted_sqlite_file(&extracted, &backup_key[..])
                .is_ok()
        );

        drop(runtime);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&target);
        let _ = fs::remove_dir_all(&evil_dir);
        let _ = fs::remove_dir_all(&evil_target);
    }

    fn capsule_payload_from_html(html: &str) -> String {
        let marker = "type=\"application/json\">";
        let start = html.find(marker).unwrap() + marker.len();
        let end = html[start..].find("</script>").unwrap() + start;
        html[start..end].to_string()
    }

    /// 门禁 4：CSP 自检（真实 dist/capsule-shell.html）+ 固定跨语言向量 + `</script>` 零裸露。
    #[test]
    fn capsule_template_and_fixed_vector_roundtrip() {
        tmpl::verify_template(tmpl::CAPSULE_SHELL_HTML).unwrap();
        let script_hash = tmpl::capsule_script_sha256(tmpl::CAPSULE_SHELL_HTML).unwrap();
        let csp = tmpl::extract_csp(tmpl::CAPSULE_SHELL_HTML).unwrap();
        assert_eq!(
            tmpl::csp_directive_hashes(&csp, "script-src").unwrap(),
            vec![script_hash]
        );
        let unsafe_html = tmpl::CAPSULE_SHELL_HTML
            .replace("script-src 'sha256-", "script-src 'unsafe-inline' 'sha256-");
        assert!(tmpl::verify_template(&unsafe_html).is_err());

        let plaintext = b"{\"note\":\"<img src=x onerror=alert(1)></script><script>alert(1)</script>\"}";
        let salt: [u8; SALT_LEN] = std::array::from_fn(|index| index as u8);
        let nonce: [u8; crate::core::crypto::NONCE_LEN] =
            std::array::from_fn(|index| (0x10 + index) as u8);
        let payload = capsule::seal_capsule_payload(
            plaintext,
            "anchor-vault-vector-2026",
            &salt,
            &nonce,
            capsule::CapsulePayloadMeta {
                exported_at_ms: NOW,
                entity_count: 1,
                totp_included: false,
            },
        )
        .unwrap();
        let value: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(value["v"], 1);
        assert_eq!(value["kdf"], "scrypt");
        assert_eq!(value["n"], 32768);
        assert_eq!(value["r"], 8);
        assert_eq!(value["p"], 1);
        assert_eq!(value["aad"], "anchor-vault-offline-capsule:v1");
        assert_eq!(
            value["salt_b64"],
            crate::core::storage::envelope::base64_encode(&salt)
        );
        assert_eq!(
            value["nonce_b64"],
            crate::core::storage::envelope::base64_encode(&nonce)
        );

        let opened = capsule::open_capsule_payload(&payload, "anchor-vault-vector-2026").unwrap();
        assert_eq!(opened.as_slice(), &plaintext[..]);

        let evil_payload =
            "{\"x\":\"<img src=x onerror=alert(1)></script><script>alert(1)</script>\"}";
        let escaped = capsule::escape_capsule_payload(evil_payload);
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
        assert!(!escaped.contains('&'));
        let html = capsule::build_capsule_html(evil_payload).unwrap();
        assert!(!html.contains("</script><script>alert(1)"));
        assert!(!html.contains("<img src=x"));
        assert!(html.contains("\\u003c"));
        assert!(!capsule::build_capsule_html(&payload)
            .unwrap()
            .contains("</script><script>alert(1)"));
    }

    /// 门禁 4：禁出字段 100% 拦截 + TOTP 开关 + 计数准确 + 0 明文残留。
    #[test]
    fn capsule_export_blocks_sensitive_fields_and_totp_toggle() {
        let vault = build_test_vault("gate4_capsule");
        let TestVault { dir, runtime, .. } = vault;
        let totp = put_cold(&runtime, b"JBSWY3DPEHPK3PXP");
        let session_blob = put_cold(&runtime, b"session-state-secret");
        let codes = put_cold(&runtime, b"backup-codes-secret");
        let ssh = put_cold(&runtime, b"PRIVATE-KEY-SECRET");
        let body = put_cold(&runtime, b"mail-body-secret");
        let otp = put_cold(&runtime, b"123456");
        let email_attrs = format!(
            "{{\"kind\":\"email\",\"address\":\"cap@example.com\",\"totp_secret_ref\":{{\"kind\":\"totp_secret\",\"cold_blob_id\":\"{totp}\"}},\"backup_codes_ref\":{{\"kind\":\"backup_codes\",\"cold_blob_id\":\"{codes}\"}},\"session_state_ref\":{{\"kind\":\"session_state\",\"cold_blob_id\":\"{session_blob}\"}}}}"
        );
        insert_entity(&runtime, "ent_cap_email", "email", "Cap Mail", &email_attrs);
        let ssh_attrs = format!(
            "{{\"kind\":\"ssh_key\",\"algorithm\":\"ed25519\",\"public_key\":\"ssh-ed25519 AAAA\",\"fingerprint\":\"SHA256:abc\",\"private_key_ref\":{{\"kind\":\"private_key\",\"cold_blob_id\":\"{ssh}\"}}}}"
        );
        insert_entity(&runtime, "ent_cap_ssh", "ssh_key", "Cap SSH", &ssh_attrs);
        runtime
            .with_session(|session| {
                session
                    .db
                    .conn()
                    .execute(
                        "INSERT INTO mail_messages (id, mailbox_entity_id, remote_uid, subject, received_at, event_class, verification_code_ref_json, body_text_ref_json, link_status, created_at) \
                         VALUES ('msg_cap_1', 'ent_cap_email', 'uid-1', 'Code', 1, 'verification_code', ?1, ?2, 'linked', 1);",
                        rusqlite::params![
                            serde_json::json!({"cold_blob_id": otp}).to_string(),
                            serde_json::json!({"cold_blob_id": body}).to_string(),
                        ],
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                Ok(())
            })
            .unwrap();

        let preview_path = test_export_path(&dir, "preview.html");
        let preview = runtime
            .export_offline_capsule(
                ExportOfflineCapsuleRequest {
                    output_path: preview_path.to_string_lossy().into_owned(),
                    master_password: TEST_PASS.to_string(),
                    capsule_passphrase: "capsule-pass".to_string(),
                    include_totp_seeds: false,
                    allowed_fields_preview: vec!["address".to_string()],
                    group_ids: Vec::new(),
                    preview_only: true,
                },
                NOW,
            )
            .unwrap();
        assert_eq!(preview.size_bytes, 0);
        assert!(!preview_path.exists());
        // B-B6：preview_only 未实际压测体积，绝不返回假 `true`。
        assert!(!preview.under_300kb_budget);
        let counts = &preview.excluded_sensitive_counts;
        assert_eq!(counts.mail_messages, 1);
        assert_eq!(counts.mail_otp_codes, 1);
        assert_eq!(counts.ssh_private_keys, 1);
        assert_eq!(counts.session_states, 1);
        assert_eq!(counts.totp_seeds_omitted, 1);
        assert!(counts.other_restricted_blobs >= 1);
        assert_eq!(preview.allowed_fields_applied, vec!["address".to_string()]);

        let out = test_export_path(&dir, "capsule.html");
        let response = runtime
            .export_offline_capsule(
                ExportOfflineCapsuleRequest {
                    output_path: out.to_string_lossy().into_owned(),
                    master_password: TEST_PASS.to_string(),
                    capsule_passphrase: "capsule-pass".to_string(),
                    include_totp_seeds: false,
                    allowed_fields_preview: Vec::new(),
                    group_ids: Vec::new(),
                    preview_only: false,
                },
                NOW + 1,
            )
            .unwrap();
        assert!(response.under_300kb_budget);
        assert!(!response.totp_included);
        let html = fs::read_to_string(&out).unwrap();
        for needle in [
            &totp,
            &session_blob,
            &ssh,
            "JBSWY3DPEHPK3PXP",
            "session-state-secret",
            "PRIVATE-KEY-SECRET",
            "mail-body-secret",
            "capsule-pass",
        ] {
            assert!(!html.contains(needle), "胶囊 HTML 泄漏敏感串: {needle}");
        }
        let payload = capsule_payload_from_html(&html);
        let plain = capsule::open_capsule_payload(&payload, "capsule-pass").unwrap();
        let imported: serde_json::Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(imported["totp_included"], false);
        assert_eq!(imported["vault_label"], "Anchor Vault");
        for item in imported["items"].as_array().unwrap() {
            assert!(item.get("title").is_some());
            assert!(item.get("kind").is_some());
            assert!(item.get("fields").and_then(serde_json::Value::as_array).is_some());
            assert!(item["totp_secret"].is_null());
            let item_str = item.to_string();
            assert!(!item_str.contains("cold_blob_id"));
            assert!(!item_str.contains("session-state-secret"));
            assert!(!item_str.contains("PRIVATE-KEY-SECRET"));
            assert!(!item_str.contains("backup-codes-secret"));
            assert!(!item_str.contains("JBSWY3DPEHPK3PXP"));
        }

        let out_totp = test_export_path(&dir, "capsule_totp.html");
        let with_totp = runtime
            .export_offline_capsule(
                ExportOfflineCapsuleRequest {
                    output_path: out_totp.to_string_lossy().into_owned(),
                    master_password: TEST_PASS.to_string(),
                    capsule_passphrase: "capsule-pass".to_string(),
                    include_totp_seeds: true,
                    allowed_fields_preview: Vec::new(),
                    group_ids: Vec::new(),
                    preview_only: false,
                },
                NOW + 2,
            )
            .unwrap();
        assert!(with_totp.totp_included);
        let html = fs::read_to_string(&out_totp).unwrap();
        let payload = capsule_payload_from_html(&html);
        let plain = capsule::open_capsule_payload(&payload, "capsule-pass").unwrap();
        let imported: serde_json::Value = serde_json::from_slice(&plain).unwrap();
        let email_item = imported["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] == "ent_cap_email")
            .unwrap();
        assert_eq!(email_item["totp_secret"], "JBSWY3DPEHPK3PXP");
        assert!(!html.contains("session-state-secret"));

        let empty_pass = runtime.export_offline_capsule(
            ExportOfflineCapsuleRequest {
                output_path: test_export_path(&dir, "never.html").to_string_lossy().into_owned(),
                master_password: TEST_PASS.to_string(),
                capsule_passphrase: "   ".to_string(),
                include_totp_seeds: false,
                allowed_fields_preview: Vec::new(),
                group_ids: Vec::new(),
                preview_only: true,
            },
            NOW,
        );
        assert!(empty_pass.is_err());

        assert_no_plaintext_in_dir(
            &dir,
            &[
                "capsule-pass".to_string(),
                "JBSWY3DPEHPK3PXP".to_string(),
                "PRIVATE-KEY-SECRET".to_string(),
            ],
        );
        runtime.lock();
        let _ = fs::remove_dir_all(&dir);
    }

    fn pseudo_random_text(len: usize) -> String {
        const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut out = String::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push(ALPHABET[(state % ALPHABET.len() as u64) as usize] as char);
        }
        out
    }

    /// 门禁 4：CSV 公式注入中和 + `<300KB` 预算硬拒且不落盘。
    #[test]
    fn portable_csv_formula_injection_and_capsule_budget_hard_reject() {
        let vault = build_test_vault("gate4_budget");
        let TestVault { dir, runtime, .. } = vault;
        insert_entity(
            &runtime,
            "ent_csv",
            "email",
            "=CMD()",
            "{\"kind\":\"email\",\"address\":\"csv@example.com\"}",
        );
        let csv_path = test_export_path(&dir, "entities.csv");
        let exported = runtime
            .export_portable_archive(
                ExportPortableArchiveRequest {
                    output_path: csv_path.to_string_lossy().into_owned(),
                    format: PortableArchiveFormat::CsvTable,
                    master_password: TEST_PASS.to_string(),
                    include_secrets: false,
                    include_archived: true,
                    group_ids: Vec::new(),
                },
                NOW,
            )
            .unwrap();
        assert_eq!(exported.entity_count, 1);
        assert_eq!(exported.secret_fields_exported, 0);
        let csv_text = fs::read_to_string(&csv_path).unwrap();
        assert!(csv_text.contains("'=CMD()"));
        assert!(!csv_text.contains(",=CMD()"));
        assert_eq!(exported.sha256.len(), 64);

        let big = pseudo_random_text(400_000);
        let attrs = format!(
            "{{\"kind\":\"email\",\"address\":\"big@example.com\",\"notes\":\"{big}\"}}"
        );
        insert_entity(&runtime, "ent_big", "email", "Big", &attrs);
        let big_out = test_export_path(&dir, "big-cap.html");
        let result = runtime.export_offline_capsule(
            ExportOfflineCapsuleRequest {
                output_path: big_out.to_string_lossy().into_owned(),
                master_password: TEST_PASS.to_string(),
                capsule_passphrase: "budget-pass".to_string(),
                include_totp_seeds: false,
                allowed_fields_preview: Vec::new(),
                group_ids: Vec::new(),
                preview_only: false,
            },
            NOW,
        );
        let error = result.unwrap_err();
        assert!(error.message.contains("300000"));
        assert!(!big_out.exists(), "超预算胶囊绝不落盘");

        assert_no_plaintext_in_dir(&dir, &["budget-pass".to_string()]);
        runtime.lock();
        let _ = fs::remove_dir_all(&dir);
    }

    /// 门禁 4 端到端集成夹具：真实 Rust `export_offline_capsule` 接入 `dist/capsule-shell.html`，
    /// 含账号/银行卡/TOTP/XSS 与被过滤的邮件/OTP/SSH 私钥/session_state；
    /// 设 `AV_WRITE_E2E_CAPSULE_PATH` 时把产物写到外部临时路径供 Chrome Headless 20 次实测。
    #[test]
    fn rust_exported_real_capsule_for_chrome_e2e() {
        let vault = build_test_vault("gate4_e2e");
        let TestVault { dir, runtime, .. } = vault;
        let pwd = put_cold(&runtime, b"</script><script>alert(1)</script>");
        let totp = put_cold(&runtime, b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        let session_blob = put_cold(&runtime, b"session-state-secret-e2e");
        let pan = put_cold(&runtime, b"4111111111111234");
        let cvv = put_cold(&runtime, b"987");
        let ssh = put_cold(&runtime, b"PRIVATE-KEY-SECRET-E2E");
        let body = put_cold(&runtime, b"mail-body-secret-e2e");
        let otp = put_cold(&runtime, b"998877");

        runtime
            .with_session(|session| {
                session
                    .db
                    .conn()
                    .execute(
                        "INSERT INTO groups (id, name, cross_group_isolation, created_at) \
                         VALUES ('grp_main', '主力', 0, 1);",
                        [],
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                Ok(())
            })
            .unwrap();

        let acct_attrs = format!(
            "{{\"kind\":\"platform_account\",\"platform_name\":\"GitHub\",\"service_type\":\"dev_ops\",\"handle\":\"alice@example.com\",\"login_url\":\"https://github.com/login\",\"password_ref\":{{\"kind\":\"password\",\"cold_blob_id\":\"{pwd}\"}},\"totp_secret_ref\":{{\"kind\":\"totp_secret\",\"cold_blob_id\":\"{totp}\"}},\"session_state_ref\":{{\"kind\":\"session_state\",\"cold_blob_id\":\"{session_blob}\"}}}}"
        );
        insert_entity(
            &runtime,
            "ent_e2e_acct",
            "platform_account",
            "<img src=x onerror=alert(1)>",
            &acct_attrs,
        );

        let card_attrs = format!(
            "{{\"kind\":\"card\",\"brand\":\"visa\",\"last4\":\"1234\",\"expiry_month\":12,\"expiry_year\":2029,\"pan_ref\":{{\"kind\":\"pan\",\"cold_blob_id\":\"{pan}\"}},\"cvv_ref\":{{\"kind\":\"cvv\",\"cold_blob_id\":\"{cvv}\"}}}}"
        );
        insert_entity(&runtime, "ent_e2e_card", "card", "Primary Visa", &card_attrs);

        let ssh_attrs = format!(
            "{{\"kind\":\"ssh_key\",\"algorithm\":\"ed25519\",\"public_key\":\"ssh-ed25519 AAAA\",\"fingerprint\":\"SHA256:xyz\",\"private_key_ref\":{{\"kind\":\"private_key\",\"cold_blob_id\":\"{ssh}\"}}}}"
        );
        insert_entity(&runtime, "ent_e2e_ssh", "ssh_key", "Prod SSH", &ssh_attrs);

        let mail_attrs = "{\"kind\":\"email\",\"address\":\"alice@example.com\"}";
        insert_entity(&runtime, "ent_e2e_mail", "email", "Main Mail", mail_attrs);

        runtime
            .with_session(|session| {
                session
                    .db
                    .conn()
                    .execute(
                        "INSERT INTO entity_groups (entity_id, group_id) VALUES ('ent_e2e_acct', 'grp_main');",
                        [],
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                session
                    .db
                    .conn()
                    .execute(
                        "INSERT INTO mail_messages (id, mailbox_entity_id, remote_uid, subject, received_at, event_class, verification_code_ref_json, body_text_ref_json, link_status, created_at) \
                         VALUES ('msg_e2e_1', 'ent_e2e_mail', 'uid-e2e', 'OTP', 1, 'verification_code', ?1, ?2, 'linked', 1);",
                        rusqlite::params![
                            serde_json::json!({"cold_blob_id": otp}).to_string(),
                            serde_json::json!({"cold_blob_id": body}).to_string(),
                        ],
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                Ok(())
            })
            .unwrap();

        let out_path = test_export_path(&dir, "rust_e2e_capsule.html");
        let resp = runtime
            .export_offline_capsule(
                ExportOfflineCapsuleRequest {
                    output_path: out_path.to_string_lossy().into_owned(),
                    master_password: TEST_PASS.to_string(),
                    capsule_passphrase: "rust-e2e-capsule-pass-2026".to_string(),
                    include_totp_seeds: true,
                    allowed_fields_preview: Vec::new(),
                    group_ids: Vec::new(),
                    preview_only: false,
                },
                NOW,
            )
            .unwrap();
        assert!(resp.under_300kb_budget);
        assert!(resp.size_bytes < 300_000);
        assert!(resp.totp_included);
        assert_eq!(resp.entity_count, 4);
        assert_eq!(resp.excluded_sensitive_counts.mail_messages, 1);
        assert_eq!(resp.excluded_sensitive_counts.mail_otp_codes, 1);
        assert_eq!(resp.excluded_sensitive_counts.ssh_private_keys, 1);
        assert_eq!(resp.excluded_sensitive_counts.session_states, 1);

        let html = fs::read_to_string(&out_path).unwrap();
        assert!(!html.contains("__AV_CAPSULE_PAYLOAD__"));
        assert!(!html.contains("mail-body-secret-e2e"));
        assert!(!html.contains("998877"));
        assert!(!html.contains("PRIVATE-KEY-SECRET-E2E"));
        assert!(!html.contains("session-state-secret-e2e"));
        assert!(!html.contains("</script><script>alert(1)"));

        if let Some(ext_path) = std::env::var_os("AV_WRITE_E2E_CAPSULE_PATH") {
            fs::write(ext_path, html.as_bytes()).unwrap();
        }

        runtime.lock();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn zeroize_contracts_cover_all_secret_runtime_types() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<crate::core::crypto::VaultMasterKeys>();
        assert_zeroize_on_drop::<SessionKeySnapshot>();
        assert_zeroize_on_drop::<RotationChallengeState>();
        assert_zeroize_on_drop::<RotationBaseline>();
    }

    #[test]
    fn unlock_never_creates_empty_database_when_envelope_exists() {
        let vault = build_test_vault("no_empty_recreate");
        let TestVault { dir, runtime, .. } = vault;
        runtime.lock();
        fs::remove_file(dir.join("vault.db")).unwrap();
        let err = VaultRuntime::prepare_unlock(&dir, TEST_PASS).unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::Storage);
        assert!(
            !dir.join("vault.db").exists(),
            "主库缺失时绝不允许静默回退空建库"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_target_inside_vault_is_rejected() {
        let vault = build_test_vault("export_guard");
        let TestVault { dir, runtime, .. } = vault;
        let err = runtime
            .export_portable_archive(
                ExportPortableArchiveRequest {
                    output_path: dir.join("inside.json").to_string_lossy().into_owned(),
                    format: PortableArchiveFormat::JsonBundle,
                    master_password: TEST_PASS.to_string(),
                    include_secrets: false,
                    include_archived: true,
                    group_ids: Vec::new(),
                },
                NOW,
            )
            .unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::ValidationFailed);
        assert!(!dir.join("inside.json").exists());
        runtime.lock();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_epoch_authorization_is_rejected_without_writes() {
        let vault = build_test_vault("stale_epoch");
        let TestVault { dir, runtime, .. } = vault;
        let stale = runtime.session_epoch();
        runtime.lock();
        let err = runtime
            .with_session_epoch_checked(stale, |_, _| Ok(()))
            .unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::CryptoLocked);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn avbackup_missing_cold_refs_is_rejected_before_target_touched() {
        let vault = build_test_vault("ab_missing_refs");
        let TestVault { dir, runtime, .. } = vault;
        let blob = put_cold(&runtime, b"referenced cold secret");
        let attrs = format!(
            "{{\"kind\":\"email\",\"address\":\"ab@example.com\",\"totp_secret_ref\":{{\"kind\":\"totp_secret\",\"cold_blob_id\":\"{blob}\"}}}}"
        );
        insert_entity(&runtime, "ent_ab_ref", "email", "AB Ref", &attrs);
        let backup = test_export_path(&dir, "missing-cold.avbackup");
        runtime
            .export_avbackup(
                ExportAvBackupRequest {
                    output_path: backup.to_string_lossy().into_owned(),
                    master_password: TEST_PASS.to_string(),
                    include_cold_blobs: false,
                },
                NOW,
            )
            .unwrap();

        let target = std::env::temp_dir().join(format!(
            "anchor-vault-restore-empty-{}-{}",
            std::process::id(),
            dir.file_name().unwrap().to_string_lossy()
        ));
        fs::create_dir_all(&target).unwrap();
        let err = runtime
            .restore_avbackup(
                RestoreAvBackupRequest {
                    backup_path: backup.to_string_lossy().into_owned(),
                    passphrase: Some(TEST_PASS.to_string()),
                    recovery_phrase: None,
                    target_vault_dir: Some(target.to_string_lossy().into_owned()),
                    confirm_replace: true,
                },
                NOW,
            )
            .unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::Storage);
        assert!(!target.join("vault.db").exists());
        assert!(
            !target.join("cold").exists()
                || fs::read_dir(target.join("cold"))
                    .map(|mut entries| entries.next().is_none())
                    .unwrap_or(true),
            "缺引用冷块时目标 cold/ 不得写入任何内容"
        );
        runtime.lock();
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&target);
    }

    #[test]
    fn avbackup_tampered_cold_blob_is_rejected_before_any_staging_write() {
        use std::io::{Cursor, Read as _, Write as _};
        use zip::write::SimpleFileOptions;
        use zip::{CompressionMethod, ZipArchive, ZipWriter};

        let vault = build_test_vault("ab_tamper");
        let TestVault { dir, runtime, .. } = vault;
        let blob = put_cold(&runtime, b"tamper-target cold secret");
        let attrs = format!(
            "{{\"kind\":\"email\",\"address\":\"tamper@example.com\",\"totp_secret_ref\":{{\"kind\":\"totp_secret\",\"cold_blob_id\":\"{blob}\"}}}}"
        );
        insert_entity(&runtime, "ent_ab_tamper", "email", "AB Tamper", &attrs);
        let backup = test_export_path(&dir, "tamper.avbackup");
        runtime
            .export_avbackup(
                ExportAvBackupRequest {
                    output_path: backup.to_string_lossy().into_owned(),
                    master_password: TEST_PASS.to_string(),
                    include_cold_blobs: true,
                },
                NOW,
            )
            .unwrap();

        let entry_name = format!("blobs/{blob}.blob");
        let mut out = Vec::new();
        {
            let file = fs::File::open(&backup).unwrap();
            let mut archive = ZipArchive::new(file).unwrap();
            let mut writer = ZipWriter::new(Cursor::new(&mut out));
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            for index in 0..archive.len() {
                let mut entry = archive.by_index(index).unwrap();
                let name = entry.name().to_string();
                let mut bytes = Vec::new();
                entry.read_to_end(&mut bytes).unwrap();
                if name == entry_name {
                    let last = bytes.len() - 1;
                    bytes[last] ^= 0x5a;
                }
                writer.start_file(name, options).unwrap();
                writer.write_all(&bytes).unwrap();
            }
            writer.finish().unwrap();
        }
        fs::write(&backup, out).unwrap();

        let target = std::env::temp_dir().join(format!(
            "anchor-vault-restore-tamper-{}-{}",
            std::process::id(),
            dir.file_name().unwrap().to_string_lossy()
        ));
        fs::create_dir_all(&target).unwrap();
        avbackup::reset_test_staging_write_count();
        let err = runtime
            .restore_avbackup(
                RestoreAvBackupRequest {
                    backup_path: backup.to_string_lossy().into_owned(),
                    passphrase: Some(TEST_PASS.to_string()),
                    recovery_phrase: None,
                    target_vault_dir: Some(target.to_string_lossy().into_owned()),
                    confirm_replace: true,
                },
                NOW,
            )
            .unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::Storage);
        assert_eq!(
            avbackup::test_staging_write_count(),
            0,
            "坏冷块包必须在首次写盘前被拒绝"
        );
        assert!(!target.join("vault.db").exists());
        runtime.lock();
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&target);
    }

    #[test]
    fn silent_background_cold_gc_sweeps_24h_orphans_and_respects_epoch_or_lock() {
        const DAY: i64 = 86_400_000;
        let vault = build_test_vault("bg_cold_gc");
        let TestVault { dir, runtime, .. } = vault;
        let epoch = runtime.session_epoch();

        let live_blob = put_cold(&runtime, b"live-secret-keep");
        let attrs = format!(
            "{{\"kind\":\"email\",\"address\":\"bg@example.com\",\"totp_secret_ref\":{{\"kind\":\"totp_secret\",\"cold_blob_id\":\"{live_blob}\"}}}}"
        );
        insert_entity(&runtime, "ent_bg_gc_1", "email", "BG Keep", &attrs);
        let orphan_old = put_cold(&runtime, b"orphan-24h-old-delete");
        let orphan_path = runtime
            .with_session(|session| Ok(session.cold.path_for(&orphan_old)))
            .unwrap();
        let live_path = runtime
            .with_session(|session| Ok(session.cold.path_for(&live_blob)))
            .unwrap();
        let mtime = file_mtime_ms(&orphan_path);

        // 错误代次（模拟解锁后立刻锁屏）静默跳过，不删冷块。
        assert!(runtime
            .run_silent_background_cold_gc(epoch.wrapping_add(1), mtime + DAY + 120_000)
            .is_none());
        assert!(orphan_path.exists());

        // 若另一个跨进程句柄已占用文件锁，则静默跳过，不阻塞。
        {
            let lock_file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .open(dir.join(envelope::VAULT_LOCK_FILE))
                .unwrap();
            if lock_file.try_lock().is_ok() {
                assert!(runtime
                    .run_silent_background_cold_gc(epoch, mtime + DAY + 120_000)
                    .is_none());
                let _ = lock_file.unlock();
            }
        }
        assert!(orphan_path.exists());

        // 24h 宽限期内保留孤立块，绝不误删刚生成的临时块。
        let kept = runtime
            .run_silent_background_cold_gc(epoch, mtime + DAY - 60_000)
            .expect("unlocked within grace period should run");
        assert_eq!(kept.deleted_blobs, 0);
        assert!(kept.kept_by_grace_24h >= 1);
        assert!(orphan_path.exists());

        // 超过 24h 后静默清理孤立冷块，同时保留活实体冷块。
        let stats = runtime
            .run_silent_background_cold_gc(epoch, mtime + DAY + 60_000)
            .expect("unlocked matching epoch should run background gc");
        assert!(stats.aborted_reason.is_none());
        assert!(stats.deleted_blobs >= 1);
        assert!(!orphan_path.exists());
        assert!(live_path.exists());

        // 锁屏后代次失效，后台 GC 安静跳过且不报错。
        runtime.lock();
        assert!(runtime
            .run_silent_background_cold_gc(epoch, mtime + DAY + 240_000)
            .is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn runtime_lock_stops_all_global_daemons_and_advances_epoch() {
        let vault = build_test_vault("lock_bus_consistency");
        let TestVault { dir, runtime, .. } = vault;
        let epoch_before = runtime.session_epoch();

        // 开启受控联网探针与内向搜索总线，验证 runtime.lock() 一并停服（覆盖手动锁/自动锁/托盘退出三入口）
        let probe_mgr = crate::core::net_probe::global_net_probe_manager();
        let inward_mgr = crate::core::inward_search::global_inward_search_manager();
        let _ = probe_mgr.set_enabled(true);
        let _ = inward_mgr.set_enabled(true, None);
        assert!(probe_mgr.status(false).enabled);
        assert!(inward_mgr.status(false).enabled);

        let res = runtime.lock();
        assert!(res.locked);
        assert!(res.zeroized);
        assert!(runtime.is_locked());
        assert!(runtime.session_epoch() > epoch_before);
        assert!(
            !probe_mgr.status(true).enabled,
            "runtime.lock() 必须同步停止 NetProbe"
        );
        assert!(
            !inward_mgr.status(true).enabled,
            "runtime.lock() 必须同步停止 InwardSearch"
        );
        assert!(
            !crate::core::ssh_agent::global_ssh_agent_manager().is_enabled(),
            "runtime.lock() 必须同步停止 SSH Agent"
        );
        assert!(
            !crate::core::mcp_server::global_mcp_host_manager().is_enabled(),
            "runtime.lock() 必须同步停止 MCP Server"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
