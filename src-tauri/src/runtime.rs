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
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::json;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::core::clipboard;
use crate::core::crypto::{
    self, MailCredentialKey, PwdHmacKey, DEFAULT_ARGON2_ITERATIONS, DEFAULT_ARGON2_MEMORY_KIB,
    DEFAULT_ARGON2_PARALLELISM, KEY_LEN,
};
use crate::core::entities::MailChannelProtocol;
use crate::core::storage::cold::ColdStore;
use crate::core::storage::envelope::{self, EnvelopeError, VaultEnvelope, ENVELOPE_FILE};
use crate::core::storage::keys::VaultKeys;
use crate::core::storage::sqlcipher::repo;
use crate::core::storage::sqlcipher::{DbError, SqlCipherDb};
use crate::ipc::{
    Argon2Params, EnvelopeStatus, IpcError, LockVaultResult, RecoverySlot, SecurityPrefs,
    VaultEnvelopeProbeResponse,
};
use crate::mail::bridge::ActiveBridge;

pub const SECURITY_PREFS_FILE: &str = "security_prefs.json";
pub const IDLE_LOCK_MINUTES_CHOICES: [u32; 4] = [5, 15, 30, 60];
pub const CLIPBOARD_TTL_SECS_CHOICES: [u64; 3] = [15, 30, 60];
#[allow(dead_code)]
pub const OAUTH_PENDING_TTL_MS: i64 = 10 * 60 * 1000;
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

pub struct VaultRuntime {
    data_dir: PathBuf,
    db_path: PathBuf,
    dev_mode: bool,
    state: Mutex<VaultSessionState>,
    security_prefs: Mutex<SecurityPrefs>,
    active_envelope: Mutex<Option<VaultEnvelope>>,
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

/// 一次成功解锁/创建所需的全部内存对象；由 `spawn_blocking` 离线构造后
/// 再原子安装进运行时，避免在 async 线程执行 Argon2id。
pub struct PreparedUnlock {
    envelope: VaultEnvelope,
    session: VaultSession,
}

impl PreparedUnlock {
    pub fn envelope(&self) -> &VaultEnvelope {
        &self.envelope
    }
}

impl std::fmt::Debug for PreparedUnlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedUnlock")
            .field("envelope", &self.envelope)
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
            last_activity_ms: AtomicI64::new(envelope::now_millis()),
            last_otp_purge_ms: AtomicI64::new(0),
            envelope_io_lock: Arc::new(Mutex::new(())),
            session_epoch: AtomicU64::new(0),
            active_bridges: Mutex::new(Vec::new()),
            oauth_pending: Mutex::new(HashMap::new()),
            oauth_refresh_inflight: Arc::new(Mutex::new(HashMap::new())),
            paste_slots: Mutex::new(HashMap::new()),
            ssh_keygen_busy: Arc::new(AtomicBool::new(false)),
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
            last_activity_ms: AtomicI64::new(envelope::now_millis()),
            last_otp_purge_ms: AtomicI64::new(0),
            envelope_io_lock: Arc::new(Mutex::new(())),
            session_epoch: AtomicU64::new(0),
            active_bridges: Mutex::new(Vec::new()),
            oauth_pending: Mutex::new(HashMap::new()),
            oauth_refresh_inflight: Arc::new(Mutex::new(HashMap::new())),
            paste_slots: Mutex::new(HashMap::new()),
            ssh_keygen_busy: Arc::new(AtomicBool::new(false)),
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
        }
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
        let mut guard = self
            .state
            .lock()
            .map_err(|_| IpcError::storage("SQLCipher 会话锁已中毒"))?;
        let epoch = self.session_epoch.load(Ordering::SeqCst);
        match &mut *guard {
            VaultSessionState::Locked => Err(IpcError::crypto_locked("金库已锁定，请先解锁")),
            VaultSessionState::Unlocked(session) => f(session, epoch),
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
        *guard = VaultSessionState::Unlocked(prepared.session);
        // 在仍持有 state 锁时写入活动信封，确保并发 lock() 一定在其后清空。
        if let Ok(mut active) = self.active_envelope.lock() {
            *active = Some(prepared.envelope);
        }
        drop(guard);
        let _ = self.touch_activity();
        Ok(())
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

    /// 读取并校验 `vault.envelope`，执行持久化退避与 Argon2id 解锁。
    ///
    /// 主信封缺失/损坏时从同代 `.bak` 恢复；恢复成功后必须先以用户口令完成
    /// `open_root_key`（AEAD tag + AAD 通过），才把已验证信封写回修复主文件。
    pub fn prepare_unlock(data_dir: &Path, passphrase: &str) -> Result<PreparedUnlock, IpcError> {
        let envelope_path = data_dir.join(ENVELOPE_FILE);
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
        let (mut envelope, recovered) = match VaultEnvelope::load(envelope_path) {
            Ok(envelope) => (envelope, false),
            Err(_) => (
                VaultEnvelope::load_with_recovery_locked(envelope_path).map_err(envelope_error)?,
                true,
            ),
        };
        let now_ms = envelope::now_millis();

        if let Some(retry_after_secs) = envelope.active_cooldown_secs(now_ms) {
            return Err(rate_limited_error(
                envelope.failed_attempts,
                retry_after_secs,
            ));
        }

        let root_key = match envelope.open_root_key(passphrase.as_bytes()) {
            Ok(root_key) => root_key,
            Err(_) => {
                envelope.record_failure(now_ms);
                let failed_attempts = envelope.failed_attempts;
                envelope
                    .save_atomic_locked(envelope_path)
                    .map_err(envelope_error)?;
                let retry_after_secs = envelope.active_cooldown_secs(now_ms).unwrap_or(0);
                return Err(if retry_after_secs > 0 {
                    rate_limited_error(failed_attempts, retry_after_secs)
                } else {
                    wrong_passphrase_error(failed_attempts)
                });
            }
        };

        let hkdf_salt = envelope.hkdf_salt().map_err(envelope_error)?;
        let keys = VaultKeys::from_root_key(&root_key, &hkdf_salt)
            .map_err(|err| IpcError::storage(format!("子密钥派生失败: {err}")))?;

        // 只有 AEAD/AAD 验证通过后才允许把恢复出的信封写回主文件。
        if recovered || envelope.failed_attempts != 0 || envelope.cooldown_until_ms.is_some() {
            envelope.clear_failures();
            envelope
                .save_atomic_locked(envelope_path)
                .map_err(envelope_error)?;
        }

        let session = Self::open_session(data_dir, &keys)?;
        Ok(PreparedUnlock { envelope, session })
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
        envelope::validate_production_params(&params).map_err(envelope_error)?;
        let root_key = crate::core::crypto::MasterKey::from_bytes(
            crypto::random_bytes::<KEY_LEN>()
                .map_err(|err| IpcError::storage(format!("RootKey 随机源不可用: {err}")))?,
        );
        let envelope =
            VaultEnvelope::forge(passphrase.as_bytes(), params, recovery_slots, &root_key)
                .map_err(envelope_error)?;
        let hkdf_salt = envelope.hkdf_salt().map_err(envelope_error)?;
        let keys = VaultKeys::from_root_key(&root_key, &hkdf_salt)
            .map_err(|err| IpcError::storage(format!("子密钥派生失败: {err}")))?;

        let artifacts = DbArtifacts::capture(data_dir);
        // 先原子落盘信封，再打开会话；任一步失败都必须回滚本轮半成品。
        if let Err(err) = envelope.save_atomic_locked(envelope_path) {
            rollback_forge_attempt(data_dir, &artifacts);
            return Err(envelope_error(err));
        }
        let session = match Self::open_session(data_dir, &keys) {
            Ok(session) => session,
            Err(err) => {
                rollback_forge_attempt(data_dir, &artifacts);
                return Err(err);
            }
        };
        Ok(PreparedUnlock { envelope, session })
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
        let keys = VaultKeys::from_root_key(&root_key, &hkdf_salt)
            .map_err(|err| IpcError::storage(format!("子密钥派生失败: {err}")))?;
        // 先验证旧库/冷块在旧 RootKey 下真实可读，再落盘待清理标记与新信封。
        let session = match Self::open_session(data_dir, &keys) {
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
        Ok(PreparedUnlock { envelope, session })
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
                    .save_atomic_locked(envelope_path)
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
        let keys = VaultKeys::from_root_key(&root_key, &hkdf_salt)
            .map_err(|err| IpcError::storage(format!("子密钥派生失败: {err}")))?;
        let session = Self::open_session(data_dir, &keys)?;
        Ok(PreparedUnlock { envelope, session })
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
                    .save_atomic_locked(envelope_path)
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

    fn open_session(data_dir: &Path, keys: &VaultKeys) -> Result<VaultSession, IpcError> {
        let db_path = data_dir.join("vault.db");
        let mut db = SqlCipherDb::open(&db_path, keys.subkeys().db())
            .map_err(|err| IpcError::storage(format!("SQLCipher 打开失败: {err}")))?;
        db.initialize()
            .map_err(|err| IpcError::storage(format!("SQLCipher 迁移失败: {err}")))?;
        let cold = ColdStore::new(data_dir, *keys.subkeys().cold())
            .map_err(|err| IpcError::storage(format!("冷块存储初始化失败: {err}")))?;
        let index = AdjacencyIndex::build(&db)
            .map_err(|err| IpcError::storage(format!("邻接索引构建失败: {err}")))?;
        let pwd_hmac = PwdHmacKey::from_bytes(*keys.subkeys().pwd_hmac());
        let mail_key = MailCredentialKey::from_bytes(*keys.subkeys().mail());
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
        write_test_envelope(&dir, passphrase, [11u8; KEY_LEN]);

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
        let err = VaultRuntime::prepare_unlock(&dir, "wrong passphrase 2!").unwrap_err();
        assert_eq!(err.code, IpcErrorCode::RateLimited);
        let envelope = VaultEnvelope::load(&dir.join(ENVELOPE_FILE)).unwrap();
        assert_eq!(envelope.failed_attempts, 6);
        assert!(envelope
            .active_cooldown_secs(envelope::now_millis())
            .is_some());
        let retry = envelope
            .active_cooldown_secs(envelope::now_millis())
            .unwrap();
        assert!(retry <= 15 && retry >= 14, "第 6 次应为 15s，实际 {retry}");

        // 第 7 次：提升到 60s。
        expire_cooldown(&dir);
        let err = VaultRuntime::prepare_unlock(&dir, "wrong passphrase 3!").unwrap_err();
        assert_eq!(err.code, IpcErrorCode::RateLimited);
        let envelope = VaultEnvelope::load(&dir.join(ENVELOPE_FILE)).unwrap();
        assert_eq!(envelope.failed_attempts, 7);
        let retry = envelope
            .active_cooldown_secs(envelope::now_millis())
            .unwrap();
        assert!(retry <= 60 && retry >= 59, "第 7 次应为 60s，实际 {retry}");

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
        write_test_envelope(&dir, old_passphrase, [21u8; KEY_LEN]);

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
        write_test_envelope(&dir, "idle passphrase 1!", [41u8; KEY_LEN]);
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
        write_test_envelope(&dir, "correct concurrent 1!", [81u8; KEY_LEN]);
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
        write_test_envelope(&dir, passphrase, [101u8; KEY_LEN]);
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
        write_test_envelope(&dir, passphrase, [111u8; KEY_LEN]);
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
}
