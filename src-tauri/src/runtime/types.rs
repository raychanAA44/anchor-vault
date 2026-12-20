use super::*;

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
pub(super) const MAX_OAUTH_PENDING_SLOTS: usize = 64;
#[allow(dead_code)]
pub(super) const MAX_PASTE_TRANSIENT_SLOTS: usize = 32;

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
    pub(super) inflight: Arc<Mutex<HashMap<(String, u64), u64>>>,
    pub(super) key: (String, u64),
    pub(super) epoch: u64,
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
    pub(super) busy: Arc<AtomicBool>,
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
pub(super) fn take_pre_migration_record_insert_fault() -> bool {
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
pub(super) fn note_unlock_adopt_attempt() {
    TEST_UNLOCK_ADOPT_ATTEMPTS.with(|counter| counter.set(counter.get() + 1));
}

#[cfg(test)]
pub(super) fn inject_snapshot_swap_fault(point: SnapshotSwapFaultPoint) -> Result<(), IpcError> {
    if take_snapshot_swap_fault(point) {
        Err(IpcError::storage(format!("故障注入：{point:?}")))
    } else {
        Ok(())
    }
}

pub(super) fn cleanup_unregistered_snapshot_dir(dir: &Path) -> std::io::Result<()> {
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
pub(super) enum UnlockCandidateKind {    Primary,
    Pending,
    Backup,
    Snapshot,
}

pub(super) struct UnlockCandidate {
    pub(super) kind: UnlockCandidateKind,
    pub(super) envelope: VaultEnvelope,
    pub(super) path: PathBuf,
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
pub(super) struct RotationBaseline {
    pub(super) cold_root_key: Zeroizing<[u8; KEY_LEN]>,
    pub(super) hkdf_salt: Zeroizing<[u8; SALT_LEN]>,
    #[zeroize(skip)]
    pub(super) generation: u64,
    #[zeroize(skip)]
    pub(super) vault_id: String,
    #[zeroize(skip)]
    pub(super) params: Argon2Params,
    #[zeroize(skip)]
    pub(super) pre_snapshot_id: String,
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
    pub(super) envelope: VaultEnvelope,
    pub(super) session: VaultSession,
    pub(super) session_keys: SessionKeySnapshot,
    pub(super) recovery_phrase_words: Zeroizing<Vec<String>>,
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


/// 将信封层错误映射为契约 10 码域内的 `IpcError`。
pub(super) fn envelope_error(err: EnvelopeError) -> IpcError {
    match err {
        EnvelopeError::NotFound => {
            IpcError::invalid_argument("vault.envelope 不存在；请先创建主口令或完成开发密钥迁移")
        }
        other => IpcError::storage(other.to_string()),
    }
}

pub(super) fn rate_limited_error(failed_attempts: u32, retry_after_secs: u64) -> IpcError {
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

pub(super) fn wrong_passphrase_error(failed_attempts: u32) -> IpcError {
    let mut error = IpcError::crypto_locked("主口令错误，请重试");
    error.detail = Some(json!({ "failed_attempts": failed_attempts }).to_string());
    error
}
