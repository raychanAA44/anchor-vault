use super::*;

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

    pub(super) fn prepare_unlock_locked(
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

    pub(super) fn collect_unlock_candidates(data_dir: &Path) -> Vec<UnlockCandidate> {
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

    pub(super) fn candidate_kind_priority(kind: UnlockCandidateKind) -> u8 {
        match kind {
            // `.pending` 优先匹配换钥后的新 vault.db，其次才是主/备/快照。
            UnlockCandidateKind::Pending => 0,
            UnlockCandidateKind::Primary => 1,
            UnlockCandidateKind::Backup => 2,
            UnlockCandidateKind::Snapshot => 3,
        }
    }

    pub(super) fn adopt_candidate(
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

    pub(super) fn is_fatal_pre_migration_error(err: &IpcError) -> bool {
        err.message.starts_with("迁移前强制快照失败")
            || err.message.starts_with("清理快照暂存目录失败")
    }

    pub(super) fn record_primary_failure(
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
