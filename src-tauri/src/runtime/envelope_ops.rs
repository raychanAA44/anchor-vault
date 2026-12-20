use super::*;

impl VaultRuntime {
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

    pub(super) fn envelope_snapshot_locked(&self) -> Result<Option<VaultEnvelope>, IpcError> {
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

    pub(super) fn envelope_path(&self) -> PathBuf {
        envelope::envelope_path(&self.data_dir)
    }

    // -----------------------------------------------------------------------
    // 安全偏好与空闲活动
    // -----------------------------------------------------------------------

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

    pub(super) fn prepare_forge_fresh_locked(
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
    pub(super) fn prepare_dev_migration_locked(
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
    pub(super) fn resume_dev_migration_locked(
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
    pub(super) fn resume_dev_cleanup_for_unlock(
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

    pub(super) fn rotate_envelope_locked(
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

    pub(super) fn current_schema_version(db: &SqlCipherDb) -> Result<i64, IpcError> {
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
    pub(super) fn open_session(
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

    pub(super) fn build_envelope_info(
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

    pub(super) fn verify_session_password(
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

    pub(super) fn session_key_snapshot(&self) -> Result<SessionKeySnapshot, IpcError> {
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

    pub(super) fn rotation_answers_match(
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
