use super::*;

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

impl VaultRuntime {
    #[allow(dead_code)]
    pub fn validate_export_output_path(&self, output: &str) -> Result<PathBuf, IpcError> {
        Self::validated_export_path(self.data_dir(), output)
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

    pub(super) fn snapshot_dto(record: &repo::snapshots::SnapshotRecord) -> SnapshotRecordDto {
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
    pub(super) fn validated_export_path(data_dir: &Path, output: &str) -> Result<PathBuf, IpcError> {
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
