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
