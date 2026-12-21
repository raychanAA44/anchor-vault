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
        include_str!("../core/storage/migrations/0001_ch02.sql"),
        include_str!("../core/storage/migrations/0002_staging.sql"),
        include_str!("../core/storage/migrations/0003_monotonic_version_audit.sql"),
        include_str!("../core/storage/migrations/0004_mail_channels_and_pattern.sql"),
    ] {
        db.execute_batch(sql).unwrap();
    }
    db.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
    db.execute_batch(include_str!(
        "../core/storage/migrations/0005_phase2b_channels_whitelist.sql"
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
            include_str!("../core/storage/migrations/0001_ch02.sql"),
            include_str!("../core/storage/migrations/0002_staging.sql"),
            include_str!("../core/storage/migrations/0003_monotonic_version_audit.sql"),
            include_str!("../core/storage/migrations/0004_mail_channels_and_pattern.sql"),
        ] {
            db.execute_batch(sql).unwrap();
        }
        db.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
        db.execute_batch(include_str!(
            "../core/storage/migrations/0005_phase2b_channels_whitelist.sql"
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
    assert_eq!(schema_version(&runtime), 12);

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
            include_str!("../core/storage/migrations/0001_ch02.sql"),
            include_str!("../core/storage/migrations/0002_staging.sql"),
            include_str!("../core/storage/migrations/0003_monotonic_version_audit.sql"),
            include_str!("../core/storage/migrations/0004_mail_channels_and_pattern.sql"),
        ] {
            db.execute_batch(sql).unwrap();
        }
        db.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
        db.execute_batch(include_str!(
            "../core/storage/migrations/0005_phase2b_channels_whitelist.sql"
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
        12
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
        assert_eq!(schema_version(&reopened), 12);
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
    assert_eq!(schema_version(&reopened), 12);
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
    assert_eq!(rolled.restored_schema_version, 12);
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
    assert_eq!(restored.schema_version, 12);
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
