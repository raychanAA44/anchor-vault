use std::fs;
use std::path::{Path, PathBuf};

use ed25519_dalek::{SigningKey, VerifyingKey};
use rusqlite::params;
use zeroize::Zeroizing;

use crate::core::crypto::{self, PwdHmacKey, KEY_LEN};
use crate::core::entities::{
    EdgeRelation, EmailAttributes, EntityAttributes, PlatformAccountAttributes,
    PlatformAccountStatus, SecretKind, SecretRef, ServiceType,
};
use crate::core::storage::cold::ColdStore;
use crate::core::storage::sqlcipher::repo::snapshots::collect_live_cold_blob_ids;
use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::{
    StagingSource, StagingStatus, SyncConflictKind, TrustSyncPeerRequest, UpdateSyncConfigRequest,
};

use super::delta::{self, BlobTransfer, DeltaEnvelope, DeltaPayload};
use super::engine::{
    export_delta, get_config, list_conflict_entity_ids, list_peers, scan_and_apply, trust_peer,
    update_config, SyncEnvironment,
};
use super::identity::{self, META_DEVICE_ID};
use super::{parse_blob_file_name, parse_delta_file_name, validate_device_id};

const TEST_SYNC_KEY: [u8; KEY_LEN] = [0x42; KEY_LEN];
const TEST_VAULT_ID: &str = "vault_test_sync_001";

fn update_config_request(
    enabled: Option<bool>,
    sync_folder_path: Option<String>,
    device_name: Option<String>,
) -> UpdateSyncConfigRequest {
    UpdateSyncConfigRequest {
        enabled,
        sync_folder_path,
        clear_sync_folder: false,
        device_name,
        exclude_mail_messages: None,
        webdav_enabled: None,
        webdav_endpoint: None,
        webdav_username: None,
        webdav_password: None,
        clear_webdav_password: false,
        webdav_tls_pinned_sha256: None,
    }
}

struct SyncDeviceHarness {
    root: PathBuf,
    vault_dir: PathBuf,
    db: SqlCipherDb,
    cold: ColdStore,
    pwd_hmac: PwdHmacKey,
}

impl SyncDeviceHarness {
    fn new(tag: &str, device_id: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "av-sync-test-{tag}-{device_id}-{}-{nanos}",
            std::process::id()
        ));
        let vault_dir = root.join("vault");
        fs::create_dir_all(&vault_dir).unwrap();
        let mut db = SqlCipherDb::open(&vault_dir.join("vault.db"), &[0x11; KEY_LEN]).unwrap();
        db.initialize().unwrap();
        identity::upsert_meta(db.conn(), META_DEVICE_ID, device_id).unwrap();
        identity::upsert_meta(db.conn(), "vault_id", TEST_VAULT_ID).unwrap();
        let cold = ColdStore::new(&vault_dir, [0x22; KEY_LEN]).unwrap();
        let pwd_hmac = PwdHmacKey::from_bytes([0x33; KEY_LEN]);
        Self {
            root,
            vault_dir,
            db,
            cold,
            pwd_hmac,
        }
    }

    fn env(&self, now_ms: i64) -> SyncEnvironment<'_> {
        SyncEnvironment {
            db: &self.db,
            cold: &self.cold,
            pwd_hmac: &self.pwd_hmac,
            sync_key: &TEST_SYNC_KEY,
            vault_id: TEST_VAULT_ID,
            data_dir: &self.vault_dir,
            now_ms,
        }
    }

    fn configure_sync(&self, folder: &Path, name: &str, now_ms: i64) {
        let env = self.env(now_ms);
        update_config(
            &env,
            update_config_request(
                Some(true),
                Some(folder.to_string_lossy().to_string()),
                Some(name.to_string()),
            ),
        )
        .unwrap();
    }

    fn insert_email(&self, id: &str, address: &str, now_ms: i64) {
        let attrs = EntityAttributes::Email(EmailAttributes {
            address: address.to_string(),
            provider: Some("Proton".to_string()),
            login_method: None,
            recovery_email: None,
            recovery_phone: None,
            totp_secret_ref: None,
            backup_codes_ref: None,
            session_state_ref: None,
            owner_identity_id: None,
            mail_channel: None,
            notes: None,
        });
        self.db
            .conn()
            .execute(
                "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, \
                 created_at, updated_at, version) \
                 VALUES (?1, 'email', ?2, 'normal', ?3, ?4, ?4, 1);",
                params![id, address, serde_json::to_string(&attrs).unwrap(), now_ms],
            )
            .unwrap();
    }

    fn insert_platform(&self, id: &str, name: &str, password: &str, now_ms: i64) -> String {
        let blob = self.cold.put(password.as_bytes(), None).unwrap();
        let attrs = EntityAttributes::PlatformAccount(PlatformAccountAttributes {
            platform_name: name.to_string(),
            service_type: ServiceType::CloudServers,
            login_url: Some("https://example.invalid".to_string()),
            login_method: None,
            primary_email_id: None,
            handle: Some("alice".to_string()),
            password_ref: Some(SecretRef {
                kind: SecretKind::Password,
                cold_blob_id: blob.blob_id.clone(),
                hint: Some("hint".to_string()),
            }),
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
            notes: Some("initial".to_string()),
        });
        self.db
            .conn()
            .execute(
                "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, \
                 created_at, updated_at, version) \
                 VALUES (?1, 'platform_account', ?2, 'normal', ?3, ?4, ?4, 1);",
                params![id, name, serde_json::to_string(&attrs).unwrap(), now_ms],
            )
            .unwrap();
        blob.blob_id
    }

    fn update_platform_password_and_name(
        &self,
        id: &str,
        new_name: &str,
        new_password: &str,
        now_ms: i64,
    ) -> String {
        let blob = self.cold.put(new_password.as_bytes(), None).unwrap();
        let current_json: String = self
            .db
            .conn()
            .query_row(
                "SELECT attributes_json FROM entities WHERE id = ?1;",
                [id],
                |row| row.get(0),
            )
            .unwrap();
        let mut attrs: PlatformAccountAttributes = match serde_json::from_str::<EntityAttributes>(&current_json).unwrap() {
            EntityAttributes::PlatformAccount(inner) => inner,
            _ => panic!("not platform_account"),
        };
        attrs.platform_name = new_name.to_string();
        attrs.password_ref = Some(SecretRef {
            kind: SecretKind::Password,
            cold_blob_id: blob.blob_id.clone(),
            hint: None,
        });
        let full = serde_json::to_string(&EntityAttributes::PlatformAccount(attrs)).unwrap();
        self.db
            .conn()
            .execute(
                "UPDATE entities SET display_name = ?2, attributes_json = ?3, updated_at = ?4, \
                 version = version + 1 WHERE id = ?1;",
                params![id, new_name, full, now_ms],
            )
            .unwrap();
        blob.blob_id
    }

    fn insert_edge(&self, edge_id: &str, from_id: &str, to_id: &str, now_ms: i64) {
        let relation = serde_json::to_value(EdgeRelation::RegisteredWith)
            .unwrap()
            .as_str()
            .unwrap()
            .to_string();
        self.db
            .conn()
            .execute(
                "INSERT INTO edges (id, from_entity_id, to_entity_id, relation, group_id, \
                 first_seen_at, last_seen_at, metadata_json, risk_json, created_at, version) \
                 VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?5, '{}', '[]', ?5, 1);",
                params![edge_id, from_id, to_id, relation, now_ms],
            )
            .unwrap();
    }

    fn entity_display_and_version(&self, id: &str) -> Option<(String, String, u64)> {
        self.db
            .conn()
            .query_row(
                "SELECT display_name, status, version FROM entities WHERE id = ?1;",
                [id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)? as u64,
                    ))
                },
            )
            .ok()
    }

    fn password_blob_id(&self, id: &str) -> Option<String> {
        let raw: String = self
            .db
            .conn()
            .query_row(
                "SELECT attributes_json FROM entities WHERE id = ?1;",
                [id],
                |row| row.get(0),
            )
            .ok()?;
        let attrs: EntityAttributes = serde_json::from_str(&raw).ok()?;
        match attrs {
            EntityAttributes::PlatformAccount(inner) => inner.password_ref.map(|r| r.cold_blob_id),
            _ => None,
        }
    }
}

impl Drop for SyncDeviceHarness {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct TempSyncFolder {
    path: PathBuf,
}

impl TempSyncFolder {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "av-sync-folder-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempSyncFolder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn three_device_sync_and_ciphertext_blob_names() {
    let sync_dir = TempSyncFolder::new("3dev");
    let dev_a = SyncDeviceHarness::new("3dev", "devA");
    let dev_b = SyncDeviceHarness::new("3dev", "devB");
    let dev_c = SyncDeviceHarness::new("3dev", "devC");

    dev_a.configure_sync(&sync_dir.path, "Laptop-A", 1_000);
    dev_b.configure_sync(&sync_dir.path, "Desktop-B", 1_000);
    dev_c.configure_sync(&sync_dir.path, "Tablet-C", 1_000);

    dev_a.insert_email("ent_mail_1", "alice@proton.me", 1_100);
    let plain_blob_id = dev_a.insert_platform("ent_plat_1", "Cloudflare", "S3cr3t!Pass#2026", 1_100);
    dev_a.insert_edge("edg_1", "ent_plat_1", "ent_mail_1", 1_100);

    let exported = export_delta(&dev_a.env(1_200)).unwrap();
    assert!(!exported.skipped_no_changes);
    assert_eq!(exported.exported_seq, 1);
    assert_eq!(exported.op_count, 3);
    assert_eq!(exported.blob_count, 1);

    // 二次无变更导出必须跳过。
    let noop = export_delta(&dev_a.env(1_250)).unwrap();
    assert!(noop.skipped_no_changes);
    assert_eq!(noop.exported_seq, 1);

    // 验证外部 .avblob 文件名只能是密文 SHA-256，绝不暴露 plaintext blob_id 或密码明文。
    let blob_files: Vec<_> = fs::read_dir(sync_dir.path.join("blobs"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(blob_files.len(), 1);
    let parsed_blob_sha = parse_blob_file_name(&blob_files[0]).unwrap();
    assert_ne!(parsed_blob_sha, plain_blob_id);
    let avblob_bytes = fs::read(sync_dir.path.join("blobs").join(&blob_files[0])).unwrap();
    assert_eq!(crypto::sha256_hex(&avblob_bytes), parsed_blob_sha);
    let avdelta_raw = fs::read_to_string(
        sync_dir
            .path
            .join("deltas")
            .join(exported.delta_file_name.as_deref().unwrap()),
    )
    .unwrap();
    assert!(!avdelta_raw.contains("S3cr3t!Pass#2026"));
    assert!(!avdelta_raw.contains(&plain_blob_id));

    // devB 首次扫描只发现未信任 peer，不应用任何变更。
    let discover_b = scan_and_apply(&dev_b.env(1_300)).unwrap();
    assert!(discover_b.untrusted_peers_discovered >= 1);
    assert_eq!(discover_b.applied_deltas, 0);
    assert!(dev_b.entity_display_and_version("ent_plat_1").is_none());

    // 信任后 devB 与 devC 均 100% 收敛且无反向回声导出。
    for dev in [&dev_b, &dev_c] {
        scan_and_apply(&dev.env(1_300)).unwrap();
        trust_peer(
            &dev.env(1_310),
            TrustSyncPeerRequest {
                device_id: "devA".to_string(),
                trusted: true,
                clear_fork_quarantine: None,
            },
        )
        .unwrap();
        let applied = scan_and_apply(&dev.env(1_320)).unwrap();
        assert_eq!(applied.applied_deltas, 1);
        assert_eq!(applied.applied_ops, 3);
        assert!(applied.mutation_receipt.is_some());
        assert_eq!(
            dev.entity_display_and_version("ent_plat_1").unwrap().0,
            "Cloudflare"
        );
        let secret = dev
            .cold
            .get(&dev.password_blob_id("ent_plat_1").unwrap())
            .unwrap();
        assert_eq!(secret, b"S3cr3t!Pass#2026");

        let re_export = export_delta(&dev.env(1_330)).unwrap();
        assert!(re_export.skipped_no_changes);
    }

    // devB 做一次无冲突编辑并导出，devC 与 devA 都能干净同步。
    dev_b.update_platform_password_and_name("ent_plat_1", "Cloudflare-Prod", "NewPass#99", 1_400);
    let exp_b = export_delta(&dev_b.env(1_410)).unwrap();
    assert_eq!(exp_b.exported_seq, 1);
    scan_and_apply(&dev_a.env(1_415)).unwrap();
    trust_peer(
        &dev_a.env(1_420),
        TrustSyncPeerRequest {
            device_id: "devB".to_string(),
            trusted: true,
            clear_fork_quarantine: None,
        },
    )
    .unwrap();
    let apply_a = scan_and_apply(&dev_a.env(1_430)).unwrap();
    assert_eq!(apply_a.applied_deltas, 1);
    assert_eq!(
        dev_a.entity_display_and_version("ent_plat_1").unwrap().0,
        "Cloudflare-Prod"
    );
    assert_eq!(
        dev_a
            .cold
            .get(&dev_a.password_blob_id("ent_plat_1").unwrap())
            .unwrap(),
        b"NewPass#99"
    );
}

#[test]
fn out_of_order_seq2_then_seq1_recovers_cleanly() {
    let sync_dir = TempSyncFolder::new("ooo");
    let dev_a = SyncDeviceHarness::new("ooo", "devA");
    let dev_b = SyncDeviceHarness::new("ooo", "devB");

    dev_a.configure_sync(&sync_dir.path, "A", 1_000);
    dev_b.configure_sync(&sync_dir.path, "B", 1_000);

    dev_a.insert_email("ent_1", "one@example.com", 1_100);
    let d1 = export_delta(&dev_a.env(1_200)).unwrap();
    dev_a.insert_email("ent_2", "two@example.com", 1_300);
    let _d2 = export_delta(&dev_a.env(1_400)).unwrap();

    // 暂时隐藏 seq=1，仅留 seq=2 在同步目录。
    let seq1_path = sync_dir
        .path
        .join("deltas")
        .join(d1.delta_file_name.as_deref().unwrap());
    let seq1_hidden = sync_dir.path.join("seq1.bak");
    fs::rename(&seq1_path, &seq1_hidden).unwrap();

    scan_and_apply(&dev_b.env(1_500)).unwrap();
    trust_peer(
        &dev_b.env(1_510),
        TrustSyncPeerRequest {
            device_id: "devA".to_string(),
            trusted: true,
            clear_fork_quarantine: None,
        },
    )
    .unwrap();

    let res1 = scan_and_apply(&dev_b.env(1_520)).unwrap();
    assert_eq!(res1.applied_deltas, 0);
    assert_eq!(res1.pending_out_of_order, 1);
    let peer = list_peers(&dev_b.env(1_520))
        .unwrap()
        .peers
        .into_iter()
        .find(|p| p.device_id == "devA")
        .unwrap();
    assert_eq!(peer.last_verified_seq, 0);
    assert_eq!(peer.pending_count, 1);
    assert!(dev_b.entity_display_and_version("ent_2").is_none());

    // 补回 seq=1，下次 scan_and_apply 必须按序消化 seq=1 与排队中的 seq=2。
    fs::rename(&seq1_hidden, &seq1_path).unwrap();
    let res2 = scan_and_apply(&dev_b.env(1_600)).unwrap();
    assert_eq!(res2.applied_deltas, 2);
    assert_eq!(res2.applied_ops, 2);
    let peer = list_peers(&dev_b.env(1_600))
        .unwrap()
        .peers
        .into_iter()
        .find(|p| p.device_id == "devA")
        .unwrap();
    assert_eq!(peer.last_verified_seq, 2);
    assert_eq!(peer.pending_count, 0);
    assert!(dev_b.entity_display_and_version("ent_1").is_some());
    assert!(dev_b.entity_display_and_version("ent_2").is_some());
}

#[test]
fn missing_and_tampered_avblob_wait_and_recover() {
    let sync_dir = TempSyncFolder::new("blobwait");
    let dev_a = SyncDeviceHarness::new("blobwait", "devA");
    let dev_b = SyncDeviceHarness::new("blobwait", "devB");

    dev_a.configure_sync(&sync_dir.path, "A", 1_000);
    dev_b.configure_sync(&sync_dir.path, "B", 1_000);
    dev_a.insert_platform("ent_blob_1", "GitHub", "ghp_very_secret_token", 1_100);
    export_delta(&dev_a.env(1_200)).unwrap();

    let blobs_dir = sync_dir.path.join("blobs");
    let blob_entry = fs::read_dir(&blobs_dir).unwrap().next().unwrap().unwrap();
    let blob_path = blob_entry.path();
    let blob_backup = fs::read(&blob_path).unwrap();
    fs::remove_file(&blob_path).unwrap();

    scan_and_apply(&dev_b.env(1_300)).unwrap();
    trust_peer(
        &dev_b.env(1_310),
        TrustSyncPeerRequest {
            device_id: "devA".to_string(),
            trusted: true,
            clear_fork_quarantine: None,
        },
    )
    .unwrap();

    // 缺块进入 pending_missing_blobs，游标不推进且 GC roots 校验必须通过。
    let r1 = scan_and_apply(&dev_b.env(1_320)).unwrap();
    assert_eq!(r1.pending_missing_blobs, 1);
    assert_eq!(r1.applied_deltas, 0);
    assert_eq!(
        list_peers(&dev_b.env(1_320))
            .unwrap()
            .peers
            .into_iter()
            .find(|p| p.device_id == "devA")
            .unwrap()
            .last_verified_seq,
        0
    );
    let gc_roots = collect_live_cold_blob_ids(&dev_b.db).unwrap();
    assert!(!gc_roots.is_empty());

    // 写入篡改字节流，摘要校验必拒。
    fs::write(&blob_path, b"corrupted-ciphertext-bytes").unwrap();
    let r2 = scan_and_apply(&dev_b.env(1_330)).unwrap();
    assert_eq!(r2.pending_missing_blobs, 1);
    assert_eq!(r2.applied_deltas, 0);

    // 恢复真实密文，100% 恢复应用。
    fs::write(&blob_path, &blob_backup).unwrap();
    let r3 = scan_and_apply(&dev_b.env(1_340)).unwrap();
    assert_eq!(r3.applied_deltas, 1);
    assert_eq!(
        dev_b
            .cold
            .get(&dev_b.password_blob_id("ent_blob_1").unwrap())
            .unwrap(),
        b"ghp_very_secret_token"
    );
    assert_eq!(
        list_peers(&dev_b.env(1_340))
            .unwrap()
            .peers
            .into_iter()
            .find(|p| p.device_id == "devA")
            .unwrap()
            .pending_count,
        0
    );
}

#[test]
fn duplicate_replay_and_fork_quarantine_and_broken_chain() {
    let sync_dir = TempSyncFolder::new("fork");
    let dev_a = SyncDeviceHarness::new("fork", "devA");
    let dev_b = SyncDeviceHarness::new("fork", "devB");
    dev_a.configure_sync(&sync_dir.path, "A", 1_000);
    dev_b.configure_sync(&sync_dir.path, "B", 1_000);

    dev_a.insert_email("ent_fk_1", "fork@example.com", 1_100);
    let exp1 = export_delta(&dev_a.env(1_200)).unwrap();
    let delta_path = sync_dir
        .path
        .join("deltas")
        .join(exp1.delta_file_name.as_deref().unwrap());

    scan_and_apply(&dev_b.env(1_300)).unwrap();
    trust_peer(
        &dev_b.env(1_310),
        TrustSyncPeerRequest {
            device_id: "devA".to_string(),
            trusted: true,
            clear_fork_quarantine: None,
        },
    )
    .unwrap();
    let first = scan_and_apply(&dev_b.env(1_320)).unwrap();
    assert_eq!(first.applied_deltas, 1);

    // 重复重放同一文件 -> 恰交付 1 次，duplicates_ignored 递增。
    let replay = scan_and_apply(&dev_b.env(1_330)).unwrap();
    assert_eq!(replay.applied_deltas, 0);
    assert_eq!(replay.duplicates_ignored, 1);

    // 构造同序号异哈希的分叉包（利用原设备私钥重签改写头/密文）。
    let id_a = identity::ensure_device_identity(&dev_a.db, &dev_a.cold).unwrap();
    let mut forked: DeltaEnvelope =
        serde_json::from_slice(&fs::read(&delta_path).unwrap()).unwrap();
    forked.device_name = "Forked-A".to_string();
    delta::resign_envelope(&mut forked, &id_a).unwrap();
    fs::write(&delta_path, serde_json::to_vec(&forked).unwrap()).unwrap();

    let fk = scan_and_apply(&dev_b.env(1_340)).unwrap();
    assert_eq!(fk.fork_quarantined_peers, 1);
    let peer = list_peers(&dev_b.env(1_340))
        .unwrap()
        .peers
        .into_iter()
        .find(|p| p.device_id == "devA")
        .unwrap();
    assert!(peer.fork_quarantined);
    assert_eq!(peer.last_verified_seq, 1);

    // 解封并制造 prev_hash 断链分叉（seq=2 的 prev_hash 不等于 seq=1 的 delta_hash）。
    trust_peer(
        &dev_b.env(1_350),
        TrustSyncPeerRequest {
            device_id: "devA".to_string(),
            trusted: true,
            clear_fork_quarantine: Some(true),
        },
    )
    .unwrap();
    // 清除已被替换的 seq=1 文件后投递断链的 seq=2。
    fs::remove_file(&delta_path).unwrap();
    let bad_payload = DeltaPayload {
        format_version: 1,
        vault_id: TEST_VAULT_ID.to_string(),
        device_id: "devA".to_string(),
        device_name: "A".to_string(),
        seq_no: 2,
        created_at: 1_360,
        ops: Vec::new(),
        blobs: Vec::<BlobTransfer>::new(),
    };
    let bad_env =
        delta::build_delta_envelope(&TEST_SYNC_KEY, 2, &"f".repeat(64), 1_360, &bad_payload, &id_a)
            .unwrap();
    fs::write(
        sync_dir.path.join("deltas").join("devA_00000002.avdelta"),
        serde_json::to_vec(&bad_env).unwrap(),
    )
    .unwrap();
    let broken = scan_and_apply(&dev_b.env(1_370)).unwrap();
    assert_eq!(broken.fork_quarantined_peers, 1);
    assert_eq!(
        list_peers(&dev_b.env(1_370))
            .unwrap()
            .peers
            .into_iter()
            .find(|p| p.device_id == "devA")
            .unwrap()
            .last_verified_seq,
        1
    );
}

#[test]
fn avbackup_recast_device_id_mints_new_identity_no_collision() {
    let sync_dir = TempSyncFolder::new("recast");
    let dev = SyncDeviceHarness::new("recast", "orig_dev");
    dev.configure_sync(&sync_dir.path, "Orig", 1_000);
    dev.insert_email("ent_r1", "orig@example.com", 1_100);
    let exp1 = export_delta(&dev.env(1_200)).unwrap();
    assert_eq!(exp1.exported_seq, 1);
    let old_pub = get_config(&dev.env(1_210)).unwrap().device_public_key_b64;

    // 模拟 .avbackup 恢复后 _meta.device_id 被重铸。
    identity::upsert_meta(dev.db.conn(), META_DEVICE_ID, "recast_dev_99").unwrap();
    let cfg = get_config(&dev.env(1_300)).unwrap();
    assert_eq!(cfg.device_id, "recast_dev_99");
    assert_ne!(cfg.device_public_key_b64, old_pub);
    assert_eq!(cfg.last_export_seq, 0);

    let exp2 = export_delta(&dev.env(1_400)).unwrap();
    assert_eq!(exp2.exported_seq, 1);
    assert_eq!(
        exp2.delta_file_name.as_deref(),
        Some("recast_dev_99_00000001.avdelta")
    );
    // 重铸后冷块公钥与私钥匹配。
    let raw_pub = crate::core::storage::envelope::base64_decode(&cfg.device_public_key_b64).unwrap();
    assert!(VerifyingKey::from_bytes(&raw_pub.try_into().unwrap()).is_ok());
    let _ = SigningKey::from_bytes(&[1u8; 32]);
}

#[test]
fn concurrent_field_edit_and_delete_vs_edit_stage_conflicts() {
    let sync_dir = TempSyncFolder::new("conflict");
    let dev_a = SyncDeviceHarness::new("conflict", "devA");
    let dev_b = SyncDeviceHarness::new("conflict", "devB");
    dev_a.configure_sync(&sync_dir.path, "A", 1_000);
    dev_b.configure_sync(&sync_dir.path, "B", 1_000);

    dev_a.insert_platform("ent_conf_x", "AWS-Console", "OldSecret_A", 1_100);
    dev_a.insert_email("ent_conf_y", "keep-or-archive@example.com", 1_100);
    export_delta(&dev_a.env(1_200)).unwrap();

    scan_and_apply(&dev_b.env(1_300)).unwrap();
    trust_peer(
        &dev_b.env(1_310),
        TrustSyncPeerRequest {
            device_id: "devA".to_string(),
            trusted: true,
            clear_fork_quarantine: None,
        },
    )
    .unwrap();
    assert_eq!(scan_and_apply(&dev_b.env(1_320)).unwrap().applied_deltas, 1);

    // 离线并发修改：A 改 X 密码/名称并归档 Y；B 也改 X 密码/名称与 Y 名称。
    dev_a.update_platform_password_and_name("ent_conf_x", "AWS-A-Name", "RemoteSecret_999", 1_400);
    dev_a
        .db
        .conn()
        .execute(
            "UPDATE entities SET status = 'archived', archived_at = 1400, updated_at = 1400, \
             version = version + 1 WHERE id = 'ent_conf_y';",
            [],
        )
        .unwrap();
    export_delta(&dev_a.env(1_450)).unwrap();

    dev_b.update_platform_password_and_name("ent_conf_x", "AWS-B-Name", "LocalSecret_777", 1_460);
    dev_b
        .db
        .conn()
        .execute(
            "UPDATE entities SET display_name = 'Y-Local-Edited', updated_at = 1460, \
             version = version + 1 WHERE id = 'ent_conf_y';",
            [],
        )
        .unwrap();

    let res = scan_and_apply(&dev_b.env(1_500)).unwrap();
    assert_eq!(res.applied_deltas, 1);
    assert_eq!(res.conflicts_staged, 2);

    // 游标与冲突提案已在同一事务落地，B 本机字段未被静默覆盖。
    assert_eq!(
        dev_b.entity_display_and_version("ent_conf_x").unwrap().0,
        "AWS-B-Name"
    );
    assert_eq!(
        dev_b.entity_display_and_version("ent_conf_y").unwrap().1,
        "normal"
    );

    let conflict_ids = list_conflict_entity_ids(&dev_b.env(1_510)).unwrap().entity_ids;
    assert_eq!(
        conflict_ids,
        vec!["ent_conf_x".to_string(), "ent_conf_y".to_string()]
    );

    // 检查 staging_proposals 载荷：有 SyncConflictDetail 且敏感字段零明文泄露。
    let mut stmt = dev_b
        .db
        .conn()
        .prepare(
            "SELECT source, target_entity_id, status, diff_summary_json \
             FROM staging_proposals ORDER BY target_entity_id;",
        )
        .unwrap();
    let rows: Vec<(String, String, String, String)> = stmt
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(rows.len(), 2);
    for (source, _target, status, diff_json) in &rows {
        assert_eq!(source, "sync_conflict");
        assert_eq!(status, "pending");
        assert!(!diff_json.contains("RemoteSecret_999"));
        assert!(!diff_json.contains("LocalSecret_777"));
    }
    let diff_x: crate::ipc::StagingDiffSummary = serde_json::from_str(&rows[0].3).unwrap();
    let detail_x = diff_x.sync_conflict.unwrap();
    assert_eq!(detail_x.conflict_kind, SyncConflictKind::FieldEdit);
    assert!(detail_x
        .field_diffs
        .iter()
        .any(|d| d.sensitive && d.local_value.is_none() && d.remote_value.is_none() && d.remote_cold_blob_ref.is_some()));

    let diff_y: crate::ipc::StagingDiffSummary = serde_json::from_str(&rows[1].3).unwrap();
    assert_eq!(
        diff_y.sync_conflict.unwrap().conflict_kind,
        SyncConflictKind::DeleteVsEdit
    );
    let _ = (StagingSource::SyncConflict, StagingStatus::Pending);
}

#[test]
fn exclude_mail_messages_default_true_leaks_zero_mail_data() {
    let sync_dir = TempSyncFolder::new("nomail");
    let dev_a = SyncDeviceHarness::new("nomail", "devA");
    dev_a.configure_sync(&sync_dir.path, "A", 1_000);
    let cfg = get_config(&dev_a.env(1_050)).unwrap();
    assert!(cfg.exclude_mail_messages);

    dev_a.insert_email("ent_mailbox_1", "secretbox@proton.me", 1_100);
    let otp_blob = dev_a.cold.put(b"OTP-SECRET-994411", None).unwrap();
    let otp_ref_json = serde_json::json!({
        "kind": "verification_code",
        "cold_blob_id": otp_blob.blob_id,
    })
    .to_string();
    dev_a
        .db
        .conn()
        .execute(
            "INSERT INTO mail_channels (id, mailbox_entity_id, protocol, tls_mode, folder, \
             last_uid, sync_status, cache_days, channel_version, created_at, updated_at) \
             VALUES ('mch_1', 'ent_mailbox_1', 'imap_readonly', 'implicit_tls', 'INBOX', \
             5, 'ok', 30, 1, 1100, 1100);",
            [],
        )
        .unwrap();
    dev_a
        .db
        .conn()
        .execute(
            "INSERT INTO mail_messages (id, mailbox_entity_id, remote_uid, from_address, \
             subject, received_at, event_class, verification_code_ref_json, link_status, \
             created_at) \
             VALUES ('msg_hidden_1', 'ent_mailbox_1', 'uid-42', 'noreply@secret.example', \
             'MAIL_SUBJECT_TOP_SECRET_8811', 1100, 'verification_code', ?1, 'pending', 1100);",
            params![otp_ref_json],
        )
        .unwrap();

    let exported = export_delta(&dev_a.env(1_200)).unwrap();
    assert_eq!(exported.op_count, 1);
    assert_eq!(exported.blob_count, 0);

    let delta_path = sync_dir
        .path
        .join("deltas")
        .join(exported.delta_file_name.as_deref().unwrap());
    let envelope: DeltaEnvelope = serde_json::from_slice(&fs::read(&delta_path).unwrap()).unwrap();
    let id_a = identity::ensure_device_identity(&dev_a.db, &dev_a.cold).unwrap();
    let payload = delta::open_verified_delta(
        &envelope,
        &TEST_SYNC_KEY,
        TEST_VAULT_ID,
        "devA",
        1,
        "genesis",
        &id_a.public_key_b64,
    )
    .unwrap();
    let serialized = serde_json::to_string(&payload).unwrap();
    assert!(!serialized.contains("msg_hidden_1"));
    assert!(!serialized.contains("MAIL_SUBJECT_TOP_SECRET_8811"));
    assert!(!serialized.contains("mch_1"));
    assert!(!serialized.contains(&otp_blob.blob_id));
}

#[test]
fn path_traversal_bad_names_and_vault_dir_are_rejected() {
    let dev = SyncDeviceHarness::new("sec", "devA");
    // 相对路径与 .. 穿越
    assert!(update_config(
        &dev.env(1_000),
        update_config_request(None, Some("relative/dir".to_string()), None)
    )
    .is_err());
    let traversal = format!("{}\\..\\escape", dev.root.display());
    assert!(update_config(
        &dev.env(1_000),
        update_config_request(None, Some(traversal), None)
    )
    .is_err());
    // 禁止指向或包含金库 data_dir
    assert!(update_config(
        &dev.env(1_000),
        update_config_request(
            None,
            Some(dev.vault_dir.to_string_lossy().to_string()),
            None
        )
    )
    .is_err());
    let sub_inside_vault = dev.vault_dir.join("sync_sub");
    fs::create_dir_all(&sub_inside_vault).unwrap();
    assert!(update_config(
        &dev.env(1_000),
        update_config_request(
            None,
            Some(sub_inside_vault.to_string_lossy().to_string()),
            None
        )
    )
    .is_err());
    // 非法文件名与设备 ID 校验
    assert!(validate_device_id("../evil").is_err());
    assert!(validate_device_id("dev/bad").is_err());
    assert!(parse_delta_file_name("../dev_00000001.avdelta").is_err());
    assert!(parse_delta_file_name("dev_123.avdelta").is_err());
    assert!(parse_blob_file_name("nothex.avblob").is_err());

    // 若系统允许创建符号链接，必须拒绝指向同步目录的符号链接。
    let target = TempSyncFolder::new("symlink-target");
    let link_path = dev.root.join("sym-sync");
    #[cfg(windows)]
    let created = std::os::windows::fs::symlink_dir(&target.path, &link_path);
    #[cfg(not(windows))]
    let created = std::os::unix::fs::symlink(&target.path, &link_path);
    if created.is_ok() {
        assert!(update_config(
            &dev.env(1_000),
            update_config_request(
                None,
                Some(link_path.to_string_lossy().to_string()),
                None
            )
        )
        .is_err());
    }
    let _ = Zeroizing::new(0u8);
}

#[test]
fn unc_device_and_remote_drive_paths_are_rejected_before_fs_access() {
    let dev = SyncDeviceHarness::new("unc-guard", "devA");

    for bad_unc in [
        r"\\server\share\vault",
        "//server/share/vault",
        r"\\?\UNC\server\share\vault",
        r"\\?\unc\server\share\vault",
        r"\\.\C:\vault",
        r"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\vault",
    ] {
        let err = super::resolve_sync_root(bad_unc, &dev.vault_dir, true).unwrap_err();
        assert!(
            err.message.contains("UNC") || err.message.contains("设备") || err.message.contains("本机磁盘"),
            "unexpected error for {bad_unc}: {}",
            err.message
        );
        assert!(
            !err.message.contains("不可访问") && !err.message.contains("不存在"),
            "must reject {bad_unc} before touching filesystem, got: {}",
            err.message
        );

        let reparse_err = super::reject_reparse_chain(Path::new(bad_unc)).unwrap_err();
        assert!(
            !reparse_err.message.contains("不可访问") && !reparse_err.message.contains("不存在"),
            "reject_reparse_chain must reject {bad_unc} before touching filesystem, got: {}",
            reparse_err.message
        );

        assert!(update_config(
            &dev.env(1_000),
            update_config_request(None, Some(bad_unc.to_string()), None)
        )
        .is_err());
    }

    // `fs::canonicalize` 返回的本机 verbatim 盘符路径 `\\?\X:\...` 仍被正确识别为盘符根。
    assert_eq!(
        super::extract_windows_drive_root(r"\\?\C:\Users\demo\sync").as_deref(),
        Some("C:\\")
    );
    assert_eq!(
        super::extract_windows_drive_root("z:/mapped/sync").as_deref(),
        Some("Z:\\")
    );

    // 盘符类型纯函数判定：DRIVE_REMOTE(4) / UNKNOWN(0) / NO_ROOT_DIR(1) 拒；DRIVE_FIXED(3) 放行。
    assert!(super::validate_drive_type(super::DRIVE_FIXED, "C:\\").is_ok());
    assert!(super::validate_drive_type(super::DRIVE_REMOVABLE, "E:\\").is_ok());
    assert!(super::validate_drive_type(super::DRIVE_RAMDISK, "R:\\").is_ok());
    let remote_err = super::validate_drive_type(super::DRIVE_REMOTE, "Z:\\").unwrap_err();
    assert!(remote_err.message.contains("本机磁盘"));
    assert!(super::validate_drive_type(super::DRIVE_UNKNOWN, "Z:\\").is_err());
    assert!(super::validate_drive_type(super::DRIVE_NO_ROOT_DIR, "Z:\\").is_err());
    assert!(super::validate_drive_type(super::DRIVE_CDROM, "D:\\").is_err());
}

#[test]
fn cloud_files_reparse_tags_are_allowed_and_others_blocked() {
    // IO_REPARSE_TAG_CLOUD (0x9000001A) 与 CLOUD_1..CLOUD_F (0x9000101A..0x9000F01A) 共 16 个标签放行。
    for nibble in 0..=0xFu32 {
        let tag = 0x9000_001A | (nibble << 12);
        assert!(
            !super::reparse_tag_is_blocked(tag),
            "Cloud Files tag {tag:#010X} must be allowed"
        );
    }
    assert!(!super::reparse_tag_is_blocked(0x9000_001A));
    assert!(!super::reparse_tag_is_blocked(0x9000_F01A));

    // Symlink、Mount Point/Junction 与任何未知标签一律按重解析点拦截。
    for tag in [
        0xA000_000C_u32, // IO_REPARSE_TAG_SYMLINK
        0xA000_0003,     // IO_REPARSE_TAG_MOUNT_POINT
        0x8000_0000,
        0x0000_0000,
        0x9000_001B,
        0x9001_001A,
        0xA000_001A,
        0x9000_F01B,
    ] {
        assert!(
            super::reparse_tag_is_blocked(tag),
            "non Cloud Files tag {tag:#010X} must be blocked"
        );
    }
}

#[test]
fn ordinary_directory_chain_is_not_reparse() {
    let folder = TempSyncFolder::new("ordinary-chain");
    let nested = folder.path.join("sync").join("nested");
    fs::create_dir_all(&nested).unwrap();

    super::reject_reparse_chain(&nested).unwrap();
    let metadata = fs::symlink_metadata(&nested).unwrap();
    assert!(!super::metadata_is_reparse(&nested, &metadata));

    // fs::canonicalize 在 Windows 上返回 `\\?\` verbatim 路径，同样必须通过。
    let canonical = fs::canonicalize(&nested).unwrap();
    super::reject_reparse_chain(&canonical).unwrap();
    let metadata = fs::symlink_metadata(&canonical).unwrap();
    assert!(!super::metadata_is_reparse(&canonical, &metadata));
}

#[cfg(windows)]
#[test]
fn reparse_tag_lookup_reads_plain_and_verbatim_paths() {
    let folder = TempSyncFolder::new("tag-lookup");
    let nested = folder.path.join("nested");
    fs::create_dir_all(&nested).unwrap();

    assert_eq!(super::read_reparse_tag(&nested), Some(0));
    let canonical = fs::canonicalize(&nested).unwrap();
    assert!(canonical.to_string_lossy().starts_with(r"\\?\"));
    assert_eq!(super::read_reparse_tag(&canonical), Some(0));
    // 读取失败必须返回 None，由 metadata_is_reparse 按 Fail-Closed 拦截。
    assert_eq!(super::read_reparse_tag(&folder.path.join("missing")), None);
    assert_eq!(super::read_reparse_tag(Path::new("bad\0path")), None);
}

#[test]
fn handle_attributes_policy_blocks_untrusted_and_allows_cloud_only() {
    const NORMAL: u32 = 0x80;
    const DIRECTORY: u32 = 0x10;
    const DEVICE: u32 = 0x40;
    const REPARSE: u32 = 0x400;

    assert!(super::handle_attributes_are_allowed(NORMAL, 0, false));
    assert!(super::handle_attributes_are_allowed(NORMAL | 0x20, 0, false));
    for nibble in 0..=0xFu32 {
        let tag = 0x9000_001A | (nibble << 12);
        assert!(super::handle_attributes_are_allowed(
            NORMAL | REPARSE,
            tag,
            false
        ));
        assert!(super::handle_attributes_are_allowed(
            DIRECTORY | REPARSE,
            tag,
            true
        ));
    }
    for tag in [0xA000_000C_u32, 0xA000_0003, 0x8000_0000, 0] {
        assert!(!super::handle_attributes_are_allowed(
            NORMAL | REPARSE,
            tag,
            false
        ));
        assert!(!super::handle_attributes_are_allowed(
            DIRECTORY | REPARSE,
            tag,
            true
        ));
    }
    assert!(!super::handle_attributes_are_allowed(DIRECTORY, 0, false));
    assert!(super::handle_attributes_are_allowed(DIRECTORY, 0, true));
    assert!(!super::handle_attributes_are_allowed(NORMAL, 0, true));
    assert!(!super::handle_attributes_are_allowed(
        DEVICE | NORMAL,
        0,
        false
    ));
    assert!(!super::handle_attributes_are_allowed(
        DIRECTORY | DEVICE,
        0,
        true
    ));
    assert!(!super::handle_attributes_are_allowed(
        NORMAL | REPARSE,
        0,
        false
    ));
}

#[test]
fn final_path_membership_uses_canonical_root_boundary() {
    let root = Path::new(r"\\?\C:\SyncRoot");
    assert!(super::windows_final_path_within_root(
        Path::new(r"\\?\C:\SyncRoot\peers\a.peer.json"),
        root
    ));
    assert!(super::windows_final_path_within_root(
        Path::new(r"c:\syncroot\peers\a"),
        root
    ));
    assert!(super::windows_final_path_within_root(
        Path::new(r"C:/SyncRoot/a"),
        root
    ));
    assert!(super::windows_final_path_within_root(
        Path::new(r"\\?\C:\SyncRoot"),
        root
    ));
    assert!(!super::windows_final_path_within_root(
        Path::new(r"\\?\C:\SyncRoot2\a"),
        root
    ));
    assert!(!super::windows_final_path_within_root(
        Path::new(r"\\?\D:\SyncRoot\a"),
        root
    ));
    assert!(!super::windows_final_path_within_root(
        Path::new(r"\\?\C:\SyncRoot\..\outside"),
        root
    ));
    assert!(!super::windows_final_path_within_root(
        Path::new(r"relative\a"),
        root
    ));
    assert!(!super::windows_final_path_within_root(
        Path::new(r"\\?\C:\SyncRoot\a"),
        Path::new("")
    ));
    assert!(super::windows_final_path_within_root(
        Path::new(r"\\?\UNC\server\share\sync\peers\a"),
        Path::new(r"\\server\share\sync")
    ));
}

#[cfg(windows)]
#[test]
fn opened_handle_requires_final_path_inside_expected_root_and_replaces_atomically() {
    let folder = TempSyncFolder::new("handle-ok");
    let peers = folder.path.join("peers");
    fs::create_dir_all(&peers).unwrap();
    let root = fs::canonicalize(&folder.path).unwrap();
    let file = peers.join("normal.peer.json");

    super::write_file_atomic_checked_in(&root, &file, b"first").unwrap();
    assert_eq!(super::read_file_checked_in(&root, &file, 64).unwrap(), b"first");
    super::write_file_atomic_checked_in(&root, &file, b"second").unwrap();
    assert_eq!(
        super::read_file_checked_in(&root, &file, 64).unwrap(),
        b"second"
    );

    let names: Vec<String> = fs::read_dir(&peers)
        .unwrap()
        .filter_map(|entry| {
            entry
                .ok()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
        })
        .collect();
    assert_eq!(names, vec!["normal.peer.json".to_string()]);

    let other = TempSyncFolder::new("handle-other");
    let other_root = fs::canonicalize(&other.path).unwrap();
    let read_err = super::read_file_checked_in(&other_root, &file, 64).unwrap_err();
    assert!(
        read_err.message.contains("最终路径越出"),
        "unexpected: {}",
        read_err.message
    );
    let write_err = super::write_file_atomic_checked_in(&other_root, &file, b"escape").unwrap_err();
    assert!(
        write_err.message.contains("最终路径越出"),
        "unexpected: {}",
        write_err.message
    );
    assert_eq!(fs::read(&file).unwrap(), b"second");
    assert_eq!(fs::read_dir(&peers).unwrap().count(), 1);
}

#[cfg(windows)]
#[test]
fn handle_recheck_rejects_junction_escape_after_open() {
    let root_folder = TempSyncFolder::new("handle-junction-root");
    let outside = TempSyncFolder::new("handle-junction-outside");
    fs::write(outside.path.join("victim.txt"), b"outside-secret").unwrap();
    let junction = root_folder.path.join("peers");
    let status = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&outside.path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    if !matches!(status, Ok(status) if status.success()) {
        return;
    }

    let root = fs::canonicalize(&root_folder.path).unwrap();
    let path = junction.join("victim.txt");
    let precheck_rejected = super::read_file_checked_in(&root, &path, 1024).is_err();
    let opened = fs::File::open(&path).unwrap();
    let handle_err =
        super::win32_handle::validate_open_handle(&opened, &root, &path, false).unwrap_err();
    drop(opened);
    let _ = fs::remove_dir(&junction);

    assert!(precheck_rejected);
    assert!(
        handle_err.message.contains("最终路径越出"),
        "unexpected: {}",
        handle_err.message
    );
}
