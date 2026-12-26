//! WO-GA-S0-01 · DB-28 黑盒端到端往返持久化与冷热分离隔离测试。
//!
//! 严格经 `anchor_vault_lib` 公开黑盒面覆盖真实 SQLCipher 加密库 + ColdStore `.avcb` 冷块全生命周期：
//! `open/unlock` -> Schema v12 守恒 -> 高敏密料落 `.avcb` 冷块并写入 `entities`（`attributes_json` 仅存 `SecretRef`）
//! + `profiles` / `essentials`（Wi-Fi） / `subscriptions`（年度 USD）
//! -> 定向轮换登录名与主密码冷块并写入 `field_history` -> 断言热表 `attributes_json` 与 `entities_fts` 零明文
//! -> `lock()` 释放会话 -> 重新 `open/unlock` -> `repo::get_entity` 与 SQLCipher 回读 100% 一致 + ColdStore 解密匹配 + GC 根集全覆盖。

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use anchor_vault_lib::{repo, VaultKeys, VaultRuntimeForTest};
use serde_json::{json, Value};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_vault_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "anchor_vault_db28_{tag}_{}_{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp vault dir");
    dir
}

fn sql_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

#[test]
fn db28_full_roundtrip_persistence_coldstore_separation_and_fts_zero_plaintext() {
    let dir = temp_vault_dir("roundtrip");
    let entity_id = "ent_db28_cloudflare_001";
    let pwd_v1 = "DB28_InitPass#9182!Zz";
    let pwd_v2 = "DB28_NextPass#4471!Qq";
    let totp_seed = "MZXW6YTBOI523456";
    let backup_json = r#"["DB28-CODE-1111","DB28-CODE-2222"]"#;
    let wifi_pass = "DB28_WifiPass#5566!Ww";

    let (pwd_v2_blob_id, totp_blob_id, bc_blob_id, wifi_blob_id) = {
        let keys = VaultKeys::load_or_create_dev(&dir).expect("load_or_create_dev");
        let rt = VaultRuntimeForTest::open_dev(&dir, keys).expect("open_dev session 1");

        let blobs = rt
            .with_session(|session| {
                // 1) 确认 Schema v12 守恒（禁升 v13）
                let schema_ver = session
                    .db
                    .query_i64("SELECT CAST(value AS INTEGER) FROM _meta WHERE key = 'schema_version';")
                    .expect("read schema_version");
                assert_eq!(schema_ver, 12, "WO-GA-S0-01 严禁升级 Schema v13");

                // 2) 高敏密料严格走 ColdStore 落 `.avcb` 加密冷块
                let pwd_blob_v1 = session
                    .cold
                    .put(pwd_v1.as_bytes(), Some("application/octet-stream"))
                    .expect("seal pwd v1");
                let pwd_blob_v2 = session
                    .cold
                    .put(pwd_v2.as_bytes(), Some("application/octet-stream"))
                    .expect("seal pwd v2");
                let totp_blob = session
                    .cold
                    .put(totp_seed.as_bytes(), Some("application/octet-stream"))
                    .expect("seal totp");
                let bc_blob = session
                    .cold
                    .put(backup_json.as_bytes(), Some("application/octet-stream"))
                    .expect("seal backup codes");
                let wifi_blob = session
                    .cold
                    .put(wifi_pass.as_bytes(), Some("text/plain"))
                    .expect("seal wifi password");

                // 3) 写入默认档案、平台账号（热表仅存 SecretRef）、日用 Wi-Fi 凭据与年度 USD 订阅
                let attrs_v1 = json!({
                    "kind": "platform_account",
                    "platform_name": "cloudflare",
                    "service_type": "cloud_servers",
                    "login_url": "dash.cloudflare.com",
                    "login_method": "password",
                    "handle": "infra-old@example.net",
                    "password_ref": {
                        "kind": "password",
                        "cold_blob_id": pwd_blob_v1.blob_id
                    },
                    "totp_secret_ref": {
                        "kind": "totp_secret",
                        "cold_blob_id": totp_blob.blob_id
                    },
                    "backup_codes_ref": {
                        "kind": "backup_codes",
                        "cold_blob_id": bc_blob.blob_id,
                        "hint": "2 codes"
                    },
                    "notes": "Edge DNS & Workers"
                })
                .to_string();

                let attrs_v2 = json!({
                    "kind": "platform_account",
                    "platform_name": "cloudflare",
                    "service_type": "cloud_servers",
                    "login_url": "dash.cloudflare.com",
                    "login_method": "password",
                    "handle": "infra-new@example.net",
                    "password_ref": {
                        "kind": "password",
                        "cold_blob_id": pwd_blob_v2.blob_id
                    },
                    "totp_secret_ref": {
                        "kind": "totp_secret",
                        "cold_blob_id": totp_blob.blob_id
                    },
                    "backup_codes_ref": {
                        "kind": "backup_codes",
                        "cold_blob_id": bc_blob.blob_id,
                        "hint": "2 codes"
                    },
                    "notes": "Edge DNS & Workers"
                })
                .to_string();

                let tags_json = json!(["infra", "_v6:pl=cloudflare", "_v6:p=prf_db28"]).to_string();
                let old_pwd_ref_json = json!({
                    "kind": "password",
                    "cold_blob_id": pwd_blob_v1.blob_id
                })
                .to_string();
                let new_pwd_ref_json = json!({
                    "kind": "password",
                    "cold_blob_id": pwd_blob_v2.blob_id
                })
                .to_string();

                let setup_sql = format!(
                    "BEGIN IMMEDIATE;
                     INSERT OR REPLACE INTO profiles
                       (id, name, is_default, default_currency, accent_color, ext_fields_json, created_at, updated_at)
                     VALUES ('prf_db28', '主档案', 1, 'USD', '#D4B476', '{{}}', '1780000000000', '1780000000000');

                     INSERT INTO entities
                       (id, entity_type, display_name, region_code, status, attributes_json, risk_json, tags_json, created_at, updated_at, profile_id, service_domain, auth_method, lifecycle_status)
                     VALUES
                       ({eid}, 'platform_account', 'Cloudflare Edge', 'US', 'normal', {a1}, '[]', {tags}, 1780000000000, 1780000000000, 'prf_db28', 'infrastructure', 'password', 'active');

                     UPDATE entities
                       SET attributes_json = {a2}, updated_at = 1780000001000
                     WHERE id = {eid};

                     INSERT INTO field_history
                       (id, entity_id, field_path, old_value_masked, new_value_masked, old_value_ref_json, new_value_ref_json, change_source, actor, changed_at, note)
                     VALUES
                       ('fh_db28_1', {eid}, 'handle', 'infra-old@example.net', 'infra-new@example.net', NULL, NULL, 'manual_edit', 'human', 1780000001000, 'rotate login'),
                       ('fh_db28_2', {eid}, 'password_ref', NULL, NULL, {old_ref}, {new_ref}, 'manual_edit', 'human', 1780000001000, 'rotate pwd');

                     INSERT INTO essentials
                       (id, profile_id, kind, label, secret_value_enc, pinned_home, ssid, wifi_security, wifi_hidden)
                     VALUES
                       ('ess_db28_wifi', 'prf_db28', 'wifi', 'Lab Wi-Fi', '{wifi_enc}', 1, 'Lab5G', 'WPA', 1);

                     INSERT INTO subscriptions
                       (id, account_id, payment_method_id, cycle, amount_minor, currency, next_renewal_at, auto_renew, status)
                     VALUES
                       ('sub_db28_cf', {eid}, NULL, 'yearly', 24000, 'USD', '2027-12-24T00:00:00Z', 1, 'active');
                     COMMIT;",
                    eid = sql_quote(entity_id),
                    a1 = sql_quote(&attrs_v1),
                    a2 = sql_quote(&attrs_v2),
                    tags = sql_quote(&tags_json),
                    old_ref = sql_quote(&old_pwd_ref_json),
                    new_ref = sql_quote(&new_pwd_ref_json),
                    wifi_enc = format!("cold:{}", wifi_blob.blob_id),
                );
                session.db.execute_batch(&setup_sql).expect("seed db28 tx");

                let hist_cnt = session
                    .db
                    .query_i64(&format!(
                        "SELECT COUNT(*) FROM field_history WHERE entity_id = {};",
                        sql_quote(entity_id)
                    ))
                    .expect("count field_history");
                assert_eq!(hist_cnt, 2, "定向改登录名与密码必须写入 2 条 field_history");

                Ok((
                    pwd_blob_v2.blob_id,
                    totp_blob.blob_id,
                    bc_blob.blob_id,
                    wifi_blob.blob_id,
                ))
            })
            .expect("session 1 writes");

        // 4) 锁屏释放会话
        let lock_res = rt.lock();
        assert!(lock_res.locked, "lock() 必须成功释放会话");
        blobs
    };

    // 5) 重新解锁并全量回读校验
    let keys2 = VaultKeys::load_or_create_dev(&dir).expect("reload dev keys");
    let rt2 = VaultRuntimeForTest::open_dev(&dir, keys2).expect("open_dev session 2");

    rt2.with_session(|session| {
        let detail = repo::get_entity(&session.db, entity_id)?;
        let detail_json: Value =
            serde_json::to_value(&detail).expect("serialize EntityDetail");

        assert_eq!(detail_json["entity"]["display_name"], "Cloudflare Edge");
        assert_eq!(detail_json["entity"]["region_code"], "US");
        let attrs = &detail_json["entity"]["attributes"];
        assert_eq!(attrs["handle"], "infra-new@example.net");
        assert_eq!(attrs["login_url"], "dash.cloudflare.com");
        assert_eq!(attrs["notes"], "Edge DNS & Workers");
        assert_eq!(attrs["password_ref"]["cold_blob_id"], pwd_v2_blob_id);
        assert_eq!(attrs["totp_secret_ref"]["cold_blob_id"], totp_blob_id);
        assert_eq!(attrs["backup_codes_ref"]["cold_blob_id"], bc_blob_id);

        // 冷块解密与写入明文 100% 匹配
        let dec_pwd = String::from_utf8(session.cold.get(&pwd_v2_blob_id).expect("cold pwd")).unwrap();
        let dec_totp = String::from_utf8(session.cold.get(&totp_blob_id).expect("cold totp")).unwrap();
        let dec_bc = String::from_utf8(session.cold.get(&bc_blob_id).expect("cold bc")).unwrap();
        let dec_wifi = String::from_utf8(session.cold.get(&wifi_blob_id).expect("cold wifi")).unwrap();
        assert_eq!(dec_pwd, pwd_v2);
        assert_eq!(dec_totp, totp_seed);
        assert_eq!(dec_bc, backup_json);
        assert_eq!(dec_wifi, wifi_pass);

        // 磁盘加密冷块物理文件验证（兼容 cold/ 与分片子目录，同时校验冷块磁盘内容不含明文）
        let cold_dir = dir.join("cold");
        let mut cold_files = Vec::new();
        fn walk_cold(p: &std::path::Path, out: &mut Vec<PathBuf>) {
            for entry in fs::read_dir(p).expect("read cold dir") {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    walk_cold(&path, out);
                } else if path.is_file() {
                    out.push(path);
                }
            }
        }
        walk_cold(&cold_dir, &mut cold_files);
        assert!(
            cold_files.len() >= 4,
            "至少应存在 4 个加密冷块物理文件，实际 {}",
            cold_files.len()
        );
        for fpath in &cold_files {
            let bytes = fs::read(fpath).expect("read cold file");
            for secret in [pwd_v1, pwd_v2, totp_seed, "DB28-CODE-1111", wifi_pass] {
                assert!(
                    !bytes.windows(secret.len()).any(|w| w == secret.as_bytes()),
                    "冷块磁盘密文严禁出现明文: {secret}"
                );
            }
        }

        // 热表 attributes_json 与 entities_fts 零明文断言
        let raw_attrs = session
            .db
            .query_text(&format!(
                "SELECT attributes_json FROM entities WHERE id = {};",
                sql_quote(entity_id)
            ))
            .expect("query attributes_json");
        for secret in [pwd_v1, pwd_v2, totp_seed, "DB28-CODE-1111", wifi_pass] {
            assert!(!raw_attrs.contains(secret), "attributes_json 泄露明文: {secret}");
            let fts_hits = session
                .db
                .query_i64(&format!(
                    "SELECT COUNT(*) FROM entities_fts WHERE entities_fts MATCH {};",
                    sql_quote(&format!("\"{secret}\""))
                ))
                .unwrap_or(0);
            assert_eq!(fts_hits, 0, "entities_fts 泄露明文: {secret}");
        }

        // Wi-Fi essential 与年度 USD 订阅往返断言
        assert_eq!(
            session
                .db
                .query_text("SELECT kind || '|' || ssid || '|' || wifi_hidden FROM essentials WHERE id = 'ess_db28_wifi';")
                .expect("query essential"),
            "wifi|Lab5G|1"
        );
        let raw_ess_enc = session
            .db
            .query_text("SELECT secret_value_enc FROM essentials WHERE id = 'ess_db28_wifi';")
            .expect("query essential secret_value_enc");
        assert_eq!(raw_ess_enc, format!("cold:{wifi_blob_id}"));
        assert!(!raw_ess_enc.contains(wifi_pass));
        let restored_wifi = session
            .cold
            .get(&wifi_blob_id)
            .expect("reopen 后 ColdStore::get 必须完整还原 Wi-Fi 密码冷块");
        assert_eq!(
            String::from_utf8(restored_wifi).expect("wifi utf8"),
            wifi_pass,
            "重启解锁后 Wi-Fi 冷块明文必须逐字节一致"
        );
        assert_eq!(
            session
                .db
                .query_text("SELECT cycle || '|' || amount_minor || '|' || currency FROM subscriptions WHERE id = 'sub_db28_cf';")
                .expect("query subscription"),
            "yearly|24000|USD"
        );

        // 全根集 GC 必须保留全部新封存冷块
        let live_roots = repo::snapshots::collect_live_cold_blob_ids(&session.db)
            .expect("collect live roots");
        assert!(live_roots.contains(&pwd_v2_blob_id), "GC 根集必须覆盖 password_ref");
        assert!(live_roots.contains(&totp_blob_id), "GC 根集必须覆盖 totp_secret_ref");
        assert!(live_roots.contains(&bc_blob_id), "GC 根集必须覆盖 backup_codes_ref");
        assert!(
            live_roots.contains(&wifi_blob_id),
            "GC 根集必须覆盖 essentials.secret_value_enc 冷块指针"
        );
        Ok(())
    })
    .expect("session 2 verify");

    let _ = fs::remove_dir_all(&dir);
}
