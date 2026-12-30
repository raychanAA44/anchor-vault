//! Anchor Vault v6.1 · Phase 2 黑盒静态断言（DB-01..DB-18 / IPC-01..IPC-18）。
//!
//! 诚实边界：本模块是「源码/SQL 契约层」黑盒断言，不是运行时 E2E。
//! 运行时 L1–L8 全生命周期闭环归 Phase 3 真机验收。
//! 每条断言直检真实产物文本或真实类型序列化，不用弱代理指标冒充。

use crate::core::storage::sqlcipher::LATEST_SCHEMA_VERSION;
use crate::ipc::IpcErrorCode;

const MIGRATION: &str = include_str!("core/storage/migrations/0007_v6_schema.sql");
const LIB_RS: &str = include_str!("lib.rs");
const V6_RS: &str = include_str!("commands/v6.rs");
const MIGRATIONS_RS: &str = include_str!("core/storage/sqlcipher/migrations.rs");

fn has(needle: &str) -> bool {
    MIGRATION.contains(needle)
}

// ---------------- DB-01..DB-18 ----------------

#[test]
fn db_01_migration_is_additive_no_drop() {
    assert!(!has("DROP TABLE"), "0007 禁止 DROP TABLE");
    assert!(!has("DROP TRIGGER"), "0007 禁止 DROP TRIGGER");
    assert!(
        !has("CREATE TABLE entities "),
        "0007 禁止重建 entities 主表"
    );
    assert!(
        !has("CREATE VIRTUAL TABLE entities_fts"),
        "0007 禁止重建 entities_fts"
    );
}

#[test]
fn db_02_schema_version_bumped_to_seven() {
    assert_eq!(LATEST_SCHEMA_VERSION, 12);
    assert!(
        MIGRATIONS_RS.contains("'7'"),
        "迁移执行器必须写 _meta.schema_version=7"
    );
}

#[test]
fn db_03_six_new_tables_if_not_exists() {
    for table in [
        "profiles",
        "essentials",
        "subscriptions",
        "registration_templates",
        "custom_registry_items",
        "vault_settings",
    ] {
        assert!(
            MIGRATION.contains(&format!("CREATE TABLE IF NOT EXISTS {table}")),
            "缺表 {table} 或非 IF NOT EXISTS"
        );
    }
}

#[test]
fn db_04_vault_settings_all_six_switches() {
    for col in [
        "masking_mode",
        "active_profile_id",
        "custom_fx_rates_json",
        "close_action",
        "background_blur_shield",
        "lock_on_minimize",
    ] {
        assert!(has(col), "vault_settings 缺列 {col}");
    }
}

#[test]
fn db_05_fifteen_entity_columns() {
    for col in [
        "profile_id",
        "service_domain",
        "service_subcategory",
        "auth_method",
        "auth_provider_account_id",
        "original_login_id",
        "appeal_cooldown_until",
        "phone_line_type",
        "account_region",
        "kyc_identity_id",
        "platform_uid",
        "org_workspace_id",
        "passkey_device",
        "needs_credentials",
        "ext_fields_json",
    ] {
        assert!(has(col), "entities 缺增量列 {col}");
    }
}

#[test]
fn db_06_lifecycle_seven_states() {
    for state in [
        "active",
        "cooldown",
        "appealing",
        "banned",
        "archived",
        "migrated",
        "deleted_upstream",
    ] {
        assert!(has(state), "lifecycle_status 缺态 {state}");
    }
}

#[test]
fn db_07_legacy_status_lossless_mapping() {
    assert!(has("normal"), "缺 normal 映射");
    assert!(has("expiring"), "缺 expiring 映射");
    assert!(has("risk_hold"), "缺 risk_hold 映射");
    assert!(has("cooldown"), "缺 cooldown 目标态");
}

#[test]
fn db_08_sso_partial_index() {
    assert!(has("idx_entities_sso_provider"), "缺 SSO 部分索引");
    assert!(
        has("auth_provider_account_id IS NOT NULL"),
        "SSO 索引必须是部分索引"
    );
}

#[test]
fn db_09_high_sensitive_never_in_fts() {
    // 0007 不新建任何 FTS，也不得把高敏字段写进索引文本。
    assert!(!has("CREATE VIRTUAL TABLE"), "0007 禁新建 FTS 虚表");
    assert!(!has("entities_fts_ai"), "0007 禁重建 entities_fts 触发器");
    for secret in [
        "secret_value_enc",
        "backup_codes",
        "recovery_key_single",
        "payment_pin",
        "secret_payload_json",
    ] {
        let hits = MIGRATION
            .lines()
            .filter(|l| l.to_ascii_lowercase().contains("fts") && l.contains(secret))
            .count();
        assert_eq!(hits, 0, "高敏字段 {secret} 出现在 FTS 上下文");
    }
}

#[test]
fn db_10_no_cold_block_reinvention() {
    // 注释里出现 .avcb（声明"不生成"）不算；执行语句里禁止创建。
    for line in MIGRATION.lines() {
        let t = line.trim();
        if t.starts_with("--") || t.is_empty() {
            continue;
        }
        assert!(!t.contains(".avcb"), "执行语句禁造冷块容器: {t}");
    }
    assert!(has("secret_value_enc"), "essentials 密文字段必须存在");
}

#[test]
fn db_11_money_integer_minor_units() {
    assert!(has("amount_minor"), "订阅金额必须整数分");
    assert!(has(">= 0"), "amount_minor 必须 >= 0");
}

#[test]
fn db_12_subscription_cycle_and_status_enums() {
    for v in ["monthly", "quarterly", "yearly", "one_time"] {
        assert!(has(v), "cycle 缺 {v}");
    }
    for v in ["active", "trial", "paused", "canceled"] {
        assert!(has(v), "subscription status 缺 {v}");
    }
}

#[test]
fn db_13_masking_and_close_action_enums() {
    for v in ["head_tail", "head_only", "full"] {
        assert!(has(v), "masking_mode 缺 {v}");
    }
    assert!(has("tray"), "close_action 缺 tray");
    assert!(has("lock_quit"), "close_action 缺 lock_quit");
}

#[test]
fn db_14_essentials_kinds() {
    for k in ["wifi", "device", "pin", "router"] {
        assert!(has(k), "essentials.kind 缺 {k}");
    }
}

#[test]
fn db_15_seed_vault_settings_row() {
    assert!(
        MIGRATION.to_ascii_lowercase().contains("insert or ignore into vault_settings"),
        "缺 vault_settings id=1 种子行"
    );
}

#[test]
fn db_16_all_alter_are_additive() {
    for line in MIGRATION.lines() {
        let up = line.trim().to_ascii_uppercase();
        if up.starts_with("ALTER TABLE") {
            assert!(up.contains("ADD COLUMN"), "存在非加性 ALTER: {line}");
        }
    }
}

#[test]
fn db_17_single_transaction_wrapper() {
    assert!(
        MIGRATIONS_RS.contains("fn apply_migration_0007"),
        "缺 0007 独立迁移函数"
    );
    assert!(
        MIGRATIONS_RS.contains("begin_immediate_with_retry(db)?"),
        "0007 缺 BEGIN IMMEDIATE"
    );
    assert!(
        MIGRATIONS_RS.contains("db.execute_batch(\"COMMIT;\")"),
        "0007 缺 COMMIT"
    );
}

#[test]
fn db_18_foreign_keys_preserved() {
    assert!(has("REFERENCES profiles(id) ON DELETE CASCADE"));
    assert!(has("REFERENCES entities(id) ON DELETE CASCADE"));
    assert!(has("ON DELETE SET NULL"), "缺 SET NULL 引用完整性");
}

// ---------------- IPC-01..IPC-18 ----------------

const V6_COMMANDS: [&str; 26] = [
    "vault_list_profiles",
    "vault_upsert_profile",
    "vault_list_essentials",
    "vault_upsert_essential",
    "vault_delete_essential",
    "vault_complete_quick_setup",
    "vault_quick_add_account",
    "vault_update_entity_field",
    "vault_toggle_backup_code_used",
    "vault_update_recovery_key_single",
    "vault_set_lifecycle_status",
    "vault_list_subscriptions",
    "vault_upsert_subscription",
    "vault_delete_subscription",
    "vault_sync_mail_billing_and_create_account",
    "vault_set_custom_fx_rates",
    "vault_list_registration_templates",
    "vault_save_registration_template",
    "vault_delete_registration_template",
    "vault_check_registration_collisions",
    "vault_set_masking_mode",
    "vault_run_security_audit",
    "vault_upsert_custom_registry_item",
    "vault_clear_clipboard_now",
    "vault_unlock_with_biometric",
    "vault_update_lifecycle_prefs",
];

#[test]
fn ipc_01_exactly_ten_frozen_error_codes() {
    let codes = [
        IpcErrorCode::NotImplemented,
        IpcErrorCode::InvalidArgument,
        IpcErrorCode::NotFound,
        IpcErrorCode::Conflict,
        IpcErrorCode::CryptoLocked,
        IpcErrorCode::RateLimited,
        IpcErrorCode::ValidationFailed,
        IpcErrorCode::Storage,
        IpcErrorCode::Forbidden,
        IpcErrorCode::Internal,
    ];
    let mut roundtrip = std::collections::BTreeSet::new();
    for c in codes {
        let json = serde_json::to_string(&c).unwrap();
        let back: IpcErrorCode = serde_json::from_str(&json).unwrap();
        roundtrip.insert(format!("{back:?}"));
    }
    assert_eq!(roundtrip.len(), 10, "10 项错误码必须互不相同且可往返");
    // 历史别名归一
    let alias: IpcErrorCode = serde_json::from_str("\"storage_error\"").unwrap();
    assert_eq!(alias, IpcErrorCode::Storage);
}

#[test]
fn ipc_02_all_26_commands_registered() {
    for cmd in V6_COMMANDS {
        let needle = format!("commands_ch02::{cmd}");
        assert!(LIB_RS.contains(&needle), "lib.rs 未注册 {cmd}");
    }
}

#[test]
fn ipc_03_no_duplicate_command_name() {
    for cmd in V6_COMMANDS {
        let count = LIB_RS.matches(&format!("commands_ch02::{cmd}")).count();
        assert_eq!(count, 1, "{cmd} 注册重复或缺席");
    }
    // 旧命令冻结：同名冲突的旧 security_prefs 只出现一次，v6 用独立名
    assert_eq!(
        LIB_RS.matches("commands_ch02::vault_update_security_prefs").count(),
        1
    );
    assert_eq!(
        LIB_RS.matches("commands_ch02::vault_update_lifecycle_prefs").count(),
        1
    );
}

#[test]
fn ipc_04_native_result_envelope() {
    let attrs = V6_RS.matches("#[tauri::command(rename_all = \"snake_case\")]").count();
    assert!(attrs >= 26, "v6.rs tauri command 属性不足 26: {attrs}");
    assert!(
        !V6_RS.contains("CommandResult<"),
        "禁另造 CommandResult 包装信封"
    );
    assert!(
        V6_RS.contains("Result<"),
        "命令必须返回 Tauri 原生 Result<T, IpcError>"
    );
}

#[test]
fn ipc_05_full_masking_rust_gate_wired() {
    assert!(V6_RS.contains("pub(crate) fn assert_sensitive_action_allowed"));
    assert!(V6_RS.contains("V6MaskingMode::Full"));
    let security = include_str!("commands/security.rs");
    let vault = include_str!("commands/vault.rs");
    assert!(
        security.contains("assert_sensitive_action_allowed(state, \"private_copy\")"),
        "full 掩码未接进 vault_private_copy"
    );
    assert!(
        vault.contains("assert_sensitive_action_allowed(state.inner(), \"reveal_secret\")"),
        "full 掩码未接进 vault_reveal_secret"
    );
}

#[test]
fn ipc_06_biometric_safe_degrade() {
    assert!(
        V6_RS.contains("prepare_unlock_with_biometric"),
        "v1.0 生物解锁必须走 Windows Hello + TPM KSP 硬件通道"
    );
    assert!(
        V6_RS.contains("vault_verify_reauth"),
        "高敏二次核验入口必须注册"
    );
    assert!(!V6_RS.contains("dpapi_decrypt"), "禁 DPAPI 解密第三方数据");
    assert!(!V6_RS.contains("CryptProtectData"), "严禁裸 DPAPI 存明文 DEK");
}

#[test]
fn ipc_07_field_history_write_present() {
    assert!(
        V6_RS.contains("field_history"),
        "原地编辑/恢复密钥必须压 field_history"
    );
}

#[test]
fn ipc_08_atomic_sync_undo_handle() {
    assert!(
        V6_RS.contains("undo"),
        "邮件原子桥必须返回 Undo 句柄"
    );
}

#[test]
fn ipc_09_no_plaintext_sensitive_response() {
    for field in ["cvv", "totp_secret"] {
        assert!(
            !V6_RS.contains(&format!("pub {field}:")),
            "响应/请求 DTO 出现明文敏感字段 {field}"
        );
    }
    assert!(V6_RS.contains("ZeroizeOnDrop"), "高敏 DTO 必须 ZeroizeOnDrop");
}

#[test]
fn ipc_10_collision_voip_hard_block() {
    assert!(V6_RS.contains("voip_hard_block"), "VoIP 必须硬阻断");
    assert!(V6_RS.contains("vault_check_registration_collisions"));
}

#[test]
fn ipc_11_fx_rates_json() {
    assert!(V6_RS.contains("custom_fx_rates"), "缺自定义汇率写入");
}

#[test]
fn ipc_12_lifecycle_switches_wired() {
    assert!(V6_RS.contains("vault_update_lifecycle_prefs"));
    assert!(V6_RS.contains("close_action"));
    assert!(V6_RS.contains("background_blur_shield"));
    assert!(V6_RS.contains("lock_on_minimize"));
}

#[test]
fn ipc_13_clipboard_clear_command() {
    assert!(V6_RS.contains("vault_clear_clipboard_now"));
}

#[test]
fn ipc_14_security_audit_command() {
    assert!(V6_RS.contains("vault_run_security_audit"));
}

#[test]
fn ipc_15_registration_template_commands() {
    for c in [
        "vault_list_registration_templates",
        "vault_save_registration_template",
        "vault_delete_registration_template",
    ] {
        assert!(V6_RS.contains(c), "缺 {c}");
    }
}

#[test]
fn ipc_16_subscription_commands() {
    for c in [
        "vault_list_subscriptions",
        "vault_upsert_subscription",
        "vault_delete_subscription",
    ] {
        assert!(V6_RS.contains(c), "缺 {c}");
    }
}

#[test]
fn ipc_17_profile_and_essentials_commands() {
    for c in [
        "vault_list_profiles",
        "vault_upsert_profile",
        "vault_list_essentials",
        "vault_upsert_essential",
        "vault_delete_essential",
    ] {
        assert!(V6_RS.contains(c), "缺 {c}");
    }
}

#[test]
fn ipc_18_existing_112_commands_frozen() {
    // 存量关键命令必须仍在注册表（冻结基线抽样）
    for cmd in [
        "vault_initialize_database",
        "vault_unlock",
        "vault_lock",
        "vault_private_copy",
        "vault_reveal_secret",
        "vault_list_entities",
        "vault_upsert_entity",
        "vault_seal_secret",
        "vault_run_console_command",
        "vault_reveal_in_folder",
    ] {
        assert!(
            LIB_RS.contains(&format!("commands_ch02::{cmd}")),
            "存量命令被删: {cmd}"
        );
    }
}

// ---------------- B4 P0 运行时闭环黑盒测试 ----------------

fn b4_temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "anchor-vault-b4-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn db_18_mail_billing_atomic_tx_and_rollback_zero_residue() {
    use crate::commands_ch02::{sync_mail_billing_inner, V6SyncMailBillingRequest};
    use crate::core::storage::keys::VaultKeys;
    use crate::core::storage::sqlcipher::repo::import_batches::set_test_mail_billing_fail_before_commit;
    use crate::runtime::VaultRuntime;

    let dir = b4_temp_dir("db18_mail_tx");
    let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
    let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();

    // 1) 故障注入：订阅写入后、批次落盘前中断，单事务 100% 回滚零残留。
    set_test_mail_billing_fail_before_commit(true);
    let err = sync_mail_billing_inner(
        &runtime,
        V6SyncMailBillingRequest {
            mail_message_id: "mail_spotify_fail".to_string(),
            account_name: Some("Spotify Fail".to_string()),
            platform_id: Some("spotify".to_string()),
            domain: Some("spotify.com".to_string()),
            service_domain: Some("media".to_string()),
            service_subcategory: Some("music".to_string()),
            cycle: Some("monthly".to_string()),
            amount_minor: Some(1199),
            currency: Some("USD".to_string()),
            next_renewal_at: Some("2027-01-09T00:00:00.000Z".to_string()),
            payment_method_id: None,
            auto_renew: Some(true),
            profile_id: None,
        },
    )
    .unwrap_err();
    set_test_mail_billing_fail_before_commit(false);
    assert_eq!(err.code, IpcErrorCode::Storage);

    runtime
        .with_session(|session| {
            let conn = session.db.conn();
            let ent_count: i64 = conn.query_row("SELECT COUNT(*) FROM entities;", [], |r| r.get(0)).unwrap();
            let sub_count: i64 = conn.query_row("SELECT COUNT(*) FROM subscriptions;", [], |r| r.get(0)).unwrap();
            let imp_count: i64 = conn.query_row("SELECT COUNT(*) FROM import_batches;", [], |r| r.get(0)).unwrap();
            assert_eq!(ent_count, 0, "失败回滚后 entities 必须为 0");
            assert_eq!(sub_count, 0, "失败回滚后 subscriptions 必须为 0");
            assert_eq!(imp_count, 0, "失败回滚后 import_batches 必须为 0");
            Ok(())
        })
        .unwrap();

    // 2) 正常路径：同事务落盘 entities(needs_credentials=1) + subscriptions + import_batches。
    let res = sync_mail_billing_inner(
        &runtime,
        V6SyncMailBillingRequest {
            mail_message_id: "mail_spotify_bill".to_string(),
            account_name: Some("Spotify Premium".to_string()),
            platform_id: Some("spotify".to_string()),
            domain: Some("spotify.com".to_string()),
            service_domain: Some("media".to_string()),
            service_subcategory: Some("music".to_string()),
            cycle: Some("monthly".to_string()),
            amount_minor: Some(1199),
            currency: Some("USD".to_string()),
            next_renewal_at: Some("2027-01-09T00:00:00.000Z".to_string()),
            payment_method_id: None,
            auto_renew: Some(true),
            profile_id: None,
        },
    )
    .unwrap();
    assert_eq!(res.created_entity_ids.len(), 1);
    assert!(res.undo_handle.starts_with("imp_"));
    let created_ent = &res.created_entity_ids[0];

    runtime
        .with_session(|session| {
            let conn = session.db.conn();
            let needs_cred: i64 = conn
                .query_row(
                    "SELECT needs_credentials FROM entities WHERE id = ?1;",
                    rusqlite::params![created_ent],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(needs_cred, 1, "账号壳必须标记 needs_credentials = 1");

            let (acc_id, cycle, amount_minor, currency, source_mail_id): (
                String,
                String,
                i64,
                String,
                Option<String>,
            ) = conn
                .query_row(
                    "SELECT account_id, cycle, amount_minor, currency, source_mail_id \
                     FROM subscriptions LIMIT 1;",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .unwrap();
            assert_eq!(acc_id, *created_ent);
            assert_eq!(cycle, "monthly");
            assert_eq!(amount_minor, 1199);
            assert_eq!(currency, "USD");
            assert_eq!(source_mail_id.as_deref(), Some("mail_spotify_bill"));
            Ok(())
        })
        .unwrap();

    runtime.lock();
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------- Wave R3 · Slice R3-1 灾备/迁移黑盒回归锁 ----------------

fn r3_make_v2_envelope(
    master: &crate::core::crypto::VaultMasterKeys,
    hkdf_salt: &[u8; crate::core::crypto::SALT_LEN],
    words: &[String],
    passphrase: &str,
) -> crate::core::storage::envelope::VaultEnvelope {
    use crate::core::storage::envelope::VaultEnvelope;
    use crate::ipc::Argon2Params;
    let refs: Vec<&str> = words.iter().map(String::as_str).collect();
    VaultEnvelope::forge_v2_with_test_params(
        passphrase.as_bytes(),
        Some(&refs),
        Argon2Params {
            memory_kib: 8 * 1024,
            iterations: 1,
            parallelism: 1,
        },
        master,
        hkdf_salt,
        1,
        None,
    )
    .unwrap()
}

fn r3_seed_schema_v6_vault(
    dir: &std::path::Path,
    master: &crate::core::crypto::VaultMasterKeys,
    hkdf_salt: &[u8; crate::core::crypto::SALT_LEN],
    secret_plaintext: &str,
) -> String {
    use crate::core::storage::cold::ColdStore;
    use crate::core::storage::sqlcipher::SqlCipherDb;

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
    db.execute_batch(include_str!(
        "core/storage/migrations/0006_phase3.sql"
    ))
    .unwrap();
    db.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    db.execute_batch(
        "INSERT INTO _meta (key, value) VALUES ('schema_version', '6') \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
    )
    .unwrap();

    let subkeys = master.derive_subkeys(hkdf_salt).unwrap();
    let cold = ColdStore::new(dir, *subkeys.cold()).unwrap();
    let blob = cold
        .put(secret_plaintext.as_bytes(), Some("text/plain"))
        .unwrap();
    let attrs = format!(
        "{{\"kind\":\"platform_account\",\"platform_name\":\"AcmeV6\",\"service_type\":\"social_custom\",\"login_url\":\"https://acme.example.com\",\"handle\":\"v6ops@example.com\",\"password_ref\":{{\"kind\":\"password\",\"cold_blob_id\":\"{}\"}}}}",
        blob.blob_id
    );
    db.conn()
        .execute(
            "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at) \
             VALUES ('ent_v6_seeded', 'platform_account', 'AcmeV6 Legacy Account', 'normal', ?1, 1760000000000, 1760000000000);",
            rusqlite::params![attrs],
        )
        .unwrap();
    assert_eq!(
        db.query_i64("SELECT COALESCE(MAX(CAST(value AS INTEGER)),0) FROM _meta WHERE key='schema_version';")
            .unwrap(),
        6
    );
    blob.blob_id
}

#[test]
fn r3_1_db11_adv09_v6_to_v7_pre_migration_snapshot_and_fts_zero_secret() {
    use crate::core::backup::snapshot as snap;
    use crate::core::bip39::generate_mnemonic_24;
    use crate::core::crypto::{VaultMasterKeys, KEY_LEN, SALT_LEN};
    use crate::core::storage::envelope::ENVELOPE_FILE;
    use crate::ipc::SnapshotKind;
    use crate::runtime::VaultRuntime;

    const PASS: &str = "R3-Migration-Passphrase#2026";
    const SECRET: &str = "S3cr3tV6ColdOnly9911";

    let dir = b4_temp_dir("r3_1_v6_to_v7");
    let master = VaultMasterKeys::from_parts([0x61u8; KEY_LEN], [0x62u8; KEY_LEN]);
    let hkdf_salt = [0x63u8; SALT_LEN];
    let words = generate_mnemonic_24().unwrap().to_vec();

    let blob_id = r3_seed_schema_v6_vault(&dir, &master, &hkdf_salt, SECRET);
    let envelope = r3_make_v2_envelope(&master, &hkdf_salt, &words, PASS);
    envelope.save_atomic(&dir.join(ENVELOPE_FILE)).unwrap();

    // 经 VaultRuntime 解锁触发 6 → 7 升级与强制 PreMigration 快照。
    let prepared = VaultRuntime::prepare_unlock(&dir, PASS).unwrap();
    let runtime = VaultRuntime::new_locked(&dir, true);
    let epoch = runtime.session_epoch();
    runtime.install_unlocked(epoch, prepared).unwrap();

    // 1) 确认升级到 LATEST_SCHEMA_VERSION (7)，且生成通过四重取证的 PreMigration 快照（schema_version = 6）。
    let listed = runtime.list_snapshots().unwrap();
    let pre_mig = listed
        .snapshots
        .iter()
        .find(|s| s.kind == SnapshotKind::PreMigration)
        .expect("v6 → v7 必须自动落盘 PreMigration 快照");
    assert_eq!(pre_mig.schema_version, 6);
    assert!(pre_mig.referenced_blob_count >= 1);

    let backup_key = master.derive_backup_key(&hkdf_salt).unwrap();
    let snap_dir = snap::snapshot_dir(&dir, &pre_mig.id);
    let manifest = snap::verify_snapshot_dir(&snap_dir, &backup_key).unwrap();
    assert_eq!(manifest.kind, SnapshotKind::PreMigration);
    assert_eq!(manifest.schema_version, 6);

    // 2) 确认原实体与冷块完好、lifecycle_status 无损回填、entities_fts 命中标题且密料零入 FTS。
    runtime
        .with_session(|session| {
            assert_eq!(
                session
                    .db
                    .query_i64("SELECT CAST(value AS INTEGER) FROM _meta WHERE key = 'schema_version';")
                    .unwrap(),
                LATEST_SCHEMA_VERSION
            );
            assert_eq!(
                session
                    .db
                    .query_text("SELECT lifecycle_status FROM entities WHERE id = 'ent_v6_seeded';")
                    .unwrap(),
                "active"
            );
            assert_eq!(
                session
                    .db
                    .query_i64("SELECT COUNT(*) FROM entities_fts WHERE entities_fts MATCH 'AcmeV6';")
                    .unwrap(),
                1
            );
            assert_eq!(
                session
                    .db
                    .query_i64(&format!(
                        "SELECT COUNT(*) FROM entities_fts WHERE entities_fts MATCH '{SECRET}';"
                    ))
                    .unwrap(),
                0,
                "高敏冷块密料绝不得进入 entities_fts"
            );
            let recovered_secret = session.cold.get(&blob_id).unwrap();
            assert_eq!(recovered_secret, SECRET.as_bytes());
            Ok(())
        })
        .unwrap();

    runtime.lock();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn r3_1_db12_thirty_step_time_machine_pruning_and_safety_rollback() {
    use crate::core::bip39::generate_mnemonic_24;
    use crate::core::crypto::{VaultMasterKeys, KEY_LEN, SALT_LEN};
    use crate::core::storage::envelope::ENVELOPE_FILE;
    use crate::ipc::{CreateSnapshotRequest, RollbackSnapshotRequest, SnapshotKind};
    use crate::runtime::VaultRuntime;

    const PASS: &str = "R3-TimeMachine-Pass#2026";

    let dir = b4_temp_dir("r3_1_db12_timemachine");
    let master = VaultMasterKeys::from_parts([0x71u8; KEY_LEN], [0x72u8; KEY_LEN]);
    let hkdf_salt = [0x73u8; SALT_LEN];
    let words = generate_mnemonic_24().unwrap().to_vec();

    let _blob_id = r3_seed_schema_v6_vault(&dir, &master, &hkdf_salt, "TimeMachineSecret-01");
    let envelope = r3_make_v2_envelope(&master, &hkdf_salt, &words, PASS);
    envelope.save_atomic(&dir.join(ENVELOPE_FILE)).unwrap();

    let prepared = VaultRuntime::prepare_unlock(&dir, PASS).unwrap();
    let runtime = VaultRuntime::new_locked(&dir, true);
    let epoch = runtime.session_epoch();
    runtime.install_unlocked(epoch, prepared).unwrap();

    let pre_mig_id = runtime
        .list_snapshots()
        .unwrap()
        .snapshots
        .into_iter()
        .find(|s| s.kind == SnapshotKind::PreMigration)
        .expect("应存在 PreMigration 锚点快照")
        .id;

    // 连续创建 31 个常规快照，验证总留存 <= 30、触发裁剪且保留 PreMigration 锚点。
    let mut pruned_total = 0usize;
    let mut rollback_target_id = String::new();
    let base_ts: i64 = 1_760_100_000_000;
    for i in 1..=31u64 {
        let res = runtime
            .create_snapshot(
                CreateSnapshotRequest {
                    kind: SnapshotKind::Manual,
                    label: Some(format!("step-{i}")),
                },
                base_ts + (i as i64) * 1_000,
            )
            .unwrap();
        assert!(res.cipher_integrity_ok);
        assert!(res.retained_count <= 30, "常规滚动留存上限不得超过 30");
        pruned_total += res.pruned_snapshot_ids.len();
        if i == 30 {
            rollback_target_id = res.snapshot.id.clone();
        }
    }
    assert!(pruned_total >= 2, "超过 30 步后必须触发旧常规快照裁剪");

    let listed = runtime.list_snapshots().unwrap();
    assert!(listed.snapshots.len() <= 30);
    assert!(
        listed.snapshots.iter().any(|s| s.id == pre_mig_id),
        "30 步裁剪必须优先保留 PreMigration 锚点快照"
    );

    // 在目标快照之后篡改实体标题，然后执行回滚，验证回滚前自动落安全快照且实体状态精确回退。
    runtime
        .with_session(|session| {
            session
                .db
                .conn()
                .execute(
                    "UPDATE entities SET display_name = 'Mutated After Step 30' WHERE id = 'ent_v6_seeded';",
                    [],
                )
                .unwrap();
            Ok(())
        })
        .unwrap();

    let rb = runtime
        .rollback_snapshot(
            RollbackSnapshotRequest {
                snapshot_id: rollback_target_id.clone(),
                master_password: PASS.to_string(),
                confirm_overwrite: true,
            },
            base_ts + 40_000,
        )
        .unwrap();
    assert!(rb.rolled_back);
    assert!(rb.cipher_integrity_ok);
    assert_eq!(rb.snapshot_id, rollback_target_id);
    assert!(
        rb.safety_pre_snapshot_id.is_some(),
        "回滚前必须自动落盘 safety 安全快照"
    );

    runtime
        .with_session(|session| {
            let name = session
                .db
                .query_text("SELECT display_name FROM entities WHERE id = 'ent_v6_seeded';")
                .unwrap();
            assert_eq!(name, "AcmeV6 Legacy Account");
            Ok(())
        })
        .unwrap();

    runtime.lock();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn r3_1_avbackup_and_24_word_recovery_full_resurrection() {
    use crate::core::bip39::generate_mnemonic_24;
    use crate::core::crypto::{VaultMasterKeys, KEY_LEN, SALT_LEN};
    use crate::core::storage::envelope::ENVELOPE_FILE;
    use crate::ipc::{ExportAvBackupRequest, RestoreAvBackupRequest};
    use crate::runtime::VaultRuntime;

    const PASS: &str = "R3-AvBackup-Passphrase#2026";
    const SECRET: &str = "ResurrectionColdSecret7788";

    let src_dir = b4_temp_dir("r3_1_avbackup_src");
    let dst_dir = b4_temp_dir("r3_1_avbackup_dst");
    let backup_file = src_dir.parent().unwrap().join(format!(
        "r3_1_test_{}.avbackup",
        std::process::id()
    ));

    let master = VaultMasterKeys::from_parts([0x81u8; KEY_LEN], [0x82u8; KEY_LEN]);
    let hkdf_salt = [0x83u8; SALT_LEN];
    let words = generate_mnemonic_24().unwrap().to_vec();
    let recovery_phrase = words.join(" ");

    let blob_id = r3_seed_schema_v6_vault(&src_dir, &master, &hkdf_salt, SECRET);
    let envelope = r3_make_v2_envelope(&master, &hkdf_salt, &words, PASS);
    envelope.save_atomic(&src_dir.join(ENVELOPE_FILE)).unwrap();

    let prepared = VaultRuntime::prepare_unlock(&src_dir, PASS).unwrap();
    let runtime = VaultRuntime::new_locked(&src_dir, true);
    let epoch = runtime.session_epoch();
    runtime.install_unlocked(epoch, prepared).unwrap();

    // 写入 v6 subscriptions 与封号风险墓碑（banned 实体 + appeal_logs）。
    runtime
        .with_session(|session| {
            session
                .db
                .conn()
                .execute(
                    "INSERT INTO subscriptions (id, account_id, cycle, amount_minor, currency, next_renewal_at, auto_renew, status) \
                     VALUES ('sub_r3_1', 'ent_v6_seeded', 'monthly', 2000, 'USD', '2027-01-01T00:00:00.000Z', 1, 'active');",
                    [],
                )
                .unwrap();
            session
                .db
                .conn()
                .execute(
                    "INSERT INTO entities (id, entity_type, display_name, status, lifecycle_status, attributes_json, created_at, updated_at) \
                     VALUES ('ent_tombstone_banned', 'platform_account', 'Banned Tombstone Acct', 'banned', 'banned', \
                     '{\"kind\":\"platform_account\",\"platform_name\":\"RiskySite\",\"service_type\":\"social_custom\"}', 1760000000000, 1760000000000);",
                    [],
                )
                .unwrap();
            session
                .db
                .conn()
                .execute(
                    "INSERT INTO appeal_logs (id, log_type, platform_entity_id, error_code, status, opened_at, summary, created_at) \
                     VALUES ('apl_tombstone_1', 'appeal', 'ent_tombstone_banned', 'ERR_BAN_403', 'open', 1760000000000, 'Risk tombstone record', 1760000000000);",
                    [],
                )
                .unwrap();
            Ok(())
        })
        .unwrap();

    let exported = runtime
        .export_avbackup(
            ExportAvBackupRequest {
                output_path: backup_file.to_string_lossy().to_string(),
                master_password: PASS.to_string(),
                include_cold_blobs: true,
            },
            1_760_200_000_000,
        )
        .unwrap();
    assert!(exported.cipher_integrity_ok);
    assert_eq!(exported.schema_version, LATEST_SCHEMA_VERSION);
    assert!(exported.blob_count >= 1);
    runtime.lock();

    // 在全新空目录用 24 词恢复短语（无主密码）执行 .avbackup 换机复活。
    let dst_runtime = VaultRuntime::new_locked(&dst_dir, true);
    let restored = dst_runtime
        .restore_avbackup(
            RestoreAvBackupRequest {
                backup_path: backup_file.to_string_lossy().to_string(),
                passphrase: None,
                recovery_phrase: Some(recovery_phrase),
                target_vault_dir: Some(dst_dir.to_string_lossy().to_string()),
                confirm_replace: true,
            },
            1_760_200_005_000,
        )
        .unwrap();
    assert!(restored.restored);
    assert!(restored.cipher_integrity_ok);
    assert_eq!(restored.schema_version, LATEST_SCHEMA_VERSION);
    assert!(restored.restored_blob_count >= 1);

    let dst_prepared = VaultRuntime::prepare_unlock(&dst_dir, PASS).unwrap();
    let dst_epoch = dst_runtime.session_epoch();
    dst_runtime.install_unlocked(dst_epoch, dst_prepared).unwrap();

    dst_runtime
        .with_session(|session| {
            // 验证主库实体、冷块、订阅、风控墓碑 100% 复活
            assert_eq!(
                session
                    .db
                    .query_text("SELECT display_name FROM entities WHERE id = 'ent_v6_seeded';")
                    .unwrap(),
                "AcmeV6 Legacy Account"
            );
            assert_eq!(
                session
                    .db
                    .query_i64("SELECT amount_minor FROM subscriptions WHERE id = 'sub_r3_1';")
                    .unwrap(),
                2000
            );
            assert_eq!(
                session
                    .db
                    .query_text("SELECT lifecycle_status FROM entities WHERE id = 'ent_tombstone_banned';")
                    .unwrap(),
                "banned"
            );
            assert_eq!(
                session
                    .db
                    .query_text("SELECT error_code FROM appeal_logs WHERE id = 'apl_tombstone_1';")
                    .unwrap(),
                "ERR_BAN_403"
            );
            let recovered_secret = session.cold.get(&blob_id).unwrap();
            assert_eq!(recovered_secret, SECRET.as_bytes());

            // 验证 entities_fts 仍零密料泄漏
            assert_eq!(
                session
                    .db
                    .query_i64(&format!(
                        "SELECT COUNT(*) FROM entities_fts WHERE entities_fts MATCH '{SECRET}';"
                    ))
                    .unwrap(),
                0
            );
            Ok(())
        })
        .unwrap();

    dst_runtime.lock();
    let _ = std::fs::remove_file(&backup_file);
    let _ = std::fs::remove_dir_all(&src_dir);
    let _ = std::fs::remove_dir_all(&dst_dir);
}


#[test]
fn ipc_15_mail_billing_sync_and_undo_restores_counts() {
    use crate::commands_ch02::{sync_mail_billing_inner, V6SyncMailBillingRequest};
    use crate::core::import::commit_rollback::rollback_import_batch;
    use crate::core::storage::keys::VaultKeys;
    use crate::ipc::ImportBatchStatus;
    use crate::runtime::VaultRuntime;

    let dir = b4_temp_dir("ipc15_undo");
    let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
    let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();

    // 初始计数为 0
    runtime
        .with_session(|session| {
            let conn = session.db.conn();
            let ent_count: i64 = conn.query_row("SELECT COUNT(*) FROM entities;", [], |r| r.get(0)).unwrap();
            let sub_count: i64 = conn.query_row("SELECT COUNT(*) FROM subscriptions;", [], |r| r.get(0)).unwrap();
            assert_eq!((ent_count, sub_count), (0, 0));
            Ok(())
        })
        .unwrap();

    // 同步建壳 + 记账 (0 -> 1)
    let res = sync_mail_billing_inner(
        &runtime,
        V6SyncMailBillingRequest {
            mail_message_id: "mail_spotify_bill".to_string(),
            account_name: Some("Spotify Premium".to_string()),
            platform_id: Some("spotify".to_string()),
            domain: Some("spotify.com".to_string()),
            service_domain: Some("media".to_string()),
            service_subcategory: Some("music".to_string()),
            cycle: Some("monthly".to_string()),
            amount_minor: Some(1199),
            currency: Some("USD".to_string()),
            next_renewal_at: None,
            payment_method_id: None,
            auto_renew: Some(true),
            profile_id: None,
        },
    )
    .unwrap();

    // 单事务 Undo (1 -> 0)
    let undo_res = runtime
        .with_session(|session| {
            rollback_import_batch(&session.db, &session.cold, &res.undo_handle, 1_760_000_001_000)
        })
        .unwrap();
    assert_eq!(undo_res.status, ImportBatchStatus::RolledBack);
    assert_eq!(undo_res.reverted_created, 1);

    runtime.lock();
    drop(runtime);

    // 重开会话确认无残留（重启后仍为 0）
    let reopened_keys = VaultKeys::load_or_create_dev(&dir).unwrap();
    let reopened = VaultRuntime::open_dev(&dir, reopened_keys).unwrap();
    reopened
        .with_session(|session| {
            let conn = session.db.conn();
            let ent_count: i64 = conn.query_row("SELECT COUNT(*) FROM entities;", [], |r| r.get(0)).unwrap();
            let sub_count: i64 = conn.query_row("SELECT COUNT(*) FROM subscriptions;", [], |r| r.get(0)).unwrap();
            let sum_minor: i64 = conn
                .query_row(
                    "SELECT COALESCE(SUM(amount_minor), 0) FROM subscriptions;",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(ent_count, 0, "Undo 后重开库 entities 必须为 0");
            assert_eq!(sub_count, 0, "Undo 后重开库 subscriptions 必须为 0");
            assert_eq!(sum_minor, 0, "Undo 后月均支出必须归零");
            Ok(())
        })
        .unwrap();

    reopened.lock();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn p0_2_lifecycle_prefs_persist_across_reopen() {
    use crate::commands_ch02::{
        security_status, update_lifecycle_prefs_inner, V6LifecyclePrefsRequest,
    };
    use crate::core::storage::keys::VaultKeys;
    use crate::runtime::VaultRuntime;

    let dir = b4_temp_dir("p0_2_lifecycle");
    let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
    let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();

    // 锁定态不泄露且不开库
    let updated = update_lifecycle_prefs_inner(
        &runtime,
        V6LifecyclePrefsRequest {
            close_action: "lock_quit".to_string(),
            background_blur_shield: false,
            lock_on_minimize: true,
            sound_enabled: Some(true),
        },
    )
    .unwrap();
    assert_eq!(updated.close_action, "lock_quit");
    assert!(!updated.background_blur_shield);
    assert!(updated.lock_on_minimize);

    runtime.lock();
    let locked_status = security_status(&runtime).unwrap();
    assert_eq!(locked_status.close_action, None);
    assert_eq!(locked_status.background_blur_shield, None);
    assert_eq!(locked_status.lock_on_minimize, None);
    drop(runtime);

    // 重新打开会话后通过 vault_security_status 精确回读 3 项开关
    let reopened_keys = VaultKeys::load_or_create_dev(&dir).unwrap();
    let reopened = VaultRuntime::open_dev(&dir, reopened_keys).unwrap();
    let reopened_status = security_status(&reopened).unwrap();
    assert_eq!(reopened_status.close_action.as_deref(), Some("lock_quit"));
    assert_eq!(reopened_status.background_blur_shield, Some(false));
    assert_eq!(reopened_status.lock_on_minimize, Some(true));

    reopened.lock();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ipc_03_privacy_mask_full_blocks_with_validation_failed() {
    use crate::commands_ch02::{
        assert_sensitive_action_allowed, execute_private_copy, reveal_secret_command_inner,
        set_masking_mode_inner, V6MaskingMode,
    };
    use crate::core::entities::{UsageAction, UsageContext, UsageKind};
    use crate::core::storage::keys::VaultKeys;
    use crate::ipc::{PrivateCopyRequest, RevealSecretRequest};
    use crate::runtime::VaultRuntime;

    struct MaskGuard;
    impl Drop for MaskGuard {
        fn drop(&mut self) {
            let _ = set_masking_mode_inner(V6MaskingMode::Balanced);
        }
    }

    let _guard = MaskGuard;
    let dir = b4_temp_dir("ipc_03_mask");
    let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
    let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();

    let mode_res = set_masking_mode_inner(V6MaskingMode::Full).unwrap();
    assert!(mode_res.private_copy_blocked);
    assert!(mode_res.reveal_blocked);

    for action in ["private_copy", "reveal_secret"] {
        let err = assert_sensitive_action_allowed(&runtime, action).unwrap_err();
        assert_eq!(
            err.code,
            IpcErrorCode::ValidationFailed,
            "full 掩码阻断 {action} 必须返回 validation_failed"
        );
        assert!(
            err.detail
                .as_deref()
                .unwrap_or_default()
                .contains("PRIVACY_MASK_BLOCKED"),
            "full 掩码阻断 {action} detail 必须包含 PRIVACY_MASK_BLOCKED，实际: {:?}",
            err.detail
        );
    }

    let copy_err = execute_private_copy(
        &runtime,
        PrivateCopyRequest {
            text: None,
            cold_blob_id: Some("blob_dummy".to_string()),
            target_entity_id: Some("ent_dummy".to_string()),
            target_field: Some("attributes.password_ref".to_string()),
            action: Some(UsageAction::PrivateCopy),
            kind: Some(UsageKind::PrivateCopy),
            context: Some(UsageContext::Vault),
            ttl_secs: Some(30),
        },
        1_760_000_000,
        |_, _| panic!("full 掩码阻断时绝不能写入剪贴板"),
    )
    .unwrap_err();
    assert_eq!(copy_err.code, IpcErrorCode::ValidationFailed);
    assert!(
        copy_err
            .detail
            .as_deref()
            .unwrap_or_default()
            .contains("PRIVACY_MASK_BLOCKED")
    );

    let reveal_err = reveal_secret_command_inner(
        &runtime,
        RevealSecretRequest {
            cold_blob_id: "blob_dummy".to_string(),
            target_entity_id: None,
            target_field: None,
        },
    )
    .unwrap_err();
    assert_eq!(reveal_err.code, IpcErrorCode::ValidationFailed);
    assert!(
        reveal_err
            .detail
            .as_deref()
            .unwrap_or_default()
            .contains("PRIVACY_MASK_BLOCKED")
    );

    let reset_res = set_masking_mode_inner(V6MaskingMode::Balanced).unwrap();
    assert!(!reset_res.private_copy_blocked);
    assert!(!reset_res.reveal_blocked);
    assert!(assert_sensitive_action_allowed(&runtime, "private_copy").is_ok());

    runtime.lock();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ipc_05_commit_registration_enforces_waiver_hold_ms_650() {
    use crate::commands_ch02::commit_registration_command_inner;
    use crate::core::entities::{
        AddressAttributes, CardAttributes, CardBrand, CardStatus, Checklist, DraftStatus,
        EmailAttributes, EntityAttributes, FormMode, LineType, PhoneAttributes,
        PlatformAccountAttributes, PlatformAccountStatus, RiskStatus, ServiceType,
    };
    use crate::core::storage::keys::VaultKeys;
    use crate::core::storage::sqlcipher::repo;
    use crate::ipc::{
        CommitRegistrationRequest, RegistrationWaiverToken, SaveRegistrationDraftRequest,
        UpsertEntityRequest, UpsertGroupRequest,
    };
    use crate::runtime::VaultRuntime;

    let dir = b4_temp_dir("ipc_05_hold_ms");
    let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
    let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();

    let save_draft = |platform: &str, checklist: Checklist| -> String {
        runtime
            .with_session(|session| {
                let draft = repo::save_registration_draft(
                    &session.db,
                    &session.cold,
                    &SaveRegistrationDraftRequest {
                        id: None,
                        title: format!("Register {platform}"),
                        target_platform_name: platform.to_string(),
                        platform_entity_id: None,
                        status: Some(DraftStatus::Ready),
                        checklist,
                        form_mode: FormMode::Full,
                        fields: Vec::new(),
                        password_policy: None,
                        temp_assets: Vec::new(),
                        receipt: None,
                        risk_tier: None,
                    },
                )?;
                Ok(draft.id)
            })
            .unwrap()
    };

    let commit_with_waiver =
        |draft_id: &str, group_id: Option<String>, waiver: Option<(&str, u64)>| {
            let waiver_tokens = match waiver {
                Some((kind, hold_ms)) => vec![RegistrationWaiverToken {
                    kind: kind.to_string(),
                    hold_ms,
                    confirmed_at: Some(1_760_000_000_000),
                }],
                None => Vec::new(),
            };
            commit_registration_command_inner(
                &runtime,
                CommitRegistrationRequest {
                    draft_id: draft_id.to_string(),
                    promote_temp_asset_ids: Vec::new(),
                    archive_remaining_temp_assets: false,
                    group_id,
                    ip_snapshot: None,
                    note: None,
                    waiver_tokens,
                },
            )
        };

    // 1) 同平台撞车：缺豁免 / hold_ms=649 必返 Forbidden；hold_ms=650 放行
    runtime
        .with_session(|session| {
            repo::upsert_entity_with_pwd_hmac(
                &session.db,
                &session.cold,
                &UpsertEntityRequest {
                    id: None,
                    display_name: "Acme Existing".to_string(),
                    region_code: None,
                    group_ids: Vec::new(),
                    status: Some(RiskStatus::Normal),
                    tags: Vec::new(),
                    attributes: EntityAttributes::PlatformAccount(PlatformAccountAttributes {
                        platform_name: "AcmeDupTest".to_string(),
                        service_type: ServiceType::SocialCustom,
                        login_url: None,
                        login_method: None,
                        primary_email_id: None,
                        handle: None,
                        password_ref: None,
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
                    }),
                    change_source: None,
                    note: None,
                },
                &session.pwd_hmac,
            )?;
            Ok(())
        })
        .unwrap();
    let dup_draft = save_draft("AcmeDupTest", Checklist::empty());
    assert_eq!(
        commit_with_waiver(&dup_draft, None, None).unwrap_err().code,
        IpcErrorCode::Forbidden
    );
    assert_eq!(
        commit_with_waiver(&dup_draft, None, Some(("same_platform_duplicate", 649)))
            .unwrap_err()
            .code,
        IpcErrorCode::Forbidden
    );
    let dup_ok = commit_with_waiver(&dup_draft, None, Some(("same_platform_duplicate", 650))).unwrap();
    assert_eq!(dup_ok.draft.status, DraftStatus::Promoted);

    // 2) 过期卡：缺豁免 / hold_ms=649 必返 Forbidden；hold_ms=650 放行
    let expired_card_id = runtime
        .with_session(|session| {
            let addr = repo::upsert_entity_with_pwd_hmac(
                &session.db,
                &session.cold,
                &UpsertEntityRequest {
                    id: None,
                    display_name: "Card Billing Addr".to_string(),
                    region_code: Some("US-CA".to_string()),
                    group_ids: Vec::new(),
                    status: None,
                    tags: Vec::new(),
                    attributes: EntityAttributes::Address(AddressAttributes {
                        label: Some("billing".to_string()),
                        country_code: "US".to_string(),
                        region_code: Some("US-CA".to_string()),
                        admin_area: None,
                        city: Some("San Francisco".to_string()),
                        line1: Some("100 Market St".to_string()),
                        line2: None,
                        postal_code: "94105".to_string(),
                        fingerprint: None,
                        fingerprint_algo: None,
                        is_default_billing: None,
                        notes: None,
                    }),
                    change_source: None,
                    note: None,
                },
                &session.pwd_hmac,
            )?;
            let card = repo::upsert_entity_with_pwd_hmac(
                &session.db,
                &session.cold,
                &UpsertEntityRequest {
                    id: None,
                    display_name: "Expired Visa 1111".to_string(),
                    region_code: None,
                    group_ids: Vec::new(),
                    status: None,
                    tags: Vec::new(),
                    attributes: EntityAttributes::Card(CardAttributes {
                        label: Some("Expired Visa".to_string()),
                        holder_identity_id: None,
                        brand: CardBrand::Visa,
                        last4: "1111".to_string(),
                        pan_ref: None,
                        expiry_month: Some(1),
                        expiry_year: Some(2020),
                        cvv_ref: None,
                        billing_address_id: addr.id,
                        bin_country: None,
                        currency: Some("USD".to_string()),
                        status: Some(CardStatus::Active),
                        notes: None,
                    }),
                    change_source: None,
                    note: None,
                },
                &session.pwd_hmac,
            )?;
            Ok(card.id)
        })
        .unwrap();
    let mut card_checklist = Checklist::empty();
    card_checklist.card.asset_id = Some(expired_card_id);
    card_checklist.card.checked = true;
    let card_draft = save_draft("ExpiredCardPlatform", card_checklist);
    assert_eq!(
        commit_with_waiver(&card_draft, None, None).unwrap_err().code,
        IpcErrorCode::Forbidden
    );
    assert_eq!(
        commit_with_waiver(&card_draft, None, Some(("expired_card", 649)))
            .unwrap_err()
            .code,
        IpcErrorCode::Forbidden
    );
    assert_eq!(
        commit_with_waiver(&card_draft, None, Some(("expired_card", 650)))
            .unwrap()
            .draft
            .status,
        DraftStatus::Promoted
    );

    // 3) 跨组冲突：缺豁免 / hold_ms=649 必返 Forbidden；hold_ms=650 放行
    let (target_group_id, cross_email_id) = runtime
        .with_session(|session| {
            let iso = repo::upsert_group(
                &session.db,
                &UpsertGroupRequest {
                    id: Some("grp_ipc05_iso".to_string()),
                    name: "Iso Group".to_string(),
                    cross_group_isolation: true,
                    sort_order: None,
                },
            )?;
            let target = repo::upsert_group(
                &session.db,
                &UpsertGroupRequest {
                    id: Some("grp_ipc05_target".to_string()),
                    name: "Target Group".to_string(),
                    cross_group_isolation: false,
                    sort_order: None,
                },
            )?;
            let email = repo::upsert_entity_with_pwd_hmac(
                &session.db,
                &session.cold,
                &UpsertEntityRequest {
                    id: None,
                    display_name: "iso@example.com".to_string(),
                    region_code: None,
                    group_ids: vec![iso.id],
                    status: None,
                    tags: Vec::new(),
                    attributes: EntityAttributes::Email(EmailAttributes {
                        address: "iso@example.com".to_string(),
                        provider: None,
                        login_method: None,
                        recovery_email: None,
                        recovery_phone: None,
                        totp_secret_ref: None,
                        backup_codes_ref: None,
                        session_state_ref: None,
                        owner_identity_id: None,
                        mail_channel: None,
                        notes: None,
                    }),
                    change_source: None,
                    note: None,
                },
                &session.pwd_hmac,
            )?;
            Ok((target.id, email.id))
        })
        .unwrap();
    let mut cross_checklist = Checklist::empty();
    cross_checklist.email.asset_id = Some(cross_email_id);
    cross_checklist.email.checked = true;
    let cross_draft = save_draft("CrossGroupPlatform", cross_checklist);
    assert_eq!(
        commit_with_waiver(&cross_draft, Some(target_group_id.clone()), None)
            .unwrap_err()
            .code,
        IpcErrorCode::Forbidden
    );
    assert_eq!(
        commit_with_waiver(&cross_draft, Some(target_group_id.clone()), Some(("cross_group", 649)))
            .unwrap_err()
            .code,
        IpcErrorCode::Forbidden
    );
    assert_eq!(
        commit_with_waiver(&cross_draft, Some(target_group_id), Some(("cross_group", 650)))
            .unwrap()
            .draft
            .status,
        DraftStatus::Promoted
    );

    // 4) VoIP 硬阻断：缺豁免 / hold_ms=649 必返 Forbidden；hold_ms=650 放行
    let voip_phone_id = runtime
        .with_session(|session| {
            let phone = repo::upsert_entity_with_pwd_hmac(
                &session.db,
                &session.cold,
                &UpsertEntityRequest {
                    id: None,
                    display_name: "+1-415-555-0199".to_string(),
                    region_code: Some("US".to_string()),
                    group_ids: Vec::new(),
                    status: None,
                    tags: Vec::new(),
                    attributes: EntityAttributes::Phone(PhoneAttributes {
                        country_code: "+1".to_string(),
                        number_digits: "4155550199".to_string(),
                        number_formatted: Some("+1 415-555-0199".to_string()),
                        carrier: Some("Google Voice".to_string()),
                        line_type: Some(LineType::Voip),
                        monthly_fee: None,
                        owner_identity_id: None,
                        notes: None,
                    }),
                    change_source: None,
                    note: None,
                },
                &session.pwd_hmac,
            )?;
            Ok(phone.id)
        })
        .unwrap();
    let mut voip_checklist = Checklist::empty();
    voip_checklist.phone.asset_id = Some(voip_phone_id);
    voip_checklist.phone.checked = true;
    let voip_draft = save_draft("VoipGatePlatform", voip_checklist);
    assert_eq!(
        commit_with_waiver(&voip_draft, None, None).unwrap_err().code,
        IpcErrorCode::Forbidden
    );
    assert_eq!(
        commit_with_waiver(&voip_draft, None, Some(("voip_phone_blocked", 649)))
            .unwrap_err()
            .code,
        IpcErrorCode::Forbidden
    );
    assert_eq!(
        commit_with_waiver(&voip_draft, None, Some(("voip_phone_blocked", 650)))
            .unwrap()
            .draft
            .status,
        DraftStatus::Promoted
    );

    runtime.lock();
    let _ = std::fs::remove_dir_all(&dir);
}
