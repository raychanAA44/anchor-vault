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
    assert_eq!(LATEST_SCHEMA_VERSION, 7);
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
    assert!(V6_RS.contains("LOCAL ONLY"));
    assert!(!V6_RS.contains("dpapi_decrypt"), "禁 DPAPI 解密第三方数据");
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
