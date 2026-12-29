//! 顺序迁移执行器。每个版本单一职责，禁止跨版本跳跃合并（CH-15）。
//!
//! 版本号存放于 `_meta.schema_version`（整数）；`apply_all` 先通过
//! `BEGIN IMMEDIATE` 获取 SQLite 写锁再读取 `_meta.schema_version`，保证
//! 版本探测、DDL 执行与 `_meta` 更新在同一事务内原子提交，任一失败整事务回滚。

#![allow(dead_code)] // Phase 1 契约/加密骨架：查询与轮换实现接入后逐项收敛。

use rusqlite::types::ValueRef;
use sha2::{Digest, Sha256};

use super::{DbError, SqlCipherDb};

pub const LATEST_SCHEMA_VERSION: i64 = 12;

const MIGRATION_0001_CH02: &str = include_str!("../migrations/0001_ch02.sql");
const MIGRATION_0002_STAGING: &str = include_str!("../migrations/0002_staging.sql");
const MIGRATION_0003_MONOTONIC_VERSION_AUDIT: &str =
    include_str!("../migrations/0003_monotonic_version_audit.sql");
const MIGRATION_0004_MAIL_CHANNELS_AND_PATTERN: &str =
    include_str!("../migrations/0004_mail_channels_and_pattern.sql");
const MIGRATION_0005_PHASE2B_CHANNELS_WHITELIST: &str =
    include_str!("../migrations/0005_phase2b_channels_whitelist.sql");
const MIGRATION_0006_PHASE3: &str = include_str!("../migrations/0006_phase3.sql");
const MIGRATION_0007_V6_SCHEMA: &str = include_str!("../migrations/0007_v6_schema.sql");
const MIGRATION_0008_AI_PROVIDERS_AND_TRACES: &str =
    include_str!("../migrations/0008_ai_providers_and_traces.sql");
const MIGRATION_0009_PLATFORM_POLICIES: &str =
    include_str!("../migrations/0009_platform_policies.sql");
const MIGRATION_0010_R5_TRUST_FOUNDATION: &str =
    include_str!("../migrations/0010_r5_trust_foundation.sql");
const MIGRATION_0011_PASSKEYS_AND_HTTP_ACL: &str =
    include_str!("../migrations/0011_passkeys_and_http_acl.sql");
const MIGRATION_0012_SHARE_TRAVEL_SPEND_GUARD: &str =
    include_str!("../migrations/0012_share_travel_spend_guard.sql");

struct Migration {
    version: i64,
    sql: &'static str,
}

const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        sql: MIGRATION_0001_CH02,
    },
    Migration {
        version: 2,
        sql: MIGRATION_0002_STAGING,
    },
    Migration {
        version: 3,
        sql: MIGRATION_0003_MONOTONIC_VERSION_AUDIT,
    },
    Migration {
        version: 4,
        sql: MIGRATION_0004_MAIL_CHANNELS_AND_PATTERN,
    },
];

pub fn apply_all(db: &mut SqlCipherDb) -> Result<i64, DbError> {
    apply_all_with_0006_hook(db, |_| Ok(()))
}

/// 与 [`apply_all`] 等价，但在 v6 迁移事务内、`0006_phase3.sql` 已建表并写入
/// `schema_version = 6` 之后、`COMMIT;` 之前调用 `on_v6_before_commit`。
///
/// 钩子返回 `Err` 时整个 v6 事务 `ROLLBACK`，磁盘保持迁移前版本；调用方据此
/// 清理尚未登记的快照目录，确保不会留下“未登记快照目录”。
pub fn apply_all_with_0006_hook<F>(
    db: &mut SqlCipherDb,
    on_v6_before_commit: F,
) -> Result<i64, DbError>
where
    F: FnOnce(&mut SqlCipherDb) -> Result<(), DbError>,
{
    let mut version = apply_migrations(db, MIGRATIONS)?;
    if version < 5 {
        version = apply_v5_migration(db, MIGRATION_0005_PHASE2B_CHANNELS_WHITELIST)?;
    }
    let mut pre_migration_hook = Some(on_v6_before_commit);
    if version < 6 {
        let hook = pre_migration_hook
            .take()
            .expect("pre_migration_hook must be present before 0006");
        version = apply_migration_0006(db, MIGRATION_0006_PHASE3, hook)?;
    }
    if version < 7 {
        version = apply_migration_0007(db, MIGRATION_0007_V6_SCHEMA, pre_migration_hook.take())?;
    }
    if version < 8 {
        version = apply_migration_0008(
            db,
            MIGRATION_0008_AI_PROVIDERS_AND_TRACES,
            pre_migration_hook.take(),
        )?;
    }
    if version < 9 {
        version = apply_migration_0009(
            db,
            MIGRATION_0009_PLATFORM_POLICIES,
            pre_migration_hook.take(),
        )?;
    }
    if version < 10 {
        version = apply_migration_0010(
            db,
            MIGRATION_0010_R5_TRUST_FOUNDATION,
            pre_migration_hook.take(),
        )?;
    }
    if version < 11 {
        version = apply_migration_0011(
            db,
            MIGRATION_0011_PASSKEYS_AND_HTTP_ACL,
            pre_migration_hook.take(),
        )?;
    }
    if version < 12 {
        version = apply_migration_0012(
            db,
            MIGRATION_0012_SHARE_TRAVEL_SPEND_GUARD,
            pre_migration_hook.take(),
        )?;
    }
    if version >= 12 {
        normalize_legacy_jpy_subscription_minor_units(db)?;
    }
    Ok(version)
}

const META_ISO4217_JPY_MINOR_V1: &str = "iso4217_jpy_minor_v1";

/// GAP-C2 · 存量旧库 `subscriptions` 表 JPY 记录一次性无损折算（128000 -> 1280）。
///
/// 以 `_meta('iso4217_jpy_minor_v1') = '1'` 作为幂等哨兵，仅在单次 `BEGIN IMMEDIATE`
/// 事务内换算并写入哨兵；绝不触碰已采用 ISO-4217 最小单位的 `spend_*` 三表。
fn normalize_legacy_jpy_subscription_minor_units(db: &mut SqlCipherDb) -> Result<(), DbError> {
    let marker = db.query_optional_text(
        "SELECT value FROM _meta WHERE key = 'iso4217_jpy_minor_v1';",
    )?;
    if marker.as_deref() == Some("1") {
        return Ok(());
    }
    let has_subscriptions = db.query_i64(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'subscriptions';",
    )? > 0;
    db.execute_batch("BEGIN IMMEDIATE;")?;
    let result = (|| -> Result<(), DbError> {
        if has_subscriptions {
            db.conn()
                .execute(
                    "UPDATE subscriptions SET amount_minor = (amount_minor + 50) / 100 \
                     WHERE UPPER(TRIM(currency)) = 'JPY' AND amount_minor > 0;",
                    [],
                )
                .map_err(|err| {
                    DbError::Migration(format!("折算存量 JPY 订阅最小单位失败: {err}"))
                })?;
        }
        db.conn()
            .execute(
                "INSERT OR REPLACE INTO _meta (key, value) VALUES (?1, '1');",
                rusqlite::params![META_ISO4217_JPY_MINOR_V1],
            )
            .map_err(|err| DbError::Migration(format!("写入 iso4217_jpy_minor_v1 标记失败: {err}")))?;
        Ok(())
    })();
    match result {
        Ok(()) => {
            db.execute_batch("COMMIT;")?;
            Ok(())
        }
        Err(err) => {
            let _ = db.execute_batch("ROLLBACK;");
            Err(err)
        }
    }
}

fn restore_and_verify_foreign_keys(db: &mut SqlCipherDb) -> Result<(), DbError> {
    if take_test_migration_fault(MigrationFaultPoint::RestoreForeignKeys) {
        invalidate_connection(db);
        return Err(DbError::Migration(
            "注入：PRAGMA foreign_keys = ON 恢复失败".to_string(),
        ));
    }
    let result = (|| -> Result<(), DbError> {
        db.execute_batch("PRAGMA foreign_keys = ON;")?;
        let enabled = db.query_i64("PRAGMA foreign_keys;")?;
        if enabled != 1 {
            return Err(DbError::Migration(format!(
                "迁移后恢复 PRAGMA foreign_keys = ON 失败（实际 {enabled}）"
            )));
        }
        Ok(())
    })();
    if let Err(err) = result {
        invalidate_connection(db);
        return Err(err);
    }
    Ok(())
}

/// 强制使原连接失效：优先替换为 `query_only` 内存连接；若替换失败则显式
/// 标记 `poisoned`，所有后续入口一律拒绝使用，绝不让调用方继续在
/// `foreign_keys = OFF` 的连接上写入。
fn invalidate_connection(db: &mut SqlCipherDb) {
    match rusqlite::Connection::open_in_memory() {
        Ok(dummy) => {
            let _ = dummy.execute_batch("PRAGMA query_only = ON;");
            let old = std::mem::replace(&mut db.conn, dummy);
            let _ = old.close();
            db.mark_poisoned();
        }
        Err(_) => {
            db.mark_poisoned();
        }
    }
}

fn check_foreign_keys_zero(db: &SqlCipherDb, label: &str) -> Result<(), DbError> {
    let fk_violations: i64 = {
        let mut stmt = db
            .conn
            .prepare("PRAGMA foreign_key_check;")
            .map_err(|err| DbError::Migration(format!("PRAGMA foreign_key_check 准备失败: {err}")))?;
        let mut rows = stmt
            .query([])
            .map_err(|err| DbError::Migration(format!("PRAGMA foreign_key_check 执行失败: {err}")))?;
        let mut count = 0i64;
        while rows
            .next()
            .map_err(|err| DbError::Migration(format!("读取 foreign_key_check 行失败: {err}")))?
            .is_some()
        {
            count += 1;
        }
        count
    };
    if fk_violations != 0 {
        return Err(DbError::Migration(format!(
            "{label} 迁移 PRAGMA foreign_key_check 检出 {fk_violations} 条外键违规"
        )));
    }
    Ok(())
}

fn snapshot_table_digest(
    db: &SqlCipherDb,
    query: &str,
    col_count: usize,
) -> Result<(i64, [u8; 32]), DbError> {
    let mut stmt = db
        .conn
        .prepare(query)
        .map_err(|err| DbError::Migration(format!("准备表摘要快照查询失败: {err}")))?;
    let mut rows = stmt
        .query([])
        .map_err(|err| DbError::Migration(format!("执行表摘要快照查询失败: {err}")))?;
    let mut hasher = Sha256::new();
    let mut count = 0i64;
    while let Some(row) = rows
        .next()
        .map_err(|err| DbError::Migration(format!("读取表摘要快照行失败: {err}")))?
    {
        count += 1;
        for idx in 0..col_count {
            let val = row
                .get_ref(idx)
                .map_err(|err| DbError::Migration(format!("读取表摘要快照列 {idx} 失败: {err}")))?;
            match val {
                ValueRef::Null => hasher.update([0u8]),
                ValueRef::Integer(v) => {
                    hasher.update([1u8]);
                    hasher.update(v.to_le_bytes());
                }
                ValueRef::Real(v) => {
                    hasher.update([2u8]);
                    hasher.update(v.to_bits().to_le_bytes());
                }
                ValueRef::Text(bytes) => {
                    hasher.update([3u8]);
                    hasher.update((bytes.len() as u64).to_le_bytes());
                    hasher.update(bytes);
                }
                ValueRef::Blob(bytes) => {
                    hasher.update([4u8]);
                    hasher.update((bytes.len() as u64).to_le_bytes());
                    hasher.update(bytes);
                }
            }
        }
    }
    Ok((count, hasher.finalize().into()))
}

/// 在关闭外键检查（事务外）且持有 `BEGIN IMMEDIATE` 写锁的情况下执行重构型迁移，
/// 并在全部正常与异常退出路径强制恢复并校验 `PRAGMA foreign_keys = ON`。
fn with_fk_off_immediate_tx<F>(db: &mut SqlCipherDb, label: &str, op: F) -> Result<i64, DbError>
where
    F: FnOnce(&mut SqlCipherDb) -> Result<i64, DbError>,
{
    // SQLite 规定 PRAGMA foreign_keys 仅可在事务外生效；必须在 BEGIN IMMEDIATE 前关闭。
    if let Err(err) = db.execute_batch("PRAGMA foreign_keys = OFF;") {
        let _ = restore_and_verify_foreign_keys(db);
        return Err(DbError::Migration(format!(
            "{label} 迁移前关闭 foreign_keys 失败: {err}"
        )));
    }

    // 统一守卫：OFF 之后任何早退/错误（含首次读回失败、BEGIN、中间 SQL、
    // COMMIT 失败）都必须先恢复并验证 foreign_keys = ON。
    let outcome = (|| -> Result<i64, DbError> {
        if take_test_migration_fault(MigrationFaultPoint::ReadbackForeignKeys) {
            return Err(DbError::Migration(
                "注入：PRAGMA foreign_keys 读回失败".to_string(),
            ));
        }
        let fk_state = db.query_i64("PRAGMA foreign_keys;")?;
        if fk_state != 0 {
            return Err(DbError::Migration(format!(
                "{label} 迁移前 PRAGMA foreign_keys = OFF 未生效（实际 {fk_state}）"
            )));
        }
        if take_test_migration_fault(MigrationFaultPoint::BeginImmediate) {
            return Err(DbError::Migration("注入：BEGIN IMMEDIATE 失败".to_string()));
        }
        begin_immediate_with_retry(db)?;

        let body = (|| -> Result<i64, DbError> {
            if take_test_migration_fault(MigrationFaultPoint::Body) {
                return Err(DbError::Migration("注入：迁移中间 SQL 失败".to_string()));
            }
            op(db)
        })();
        match body {
            Ok(version) => {
                if take_test_migration_fault(MigrationFaultPoint::Commit) {
                    let _ = db.execute_batch("ROLLBACK;");
                    return Err(DbError::Migration("注入：COMMIT 失败".to_string()));
                }
                match db.execute_batch("COMMIT;") {
                    Ok(()) => Ok(version),
                    Err(err) => {
                        let _ = db.execute_batch("ROLLBACK;");
                        Err(err)
                    }
                }
            }
            Err(err) => {
                let _ = db.execute_batch("ROLLBACK;");
                Err(err)
            }
        }
    })();

    match restore_and_verify_foreign_keys(db) {
        Ok(()) => outcome,
        Err(restore_err) => Err(restore_err),
    }
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MigrationFaultPoint {
    ReadbackForeignKeys,
    BeginImmediate,
    Body,
    Commit,
    RestoreForeignKeys,
}

#[cfg(test)]
thread_local! {
    static TEST_MIGRATION_FAULT: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn set_migration_fault(fault: Option<MigrationFaultPoint>) {
    let value = match fault {
        None => 0,
        Some(MigrationFaultPoint::ReadbackForeignKeys) => 1,
        Some(MigrationFaultPoint::BeginImmediate) => 2,
        Some(MigrationFaultPoint::Body) => 3,
        Some(MigrationFaultPoint::Commit) => 4,
        Some(MigrationFaultPoint::RestoreForeignKeys) => 5,
    };
    TEST_MIGRATION_FAULT.with(|slot| slot.set(value));
}

fn take_test_migration_fault(point: MigrationFaultPoint) -> bool {
    #[cfg(test)]
    {
        let expected = match point {
            MigrationFaultPoint::ReadbackForeignKeys => 1,
            MigrationFaultPoint::BeginImmediate => 2,
            MigrationFaultPoint::Body => 3,
            MigrationFaultPoint::Commit => 4,
            MigrationFaultPoint::RestoreForeignKeys => 5,
        };
        return TEST_MIGRATION_FAULT.with(|slot| slot.get()) == expected;
    }
    #[cfg(not(test))]
    {
        let _ = point;
        false
    }
}

fn apply_v5_migration(db: &mut SqlCipherDb, v5_sql: &str) -> Result<i64, DbError> {
    with_fk_off_immediate_tx(db, "v5", |db| {
        let current = db.query_i64(
            "SELECT COALESCE(MAX(CAST(value AS INTEGER)), 0) FROM _meta WHERE key = 'schema_version';",
        )?;
        if current >= 5 {
            return Ok(current);
        }
        if current != 4 {
            return Err(DbError::Migration(format!(
                "v5 迁移要求前置版本为 4，实际为 {current}"
            )));
        }

        let before_channels = db.query_i64("SELECT COUNT(*) FROM mail_channels;")?;
        let before_messages = db.query_i64("SELECT COUNT(*) FROM mail_messages;")?;
        let before_non_null_channels =
            db.query_i64("SELECT COUNT(*) FROM mail_messages WHERE channel_id IS NOT NULL;")?;
        let before_non_null_uids =
            db.query_i64("SELECT COUNT(*) FROM mail_messages WHERE uid IS NOT NULL;")?;
        let before_uid_sum = db.query_i64(
            "SELECT COALESCE(SUM(uid), 0) FROM mail_messages WHERE uid IS NOT NULL;",
        )?;
        let before_fts = db.query_i64("SELECT COUNT(*) FROM mail_messages_fts;")?;

        db.execute_batch(v5_sql)
            .map_err(|err| DbError::Migration(format!("迁移 v5 失败: {err}")))?;

        let after_channels = db.query_i64("SELECT COUNT(*) FROM mail_channels;")?;
        let after_messages = db.query_i64("SELECT COUNT(*) FROM mail_messages;")?;
        let after_non_null_channels =
            db.query_i64("SELECT COUNT(*) FROM mail_messages WHERE channel_id IS NOT NULL;")?;
        let after_non_null_uids =
            db.query_i64("SELECT COUNT(*) FROM mail_messages WHERE uid IS NOT NULL;")?;
        let after_uid_sum = db.query_i64(
            "SELECT COALESCE(SUM(uid), 0) FROM mail_messages WHERE uid IS NOT NULL;",
        )?;
        let after_fts = db.query_i64("SELECT COUNT(*) FROM mail_messages_fts;")?;

        if after_channels != before_channels
            || after_messages != before_messages
            || after_non_null_channels != before_non_null_channels
            || after_non_null_uids != before_non_null_uids
            || after_uid_sum != before_uid_sum
            || after_fts != before_fts
        {
            return Err(DbError::Migration(format!(
                "v5 迁移前后表完整性校验失败: channels({before_channels}->{after_channels}), \
                 messages({before_messages}->{after_messages}), \
                 channel_id({before_non_null_channels}->{after_non_null_channels}), \
                 uid_count({before_non_null_uids}->{after_non_null_uids}), \
                 uid_sum({before_uid_sum}->{after_uid_sum}), \
                 fts({before_fts}->{after_fts})"
            )));
        }

        check_foreign_keys_zero(db, "v5")?;

        db.execute_batch(
            "INSERT INTO _meta (key, value) VALUES ('schema_version', '5')\
             ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
        )
        .map_err(|err| DbError::Migration(format!("写入迁移 v5 版本失败: {err}")))?;

        Ok(5)
    })
}

fn apply_migration_0006<F>(
    db: &mut SqlCipherDb,
    v6_sql: &str,
    on_v6_before_commit: F,
) -> Result<i64, DbError>
where
    F: FnOnce(&mut SqlCipherDb) -> Result<(), DbError>,
{
    const PROPOSALS_SNAPSHOT_SQL: &str = "SELECT id, source, actor, target_entity_id, \
        expected_target_revision, action, payload_json, diff_summary_json, status, created_at, \
        resolved_at, resolved_by FROM staging_proposals ORDER BY id ASC;";
    const LOGS_SNAPSHOT_SQL: &str = "SELECT id, proposal_id, action, applied_entity_ids_json, \
        applied_edge_ids_json, resolved_by, resolved_at, note \
        FROM staging_resolution_logs ORDER BY id ASC;";

    with_fk_off_immediate_tx(db, "v6", |db| {
        let current = db.query_i64(
            "SELECT COALESCE(MAX(CAST(value AS INTEGER)), 0) FROM _meta WHERE key = 'schema_version';",
        )?;
        if current >= 6 {
            return Ok(current);
        }
        if current != 5 {
            return Err(DbError::Migration(format!(
                "v6 迁移要求前置版本为 5，实际为 {current}"
            )));
        }

        let before_proposals = snapshot_table_digest(db, PROPOSALS_SNAPSHOT_SQL, 12)?;
        let before_logs = snapshot_table_digest(db, LOGS_SNAPSHOT_SQL, 8)?;

        db.execute_batch(v6_sql)
            .map_err(|err| DbError::Migration(format!("迁移 v6 失败: {err}")))?;

        let after_proposals = snapshot_table_digest(db, PROPOSALS_SNAPSHOT_SQL, 12)?;
        let after_logs = snapshot_table_digest(db, LOGS_SNAPSHOT_SQL, 8)?;

        if after_proposals != before_proposals {
            return Err(DbError::Migration(format!(
                "v6 迁移前后 staging_proposals 完整性校验失败: rows({}->{})",
                before_proposals.0, after_proposals.0
            )));
        }
        if after_logs != before_logs {
            return Err(DbError::Migration(format!(
                "v6 迁移前后 staging_resolution_logs 审计子表完整性校验失败: rows({}->{})",
                before_logs.0, after_logs.0
            )));
        }

        let staging_idx_count = db.query_i64(
            "SELECT COUNT(*) FROM sqlite_master \
             WHERE type = 'index' AND tbl_name = 'staging_proposals' \
             AND name IN ('idx_staging_status_time', 'idx_staging_source_status', 'idx_staging_target_entity');",
        )?;
        if staging_idx_count != 3 {
            return Err(DbError::Migration(format!(
                "v6 迁移后 staging_proposals 索引数量异常（期望 3，实际 {staging_idx_count}）"
            )));
        }

        check_foreign_keys_zero(db, "v6")?;

        db.execute_batch(
            "INSERT INTO _meta (key, value) VALUES ('schema_version', '6')\
             ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
        )
        .map_err(|err| DbError::Migration(format!("写入迁移 v6 版本失败: {err}")))?;

        // B-B2：`snapshot_records` 已由 0006 建表且版本号已写为 6；记录写入必须
        // 与 v6 DDL 同事务提交，钩子失败则整事务回滚，磁盘保持 v5。
        on_v6_before_commit(db)?;

        Ok(6)
    })
}

/// v7：纯加性 schema（profiles / essentials / subscriptions / registration_templates /
/// custom_registry_items / vault_settings + entities 16 扩展列与无损回填 + SSO 部分索引）。
/// 不重建表、不动 FTS、不改旧 status CHECK，无需关闭 foreign_keys；
/// DDL 与 `_meta.schema_version = 7` 同事务提交，任一失败整事务回滚。
fn apply_migration_0007<F>(
    db: &mut SqlCipherDb,
    v7_sql: &str,
    on_before_commit: Option<F>,
) -> Result<i64, DbError>
where
    F: FnOnce(&mut SqlCipherDb) -> Result<(), DbError>,
{
    begin_immediate_with_retry(db)?;

    let outcome: Result<i64, DbError> = (|| {
        let current = db.query_i64(
            "SELECT COALESCE(MAX(CAST(value AS INTEGER)), 0) FROM _meta WHERE key = 'schema_version';",
        )?;
        if current >= 7 {
            return Ok(current);
        }
        if current != 6 {
            return Err(DbError::Migration(format!(
                "v7 迁移要求前置版本为 6，实际为 {current}"
            )));
        }

        db.execute_batch(v7_sql)
            .map_err(|err| DbError::Migration(format!("迁移 v7 失败: {err}")))?;

        db.execute_batch(
            "INSERT INTO _meta (key, value) VALUES ('schema_version', '7')\
             ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
        )
        .map_err(|err| DbError::Migration(format!("写入迁移 v7 版本失败: {err}")))?;

        if let Some(hook) = on_before_commit {
            hook(db)?;
        }

        Ok(7)
    })();

    match outcome {
        Ok(version) => {
            if let Err(err) = db.execute_batch("COMMIT;") {
                let _ = db.execute_batch("ROLLBACK;");
                return Err(err);
            }
            Ok(version)
        }
        Err(err) => {
            let _ = db.execute_batch("ROLLBACK;");
            Err(err)
        }
    }
}

/// v8：纯加性 schema（ai_providers / ai_sessions / ai_messages / ai_traces）。
/// 绝不存储明文 API Key，DDL 与 `_meta.schema_version = 8` 同事务提交。
fn apply_migration_0008<F>(
    db: &mut SqlCipherDb,
    v8_sql: &str,
    on_before_commit: Option<F>,
) -> Result<i64, DbError>
where
    F: FnOnce(&mut SqlCipherDb) -> Result<(), DbError>,
{
    begin_immediate_with_retry(db)?;

    let outcome: Result<i64, DbError> = (|| {
        let current = db.query_i64(
            "SELECT COALESCE(MAX(CAST(value AS INTEGER)), 0) FROM _meta WHERE key = 'schema_version';",
        )?;
        if current >= 8 {
            return Ok(current);
        }
        if current != 7 {
            return Err(DbError::Migration(format!(
                "v8 迁移要求前置版本为 7，实际为 {current}"
            )));
        }

        db.execute_batch(v8_sql)
            .map_err(|err| DbError::Migration(format!("迁移 v8 失败: {err}")))?;

        db.execute_batch(
            "INSERT INTO _meta (key, value) VALUES ('schema_version', '8')\
             ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
        )
        .map_err(|err| DbError::Migration(format!("写入迁移 v8 版本失败: {err}")))?;

        if let Some(hook) = on_before_commit {
            hook(db)?;
        }

        Ok(8)
    })();

    match outcome {
        Ok(version) => {
            if let Err(err) = db.execute_batch("COMMIT;") {
                let _ = db.execute_batch("ROLLBACK;");
                return Err(err);
            }
            Ok(version)
        }
        Err(err) => {
            let _ = db.execute_batch("ROLLBACK;");
            Err(err)
        }
    }
}

/// v9：纯加性 schema（platform_policies：official_fact_json 与 user_override_json 物理分层）。
/// 绝不存储明文凭据，DDL 与 `_meta.schema_version = 9` 同事务提交。
fn apply_migration_0009<F>(
    db: &mut SqlCipherDb,
    v9_sql: &str,
    on_before_commit: Option<F>,
) -> Result<i64, DbError>
where
    F: FnOnce(&mut SqlCipherDb) -> Result<(), DbError>,
{
    begin_immediate_with_retry(db)?;

    let outcome: Result<i64, DbError> = (|| {
        let current = db.query_i64(
            "SELECT COALESCE(MAX(CAST(value AS INTEGER)), 0) FROM _meta WHERE key = 'schema_version';",
        )?;
        if current >= 9 {
            return Ok(current);
        }
        if current != 8 {
            return Err(DbError::Migration(format!(
                "v9 迁移要求前置版本为 8，实际为 {current}"
            )));
        }

        db.execute_batch(v9_sql)
            .map_err(|err| DbError::Migration(format!("迁移 v9 失败: {err}")))?;

        db.execute_batch(
            "INSERT INTO _meta (key, value) VALUES ('schema_version', '9')\
             ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
        )
        .map_err(|err| DbError::Migration(format!("写入迁移 v9 版本失败: {err}")))?;

        if let Some(hook) = on_before_commit {
            hook(db)?;
        }

        Ok(9)
    })();

    match outcome {
        Ok(version) => {
            if let Err(err) = db.execute_batch("COMMIT;") {
                let _ = db.execute_batch("ROLLBACK;");
                return Err(err);
            }
            Ok(version)
        }
        Err(err) => {
            let _ = db.execute_batch("ROLLBACK;");
            Err(err)
        }
    }
}

/// v10：Wave R5-1 信任底座纯加性迁移（audit_chain_events、rejected_proposal_tombstones、machine_identities）。
/// 绝不存储明文凭据，DDL 与 `_meta.schema_version = 10` 同事务原子提交，失败完整回滚。
fn apply_migration_0010<F>(
    db: &mut SqlCipherDb,
    v10_sql: &str,
    on_before_commit: Option<F>,
) -> Result<i64, DbError>
where
    F: FnOnce(&mut SqlCipherDb) -> Result<(), DbError>,
{
    begin_immediate_with_retry(db)?;

    let outcome: Result<i64, DbError> = (|| {
        let current = db.query_i64(
            "SELECT COALESCE(MAX(CAST(value AS INTEGER)), 0) FROM _meta WHERE key = 'schema_version';",
        )?;
        if current >= 10 {
            return Ok(current);
        }
        if current != 9 {
            return Err(DbError::Migration(format!(
                "v10 迁移要求前置版本为 9，实际为 {current}"
            )));
        }

        db.execute_batch(v10_sql)
            .map_err(|err| DbError::Migration(format!("迁移 v10 失败: {err}")))?;

        db.execute_batch(
            "INSERT INTO _meta (key, value) VALUES ('schema_version', '10')\
             ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
        )
        .map_err(|err| DbError::Migration(format!("写入迁移 v10 版本失败: {err}")))?;

        if let Some(hook) = on_before_commit {
            hook(db)?;
        }

        Ok(10)
    })();

    match outcome {
        Ok(version) => {
            if let Err(err) = db.execute_batch("COMMIT;") {
                let _ = db.execute_batch("ROLLBACK;");
                return Err(err);
            }
            Ok(version)
        }
        Err(err) => {
            let _ = db.execute_batch("ROLLBACK;");
            Err(err)
        }
    }
}

/// v11：Wave R6-2A Passkey 与 HTTP ACL 预留底座纯加性迁移。
/// 绝不存储明文凭据或私钥，DDL 与 `_meta.schema_version = 11` 同事务原子提交，失败完整回滚。
fn apply_migration_0011<F>(
    db: &mut SqlCipherDb,
    v11_sql: &str,
    on_before_commit: Option<F>,
) -> Result<i64, DbError>
where
    F: FnOnce(&mut SqlCipherDb) -> Result<(), DbError>,
{
    begin_immediate_with_retry(db)?;

    let outcome: Result<i64, DbError> = (|| {
        let current = db.query_i64(
            "SELECT COALESCE(MAX(CAST(value AS INTEGER)), 0) FROM _meta WHERE key = 'schema_version';",
        )?;
        if current >= 11 {
            return Ok(current);
        }
        if current != 10 {
            return Err(DbError::Migration(format!(
                "v11 迁移要求前置版本为 10，实际为 {current}"
            )));
        }

        db.execute_batch(v11_sql)
            .map_err(|err| DbError::Migration(format!("迁移 v11 失败: {err}")))?;

        db.execute_batch(
            "INSERT INTO _meta (key, value) VALUES ('schema_version', '11')\
             ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
        )
        .map_err(|err| DbError::Migration(format!("写入迁移 v11 版本失败: {err}")))?;

        if let Some(hook) = on_before_commit {
            hook(db)?;
        }

        Ok(11)
    })();

    match outcome {
        Ok(version) => {
            if let Err(err) = db.execute_batch("COMMIT;") {
                let _ = db.execute_batch("ROLLBACK;");
                return Err(err);
            }
            Ok(version)
        }
        Err(err) => {
            let _ = db.execute_batch("ROLLBACK;");
            Err(err)
        }
    }
}

/// v12：Wave R6-2C 共享分组 / 行程模式 / Spend Guard 台账纯加性迁移。
/// 绝不存储明文 PAN/CVV 或 Shamir 分片，DDL 与 `_meta.schema_version = 12` 同事务原子提交，失败完整回滚。
fn apply_migration_0012<F>(
    db: &mut SqlCipherDb,
    v12_sql: &str,
    on_before_commit: Option<F>,
) -> Result<i64, DbError>
where
    F: FnOnce(&mut SqlCipherDb) -> Result<(), DbError>,
{
    begin_immediate_with_retry(db)?;

    let outcome: Result<i64, DbError> = (|| {
        let current = db.query_i64(
            "SELECT COALESCE(MAX(CAST(value AS INTEGER)), 0) FROM _meta WHERE key = 'schema_version';",
        )?;
        if current >= 12 {
            return Ok(current);
        }
        if current != 11 {
            return Err(DbError::Migration(format!(
                "v12 迁移要求前置版本为 11，实际为 {current}"
            )));
        }

        db.execute_batch(v12_sql)
            .map_err(|err| DbError::Migration(format!("迁移 v12 失败: {err}")))?;

        db.execute_batch(
            "INSERT INTO _meta (key, value) VALUES ('schema_version', '12')\
             ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
        )
        .map_err(|err| DbError::Migration(format!("写入迁移 v12 版本失败: {err}")))?;

        if let Some(hook) = on_before_commit {
            hook(db)?;
        }

        Ok(12)
    })();

    match outcome {
        Ok(version) => {
            if let Err(err) = db.execute_batch("COMMIT;") {
                let _ = db.execute_batch("ROLLBACK;");
                return Err(err);
            }
            Ok(version)
        }
        Err(err) => {
            let _ = db.execute_batch("ROLLBACK;");
            Err(err)
        }
    }
}

fn begin_immediate_with_retry(db: &SqlCipherDb) -> Result<(), DbError> {
    const MAX_ATTEMPTS: usize = 60;
    for attempt in 0..MAX_ATTEMPTS {
        match db.execute_batch("BEGIN IMMEDIATE;") {
            Ok(()) => return Ok(()),
            Err(DbError::Exec(ref msg))
                if attempt + 1 < MAX_ATTEMPTS
                    && (msg.contains("database is locked")
                        || msg.contains("database is busy")
                        || msg.contains("SQLITE_BUSY")) =>
            {
                std::thread::sleep(std::time::Duration::from_millis(10 + (attempt as u64) * 5));
            }
            Err(err) => return Err(err),
        }
    }
    unreachable!("begin_immediate_with_retry loop always returns before exhausting attempts")
}

fn apply_migrations(db: &mut SqlCipherDb, migrations: &[Migration]) -> Result<i64, DbError> {
    begin_immediate_with_retry(db)?;

    let outcome: Result<i64, DbError> = (|| {
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS _meta (\
                 key TEXT PRIMARY KEY NOT NULL,\
                 value TEXT NOT NULL\
             ) STRICT;",
        )?;

        let mut current = db.query_i64(
            "SELECT COALESCE(MAX(CAST(value AS INTEGER)), 0) FROM _meta WHERE key = 'schema_version';",
        )?;

        for migration in migrations {
            if migration.version <= current {
                continue;
            }

            db.execute_batch(migration.sql).map_err(|err| {
                DbError::Migration(format!("迁移 v{} 失败: {err}", migration.version))
            })?;
            db.execute_batch(&format!(
                "INSERT INTO _meta (key, value) VALUES ('schema_version', '{}')\
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
                migration.version
            ))
            .map_err(|err| {
                DbError::Migration(format!("写入迁移 v{} 版本失败: {err}", migration.version))
            })?;
            current = migration.version;
        }

        Ok(current)
    })();

    match outcome {
        Ok(version) => {
            if let Err(err) = db.execute_batch("COMMIT;") {
                let _ = db.execute_batch("ROLLBACK;");
                return Err(err);
            }
            Ok(version)
        }
        Err(err) => {
            let _ = db.execute_batch("ROLLBACK;");
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Barrier};

    use super::*;
    use crate::core::crypto::KEY_LEN;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-mig-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn seed_populated_v1_db(path: &Path, key: &[u8]) {
        let mut db = SqlCipherDb::open(path, key).unwrap();
        let v1_only = [Migration {
            version: 1,
            sql: MIGRATION_0001_CH02,
        }];
        assert_eq!(apply_migrations(&mut db, &v1_only).unwrap(), 1);

        db.execute_batch(
            "INSERT INTO groups (id, name, cross_group_isolation, sort_order, created_at, updated_at) \
             VALUES ('grp_v1', 'Legacy Group', 1, 1, 1760000000000, 1760000000000); \
             INSERT INTO entities (id, entity_type, display_name, region_code, status, attributes_json, created_at, updated_at) \
             VALUES ('ent_v1_email', 'email', 'legacy@example.com', 'US', 'normal', '{\"kind\":\"email\",\"address\":\"legacy@example.com\"}', 1760000000000, 1760000000000); \
             INSERT INTO entities (id, entity_type, display_name, region_code, status, attributes_json, created_at, updated_at) \
             VALUES ('ent_v1_plat', 'platform_account', 'Legacy Cloud', 'US', 'normal', '{\"kind\":\"platform_account\",\"platform_name\":\"Legacy Cloud\",\"service_type\":\"cloud_servers\"}', 1760000000000, 1760000000000); \
             INSERT INTO entity_groups (entity_id, group_id) VALUES ('ent_v1_email', 'grp_v1'); \
             INSERT INTO edges (id, from_entity_id, to_entity_id, relation, group_id, created_at) \
             VALUES ('edge_v1', 'ent_v1_email', 'ent_v1_plat', 'registered_with', 'grp_v1', 1760000000000); \
             INSERT INTO usage_events (id, action, target_entity_id, context, occurred_at, detail) \
             VALUES ('use_v1_legacy', 'reveal', 'ent_v1_plat', 'vault', 1760000000100, 'v1 row without kind');",
        )
        .unwrap();
    }

    #[test]
    fn populated_v1_upgrades_to_latest_and_reopen_is_idempotent() {
        let dir = temp_dir("v1_to_latest");
        let path = dir.join("vault.db");
        let key = [21u8; KEY_LEN];

        seed_populated_v1_db(&path, &key);

        // 从 v1 升级至最新版本并校验旧数据与默认 kind。
        {
            let mut db = SqlCipherDb::open(&path, &key).unwrap();
            assert_eq!(db.initialize().unwrap(), LATEST_SCHEMA_VERSION);
            assert_eq!(
                db.query_text("SELECT value FROM _meta WHERE key = 'schema_version';")
                    .unwrap(),
                LATEST_SCHEMA_VERSION.to_string()
            );
            assert_eq!(
                db.query_text("SELECT display_name FROM entities WHERE id = 'ent_v1_plat';")
                    .unwrap(),
                "Legacy Cloud"
            );
            assert_eq!(
                db.query_text("SELECT kind FROM usage_events WHERE id = 'use_v1_legacy';")
                    .unwrap(),
                "usage"
            );
            assert_eq!(
                db.query_i64("SELECT COUNT(*) FROM usage_event_kinds;")
                    .unwrap(),
                11
            );
            assert_eq!(
                db.query_i64(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'staging_proposals';"
                )
                .unwrap(),
                1
            );
            assert_eq!(
                db.query_i64(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'staging_resolution_logs';"
                )
                .unwrap(),
                1
            );
            assert_eq!(
                db.query_i64("SELECT version FROM entities WHERE id = 'ent_v1_plat';")
                    .unwrap(),
                1
            );
            assert_eq!(
                db.query_i64("SELECT version FROM edges WHERE id = 'edge_v1';")
                    .unwrap(),
                1
            );
        }

        // 重开后幂等跳过全部迁移，数据与版本保持不变。
        {
            let mut reopened = SqlCipherDb::open(&path, &key).unwrap();
            assert_eq!(reopened.initialize().unwrap(), LATEST_SCHEMA_VERSION);
            assert_eq!(reopened.initialize().unwrap(), LATEST_SCHEMA_VERSION);
            assert_eq!(
                reopened.query_i64("SELECT COUNT(*) FROM entities;").unwrap(),
                2
            );
            assert_eq!(
                reopened.query_i64("SELECT COUNT(*) FROM edges;").unwrap(),
                1
            );
            assert_eq!(
                reopened
                    .query_text("SELECT kind FROM usage_events WHERE id = 'use_v1_legacy';")
                    .unwrap(),
                "usage"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn populated_v2_upgrades_to_v3_with_default_versions_and_audit_table() {
        let dir = temp_dir("v2_to_v3");
        let path = dir.join("vault.db");
        let key = [24u8; KEY_LEN];

        {
            let mut db = SqlCipherDb::open(&path, &key).unwrap();
            let v1_v2 = [
                Migration {
                    version: 1,
                    sql: MIGRATION_0001_CH02,
                },
                Migration {
                    version: 2,
                    sql: MIGRATION_0002_STAGING,
                },
            ];
            assert_eq!(apply_migrations(&mut db, &v1_v2).unwrap(), 2);
            db.execute_batch(
                "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at) \
                 VALUES ('ent_v2_mail', 'email', 'v2@example.com', 'normal', '{\"kind\":\"email\",\"address\":\"v2@example.com\"}', 1760000000000, 1760000000000); \
                 INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at) \
                 VALUES ('ent_v2_plat', 'platform_account', 'V2 Cloud', 'normal', '{\"kind\":\"platform_account\",\"platform_name\":\"V2 Cloud\",\"service_type\":\"cloud_servers\"}', 1760000000000, 1760000000000); \
                 INSERT INTO edges (id, from_entity_id, to_entity_id, relation, created_at) \
                 VALUES ('edge_v2', 'ent_v2_mail', 'ent_v2_plat', 'registered_with', 1760000000000);",
            )
            .unwrap();
        }

        {
            let mut db = SqlCipherDb::open(&path, &key).unwrap();
            assert_eq!(db.initialize().unwrap(), LATEST_SCHEMA_VERSION);
            assert_eq!(
                db.query_text("SELECT value FROM _meta WHERE key = 'schema_version';")
                    .unwrap(),
                LATEST_SCHEMA_VERSION.to_string()
            );
            assert_eq!(
                db.query_i64("SELECT version FROM entities WHERE id = 'ent_v2_plat';")
                    .unwrap(),
                1
            );
            assert_eq!(
                db.query_i64("SELECT version FROM edges WHERE id = 'edge_v2';")
                    .unwrap(),
                1
            );
            assert_eq!(
                db.query_i64(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'staging_resolution_logs';"
                )
                .unwrap(),
                1
            );
        }

        {
            let mut reopened = SqlCipherDb::open(&path, &key).unwrap();
            assert_eq!(reopened.initialize().unwrap(), LATEST_SCHEMA_VERSION);
            assert_eq!(
                reopened.query_i64("SELECT COUNT(*) FROM entities;").unwrap(),
                2
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dual_connections_concurrent_initialize_on_v1_and_fresh_db_never_race() {
        // 场景 A：带数据的 v1 数据库上双连接同时竞争 initialize()，不得报 table staging_proposals already exists。
        let dir_v1 = temp_dir("concurrent_v1");
        let path_v1 = dir_v1.join("vault.db");
        let key_v1 = [22u8; KEY_LEN];
        seed_populated_v1_db(&path_v1, &key_v1);

        let barrier = Arc::new(Barrier::new(2));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let p = path_v1.clone();
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let mut db = SqlCipherDb::open(&p, &key_v1).unwrap();
                b.wait();
                let ver = db.initialize().unwrap();
                assert_eq!(ver, LATEST_SCHEMA_VERSION);
                assert_eq!(
                    db.query_text("SELECT kind FROM usage_events WHERE id = 'use_v1_legacy';")
                        .unwrap(),
                    "usage"
                );
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let _ = fs::remove_dir_all(&dir_v1);

        // 场景 B：全新空库双连接同时 open + initialize() 竞争。
        let dir_fresh = temp_dir("concurrent_fresh");
        let path_fresh = dir_fresh.join("vault.db");
        let key_fresh = [23u8; KEY_LEN];
        let barrier_fresh = Arc::new(Barrier::new(2));
        let mut fresh_handles = Vec::new();
        for _ in 0..2 {
            let p = path_fresh.clone();
            let b = Arc::clone(&barrier_fresh);
            fresh_handles.push(std::thread::spawn(move || {
                b.wait();
                let mut db = SqlCipherDb::open(&p, &key_fresh).unwrap();
                let ver = db.initialize().unwrap();
                assert_eq!(ver, LATEST_SCHEMA_VERSION);
            }));
        }
        for handle in fresh_handles {
            handle.join().unwrap();
        }
        let _ = fs::remove_dir_all(&dir_fresh);
    }

    #[test]
    fn failed_migration_rolls_back_ddl_and_schema_version_atomically() {
        let dir = temp_dir("rollback");
        let path = dir.join("vault.db");
        let key = [24u8; KEY_LEN];
        seed_populated_v1_db(&path, &key);

        let mut db = SqlCipherDb::open(&path, &key).unwrap();
        let broken = [
            Migration {
                version: 1,
                sql: MIGRATION_0001_CH02,
            },
            Migration {
                version: 2,
                sql: "CREATE TABLE partial_should_rollback (id TEXT PRIMARY KEY) STRICT;\n\
                      THIS IS NOT VALID SQL;",
            },
        ];

        let err = apply_migrations(&mut db, &broken).unwrap_err();
        assert!(matches!(err, DbError::Migration(_)));
        assert_eq!(
            db.query_text("SELECT value FROM _meta WHERE key = 'schema_version';")
                .unwrap(),
            "1"
        );
        assert_eq!(
            db.query_i64(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'partial_should_rollback';"
            )
            .unwrap(),
            0
        );
        assert_eq!(
            db.query_i64("SELECT COUNT(*) FROM entities;").unwrap(),
            2
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn populated_v3_upgrades_to_v4_with_mail_channel_backfill_and_fts5_sync() {
        let dir = temp_dir("v3_to_v4");
        let path = dir.join("vault.db");
        let key = [25u8; KEY_LEN];

        {
            let mut db = SqlCipherDb::open(&path, &key).unwrap();
            let v1_to_v3 = [
                Migration {
                    version: 1,
                    sql: MIGRATION_0001_CH02,
                },
                Migration {
                    version: 2,
                    sql: MIGRATION_0002_STAGING,
                },
                Migration {
                    version: 3,
                    sql: MIGRATION_0003_MONOTONIC_VERSION_AUDIT,
                },
            ];
            assert_eq!(apply_migrations(&mut db, &v1_to_v3).unwrap(), 3);
            db.execute_batch(
                "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at) \
                 VALUES ('ent_v3_proxy', 'proxy_node', 'US Proxy', 'normal', '{\"kind\":\"proxy_node\",\"name\":\"US Proxy\",\"protocol\":\"socks5\"}', 1760000000000, 1760000000000); \
                 INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at) \
                 VALUES ('ent_v3_mail', 'email', 'v3@example.com', 'normal', '{\"kind\":\"email\",\"address\":\"v3@example.com\",\"mail_channel\":{\"protocol\":\"imap\",\"proxy_node_id\":\"ent_v3_proxy\",\"online_status\":\"online\",\"last_sync_at\":1760000000500}}', 1760000000000, 1760000000000); \
                 INSERT INTO mail_messages (id, mailbox_entity_id, remote_uid, from_address, from_name, subject, received_at, event_class, extracted_summary_json, link_status, created_at) \
                 VALUES ('msg_v3_01', 'ent_v3_mail', 'uid_01', 'alerts@acme.com', 'Acme Alerts', 'Security Notice', 1760000001000, 'security_alert', '{\"summary_text\":\"New login detected\"}', 'unmatched', 1760000001000);",
            )
            .unwrap();
        }

        {
            let mut db = SqlCipherDb::open(&path, &key).unwrap();
            assert_eq!(db.initialize().unwrap(), LATEST_SCHEMA_VERSION);
            assert_eq!(
                db.query_text("SELECT value FROM _meta WHERE key = 'schema_version';")
                    .unwrap(),
                LATEST_SCHEMA_VERSION.to_string()
            );
            assert_eq!(
                db.query_text(
                    "SELECT protocol FROM mail_channels WHERE mailbox_entity_id = 'ent_v3_mail';"
                )
                .unwrap(),
                "imap_readonly"
            );
            assert_eq!(
                db.query_text(
                    "SELECT sync_status FROM mail_channels WHERE mailbox_entity_id = 'ent_v3_mail';"
                )
                .unwrap(),
                "ok"
            );
            assert_eq!(
                db.query_text(
                    "SELECT proxy_node_id FROM mail_channels WHERE mailbox_entity_id = 'ent_v3_mail';"
                )
                .unwrap(),
                "ent_v3_proxy"
            );
            assert_eq!(
                db.query_i64(
                    "SELECT json_extract(attributes_json, '$.mail_channel') IS NULL FROM entities WHERE id = 'ent_v3_mail';"
                )
                .unwrap(),
                1
            );
            // 历史邮件已回填进 FTS5，且软删后同步撤出 FTS5。
            assert_eq!(
                db.query_i64(
                    "SELECT COUNT(*) FROM mail_messages_fts WHERE mail_messages_fts MATCH 'Acme';"
                )
                .unwrap(),
                1
            );
            db.execute_batch(
                "UPDATE mail_messages SET deleted_at = 1760000002000 WHERE id = 'msg_v3_01';",
            )
            .unwrap();
            assert_eq!(
                db.query_i64(
                    "SELECT COUNT(*) FROM mail_messages_fts WHERE mail_messages_fts MATCH 'Acme';"
                )
                .unwrap(),
                0
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fresh_db_initializes_to_v5_with_new_tables_and_constraints() {
        let dir = temp_dir("fresh_v5");
        let path = dir.join("vault.db");
        let key = [26u8; KEY_LEN];

        let mut db = SqlCipherDb::open(&path, &key).unwrap();
        assert_eq!(db.initialize().unwrap(), LATEST_SCHEMA_VERSION);
        assert_eq!(db.query_i64("PRAGMA foreign_keys;").unwrap(), 1);
        assert_eq!(
            db.query_text("SELECT value FROM _meta WHERE key = 'schema_version';")
                .unwrap(),
            LATEST_SCHEMA_VERSION.to_string()
        );
        for table in ["mail_channels", "scan_whitelist_roots", "shred_receipts"] {
            assert_eq!(
                db.query_i64(&format!(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = '{table}';"
                ))
                .unwrap(),
                1,
                "缺少表 {table}"
            );
        }

        db.execute_batch(
            "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at) \
             VALUES ('ent_v5_m1', 'email', 'g@example.com', 'normal', '{\"kind\":\"email\",\"address\":\"g@example.com\"}', 1, 1); \
             INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at) \
             VALUES ('ent_v5_m2', 'email', 'o@example.com', 'normal', '{\"kind\":\"email\",\"address\":\"o@example.com\"}', 1, 1); \
             INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at) \
             VALUES ('ent_v5_m3', 'email', 'cf@example.com', 'normal', '{\"kind\":\"email\",\"address\":\"cf@example.com\"}', 1, 1); \
             INSERT INTO mail_channels (id, mailbox_entity_id, protocol, tls_mode, folder, last_uid, sync_status, cache_days, channel_version, cred_format_version, cred_version, reauth_required, oauth_client_id, oauth_redirect_uri, created_at, updated_at) \
             VALUES ('mch_v5_g', 'ent_v5_m1', 'gmail_oauth2', 'implicit_tls', 'INBOX', 0, 'idle', 30, 1, 1, 1, 0, 'client-g', 'http://127.0.0.1:43821/cb', 1, 1); \
             INSERT INTO mail_channels (id, mailbox_entity_id, protocol, tls_mode, folder, last_uid, sync_status, cache_days, channel_version, cred_format_version, cred_version, reauth_required, oauth_client_id, created_at, updated_at) \
             VALUES ('mch_v5_o', 'ent_v5_m2', 'outlook_oauth2', 'implicit_tls', 'INBOX', 0, 'idle', 30, 1, 1, 1, 1, 'client-o', 1, 1); \
             INSERT INTO mail_channels (id, mailbox_entity_id, protocol, tls_mode, folder, last_uid, sync_status, cache_days, channel_version, cred_format_version, cred_version, reauth_required, worker_endpoint_url, created_at, updated_at) \
             VALUES ('mch_v5_cf', 'ent_v5_m3', 'cloudflare_worker', 'implicit_tls', 'INBOX', 0, 'idle', 30, 1, 1, 1, 0, 'https://mail-worker.example.com/feed', 1, 1); \
             INSERT INTO scan_whitelist_roots (id, canonical_path, label, enabled, created_at, updated_at) \
             VALUES ('root_01', 'C:\\\\Users\\\\demo\\\\keys', 'Keys', 1, 1, 1); \
             INSERT INTO shred_receipts (id, whitelist_root_id, canonical_path, volume_serial, file_index_hi, file_index_lo, file_sha256, entity_id, cold_blob_id, status, created_at, updated_at) \
             VALUES ('rcpt_01', 'root_01', 'C:\\\\Users\\\\demo\\\\keys\\\\id_ed25519', 12345, 0, 99, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'ent_v5_m1', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'ready', 1, 1);",
        )
        .unwrap();

        assert!(db
            .execute_batch(
                "INSERT INTO shred_receipts (id, whitelist_root_id, canonical_path, volume_serial, file_index_hi, file_index_lo, file_sha256, entity_id, cold_blob_id, status, created_at, updated_at) \
                 VALUES ('rcpt_bad', 'root_01', 'C:\\\\Users\\\\demo\\\\keys\\\\bad', 1, 0, 1, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'ent_v5_m1', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'bogus', 1, 1);"
            )
            .is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    fn seed_populated_v4_db(path: &Path, key: &[u8]) {
        let mut db = SqlCipherDb::open(path, key).unwrap();
        assert_eq!(apply_migrations(&mut db, MIGRATIONS).unwrap(), 4);
        db.execute_batch(
            "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at) \
             VALUES ('ent_v4_proxy', 'proxy_node', 'US Proxy', 'normal', '{\"kind\":\"proxy_node\",\"name\":\"US Proxy\",\"protocol\":\"socks5\"}', 1760000000000, 1760000000000); \
             INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at) \
             VALUES ('ent_v4_mail', 'email', 'v4@example.com', 'normal', '{\"kind\":\"email\",\"address\":\"v4@example.com\"}', 1760000000000, 1760000000000); \
             INSERT INTO mail_channels (id, mailbox_entity_id, protocol, host, port, tls_mode, username, credential_ref_json, proxy_node_id, folder, uidvalidity, last_uid, sync_status, cache_days, channel_version, created_at, updated_at) \
             VALUES ('mch_v4_01', 'ent_v4_mail', 'imap_readonly', 'imap.example.com', 993, 'implicit_tls', 'v4@example.com', '{\"kind\":\"password\",\"cold_blob_id\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}', 'ent_v4_proxy', 'INBOX', 777, 102, 'ok', 30, 3, 1760000000000, 1760000001000); \
             INSERT INTO mail_messages (id, mailbox_entity_id, remote_uid, folder, channel_id, uidvalidity, uid, from_address, from_name, subject, received_at, event_class, extracted_summary_json, link_status, created_at) \
             VALUES ('msg_v4_live', 'ent_v4_mail', 'uid:777:101', 'INBOX', 'mch_v4_01', 777, 101, 'sec@acme.test', 'Acme Sec', 'Login Alert Live', 1760000001000, 'security_alert', '{\"summary_text\":\"Live message stays indexed\"}', 'unmatched', 1760000001000); \
             INSERT INTO mail_messages (id, mailbox_entity_id, remote_uid, folder, channel_id, uidvalidity, uid, from_address, from_name, subject, received_at, event_class, extracted_summary_json, link_status, deleted_at, created_at) \
             VALUES ('msg_v4_softdel', 'ent_v4_mail', 'uid:777:102', 'INBOX', 'mch_v4_01', 777, 102, 'del@acme.test', 'Acme Deleted', 'Soft Deleted Mail', 1760000002000, 'account_notice', '{\"summary_text\":\"Soft deleted stays excluded\"}', 'unmatched', 1760000003000, 1760000002000);",
        )
        .unwrap();
    }

    #[test]
    fn populated_v4_upgrades_to_v5_without_losing_channel_links_uids_or_fts5() {
        let dir = temp_dir("v4_to_v5");
        let path = dir.join("vault.db");
        let key = [27u8; KEY_LEN];
        seed_populated_v4_db(&path, &key);

        let (live_rowid_before, softdel_rowid_before, fts_live_before, fts_del_before) = {
            let db = SqlCipherDb::open(&path, &key).unwrap();
            (
                db.query_i64("SELECT rowid FROM mail_messages WHERE id = 'msg_v4_live';")
                    .unwrap(),
                db.query_i64("SELECT rowid FROM mail_messages WHERE id = 'msg_v4_softdel';")
                    .unwrap(),
                db.query_i64(
                    "SELECT COUNT(*) FROM mail_messages_fts WHERE mail_messages_fts MATCH 'Live';",
                )
                .unwrap(),
                db.query_i64(
                    "SELECT COUNT(*) FROM mail_messages_fts WHERE mail_messages_fts MATCH 'Deleted';",
                )
                .unwrap(),
            )
        };
        assert_eq!(fts_live_before, 1);
        assert_eq!(fts_del_before, 0);

        {
            let mut db = SqlCipherDb::open(&path, &key).unwrap();
            assert_eq!(db.initialize().unwrap(), LATEST_SCHEMA_VERSION);
            assert_eq!(db.query_i64("PRAGMA foreign_keys;").unwrap(), 1);
            assert_eq!(
                db.query_text("SELECT id FROM mail_channels WHERE mailbox_entity_id = 'ent_v4_mail';")
                    .unwrap(),
                "mch_v4_01"
            );
            assert_eq!(
                db.query_i64(
                    "SELECT cred_format_version FROM mail_channels WHERE id = 'mch_v4_01';"
                )
                .unwrap(),
                0
            );
            assert_eq!(
                db.query_i64("SELECT cred_version FROM mail_channels WHERE id = 'mch_v4_01';")
                    .unwrap(),
                1
            );
            assert_eq!(
                db.query_text("SELECT channel_id FROM mail_messages WHERE id = 'msg_v4_live';")
                    .unwrap(),
                "mch_v4_01"
            );
            assert_eq!(
                db.query_text("SELECT channel_id FROM mail_messages WHERE id = 'msg_v4_softdel';")
                    .unwrap(),
                "mch_v4_01"
            );
            assert_eq!(
                db.query_i64("SELECT uid FROM mail_messages WHERE id = 'msg_v4_live';")
                    .unwrap(),
                101
            );
            assert_eq!(
                db.query_i64("SELECT uid FROM mail_messages WHERE id = 'msg_v4_softdel';")
                    .unwrap(),
                102
            );
            assert_eq!(
                db.query_i64("SELECT rowid FROM mail_messages WHERE id = 'msg_v4_live';")
                    .unwrap(),
                live_rowid_before
            );
            assert_eq!(
                db.query_i64("SELECT rowid FROM mail_messages WHERE id = 'msg_v4_softdel';")
                    .unwrap(),
                softdel_rowid_before
            );
            assert_eq!(
                db.query_i64(
                    "SELECT COUNT(*) FROM mail_messages_fts WHERE mail_messages_fts MATCH 'Live';"
                )
                .unwrap(),
                fts_live_before
            );
            assert_eq!(
                db.query_i64(
                    "SELECT COUNT(*) FROM mail_messages_fts WHERE mail_messages_fts MATCH 'Deleted';"
                )
                .unwrap(),
                fts_del_before
            );
            let mut stmt = db.conn.prepare("PRAGMA foreign_key_check;").unwrap();
            let mut rows = stmt.query([]).unwrap();
            let mut fk_rows = 0usize;
            while rows.next().unwrap().is_some() {
                fk_rows += 1;
            }
            assert_eq!(fk_rows, 0);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_v5_migration_rolls_back_to_v4_and_restores_foreign_keys() {
        let dir = temp_dir("v5_rollback");
        let path = dir.join("vault.db");
        let key = [28u8; KEY_LEN];
        seed_populated_v4_db(&path, &key);

        let mut db = SqlCipherDb::open(&path, &key).unwrap();
        let faulty_sql = format!(
            "{MIGRATION_0005_PHASE2B_CHANNELS_WHITELIST}\nINSERT INTO scan_whitelist_roots (id, canonical_path, enabled, created_at, updated_at) VALUES ('bad', '   ', 1, 1, 1);"
        );
        let err = apply_v5_migration(&mut db, &faulty_sql).unwrap_err();
        assert!(matches!(err, DbError::Migration(_)));
        assert_eq!(
            db.query_i64("PRAGMA foreign_keys;").unwrap(),
            1,
            "v5 迁移回滚后必须恢复 PRAGMA foreign_keys = ON"
        );
        assert_eq!(
            db.query_text("SELECT value FROM _meta WHERE key = 'schema_version';")
                .unwrap(),
            "4"
        );
        assert_eq!(
            db.query_text("SELECT channel_id FROM mail_messages WHERE id = 'msg_v4_live';")
                .unwrap(),
            "mch_v4_01"
        );
        assert_eq!(
            db.query_i64(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'shred_receipts';"
            )
            .unwrap(),
            0
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_v4_to_v5_upgrade_is_atomic_and_safe() {
        let dir = temp_dir("concurrent_v5");
        let path = dir.join("vault.db");
        let key = [29u8; KEY_LEN];
        seed_populated_v4_db(&path, &key);

        let barrier = Arc::new(Barrier::new(2));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let p = path.clone();
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let mut db = SqlCipherDb::open(&p, &key).unwrap();
                b.wait();
                assert_eq!(db.initialize().unwrap(), LATEST_SCHEMA_VERSION);
                assert_eq!(db.query_i64("PRAGMA foreign_keys;").unwrap(), 1);
                assert_eq!(
                    db.query_text("SELECT channel_id FROM mail_messages WHERE id = 'msg_v4_live';")
                        .unwrap(),
                    "mch_v4_01"
                );
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let _ = fs::remove_dir_all(&dir);
    }

    fn seed_populated_v5_with_staging_audit(path: &Path, key: &[u8]) {
        let mut db = SqlCipherDb::open(path, key).unwrap();
        assert_eq!(apply_migrations(&mut db, MIGRATIONS).unwrap(), 4);
        assert_eq!(
            apply_v5_migration(&mut db, MIGRATION_0005_PHASE2B_CHANNELS_WHITELIST).unwrap(),
            5
        );
        db.execute_batch(
            "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at) \
             VALUES ('ent_v5_target', 'platform_account', 'Acme V5', 'normal', '{\"kind\":\"platform_account\",\"platform_name\":\"Acme V5\",\"service_type\":\"cloud_servers\"}', 1760000000000, 1760000000000); \
             INSERT INTO staging_proposals (id, source, actor, target_entity_id, expected_target_revision, action, payload_json, diff_summary_json, status, created_at) \
             VALUES ('stg_v5_pending', 'parser', 'agent', NULL, NULL, 'create', '{\"entity_items\":[{\"item_id\":\"i1\",\"action\":\"create\",\"entity_type\":\"email\"}]}', '{\"total_items\":1}', 'pending', 1760000000100); \
             INSERT INTO staging_proposals (id, source, actor, target_entity_id, expected_target_revision, action, payload_json, diff_summary_json, status, created_at, resolved_at, resolved_by) \
             VALUES ('stg_v5_approved', 'mcp', 'agent', 'ent_v5_target', 'rev_1', 'update', '{\"entity_items\":[{\"item_id\":\"i2\",\"action\":\"update\",\"target_entity_id\":\"ent_v5_target\",\"expected_target_revision\":\"rev_1\",\"entity_type\":\"platform_account\"}]}', '{\"total_items\":1}', 'approved', 1760000000200, 1760000000300, 'human:tester'); \
             INSERT INTO staging_resolution_logs (id, proposal_id, action, applied_entity_ids_json, applied_edge_ids_json, resolved_by, resolved_at, note) \
             VALUES ('srl_v5_01', 'stg_v5_approved', 'approve', '[\"ent_v5_target\"]', '[]', 'human:tester', 1760000000300, 'audit child must survive 0006'); \
             INSERT INTO staging_resolution_logs (id, proposal_id, action, applied_entity_ids_json, applied_edge_ids_json, resolved_by, resolved_at, note) \
             VALUES ('srl_v5_02', 'stg_v5_pending', 'reject', '[]', '[]', 'human:tester', 1760000000400, NULL);",
        )
        .unwrap();
    }

    #[test]
    fn fresh_db_initializes_to_v6_with_phase3_tables_and_constraints() {
        let dir = temp_dir("fresh_v6");
        let path = dir.join("vault.db");
        let key = [31u8; KEY_LEN];

        let mut db = SqlCipherDb::open(&path, &key).unwrap();
        assert_eq!(db.initialize().unwrap(), 12);
        assert_eq!(db.query_i64("PRAGMA foreign_keys;").unwrap(), 1);
        assert_eq!(
            db.query_text("SELECT value FROM _meta WHERE key = 'schema_version';")
                .unwrap(),
            "12"
        );
        for table in [
            "staging_proposals",
            "staging_resolution_logs",
            "import_batches",
            "sync_peers",
            "sync_pending_queue",
            "snapshot_records",
        ] {
            assert_eq!(
                db.query_i64(&format!(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = '{table}';"
                ))
                .unwrap(),
                1,
                "缺少表 {table}"
            );
        }
        assert_eq!(
            db.query_i64(
                "SELECT COUNT(*) FROM sqlite_master \
                 WHERE type = 'index' AND tbl_name = 'staging_proposals' \
                 AND name IN ('idx_staging_status_time', 'idx_staging_source_status', 'idx_staging_target_entity');"
            )
            .unwrap(),
            3
        );

        db.execute_batch(
            "INSERT INTO staging_proposals (id, source, actor, target_entity_id, expected_target_revision, action, payload_json, diff_summary_json, status, created_at) \
             VALUES ('stg_v6_sync', 'sync_conflict', 'system', NULL, NULL, 'create', '{\"entity_items\":[{\"item_id\":\"s1\",\"action\":\"create\",\"entity_type\":\"email\"}]}', '{\"total_items\":1}', 'pending', 100); \
             INSERT INTO import_batches (id, source_format, created_at, status, summary_json, pre_images_json, post_versions_json) \
             VALUES ('imp_01', 'csv', 100, 'committed', '{\"created\":1}', '[]', '{}'); \
             INSERT INTO sync_peers (device_id, device_name, public_key_b64, trusted, last_verified_seq, fork_quarantined, updated_at) \
             VALUES ('dev_peer_1', 'Workstation', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=', 1, 0, 0, 100); \
             INSERT INTO sync_pending_queue (id, device_id, seq_no, delta_hash, prev_hash, missing_reason, referenced_blob_hashes_json, received_at) \
             VALUES ('spq_01', 'dev_peer_1', 2, 'hash_02', 'hash_01', 'missing_prev_seq', '[]', 100); \
             INSERT INTO snapshot_records (id, generation, kind, schema_version, file_name, db_sha256, referenced_blobs_json, envelope_path, size_bytes, created_at) \
             VALUES ('snap_01', 1, 'manual', 6, 'snap_001.db', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '[]', 'snapshots/snap_001/vault.envelope', 4096, 100);",
        )
        .unwrap();

        for bad_sql in [
            "INSERT INTO staging_proposals (id, source, actor, action, payload_json, diff_summary_json, status, created_at) \
             VALUES ('bad_src', 'bogus', 'agent', 'create', '{}', '{}', 'pending', 1);",
            "INSERT INTO import_batches (id, source_format, created_at, status) \
             VALUES ('bad_imp', 'csv', 1, 'bogus');",
            "INSERT INTO snapshot_records (id, generation, kind, schema_version, file_name, db_sha256, envelope_path, size_bytes, created_at) \
             VALUES ('bad_snap', 1, 'bogus', 6, 'a.db', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'env', 1, 1);",
        ] {
            assert!(db.execute_batch(bad_sql).is_err(), "应拒绝非法检查约束: {bad_sql}");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn populated_v5_upgrades_to_v6_preserving_staging_audit_rows_and_indexes() {
        let dir = temp_dir("v5_to_v6");
        let path = dir.join("vault.db");
        let key = [32u8; KEY_LEN];
        seed_populated_v5_with_staging_audit(&path, &key);

        let (before_proposals, before_logs) = {
            let db = SqlCipherDb::open(&path, &key).unwrap();
            assert_eq!(
                db.query_text("SELECT value FROM _meta WHERE key = 'schema_version';")
                    .unwrap(),
                "5"
            );
            (
                snapshot_table_digest(
                    &db,
                    "SELECT id, source, actor, target_entity_id, expected_target_revision, \
                     action, payload_json, diff_summary_json, status, created_at, resolved_at, resolved_by \
                     FROM staging_proposals ORDER BY id ASC;",
                    12,
                )
                .unwrap(),
                snapshot_table_digest(
                    &db,
                    "SELECT id, proposal_id, action, applied_entity_ids_json, applied_edge_ids_json, \
                     resolved_by, resolved_at, note FROM staging_resolution_logs ORDER BY id ASC;",
                    8,
                )
                .unwrap(),
            )
        };
        assert_eq!(before_proposals.0, 2);
        assert_eq!(before_logs.0, 2);

        {
            let mut db = SqlCipherDb::open(&path, &key).unwrap();
            assert_eq!(db.initialize().unwrap(), 12);
            assert_eq!(
                db.query_i64("PRAGMA foreign_keys;").unwrap(),
                1,
                "v6 迁移成功后必须保持 PRAGMA foreign_keys = ON"
            );
            assert_eq!(
                db.query_text("SELECT value FROM _meta WHERE key = 'schema_version';")
                    .unwrap(),
                "12"
            );

            let after_proposals = snapshot_table_digest(
                &db,
                "SELECT id, source, actor, target_entity_id, expected_target_revision, \
                 action, payload_json, diff_summary_json, status, created_at, resolved_at, resolved_by \
                 FROM staging_proposals ORDER BY id ASC;",
                12,
            )
            .unwrap();
            let after_logs = snapshot_table_digest(
                &db,
                "SELECT id, proposal_id, action, applied_entity_ids_json, applied_edge_ids_json, \
                 resolved_by, resolved_at, note FROM staging_resolution_logs ORDER BY id ASC;",
                8,
            )
            .unwrap();
            assert_eq!(after_proposals, before_proposals, "staging_proposals 内容必须 100% 一致");
            assert_eq!(
                after_logs, before_logs,
                "staging_resolution_logs 审计子行哈希与行数必须 100% 一致"
            );

            assert_eq!(
                db.query_i64(
                    "SELECT COUNT(*) FROM sqlite_master \
                     WHERE type = 'index' AND tbl_name = 'staging_proposals' \
                     AND name IN ('idx_staging_status_time', 'idx_staging_source_status', 'idx_staging_target_entity');"
                )
                .unwrap(),
                3
            );

            db.execute_batch(
                "INSERT INTO staging_proposals (id, source, actor, target_entity_id, expected_target_revision, action, payload_json, diff_summary_json, status, created_at) \
                 VALUES ('stg_v6_conflict', 'sync_conflict', 'system', 'ent_v5_target', 'rev_1', 'update', '{\"entity_items\":[{\"item_id\":\"i3\",\"action\":\"update\",\"target_entity_id\":\"ent_v5_target\",\"expected_target_revision\":\"rev_1\",\"entity_type\":\"platform_account\"}]}', '{\"total_items\":1}', 'pending', 1760000000500);",
            )
            .unwrap();
            check_foreign_keys_zero(&db, "v6_test").unwrap();
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_v6_migration_rolls_back_to_v5_and_restores_foreign_keys() {
        let dir = temp_dir("v6_rollback");
        let path = dir.join("vault.db");
        let key = [33u8; KEY_LEN];
        seed_populated_v5_with_staging_audit(&path, &key);

        let mut db = SqlCipherDb::open(&path, &key).unwrap();
        let faulty_sql = format!(
            "{MIGRATION_0006_PHASE3}\nINSERT INTO import_batches (id, source_format, created_at, status) VALUES ('bad_batch', 'csv', 1, 'bogus_status');"
        );
        let err = apply_migration_0006(&mut db, &faulty_sql, |_| Ok(())).unwrap_err();
        assert!(matches!(err, DbError::Migration(_)));
        assert_eq!(
            db.query_i64("PRAGMA foreign_keys;").unwrap(),
            1,
            "v6 迁移回滚后必须恢复 PRAGMA foreign_keys = ON"
        );
        assert_eq!(
            db.query_text("SELECT value FROM _meta WHERE key = 'schema_version';")
                .unwrap(),
            "5"
        );
        assert_eq!(
            db.query_i64("SELECT COUNT(*) FROM staging_proposals;").unwrap(),
            2
        );
        assert_eq!(
            db.query_i64("SELECT COUNT(*) FROM staging_resolution_logs;").unwrap(),
            2
        );
        for table in ["import_batches", "sync_peers", "sync_pending_queue", "snapshot_records"] {
            assert_eq!(
                db.query_i64(&format!(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = '{table}';"
                ))
                .unwrap(),
                0,
                "回滚后不应残留表 {table}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn foreign_keys_guard_restores_on_every_fault_path() {
        let dir = temp_dir("fk-guard");
        let path = dir.join("vault.db");
        let key = [77u8; KEY_LEN];

        for (fault, label) in [
            (MigrationFaultPoint::ReadbackForeignKeys, "readback"),
            (MigrationFaultPoint::BeginImmediate, "begin"),
            (MigrationFaultPoint::Body, "body"),
            (MigrationFaultPoint::Commit, "commit"),
        ] {
            let mut db = SqlCipherDb::open(&path, &key).unwrap();
            db.initialize().unwrap();
            set_migration_fault(Some(fault));
            let result = with_fk_off_immediate_tx(&mut db, label, |_| Ok(11));
            set_migration_fault(None);
            assert!(result.is_err(), "{label} 注入必须返回错误");
            assert_eq!(
                db.query_i64("PRAGMA foreign_keys;").unwrap(),
                1,
                "{label} 退出后必须恢复 PRAGMA foreign_keys = ON"
            );
            assert!(!db.is_poisoned());
            drop(db);
            let _ = fs::remove_file(&path);
        }

        let mut db = SqlCipherDb::open(&path, &key).unwrap();
        db.initialize().unwrap();
        set_migration_fault(Some(MigrationFaultPoint::RestoreForeignKeys));
        let result = with_fk_off_immediate_tx(&mut db, "restore", |_| Ok(12));
        set_migration_fault(None);
        assert!(result.is_err());
        assert!(
            db.is_poisoned(),
            "恢复外键失败且替换连接后必须显式标记不可继续使用"
        );
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn iso4217_jpy_minor_v1_migrates_legacy_jpy_once_and_is_idempotent() {
        let dir = temp_dir("jpy-minor");
        let path = dir.join("vault.db");
        let key = [0x4au8; KEY_LEN];
        let mut db = SqlCipherDb::open(&path, &key).unwrap();
        db.initialize().unwrap();

        // 模拟旧库：JPY 以 100 倍最小单位存储，USD 与已合标的 spend_bills 不受影响。
        db.execute_batch(
            "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, \
             created_at, updated_at) VALUES ('ent_jpy_acc', 'platform_account', 'YouTube JP', \
             'normal', '{\"kind\":\"platform_account\"}', 1, 1); \
             INSERT INTO subscriptions (id, account_id, payment_method_id, cycle, amount_minor, \
             currency, next_renewal_at, auto_renew, status, source_mail_id) \
             VALUES ('sub_jpy_legacy', 'ent_jpy_acc', NULL, 'monthly', 128000, 'JPY', NULL, 1, \
             'active', NULL); \
             INSERT INTO subscriptions (id, account_id, payment_method_id, cycle, amount_minor, \
             currency, next_renewal_at, auto_renew, status, source_mail_id) \
             VALUES ('sub_jpy_trim', 'ent_jpy_acc', NULL, 'yearly', 500099, ' jpy ', NULL, 1, \
             'active', NULL); \
             INSERT INTO subscriptions (id, account_id, payment_method_id, cycle, amount_minor, \
             currency, next_renewal_at, auto_renew, status, source_mail_id) \
             VALUES ('sub_usd_untouched', 'ent_jpy_acc', NULL, 'monthly', 1234, 'USD', NULL, 1, \
             'active', NULL); \
             INSERT INTO spend_requests (id, idempotency_key, actor_id, payment_entity_id, \
             merchant_name, merchant_origin, amount_minor, currency, recurring_interval, \
             execution_mode, status, expires_at, created_at, resolved_at) \
             VALUES ('sreq_jpy', 'idem-jpy', 'tester', NULL, 'YouTube', 'https://youtube.com', \
             1280, 'JPY', NULL, 'browser_autofill', 'approved', NULL, 1, 2); \
             INSERT INTO spend_reconciliation_bills (id, spend_request_id, merchant_name, \
             merchant_origin, amount_minor, currency, status, created_at, reconciled_at) \
             VALUES ('sbill_jpy', 'sreq_jpy', 'YouTube', 'https://youtube.com', 1280, 'JPY', \
             'pending_reconciliation', 3, NULL); \
             DELETE FROM _meta WHERE key = 'iso4217_jpy_minor_v1';",
        )
        .unwrap();
        drop(db);

        // 二次开库：_meta 缺失哨兵触发一次性折算（+50)/100 四舍五入。
        let mut db = SqlCipherDb::open(&path, &key).unwrap();
        assert_eq!(db.initialize().unwrap(), LATEST_SCHEMA_VERSION);
        assert_eq!(
            db.query_i64(
                "SELECT amount_minor FROM subscriptions WHERE id = 'sub_jpy_legacy';"
            )
            .unwrap(),
            1280
        );
        assert_eq!(
            db.query_i64(
                "SELECT amount_minor FROM subscriptions WHERE id = 'sub_jpy_trim';"
            )
            .unwrap(),
            5001
        );
        assert_eq!(
            db.query_i64(
                "SELECT amount_minor FROM subscriptions WHERE id = 'sub_usd_untouched';"
            )
            .unwrap(),
            1234
        );
        assert_eq!(
            db.query_i64(
                "SELECT amount_minor FROM spend_reconciliation_bills WHERE id = 'sbill_jpy';"
            )
            .unwrap(),
            1280
        );
        assert_eq!(
            db.query_text(
                "SELECT value FROM _meta WHERE key = 'iso4217_jpy_minor_v1';"
            )
            .unwrap(),
            "1"
        );

        drop(db);

        // 第三次开库：哨兵已落盘，幂等保持 1280，不重复除 100。
        let mut db = SqlCipherDb::open(&path, &key).unwrap();
        assert_eq!(db.initialize().unwrap(), LATEST_SCHEMA_VERSION);
        assert_eq!(
            db.query_i64(
                "SELECT amount_minor FROM subscriptions WHERE id = 'sub_jpy_legacy';"
            )
            .unwrap(),
            1280
        );
        assert_eq!(
            db.query_i64(
                "SELECT amount_minor FROM subscriptions WHERE id = 'sub_jpy_trim';"
            )
            .unwrap(),
            5001
        );
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}
