//! 顺序迁移执行器。每个版本单一职责，禁止跨版本跳跃合并（CH-15）。
//!
//! 版本号存放于 `_meta.schema_version`（整数）；迁移全程包裹在单事务内，
//! 失败整体回滚，不留下半成品表结构。

#![allow(dead_code)] // Phase 1 契约/加密骨架：查询与轮换实现接入后逐项收敛。

use super::{DbError, SqlCipherDb};

pub const LATEST_SCHEMA_VERSION: i64 = 2;

const MIGRATION_0001_CH02: &str = include_str!("../migrations/0001_ch02.sql");
const MIGRATION_0002_STAGING: &str = include_str!("../migrations/0002_staging.sql");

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
];

pub fn apply_all(db: &mut SqlCipherDb) -> Result<i64, DbError> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS _meta (\
             key TEXT PRIMARY KEY NOT NULL,\
             value TEXT NOT NULL\
         ) STRICT;",
    )?;

    let mut current = db.query_i64(
        "SELECT COALESCE(MAX(CAST(value AS INTEGER)), 0) FROM _meta WHERE key = 'schema_version';",
    )?;

    for migration in MIGRATIONS {
        if migration.version <= current {
            continue;
        }

        db.execute_batch("BEGIN IMMEDIATE;")?;
        let result = db.execute_batch(migration.sql).and_then(|_| {
            db.execute_batch(&format!(
                "INSERT INTO _meta (key, value) VALUES ('schema_version', '{}')\
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
                migration.version
            ))
        });

        match result {
            Ok(()) => {
                db.execute_batch("COMMIT;")?;
                current = migration.version;
            }
            Err(err) => {
                let _ = db.execute_batch("ROLLBACK;");
                return Err(DbError::Migration(format!(
                    "迁移 v{} 失败: {err}",
                    migration.version
                )));
            }
        }
    }

    Ok(current)
}
