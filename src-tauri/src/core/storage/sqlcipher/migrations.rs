//! 顺序迁移执行器。每个版本单一职责，禁止跨版本跳跃合并（CH-15）。
//!
//! 版本号存放于 `_meta.schema_version`（整数）；`apply_all` 先通过
//! `BEGIN IMMEDIATE` 获取 SQLite 写锁再读取 `_meta.schema_version`，保证
//! 版本探测、DDL 执行与 `_meta` 更新在同一事务内原子提交，任一失败整事务回滚。

#![allow(dead_code)] // Phase 1 契约/加密骨架：查询与轮换实现接入后逐项收敛。

use super::{DbError, SqlCipherDb};

pub const LATEST_SCHEMA_VERSION: i64 = 4;

const MIGRATION_0001_CH02: &str = include_str!("../migrations/0001_ch02.sql");
const MIGRATION_0002_STAGING: &str = include_str!("../migrations/0002_staging.sql");
const MIGRATION_0003_MONOTONIC_VERSION_AUDIT: &str =
    include_str!("../migrations/0003_monotonic_version_audit.sql");
const MIGRATION_0004_MAIL_CHANNELS_AND_PATTERN: &str =
    include_str!("../migrations/0004_mail_channels_and_pattern.sql");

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
    apply_migrations(db, MIGRATIONS)
}

fn apply_migrations(db: &mut SqlCipherDb, migrations: &[Migration]) -> Result<i64, DbError> {
    db.execute_batch("BEGIN IMMEDIATE;")?;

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
                "4"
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
            assert_eq!(db.initialize().unwrap(), 4);
            assert_eq!(
                db.query_text("SELECT value FROM _meta WHERE key = 'schema_version';")
                    .unwrap(),
                "4"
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
            assert_eq!(db.initialize().unwrap(), 4);
            assert_eq!(
                db.query_text("SELECT value FROM _meta WHERE key = 'schema_version';")
                    .unwrap(),
                "4"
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
}
