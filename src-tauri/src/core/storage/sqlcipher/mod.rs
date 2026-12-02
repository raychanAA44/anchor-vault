//! SQLCipher 关系库安全封装（ADR-001：rusqlite 例外放宽）。
//!
//! 使用 `rusqlite` 的 `bundled-sqlcipher-vendored-openssl` feature：
//! * 产物静态链接 SQLCipher 4.x + OpenSSL libcrypto，**不是明文 SQLite**；
//! * 打开时以原始密钥的十六进制字面量执行 `PRAGMA key`，不经用户输入拼接；
//! * 校验密钥后才设置 WAL / 外键 / `secure_delete` / `cipher_memory_security`；
//! * 迁移与查询只通过本封装暴露，业务层不直接持有 `rusqlite::Connection`。

mod migrations;
pub mod repo;

#[allow(unused_imports)]
pub use migrations::{apply_all, LATEST_SCHEMA_VERSION};

use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, ErrorCode, OptionalExtension};
use zeroize::Zeroizing;

use crate::core::crypto::KEY_LEN;

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("SQLCipher 打开失败: {0}")]
    Open(String),
    #[error("SQLCipher 密钥错误或数据库已损坏")]
    InvalidKey,
    #[error("SQLCipher 执行失败: {0}")]
    Exec(String),
    #[error("SQLCipher 查询失败: {0}")]
    Query(String),
    #[error("SQLCipher 迁移失败: {0}")]
    Migration(String),
}

pub struct SqlCipherDb {
    conn: Connection,
}

impl std::fmt::Debug for SqlCipherDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SqlCipherDb(<encrypted connection>)")
    }
}

impl SqlCipherDb {
    pub fn open(path: &Path, key: &[u8]) -> Result<Self, DbError> {
        if key.len() != KEY_LEN {
            return Err(DbError::Open(format!(
                "数据库密钥必须为 {KEY_LEN} 字节，实际 {} 字节",
                key.len()
            )));
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| DbError::Open(format!("创建数据库目录失败: {err}")))?;
        }

        let conn = Connection::open(path).map_err(|err| DbError::Open(err.to_string()))?;
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|err| DbError::Open(format!("设置 busy_timeout 失败: {err}")))?;
        set_key(&conn, key)?;

        let db = Self { conn };
        db.verify_key()?;
        db.apply_pragmas()?;
        Ok(db)
    }

    /// 打开后执行全部待应用迁移，返回最终 `_meta.schema_version`。
    pub fn initialize(&mut self) -> Result<i64, DbError> {
        apply_all(self)
    }

    pub fn cipher_version(&self) -> Result<String, DbError> {
        self.query_text("PRAGMA cipher_version;")
    }

    pub fn cipher_integrity_ok(&self) -> Result<bool, DbError> {
        let result = self.query_optional_text("PRAGMA cipher_integrity_check;")?;
        Ok(match result {
            None => true,
            Some(text) => text.trim().is_empty(),
        })
    }

    /// 供同 crate 的仓储层在显式事务中执行参数化 SQL；业务命令层不得直接持有连接。
    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn execute_batch(&self, sql: &str) -> Result<(), DbError> {
        self.conn
            .execute_batch(sql)
            .map_err(|err| DbError::Exec(err.to_string()))
    }

    pub fn query_i64(&self, sql: &str) -> Result<i64, DbError> {
        self.conn
            .query_row(sql, [], |row| row.get::<_, i64>(0))
            .map_err(|err| DbError::Query(err.to_string()))
    }

    pub fn query_text(&self, sql: &str) -> Result<String, DbError> {
        match self.query_optional_text(sql)? {
            Some(text) => Ok(text),
            None => Err(DbError::Query("查询未返回任何行".to_string())),
        }
    }

    pub fn query_optional_text(&self, sql: &str) -> Result<Option<String>, DbError> {
        self.conn
            .query_row(sql, [], |row| row.get::<_, String>(0))
            .optional()
            .map_err(|err| DbError::Query(err.to_string()))
    }

    #[allow(dead_code)]
    pub fn rekey(&self, new_key: &[u8]) -> Result<(), DbError> {
        if new_key.len() != KEY_LEN {
            return Err(DbError::Open("新密钥长度非法".to_string()));
        }
        let key_hex = Zeroizing::new(crate::core::crypto::hex_encode(new_key));
        let pragma = Zeroizing::new(format!("PRAGMA rekey = \"x'{}'\";", key_hex.as_str()));
        self.execute_batch(pragma.as_str())
    }

    #[allow(dead_code)]
    pub fn changes(&self) -> i32 {
        self.conn.changes() as i32
    }

    fn apply_pragmas(&self) -> Result<(), DbError> {
        self.execute_batch("PRAGMA cipher_memory_security = ON;")?;
        self.ensure_wal_mode()?;
        self.execute_batch(
            "PRAGMA synchronous = NORMAL;\
             PRAGMA foreign_keys = ON;\
             PRAGMA secure_delete = ON;\
             PRAGMA temp_store = MEMORY;\
             PRAGMA trusted_schema = OFF;",
        )
    }

    /// 双连接并发首次建库同时执行 `PRAGMA journal_mode = WAL` 时可能触发
    /// SQLite `SHARED -> RESERVED` 升级死锁而绕过 `busy_timeout` 直接返回 `SQLITE_BUSY`；
    /// 先探查当前模式并在忙时退避重试以消除建库竞态。
    fn ensure_wal_mode(&self) -> Result<(), DbError> {
        for attempt in 0..25 {
            match self
                .conn
                .query_row("PRAGMA journal_mode;", [], |row| row.get::<_, String>(0))
            {
                Ok(mode) if mode.eq_ignore_ascii_case("wal") => return Ok(()),
                Ok(_) => {}
                Err(err) if is_busy(&err) && attempt < 24 => {
                    std::thread::sleep(Duration::from_millis(10 + (attempt as u64) * 5));
                    continue;
                }
                Err(err) => return Err(DbError::Query(err.to_string())),
            }

            match self
                .conn
                .query_row("PRAGMA journal_mode = WAL;", [], |row| row.get::<_, String>(0))
            {
                Ok(_) => return Ok(()),
                Err(err) if is_busy(&err) && attempt < 24 => {
                    std::thread::sleep(Duration::from_millis(10 + (attempt as u64) * 5));
                }
                Err(err) => return Err(DbError::Exec(err.to_string())),
            }
        }
        Err(DbError::Exec("切换 WAL 模式超时".to_string()))
    }

    fn verify_key(&self) -> Result<(), DbError> {
        match self
            .conn
            .query_row("SELECT count(*) FROM sqlite_master;", [], |row| {
                row.get::<_, i64>(0)
            }) {
            Ok(_) => Ok(()),
            Err(err) if is_invalid_key(&err) => Err(DbError::InvalidKey),
            Err(err) => Err(DbError::Query(err.to_string())),
        }
    }
}

fn set_key(conn: &Connection, key: &[u8]) -> Result<(), DbError> {
    let key_hex = Zeroizing::new(crate::core::crypto::hex_encode(key));
    let pragma = Zeroizing::new(format!("PRAGMA key = \"x'{}'\";", key_hex.as_str()));
    conn.execute_batch(pragma.as_str())
        .map_err(|err| DbError::Open(format!("设置 SQLCipher 密钥失败: {err}")))
}

fn is_invalid_key(err: &rusqlite::Error) -> bool {
    matches!(err.sqlite_error_code(), Some(ErrorCode::NotADatabase))
}

fn is_busy(err: &rusqlite::Error) -> bool {
    matches!(
        err.sqlite_error_code(),
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

/// 编译进二进制的 SQLite/SQLCipher 版本（不打开数据库）。
pub fn linked_sqlite_version() -> String {
    rusqlite::version().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-db-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn open_initialized(path: &Path, key: &[u8]) -> SqlCipherDb {
        let mut db = SqlCipherDb::open(path, key).unwrap();
        assert_eq!(db.initialize().unwrap(), LATEST_SCHEMA_VERSION);
        db
    }

    #[test]
    fn opens_encrypted_creates_seven_tables_and_hides_plaintext() {
        let dir = temp_dir("init");
        let path = dir.join("vault.db");
        let key = [11u8; KEY_LEN];
        let db = open_initialized(&path, &key);

        assert!(db.cipher_version().unwrap().starts_with("4."));
        assert!(db.cipher_integrity_ok().unwrap());

        let count = db
            .query_i64(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN (\
                 'entities','edges','mail_messages','ip_snapshots','usage_events',\
                 'field_history','appeal_logs','registration_drafts');",
            )
            .unwrap();
        assert_eq!(count, 8);

        db.execute_batch(
            "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at)\
             VALUES ('ent_acme', 'platform_account', 'Acme Platform', 'normal', '{}', 1, 1);",
        )
        .unwrap();
        assert_eq!(db.changes(), 1);

        let hits = db
            .query_i64("SELECT count(*) FROM entities_fts WHERE entities_fts MATCH 'acme';")
            .unwrap();
        assert_eq!(hits, 1);

        drop(db);
        let raw = fs::read(&path).unwrap();
        assert!(!raw.windows(12).any(|w| w == b"Acme Platform"));
        assert!(!raw.windows(15).any(|w| w == b"SQLite format 3"));

        let reopened = open_initialized(&path, &key);
        assert_eq!(
            reopened
                .query_text("SELECT display_name FROM entities WHERE id='ent_acme';")
                .unwrap(),
            "Acme Platform"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_key_is_rejected() {
        let dir = temp_dir("wrongkey");
        let path = dir.join("vault.db");
        let key = [12u8; KEY_LEN];
        {
            let db = open_initialized(&path, &key);
            db.execute_batch(
                "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at)\
                 VALUES ('ent_one', 'identity', 'One', 'normal', '{}', 1, 1);",
            )
            .unwrap();
        }
        let wrong = [13u8; KEY_LEN];
        assert!(matches!(
            SqlCipherDb::open(&path, &wrong),
            Err(DbError::InvalidKey)
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrations_are_idempotent() {
        let dir = temp_dir("idempotent");
        let path = dir.join("vault.db");
        let key = [14u8; KEY_LEN];
        let mut db = open_initialized(&path, &key);
        assert_eq!(db.initialize().unwrap(), LATEST_SCHEMA_VERSION);
        assert_eq!(
            db.query_text("SELECT value FROM _meta WHERE key='contract_version';")
                .unwrap(),
            "ch02.1"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn linked_version_is_reported() {
        assert!(!linked_sqlite_version().is_empty());
    }
}
