//! 应用运行时状态：数据目录、四域密钥与惰性打开的 SQLCipher 连接。
//!
//! 数据库连接只在首次查询时打开并执行迁移；连接由 `Mutex` 串行化，
//! 避免多线程并发使用同一句柄。所有错误向上映射为 `DbError`，由命令层转为 `IpcError`。

use std::path::PathBuf;
use std::sync::Mutex;

use crate::core::storage::sqlcipher::{DbError, SqlCipherDb};
use crate::core::storage::VaultKeys;

pub struct VaultRuntime {
    db_path: PathBuf,
    keys: VaultKeys,
    db: Mutex<Option<SqlCipherDb>>,
}

impl VaultRuntime {
    pub fn new(data_dir: PathBuf, keys: VaultKeys) -> Self {
        let db_path = data_dir.join("vault.db");
        Self {
            db_path,
            keys,
            db: Mutex::new(None),
        }
    }

    pub fn dev_key_mode(&self) -> bool {
        self.keys.dev_mode()
    }

    /// 惰性打开 + 迁移，返回 `(schema_version, sqlcipher_version)`。
    pub fn initialize_database(&self) -> Result<(i64, String), DbError> {
        self.with_db(|db| {
            let schema_version = schema_version(db)?;
            let cipher_version = db.cipher_version()?;
            Ok((schema_version, cipher_version))
        })
    }

    /// 返回 `(schema_version, sqlcipher_version, cipher_integrity_ok)`。
    pub fn security_status(&self) -> Result<(i64, String, bool), DbError> {
        self.with_db(|db| {
            let schema_version = schema_version(db)?;
            let cipher_version = db.cipher_version()?;
            let integrity = db.cipher_integrity_ok()?;
            Ok((schema_version, cipher_version, integrity))
        })
    }

    pub fn with_db<T>(
        &self,
        f: impl FnOnce(&mut SqlCipherDb) -> Result<T, DbError>,
    ) -> Result<T, DbError> {
        let mut guard = self
            .db
            .lock()
            .map_err(|_| DbError::Open("SQLCipher 连接锁已中毒".to_string()))?;

        if guard.is_none() {
            let mut db = SqlCipherDb::open(&self.db_path, self.keys.subkeys().db())?;
            db.initialize()?;
            *guard = Some(db);
        }

        f(guard.as_mut().expect("刚刚已初始化 SQLCipher 连接"))
    }
}

fn schema_version(db: &mut SqlCipherDb) -> Result<i64, DbError> {
    db.query_i64(
        "SELECT COALESCE(MAX(CAST(value AS INTEGER)), 0) FROM _meta WHERE key = 'schema_version';",
    )
}
