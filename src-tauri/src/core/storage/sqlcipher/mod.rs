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

use std::cell::{Cell, UnsafeCell};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension};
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
    /// 外键恢复失败且无法安全替换连接时置位：所有入口拒绝继续使用。
    poisoned: bool,
    /// DB-27 / WO-GA2-T04 [P2-2]：按需构造与换密热重建只读孪生连接所需的路径与零化密钥。
    /// 注：`SqlCipherDb` 因持有 `!Sync` 的 `rusqlite::Connection` 本身即 `!Sync`，
    /// `rekey`/`exit_wal_and_rekey` 仅在只读作用域外调用，确保无并发/悬垂借用。
    source: UnsafeCell<Option<DbConnectionSource>>,
    /// DB-27 / WO-GA2-T04 [P2-2]：首句 `PRAGMA query_only = ON;` 的只读孪生连接（支持失败重试与换密热重建）。
    readonly_twin: UnsafeCell<Option<Box<Connection>>>,
}

struct DbConnectionSource {
    path: PathBuf,
    key: Zeroizing<Vec<u8>>,
}

thread_local! {
    /// 当前线程是否处于 MCP L0 只读作用域（DB-27）；深度计数允许安全嵌套。
    static QUERY_ONLY_SCOPE_DEPTH: Cell<u32> = const { Cell::new(0) };
}

/// DB-27 · 受控只读作用域守卫：Drop 时自动退出，避免线程局部状态泄漏。
pub struct QueryOnlyScopeGuard {
    _private: (),
}

impl Drop for QueryOnlyScopeGuard {
    fn drop(&mut self) {
        QUERY_ONLY_SCOPE_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}

/// 进入受控只读作用域：期间 `SqlCipherDb::conn()` 与查询入口固定解析到
/// 首句执行 `PRAGMA query_only = ON;` 的只读孪生连接，引擎层物理封死写语句。
pub fn enter_query_only_scope() -> QueryOnlyScopeGuard {
    QUERY_ONLY_SCOPE_DEPTH.with(|depth| depth.set(depth.get().saturating_add(1)));
    QueryOnlyScopeGuard { _private: () }
}

/// 在受控只读作用域内执行闭包（DB-27）。
#[cfg(test)]
pub fn with_query_only_scope<T>(f: impl FnOnce() -> T) -> T {
    let _guard = enter_query_only_scope();
    f()
}

pub(crate) fn query_only_scope_active() -> bool {
    QUERY_ONLY_SCOPE_DEPTH.with(|depth| depth.get() > 0)
}

fn decode_hex_key(hex: &str) -> Result<Vec<u8>, DbError> {
    if hex.len() != KEY_LEN * 2 {
        return Err(DbError::Open("新数据库密钥必须是 64 位十六进制字符".to_string()));
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(KEY_LEN);
    for chunk in bytes.chunks_exact(2) {
        let hi = (chunk[0] as char)
            .to_digit(16)
            .ok_or_else(|| DbError::Open("新数据库密钥含非法十六进制字符".to_string()))?;
        let lo = (chunk[1] as char)
            .to_digit(16)
            .ok_or_else(|| DbError::Open("新数据库密钥含非法十六进制字符".to_string()))?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

impl std::fmt::Debug for SqlCipherDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SqlCipherDb(<encrypted connection>)")
    }
}

impl Drop for SqlCipherDb {
    fn drop(&mut self) {
        // WO-GA-S0-04 / G-08：关闭连接前先通知 SQLCipher/SQLite 释放并清零页缓存。
        let twin = self.readonly_twin.get_mut().take();
        if let Some(twin_conn) = twin {
            let _ = twin_conn.execute_batch("PRAGMA shrink_memory;");
            drop(twin_conn);
        }
        let _ = self.source.get_mut().take();
        let _ = self.conn.execute_batch("PRAGMA shrink_memory;");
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

        let db = Self {
            conn,
            poisoned: false,
            source: UnsafeCell::new(Some(DbConnectionSource {
                path: path.to_path_buf(),
                key: Zeroizing::new(key.to_vec()),
            })),
            readonly_twin: UnsafeCell::new(None),
        };
        db.verify_key()?;
        db.apply_pragmas()?;
        Ok(db)
    }

    /// DB-27（防 CVE-2026-61788）· 受控只读连接打开接口：
    /// 打开已有加密库、校验密钥后，**第一句** SQL 严格为 `PRAGMA query_only = ON;`，
    /// 此后由 SQLCipher 引擎层物理拒绝一切 INSERT / UPDATE / DELETE / DDL。
    pub fn open_read_only(path: &Path, db_key: &[u8]) -> Result<Self, DbError> {
        let conn = open_query_only_connection(path, db_key)?;
        Ok(Self {
            conn,
            poisoned: false,
            source: UnsafeCell::new(Some(DbConnectionSource {
                path: path.to_path_buf(),
                key: Zeroizing::new(db_key.to_vec()),
            })),
            readonly_twin: UnsafeCell::new(None),
        })
    }

    /// DB-25 · 主库磁盘路径（仅当由路径打开时可用），供 Travel Mode 校验 `<db>-wal` 零字节。
    pub fn db_path(&self) -> Option<&Path> {
        // SAFETY: `SqlCipherDb` is `!Sync`; `source` path is never mutated after open.
        unsafe { (*self.source.get()).as_ref().map(|source| source.path.as_path()) }
    }

    /// DB-25 / WO-GA2-T04 [P2-2] · 释放只读孪生连接（下次只读查询按当前密钥按需重建）。
    pub fn close_readonly_twin(&mut self) {
        assert!(
            !query_only_scope_active(),
            "禁止在 DB-27 只读作用域内关闭只读孪生连接"
        );
        *self.readonly_twin.get_mut() = None;
    }

    /// WO-GA2-T04 [P2-2] · 换密前关闭旧只读孪生连接并刷新源密钥（确保 `rekey` / `exit_wal_and_rekey`
    /// 不受同进程旧只读句柄持锁干扰，且换密后只读查询自动以新密钥重建不报 `SQLITE_NOTADB`）。
    fn close_readonly_twin_for_rekey(&self) -> Result<(), DbError> {
        if query_only_scope_active() {
            return Err(DbError::Exec(
                "禁止在 DB-27 只读作用域内执行数据库换钥".to_string(),
            ));
        }
        // SAFETY: `SqlCipherDb` is `!Sync` and we verified `!query_only_scope_active()`,
        // so no `&Connection` reference borrowed from `readonly_twin` can be live.
        unsafe {
            *self.readonly_twin.get() = None;
        }
        Ok(())
    }

    fn update_source_key_after_rekey(&self, new_key: &[u8]) {
        assert!(
            !query_only_scope_active(),
            "禁止在 DB-27 只读作用域内刷新源密钥"
        );
        // SAFETY: `SqlCipherDb` is `!Sync` and `!query_only_scope_active()`.
        unsafe {
            if let Some(source) = (*self.source.get()).as_mut() {
                source.key = Zeroizing::new(new_key.to_vec());
            }
            *self.readonly_twin.get() = None;
        }
    }

    /// DB-25/DB-27 · 显式预热同进程只读孪生连接（实跑只读查询），供集成回归验证
    /// Travel Mode 截断 WAL 前能可靠释放该连接。
    pub fn warm_readonly_twin(&self) -> Result<(), DbError> {
        let _scope = enter_query_only_scope();
        self.query_i64("SELECT 1;").map(|_| ())
    }

    /// DB-25 · 当前是否缓存着已打开的只读孪生连接（供回归断言释放生效）。
    pub fn has_readonly_twin(&self) -> bool {
        // SAFETY: `SqlCipherDb` is `!Sync`.
        unsafe { (*self.readonly_twin.get()).is_some() }
    }

    /// DB-27 · 读取 SQLCipher 引擎态 `PRAGMA query_only` 当前值。
    pub fn is_query_only(&self) -> Result<bool, DbError> {
        self.ensure_not_poisoned()?;
        let value: i64 = self
            .conn
            .query_row("PRAGMA query_only;", [], |row| row.get(0))
            .map_err(|err| DbError::Query(err.to_string()))?;
        Ok(value == 1)
    }

    /// 只打开已存在的加密库：绝不带 `SQLITE_OPEN_CREATE`，缺库必须显式报错。
    #[allow(dead_code)]
    pub fn open_existing_no_create(path: &Path, db_key: &[u8]) -> Result<Self, DbError> {
        if db_key.len() != KEY_LEN {
            return Err(DbError::Open(format!(
                "数据库密钥必须为 {KEY_LEN} 字节，实际 {} 字节",
                db_key.len()
            )));
        }
        if !path.is_file() {
            return Err(DbError::Open(format!(
                "数据库文件不存在: {}",
                path.display()
            )));
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|err| DbError::Open(err.to_string()))?;
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|err| DbError::Open(format!("设置 busy_timeout 失败: {err}")))?;
        set_key(&conn, db_key)?;

        let db = Self {
            conn,
            poisoned: false,
            source: UnsafeCell::new(Some(DbConnectionSource {
                path: path.to_path_buf(),
                key: Zeroizing::new(db_key.to_vec()),
            })),
            readonly_twin: UnsafeCell::new(None),
        };
        db.verify_key()?;
        let version = db.cipher_version()?;
        if version.trim().is_empty() {
            return Err(DbError::Open("cipher_version 为空，非 SQLCipher 数据库".to_string()));
        }
        if !db.cipher_integrity_ok()? {
            return Err(DbError::Open("cipher_integrity_check 未通过".to_string()));
        }
        let quick_check = db.query_text("PRAGMA quick_check;")?;
        if !quick_check.trim().eq_ignore_ascii_case("ok") {
            return Err(DbError::Open(format!(
                "quick_check 未通过: {quick_check}"
            )));
        }
        db.execute_batch(
            "PRAGMA cipher_memory_security = ON;\
             PRAGMA foreign_keys = ON;\
             PRAGMA trusted_schema = OFF;",
        )?;
        Ok(db)
    }

    /// 四重取证：非明文头、无密钥读失败、错误密钥读失败、正确密钥完整校验通过。
    #[allow(dead_code)]
    pub fn verify_encrypted_sqlite_file(path: &Path, db_key: &[u8]) -> Result<String, DbError> {
        if db_key.len() != KEY_LEN {
            return Err(DbError::Open(format!(
                "数据库密钥必须为 {KEY_LEN} 字节，实际 {} 字节",
                db_key.len()
            )));
        }
        if !path.is_file() {
            return Err(DbError::Open(format!(
                "数据库文件不存在: {}",
                path.display()
            )));
        }
        let mut header = [0u8; 16];
        {
            let mut file = std::fs::File::open(path)
                .map_err(|err| DbError::Open(format!("读取数据库头部失败: {err}")))?;
            file.read_exact(&mut header)
                .map_err(|err| DbError::Open(format!("读取数据库头部失败: {err}")))?;
        }
        if header == *b"SQLite format 3\0" {
            return Err(DbError::Open(
                "数据库文件为明文 SQLite 头部，拒绝视为加密库".to_string(),
            ));
        }

        {
            let conn = Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(|err| DbError::Open(err.to_string()))?;
            if conn
                .query_row("SELECT count(*) FROM sqlite_master;", [], |row| {
                    row.get::<_, i64>(0)
                })
                .is_ok()
            {
                return Err(DbError::Open(
                    "无密钥即可读取 sqlite_master，文件并非 SQLCipher 加密库".to_string(),
                ));
            }
        }

        let mut wrong_key = Zeroizing::new([0u8; KEY_LEN]);
        wrong_key.copy_from_slice(db_key);
        wrong_key[0] ^= 0xff;
        {
            let conn = Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(|err| DbError::Open(err.to_string()))?;
            set_key(&conn, &wrong_key[..])?;
            if conn
                .query_row("SELECT count(*) FROM sqlite_master;", [], |row| {
                    row.get::<_, i64>(0)
                })
                .is_ok()
            {
                return Err(DbError::Open(
                    "错误密钥仍可读取 sqlite_master，拒绝通过".to_string(),
                ));
            }
        }

        let db = Self::open_existing_no_create(path, db_key)?;
        let version = db.cipher_version()?;
        if version.trim().is_empty() {
            return Err(DbError::Open("cipher_version 为空".to_string()));
        }
        if !db.cipher_integrity_ok()? {
            return Err(DbError::Open("cipher_integrity_check 未通过".to_string()));
        }
        let integrity = db.query_text("PRAGMA integrity_check;")?;
        if !integrity.trim().eq_ignore_ascii_case("ok") {
            return Err(DbError::Open(format!(
                "integrity_check 未通过: {integrity}"
            )));
        }
        Ok(version)
    }

    /// 打开后执行全部待应用迁移，返回最终 `_meta.schema_version`。
    pub fn initialize(&mut self) -> Result<i64, DbError> {
        migrations::apply_all_with_0006_hook(self, |_| Ok(()))
    }

    /// 与 [`Self::initialize`] 等价，但在 v6 迁移事务内、`0006_phase3.sql`
    /// 建表并写入 `schema_version = 6` 之后、`COMMIT;` 之前调用
    /// `on_v6_before_commit`。钩子失败时整事务回滚，磁盘保持迁移前版本。
    pub fn initialize_with_0006_hook<F>(
        &mut self,
        on_v6_before_commit: F,
    ) -> Result<i64, DbError>
    where
        F: FnOnce(&mut SqlCipherDb) -> Result<(), DbError>,
    {
        migrations::apply_all_with_0006_hook(self, on_v6_before_commit)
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
    ///
    /// DB-27：在受控只读作用域（`enter_query_only_scope`）内固定返回只读孪生连接，
    /// 首句 `PRAGMA query_only = ON;` 由 SQLCipher 引擎层物理阻断一切写语句；作用域外保持读写主连接。
    pub(crate) fn conn(&self) -> &Connection {
        if self.poisoned {
            panic!("SQLCipher 连接已失效（外键恢复失败），拒绝任何继续使用");
        }
        if !query_only_scope_active() {
            return &self.conn;
        }
        // SAFETY: `SqlCipherDb` is `!Sync`, so no concurrent thread can access `readonly_twin`.
        // `Box<Connection>` provides a stable heap address while the scope is active, and
        // `rekey`/`exit_wal_and_rekey`/`close_readonly_twin` forbid mutation inside a query_only scope.
        unsafe {
            let slot = &mut *self.readonly_twin.get();
            if slot.is_none() {
                let Some(source) = (*self.source.get()).as_ref() else {
                    panic!("DB-27 只读连接不可用，拒绝降级到读写连接: 当前连接缺少数据库路径/密钥");
                };
                match open_query_only_connection(&source.path, source.key.as_slice()) {
                    Ok(conn) => *slot = Some(Box::new(conn)),
                    Err(err) => panic!("DB-27 只读连接不可用，拒绝降级到读写连接: {err}"),
                }
            }
            slot.as_deref()
                .expect("DB-27 只读孪生连接初始化后必须非空")
        }
    }

    pub(crate) fn mark_poisoned(&mut self) {
        self.poisoned = true;
    }

    #[allow(dead_code)]
    pub(crate) fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    #[inline]
    fn ensure_not_poisoned(&self) -> Result<(), DbError> {
        if self.poisoned {
            return Err(DbError::Migration(
                "SQLCipher 连接已失效（PRAGMA foreign_keys 恢复失败），拒绝继续使用".to_string(),
            ));
        }
        Ok(())
    }

    pub fn execute_batch(&self, sql: &str) -> Result<(), DbError> {
        self.ensure_not_poisoned()?;
        self.conn()
            .execute_batch(sql)
            .map_err(|err| DbError::Exec(err.to_string()))
    }

    pub fn query_i64(&self, sql: &str) -> Result<i64, DbError> {
        self.ensure_not_poisoned()?;
        self.conn()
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
        self.ensure_not_poisoned()?;
        self.conn()
            .query_row(sql, [], |row| row.get::<_, String>(0))
            .optional()
            .map_err(|err| DbError::Query(err.to_string()))
    }

    #[allow(dead_code)]
    pub fn rekey(&self, new_key: &[u8]) -> Result<(), DbError> {
        if new_key.len() != KEY_LEN {
            return Err(DbError::Open("新密钥长度非法".to_string()));
        }
        self.close_readonly_twin_for_rekey()?;
        let key_hex = Zeroizing::new(crate::core::crypto::hex_encode(new_key));
        let pragma = Zeroizing::new(format!("PRAGMA rekey = \"x'{}'\";", key_hex.as_str()));
        self.execute_batch(pragma.as_str())?;
        self.update_source_key_after_rekey(new_key);
        Ok(())
    }

    /// 静默排空 WAL：先 TRUNCATE 一次，再确认 `(busy, log, checkpointed) == (0, 0, 0)`。
    #[allow(dead_code)]
    pub fn checkpoint_truncate_quiesced(&self) -> Result<(), DbError> {
        let mode = self.query_text("PRAGMA journal_mode;")?;
        if !mode.trim().eq_ignore_ascii_case("wal") {
            return Ok(());
        }

        let (busy, log, checkpointed) = self.wal_checkpoint_truncate()?;
        if busy != 0 || log != checkpointed {
            return Err(DbError::Exec(format!(
                "WAL checkpoint 未静默: busy={busy}, log={log}, checkpointed={checkpointed}"
            )));
        }

        let (busy, log, checkpointed) = self.wal_checkpoint_truncate()?;
        if (busy, log, checkpointed) != (0, 0, 0) {
            return Err(DbError::Exec(format!(
                "WAL 截断后仍有残留: busy={busy}, log={log}, checkpointed={checkpointed}"
            )));
        }
        Ok(())
    }

    #[allow(dead_code)]
    fn wal_checkpoint_truncate(&self) -> Result<(i64, i64, i64), DbError> {
        self.conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .map_err(|err| DbError::Exec(err.to_string()))
    }

    /// 退出 WAL（`DELETE` + `synchronous=FULL`）后原地换钥，确保换钥落盘完整。
    #[allow(dead_code)]
    pub fn exit_wal_and_rekey(&self, new_db_key_hex: &str) -> Result<(), DbError> {
        if new_db_key_hex.len() != KEY_LEN * 2
            || !new_db_key_hex.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(DbError::Open(
                "新数据库密钥必须是 64 位十六进制字符".to_string(),
            ));
        }
        let new_key_bytes = Zeroizing::new(decode_hex_key(new_db_key_hex)?);
        // WO-GA2-T04 [P2-2]：先释放同进程旧只读孪生连接，避免持锁阻断 WAL 退出与换钥。
        self.close_readonly_twin_for_rekey()?;
        self.checkpoint_truncate_quiesced()?;

        let mode = self
            .conn
            .query_row("PRAGMA journal_mode = DELETE;", [], |row| {
                row.get::<_, String>(0)
            })
            .map_err(|err| DbError::Exec(err.to_string()))?;
        if !mode.trim().eq_ignore_ascii_case("delete") {
            return Err(DbError::Exec(format!(
                "退出 WAL 失败，当前 journal_mode={mode}"
            )));
        }
        self.execute_batch("PRAGMA synchronous = FULL;")?;

        let key_hex = Zeroizing::new(new_db_key_hex.to_string());
        let pragma = Zeroizing::new(format!("PRAGMA rekey = \"x'{}'\";", key_hex.as_str()));
        self.execute_batch(pragma.as_str())?;
        self.update_source_key_after_rekey(&new_key_bytes);

        // DELETE + FULL 下 rekey 已同步写盘；这里再确认连接仍可读且确实处于 DELETE 模式。
        self.verify_key()?;
        let mode = self.query_text("PRAGMA journal_mode;")?;
        if !mode.trim().eq_ignore_ascii_case("delete") {
            return Err(DbError::Exec(format!(
                "换钥后 journal_mode 异常: {mode}"
            )));
        }
        Ok(())
    }

    #[allow(dead_code)]
    pub fn restore_wal_mode(&self) -> Result<(), DbError> {
        self.ensure_wal_mode()?;
        self.execute_batch("PRAGMA synchronous = NORMAL;")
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

/// DB-27（防 CVE-2026-61788）· 打开受控只读连接：
/// 校验密钥通过后执行的第一句 SQL 严格为 `PRAGMA query_only = ON;`，
/// 并在返回前回读 `PRAGMA query_only` 确认为 1（fail-closed）。
fn open_query_only_connection(path: &Path, db_key: &[u8]) -> Result<Connection, DbError> {
    if db_key.len() != KEY_LEN {
        return Err(DbError::Open(format!(
            "数据库密钥必须为 {KEY_LEN} 字节，实际 {} 字节",
            db_key.len()
        )));
    }
    if !path.is_file() {
        return Err(DbError::Open(format!(
            "数据库文件不存在: {}",
            path.display()
        )));
    }
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|err| DbError::Open(err.to_string()))?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|err| DbError::Open(format!("设置 busy_timeout 失败: {err}")))?;
    set_key(&conn, db_key)?;

    // 1) 校验密钥：错误密钥读取 sqlite_master 必返回 NotADatabase。
    conn.query_row("SELECT count(*) FROM sqlite_master;", [], |row| {
        row.get::<_, i64>(0)
    })
    .map_err(|err| {
        if is_invalid_key(&err) {
            DbError::InvalidKey
        } else {
            DbError::Query(err.to_string())
        }
    })?;

    // 2) 校验通过后的第一句：由 SQLCipher 引擎层物理封死一切写语句。
    conn.execute_batch("PRAGMA query_only = ON;")
        .map_err(|err| DbError::Exec(format!("PRAGMA query_only = ON 执行失败: {err}")))?;
    let enforced: i64 = conn
        .query_row("PRAGMA query_only;", [], |row| row.get(0))
        .map_err(|err| DbError::Query(err.to_string()))?;
    if enforced != 1 {
        return Err(DbError::Open(
            "PRAGMA query_only = ON 未生效，拒绝对外提供非只读连接".to_string(),
        ));
    }

    // 3) 仅连接级安全 PRAGMA（非写库语句）。
    conn.execute_batch(
        "PRAGMA cipher_memory_security = ON;\
         PRAGMA foreign_keys = ON;\
         PRAGMA trusted_schema = OFF;",
    )
    .map_err(|err| DbError::Exec(err.to_string()))?;
    Ok(conn)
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

    #[test]
    fn checkpoint_truncate_quiesced_rejects_active_reader() {
        let dir = temp_dir("checkpoint-busy");
        let path = dir.join("vault.db");
        let key = [21u8; KEY_LEN];
        let db = open_initialized(&path, &key);
        db.execute_batch(
            "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at)\
             VALUES ('ent_ckpt', 'identity', 'Checkpoint', 'normal', '{}', 2, 2);",
        )
        .unwrap();

        let second = SqlCipherDb::open(&path, &key).unwrap();
        second
            .execute_batch("BEGIN; SELECT count(*) FROM _meta;")
            .unwrap();
        assert!(
            db.checkpoint_truncate_quiesced().is_err(),
            "存在未结束读事务时不得声称 WAL 已静默截断"
        );
        second.execute_batch("ROLLBACK;").unwrap();
        drop(second);

        db.checkpoint_truncate_quiesced().unwrap();
        assert_eq!(
            db.query_text("PRAGMA journal_mode;").unwrap().trim(),
            "wal"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exit_wal_and_rekey_switches_key_and_leaves_no_plaintext() {
        let dir = temp_dir("rekey");
        let path = dir.join("vault.db");
        let old_key = [31u8; KEY_LEN];
        let new_key = [32u8; KEY_LEN];
        let db = open_initialized(&path, &old_key);
        db.execute_batch(
            "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at)\
             VALUES ('ent_rekey', 'identity', 'Rekey', 'normal', '{}', 3, 3);",
        )
        .unwrap();

        // WO-GA2-T04 [P2-2]：换密前先预热只读孪生连接，验证 exit_wal_and_rekey 会释放旧连接并刷新源密钥，
        // 换密后再进入 DB-27 只读作用域必须自动以新密钥重建且不报 SQLITE_NOTADB。
        db.warm_readonly_twin().unwrap();
        assert!(db.has_readonly_twin());

        let new_hex = crate::core::crypto::hex_encode(&new_key);
        db.exit_wal_and_rekey(&new_hex).unwrap();
        assert!(!db.has_readonly_twin());
        assert_eq!(
            db.query_text("PRAGMA journal_mode;").unwrap().trim(),
            "delete"
        );
        {
            let _ro = enter_query_only_scope();
            assert_eq!(
                db.query_text("SELECT display_name FROM entities WHERE id='ent_rekey';")
                    .unwrap(),
                "Rekey"
            );
            assert!(
                db.execute_batch(
                    "UPDATE entities SET display_name = 'Tamper' WHERE id = 'ent_rekey';"
                )
                .is_err(),
                "换密后重建的只读孪生连接仍必须物理拒绝写语句"
            );
        }
        assert!(db.has_readonly_twin());
        drop(db);

        assert!(matches!(
            SqlCipherDb::open(&path, &old_key),
            Err(DbError::InvalidKey)
        ));
        let version = SqlCipherDb::verify_encrypted_sqlite_file(&path, &new_key).unwrap();
        assert!(!version.trim().is_empty());

        let reopened = SqlCipherDb::open_existing_no_create(&path, &new_key).unwrap();
        assert_eq!(
            reopened
                .query_text("SELECT display_name FROM entities WHERE id='ent_rekey';")
                .unwrap(),
            "Rekey"
        );
        reopened.restore_wal_mode().unwrap();
        assert_eq!(
            reopened.query_text("PRAGMA journal_mode;").unwrap().trim(),
            "wal"
        );
        let raw = fs::read(&path).unwrap();
        assert!(!raw.windows(16).any(|window| window == b"SQLite format 3\0"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_existing_no_create_never_creates_missing_file() {
        let dir = temp_dir("no-create");
        let path = dir.join("missing.db");
        assert!(!path.exists());
        assert!(matches!(
            SqlCipherDb::open_existing_no_create(&path, &[41u8; KEY_LEN]),
            Err(DbError::Open(_))
        ));
        assert!(!path.exists(), "缺库绝不能静默创建空文件");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_encrypted_sqlite_file_rejects_plaintext_header() {
        let dir = temp_dir("plaintext-header");
        let path = dir.join("plain.db");
        let mut bytes = b"SQLite format 3\0".to_vec();
        bytes.extend_from_slice(&[0u8; 84]);
        fs::write(&path, bytes).unwrap();
        assert!(SqlCipherDb::verify_encrypted_sqlite_file(&path, &[51u8; KEY_LEN]).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn db27_open_read_only_enforces_query_only_and_blocks_insert_update_delete() {
        let dir = temp_dir("db27-readonly-open");
        let path = dir.join("vault.db");
        let key = [61u8; KEY_LEN];
        let rw = open_initialized(&path, &key);
        rw.execute_batch(
            "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at)\
             VALUES ('ent_ro', 'identity', 'Readonly Probe', 'normal', '{\"k\":1}', 10, 10);",
        )
        .unwrap();

        // DB-27：受控只读接口首句 PRAGMA query_only = ON，读可用、写被 SQLCipher 引擎层硬阻断。
        let ro = SqlCipherDb::open_read_only(&path, &key).unwrap();
        assert!(ro.is_query_only().unwrap(), "open_read_only 必须强制 query_only=ON");
        assert_eq!(
            ro.query_i64("SELECT count(*) FROM entities;").unwrap(),
            1
        );
        for sql in [
            "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at)\
             VALUES ('ent_blocked', 'identity', 'Blocked', 'normal', '{}', 11, 11);",
            "UPDATE entities SET display_name = 'Hacked' WHERE id = 'ent_ro';",
            "DELETE FROM entities WHERE id = 'ent_ro';",
        ] {
            let err = ro
                .execute_batch(sql)
                .expect_err("DB-27：只读连接必须由 PRAGMA query_only=ON 物理阻断写语句");
            let msg = err.to_string().to_lowercase();
            assert!(
                msg.contains("readonly") || msg.contains("read-only") || msg.contains("query_only"),
                "预期 SQLCipher 只读阻断错误，实际: {msg}"
            );
        }
        assert_eq!(
            rw.query_i64("SELECT count(*) FROM entities;").unwrap(),
            1
        );
        assert_eq!(
            ro.query_text("SELECT display_name FROM entities WHERE id = 'ent_ro';")
                .unwrap(),
            "Readonly Probe"
        );
        // 读写主连接完全不受只读句柄影响。
        rw.execute_batch(
            "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at)\
             VALUES ('ent_rw_ok', 'identity', 'RW OK', 'normal', '{}', 12, 12);",
        )
        .unwrap();

        // 错误密钥 / 缺库一律 fail-closed。
        assert!(SqlCipherDb::open_read_only(&path, &[62u8; KEY_LEN]).is_err());
        assert!(SqlCipherDb::open_read_only(&dir.join("missing.db"), &key).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn db27_query_only_scope_routes_conn_to_readonly_twin_and_blocks_writes() {
        let dir = temp_dir("db27-scope-twin");
        let path = dir.join("vault.db");
        let key = [63u8; KEY_LEN];
        let db = open_initialized(&path, &key);
        db.execute_batch(
            "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at)\
             VALUES ('ent_scope', 'identity', 'Scope Probe', 'normal', '{}', 20, 20);",
        )
        .unwrap();

        // 只读作用域内 conn() / execute_batch / query_* 全部落只读孪生连接。
        with_query_only_scope(|| {
            assert_eq!(db.query_i64("SELECT count(*) FROM entities;").unwrap(), 1);
            let insert_err = db
                .conn()
                .execute(
                    "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at)\
                     VALUES ('ent_scope_blocked', 'identity', 'Blocked', 'normal', '{}', 21, 21);",
                    [],
                )
                .expect_err("只读作用域内裸 conn() 写语句必须被引擎层阻断");
            assert!(
                insert_err.to_string().to_lowercase().contains("readonly"),
                "unexpected err: {insert_err}"
            );
            assert!(db
                .execute_batch("DELETE FROM entities WHERE id = 'ent_scope';")
                .is_err());
            // 嵌套作用域安全。
            with_query_only_scope(|| {
                assert!(db
                    .execute_batch("UPDATE entities SET display_name = 'X' WHERE id = 'ent_scope';")
                    .is_err());
            });
        });
        // 离开作用域后读写连接恢复，数据未被执行任何写语句。
        assert_eq!(
            db.query_text("SELECT display_name FROM entities WHERE id = 'ent_scope';")
                .unwrap(),
            "Scope Probe"
        );
        db.execute_batch(
            "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at)\
             VALUES ('ent_scope_ok', 'identity', 'RW OK', 'normal', '{}', 22, 22);",
        )
        .unwrap();
        assert_eq!(db.query_i64("SELECT count(*) FROM entities;").unwrap(), 2);
        let _ = fs::remove_dir_all(&dir);
    }
}
