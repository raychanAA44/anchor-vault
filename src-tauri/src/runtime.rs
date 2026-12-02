//! 应用运行时状态：数据目录、SQLCipher 单真源会话与内存邻接索引。
//!
//! Phase 1A 起彻底退役 V0.1「加密热存储 + 内存图谱」双轨：
//! * `Locked` 态不持有任何数据库/冷块句柄，也绝不开库；
//! * `Unlocked` 态持有 SQLCipher 连接、冷块存储与只读邻接索引；
//! * `lock()` 丢弃整个会话，`ColdStore` 的 `Drop` 负责清零冷块子密钥。
//!
//! 邻接索引只缓存 `entity -> edges` 与 `entity -> group_ids`，所有写事务
//! 提交后由命令层调用 `AdjacencyIndex::rebuild` 同步刷新，避免内存索引
//! 与 SQLCipher 真相表漂移。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::core::storage::cold::ColdStore;
use crate::core::storage::sqlcipher::repo;
use crate::core::storage::sqlcipher::{DbError, SqlCipherDb};
use crate::core::storage::VaultKeys;
use crate::ipc::IpcError;

#[allow(dead_code)]
pub struct VaultRuntime {
    data_dir: PathBuf,
    db_path: PathBuf,
    dev_mode: bool,
    state: Mutex<VaultSessionState>,
}

#[allow(dead_code)]
pub enum VaultSessionState {
    Locked,
    Unlocked(VaultSession),
}

pub struct VaultSession {
    pub db: SqlCipherDb,
    pub cold: ColdStore,
    pub index: AdjacencyIndex,
}

/// 轻量内存邻接索引：只保存 ID，不复制任何敏感字段或实体正文。
#[derive(Debug, Default, Clone)]
pub struct AdjacencyIndex {
    edges_by_entity: HashMap<String, Vec<String>>,
    group_ids_by_entity: HashMap<String, Vec<String>>,
}

impl AdjacencyIndex {
    pub fn build(db: &SqlCipherDb) -> Result<Self, DbError> {
        let snapshot =
            repo::adjacency_snapshot(db).map_err(|err| DbError::Query(err.to_string()))?;
        let mut index = Self::default();
        index.apply(snapshot);
        Ok(index)
    }

    /// 写事务提交后全量重建（Phase 1 数据规模下成本可忽略，且绝不漂移）。
    pub fn rebuild(&mut self, db: &SqlCipherDb) -> Result<(), DbError> {
        let snapshot =
            repo::adjacency_snapshot(db).map_err(|err| DbError::Query(err.to_string()))?;
        self.edges_by_entity.clear();
        self.group_ids_by_entity.clear();
        self.apply(snapshot);
        Ok(())
    }

    fn apply(&mut self, snapshot: repo::AdjacencySnapshot) {
        for (edge_id, from, to) in snapshot.edges {
            self.edges_by_entity
                .entry(from.clone())
                .or_default()
                .push(edge_id.clone());
            if to != from {
                self.edges_by_entity.entry(to).or_default().push(edge_id);
            }
        }
        for (entity_id, group_id) in snapshot.groups {
            self.group_ids_by_entity
                .entry(entity_id)
                .or_default()
                .push(group_id);
        }
    }

    #[allow(dead_code)]
    pub fn edge_ids(&self, entity_id: &str) -> &[String] {
        self.edges_by_entity
            .get(entity_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    #[allow(dead_code)]
    pub fn group_ids(&self, entity_id: &str) -> &[String] {
        self.group_ids_by_entity
            .get(entity_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    #[allow(dead_code)]
    pub fn indexed_entity_count(&self) -> usize {
        self.edges_by_entity.len()
    }
}

#[allow(dead_code)]
impl VaultRuntime {
    /// 开发态解锁：打开 SQLCipher、执行迁移、打开冷块存储并构建邻接索引。
    pub fn open_dev(data_dir: impl AsRef<Path>, keys: VaultKeys) -> Result<Self, DbError> {
        let data_dir = data_dir.as_ref().to_path_buf();
        let db_path = data_dir.join("vault.db");
        let dev_mode = keys.dev_mode();

        let mut db = SqlCipherDb::open(&db_path, keys.subkeys().db())?;
        db.initialize()?;
        let cold = ColdStore::new(&data_dir, *keys.subkeys().cold())
            .map_err(|err| DbError::Open(format!("冷块存储初始化失败: {err}")))?;
        let index = AdjacencyIndex::build(&db)?;

        Ok(Self {
            data_dir,
            db_path,
            dev_mode,
            state: Mutex::new(VaultSessionState::Unlocked(VaultSession { db, cold, index })),
        })
    }

    /// 锁态启动：不打开数据库、不读取冷块密钥。
    pub fn new_locked(data_dir: impl AsRef<Path>, dev_mode: bool) -> Self {
        let data_dir = data_dir.as_ref().to_path_buf();
        let db_path = data_dir.join("vault.db");
        Self {
            data_dir,
            db_path,
            dev_mode,
            state: Mutex::new(VaultSessionState::Locked),
        }
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn dev_mode(&self) -> bool {
        self.dev_mode
    }

    pub fn is_locked(&self) -> bool {
        match self.state.lock() {
            Ok(guard) => matches!(*guard, VaultSessionState::Locked),
            Err(_) => true,
        }
    }

    /// 置为锁态并丢弃会话：SQLCipher 连接关闭，`ColdStore` 析构时清零冷块密钥。
    pub fn lock(&self) {
        if let Ok(mut guard) = self.state.lock() {
            if matches!(*guard, VaultSessionState::Locked) {
                return;
            }
            *guard = VaultSessionState::Locked;
        }
    }

    /// 统一会话入口：`Locked` 态绝不开库，统一返回 `crypto_locked`。
    pub fn with_session<T>(
        &self,
        f: impl FnOnce(&mut VaultSession) -> Result<T, IpcError>,
    ) -> Result<T, IpcError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| IpcError::storage("SQLCipher 会话锁已中毒"))?;
        match &mut *guard {
            VaultSessionState::Locked => {
                Err(IpcError::crypto_locked("金库已锁定，请先解锁"))
            }
            VaultSessionState::Unlocked(session) => f(session),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::storage::keys::VaultKeys;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-runtime-{tag}-{}-{}",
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
    fn locked_runtime_never_opens_database() {
        let dir = temp_dir("locked");
        let runtime = VaultRuntime::new_locked(&dir, true);
        assert!(runtime.is_locked());
        assert!(!dir.join("vault.db").exists());
        let err = runtime
            .with_session(|_| Ok(()))
            .expect_err("锁态必须拒绝访问");
        assert_eq!(err.code, crate::ipc::IpcErrorCode::CryptoLocked);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn adjacency_index_tracks_edges_groups_and_deletions() {
        let dir = temp_dir("index");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        runtime
            .with_session(|session| {
                session
                    .db
                    .execute_batch(
                        "INSERT INTO groups (id, name, cross_group_isolation, sort_order, created_at, updated_at) \
                         VALUES ('grp_a', 'A', 1, 0, 1, 1); \
                         INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at) \
                         VALUES ('ent_a', 'email', 'a@example.com', 'normal', '{\"kind\":\"email\",\"address\":\"a@example.com\"}', 1, 1); \
                         INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at) \
                         VALUES ('ent_b', 'email', 'b@example.com', 'normal', '{\"kind\":\"email\",\"address\":\"b@example.com\"}', 1, 1); \
                         INSERT INTO entity_groups (entity_id, group_id) VALUES ('ent_a', 'grp_a'); \
                         INSERT INTO edges (id, from_entity_id, to_entity_id, relation, created_at) \
                         VALUES ('edge_a', 'ent_a', 'ent_b', 'custom', 1);",
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                session
                    .index
                    .rebuild(&session.db)
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                assert_eq!(session.index.edge_ids("ent_a"), &["edge_a".to_string()]);
                assert_eq!(session.index.edge_ids("ent_b"), &["edge_a".to_string()]);
                assert_eq!(session.index.group_ids("ent_a"), &["grp_a".to_string()]);
                assert!(session.index.group_ids("ent_b").is_empty());
                session
                    .db
                    .execute_batch("DELETE FROM edges WHERE id = 'edge_a';")
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                session
                    .index
                    .rebuild(&session.db)
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                assert!(session.index.edge_ids("ent_a").is_empty());
                Ok(())
            })
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_dev_initializes_empty_truth_tables_and_lock_drops_session() {
        let dir = temp_dir("open");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        assert!(!runtime.is_locked());
        let count = runtime
            .with_session(|session| {
                Ok(session
                    .db
                    .query_i64("SELECT COUNT(*) FROM entities;")
                    .unwrap())
            })
            .unwrap();
        assert_eq!(count, 0, "空数据目录首次启动实体数必须严格为 0");
        runtime.lock();
        assert!(runtime.is_locked());
        let err = runtime.with_session(|_| Ok(())).unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::CryptoLocked);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
