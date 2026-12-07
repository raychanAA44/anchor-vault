//! `sync_peers` / `sync_pending_queue` 仓储层。
//!
//! 仅承载同步对端信任状态、已验证游标与乱序/缺块待决队列；不触碰任何
//! 邮件域表，也不在关系表保存明文密料。

use rusqlite::{params, Connection, OptionalExtension};

use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::IpcError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncPeerRow {
    pub device_id: String,
    pub device_name: String,
    pub public_key_b64: String,
    pub trusted: bool,
    pub last_verified_seq: u64,
    pub last_verified_hash: Option<String>,
    pub fork_quarantined: bool,
    pub pending_count: u64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingDeltaRow {
    pub device_id: String,
    pub seq_no: u64,
    pub delta_hash: String,
    pub prev_hash: Option<String>,
    pub missing_reason: String,
    pub referenced_blob_hashes_json: String,
    pub received_at: i64,
}

pub struct PendingInsert<'a> {
    pub device_id: &'a str,
    pub seq_no: u64,
    pub delta_hash: &'a str,
    pub prev_hash: Option<&'a str>,
    pub missing_reason: &'a str,
    pub referenced_blob_hashes_json: &'a str,
    pub received_at: i64,
}

const PEER_SELECT: &str = "SELECT p.device_id, p.device_name, p.public_key_b64, p.trusted, \
     p.last_verified_seq, p.last_verified_hash, p.fork_quarantined, p.updated_at, \
     (SELECT COUNT(*) FROM sync_pending_queue q WHERE q.device_id = p.device_id) \
     FROM sync_peers p";

fn map_peer(row: &rusqlite::Row<'_>) -> rusqlite::Result<SyncPeerRow> {
    Ok(SyncPeerRow {
        device_id: row.get(0)?,
        device_name: row.get(1)?,
        public_key_b64: row.get(2)?,
        trusted: row.get::<_, i64>(3)? != 0,
        last_verified_seq: row.get::<_, i64>(4)?.max(0) as u64,
        last_verified_hash: row.get(5)?,
        fork_quarantined: row.get::<_, i64>(6)? != 0,
        updated_at: row.get(7)?,
        pending_count: row.get::<_, i64>(8)?.max(0) as u64,
    })
}

pub fn list_peers(db: &SqlCipherDb) -> Result<Vec<SyncPeerRow>, IpcError> {
    let mut stmt = db
        .conn()
        .prepare(&format!("{PEER_SELECT} ORDER BY p.device_id;"))
        .map_err(|err| IpcError::storage(format!("准备 peer 列表查询失败: {err}")))?;
    let rows = stmt
        .query_map([], map_peer)
        .map_err(|err| IpcError::storage(format!("查询 peer 列表失败: {err}")))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|err| IpcError::storage(format!("读取 peer 列表失败: {err}")))
}

pub fn get_peer(db: &SqlCipherDb, device_id: &str) -> Result<Option<SyncPeerRow>, IpcError> {
    get_peer_conn(db.conn(), device_id)
}

pub fn get_peer_conn(
    conn: &Connection,
    device_id: &str,
) -> Result<Option<SyncPeerRow>, IpcError> {
    conn.query_row(
        &format!("{PEER_SELECT} WHERE p.device_id = ?1;"),
        [device_id],
        map_peer,
    )
    .optional()
    .map_err(|err| IpcError::storage(format!("读取 peer 失败: {err}")))
}

pub fn insert_discovered_peer(
    conn: &Connection,
    device_id: &str,
    device_name: &str,
    public_key_b64: &str,
    now: i64,
) -> Result<bool, IpcError> {
    conn.execute(
        "INSERT OR IGNORE INTO sync_peers \
         (device_id, device_name, public_key_b64, trusted, last_verified_seq, \
          last_verified_hash, fork_quarantined, updated_at) \
         VALUES (?1, ?2, ?3, 0, 0, NULL, 0, ?4);",
        params![device_id, device_name, public_key_b64, now],
    )
    .map_err(|err| IpcError::storage(format!("登记新 peer 失败: {err}")))?;
    Ok(conn.changes() > 0)
}

pub fn update_peer_announcement(
    conn: &Connection,
    device_id: &str,
    device_name: &str,
    public_key_b64: &str,
    now: i64,
) -> Result<(), IpcError> {
    conn.execute(
        "UPDATE sync_peers SET device_name = ?2, public_key_b64 = ?3, updated_at = ?4 \
         WHERE device_id = ?1;",
        params![device_id, device_name, public_key_b64, now],
    )
    .map_err(|err| IpcError::storage(format!("更新 peer 公告失败: {err}")))?;
    Ok(())
}

pub fn set_fork_quarantined(
    conn: &Connection,
    device_id: &str,
    now: i64,
) -> Result<bool, IpcError> {
    let changed = conn
        .execute(
            "UPDATE sync_peers SET fork_quarantined = 1, updated_at = ?2 \
             WHERE device_id = ?1 AND fork_quarantined = 0;",
            params![device_id, now],
        )
        .map_err(|err| IpcError::storage(format!("标记 peer 分叉隔离失败: {err}")))?;
    Ok(changed > 0)
}

pub fn trust_peer(
    db: &SqlCipherDb,
    device_id: &str,
    trusted: bool,
    clear_fork_quarantine: bool,
    now: i64,
) -> Result<SyncPeerRow, IpcError> {
    let tx = db
        .conn()
        .unchecked_transaction()
        .map_err(|err| IpcError::storage(format!("peer 信任事务开启失败: {err}")))?;
    let changed = tx
        .execute(
            "UPDATE sync_peers SET trusted = ?2, \
             fork_quarantined = CASE WHEN ?3 = 1 THEN 0 ELSE fork_quarantined END, \
             updated_at = ?4 WHERE device_id = ?1;",
            params![
                device_id,
                if trusted { 1i64 } else { 0i64 },
                if clear_fork_quarantine { 1i64 } else { 0i64 },
                now
            ],
        )
        .map_err(|err| IpcError::storage(format!("更新 peer 信任失败: {err}")))?;
    if changed == 0 {
        return Err(IpcError::not_found(format!("同步 peer 不存在: {device_id}")));
    }
    tx.commit()
        .map_err(|err| IpcError::storage(format!("peer 信任提交失败: {err}")))?;
    get_peer(db, device_id)?
        .ok_or_else(|| IpcError::storage("peer 信任更新后回读失败"))
}

pub fn pending_for_peer(
    db: &SqlCipherDb,
    device_id: &str,
) -> Result<Vec<PendingDeltaRow>, IpcError> {
    let mut stmt = db
        .conn()
        .prepare(
            "SELECT device_id, seq_no, delta_hash, prev_hash, missing_reason, \
             referenced_blob_hashes_json, received_at FROM sync_pending_queue \
             WHERE device_id = ?1 ORDER BY seq_no ASC;",
        )
        .map_err(|err| IpcError::storage(format!("准备 pending 查询失败: {err}")))?;
    let rows = stmt
        .query_map([device_id], |row| {
            Ok(PendingDeltaRow {
                device_id: row.get(0)?,
                seq_no: row.get::<_, i64>(1)?.max(0) as u64,
                delta_hash: row.get(2)?,
                prev_hash: row.get(3)?,
                missing_reason: row.get(4)?,
                referenced_blob_hashes_json: row.get(5)?,
                received_at: row.get(6)?,
            })
        })
        .map_err(|err| IpcError::storage(format!("查询 pending 失败: {err}")))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|err| IpcError::storage(format!("读取 pending 失败: {err}")))
}

pub fn upsert_pending(conn: &Connection, insert: PendingInsert<'_>) -> Result<(), IpcError> {
    if insert.delta_hash.len() < 16 {
        return Err(IpcError::invalid_argument("pending delta_hash 非法"));
    }
    let id = format!(
        "spq_{}_{:08}_{}",
        insert.device_id,
        insert.seq_no,
        &insert.delta_hash[..16]
    );
    conn.execute(
        "INSERT INTO sync_pending_queue \
         (id, device_id, seq_no, delta_hash, prev_hash, missing_reason, \
          referenced_blob_hashes_json, received_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
         ON CONFLICT(device_id, seq_no, delta_hash) DO UPDATE SET \
             prev_hash = excluded.prev_hash, \
             missing_reason = excluded.missing_reason, \
             referenced_blob_hashes_json = excluded.referenced_blob_hashes_json, \
             received_at = excluded.received_at;",
        params![
            id,
            insert.device_id,
            insert.seq_no as i64,
            insert.delta_hash,
            insert.prev_hash,
            insert.missing_reason,
            insert.referenced_blob_hashes_json,
            insert.received_at,
        ],
    )
    .map_err(|err| IpcError::storage(format!("写入 pending 队列失败: {err}")))?;
    Ok(())
}

pub fn delete_stale_pending(
    conn: &Connection,
    device_id: &str,
    last_verified_seq: u64,
) -> Result<(), IpcError> {
    conn.execute(
        "DELETE FROM sync_pending_queue WHERE device_id = ?1 AND seq_no <= ?2;",
        params![device_id, last_verified_seq as i64],
    )
    .map_err(|err| IpcError::storage(format!("清理过期 pending 失败: {err}")))?;
    Ok(())
}

pub fn advance_verified(
    conn: &Connection,
    device_id: &str,
    seq_no: u64,
    delta_hash: &str,
    now: i64,
) -> Result<(), IpcError> {
    if delta_hash.len() != 64 {
        return Err(IpcError::invalid_argument("delta_hash 长度非法"));
    }
    conn.execute(
        "UPDATE sync_peers SET last_verified_seq = ?2, last_verified_hash = ?3, updated_at = ?4 \
         WHERE device_id = ?1;",
        params![device_id, seq_no as i64, delta_hash, now],
    )
    .map_err(|err| IpcError::storage(format!("推进 peer 游标失败: {err}")))?;
    Ok(())
}
