//! Wave R5-1 不可篡改信任底座：
//! 1. 防篡改哈希链审计日志（`audit_chain_events`）与“先落盘后销毁”强约束；
//! 2. 被拒提案零明文防回流墓碑（`rejected_proposal_tombstones`）；
//! 3. R5-4 非人类/机器身份台账数据承载底座（`machine_identities`）。

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::core::crypto;
use crate::ipc::IpcError;

pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// 同库 `_meta` 尾部锚点键：防御应用层对 `audit_chain_events` 末尾行截断或整表清空。
/// 诚实安全边界：该锚点位于同一 SQLCipher 库内，不宣称对抗持有主密钥且同步改写 `_meta` 的离线攻击者。
pub const META_AUDIT_CHAIN_TAIL_SEQ: &str = "audit_chain_tail_seq";
pub const META_AUDIT_CHAIN_TAIL_HASH: &str = "audit_chain_tail_hash";

/// 与 UX 指挥对齐的审计链完整性告警结构化契约。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditIntegrityAlertDto {
    /// `"ok"` | `"broken"` | `"empty"`
    pub status: String,
    pub checked_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broken_at_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broken_event_id: Option<String>,
    /// `"hash_mismatch"` | `"prev_hash_gap"` | `"missing_genesis"` | `"tail_truncated"` | `"verification_error"`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_reason: Option<String>,
    #[serde(default)]
    pub recommended_actions: Vec<String>,
    pub verified_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainEntryDto {
    pub seq: u64,
    pub id: String,
    pub action_kind: String,
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    pub summary_json: String,
    pub prev_hash: String,
    pub entry_hash: String,
    pub occurred_at: i64,
}

fn audit_integrity_recommendations() -> Vec<String> {
    vec![
        "立即核查本机运行环境，确认金库数据库文件是否曾被外部程序修改".to_string(),
        "导出当前审计链记录留作安全取证，并检查近期高敏操作记录".to_string(),
        "如确认存在异常篡改，请从最近可信快照恢复并立即轮换主口令".to_string(),
    ]
}

/// 校验过程本身失败（审计表缺失、结构异常或读取失败）时返回 fail-closed 告警，
/// 不得让调用方把“无法校验”静默视为完好。
pub fn verification_error_alert(now_ms: i64) -> AuditIntegrityAlertDto {
    AuditIntegrityAlertDto {
        status: "broken".to_string(),
        checked_count: 0,
        broken_at_seq: None,
        broken_event_id: None,
        reason_code: Some("verification_error".to_string()),
        human_reason: Some(
            "审计链校验无法完成（审计表缺失、结构异常或存储读取失败），无法确认审计记录完整"
                .to_string(),
        ),
        recommended_actions: audit_integrity_recommendations(),
        verified_at_ms: now_ms,
    }
}

/// R5-4 机器身份台账只读/写入结构体。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineIdentityDto {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_entity_id: Option<String>,
    pub display_name: String,
    pub issuer: String,
    pub credential_kind: String,
    pub declared_scopes: Vec<String>,
    pub observed_scopes: Vec<String>,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_observed_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertMachineIdentityRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_entity_id: Option<String>,
    pub display_name: String,
    pub issuer: String,
    pub credential_kind: String,
    #[serde(default)]
    pub declared_scopes: Vec<String>,
    #[serde(default)]
    pub observed_scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_observed_at: Option<i64>,
}

fn new_audit_id(prefix: &str) -> Result<String, IpcError> {
    let mut bytes = [0u8; 12];
    getrandom::getrandom(&mut bytes)
        .map_err(|e| IpcError::storage(format!("生成随机审计 ID 失败: {e}")))?;
    let mut hex = String::with_capacity(24);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(format!("{prefix}_{hex}"))
}

pub fn compute_entry_hash(
    seq: u64,
    id: &str,
    action_kind: &str,
    actor: &str,
    target_id: Option<&str>,
    summary_json: &str,
    occurred_at: i64,
    prev_hash: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"AV_AUDIT_V1|");
    hasher.update(seq.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(id.as_bytes());
    hasher.update(b"|");
    hasher.update(action_kind.as_bytes());
    hasher.update(b"|");
    hasher.update(actor.as_bytes());
    hasher.update(b"|");
    hasher.update(target_id.unwrap_or("").as_bytes());
    hasher.update(b"|");
    hasher.update(summary_json.as_bytes());
    hasher.update(b"|");
    hasher.update(occurred_at.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(prev_hash.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// 追加一条前后咬合的防篡改审计记录（绝不写入明文密料）。
/// 用于高敏密料揭露、急救卡/恢复材料导出、审批裁决、密钥轮换与“先落盘后销毁”门禁。
pub fn append_audit_event(
    conn: &Connection,
    action_kind: &str,
    actor: &str,
    target_id: Option<&str>,
    summary: &serde_json::Value,
    occurred_at: i64,
) -> Result<AuditChainEntryDto, IpcError> {
    let action_kind = action_kind.trim();
    let actor = actor.trim();
    if action_kind.is_empty() || actor.is_empty() {
        return Err(IpcError::validation_failed(
            "审计事件 action_kind 与 actor 不能为空",
        ));
    }
    let summary_json = serde_json::to_string(summary)
        .map_err(|e| IpcError::storage(format!("序列化审计摘要失败: {e}")))?;

    let last: Option<(i64, String)> = conn
        .query_row(
            "SELECT seq, entry_hash FROM audit_chain_events ORDER BY seq DESC LIMIT 1;",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| IpcError::storage(format!("读取审计链尾节点失败: {e}")))?;

    let (seq, prev_hash) = match last {
        Some((last_seq, last_hash)) => ((last_seq + 1) as u64, last_hash),
        None => (1u64, GENESIS_PREV_HASH.to_string()),
    };

    let id = new_audit_id("aud")?;
    let entry_hash = compute_entry_hash(
        seq,
        &id,
        action_kind,
        actor,
        target_id,
        &summary_json,
        occurred_at,
        &prev_hash,
    );

    // 使用可嵌套 SAVEPOINT 保证审计行与 `_meta` 尾锚原子提交，兼容外层已开启事务或单句调用。
    conn.execute_batch("SAVEPOINT av_audit_chain_append;")
        .map_err(|e| IpcError::storage(format!("开启审计链保存点失败: {e}")))?;

    let write_res: Result<(), IpcError> = (|| {
        conn.execute(
            "INSERT INTO audit_chain_events \
             (seq, id, action_kind, actor, target_id, summary_json, prev_hash, entry_hash, occurred_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9);",
            params![
                seq as i64,
                id,
                action_kind,
                actor,
                target_id,
                summary_json,
                prev_hash,
                entry_hash,
                occurred_at,
            ],
        )
        .map_err(|e| IpcError::storage(format!("写入防篡改审计链失败: {e}")))?;

        let seq_text = seq.to_string();
        conn.execute(
            "INSERT INTO _meta (key, value) VALUES (?1, ?2) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
            params![META_AUDIT_CHAIN_TAIL_SEQ, seq_text],
        )
        .map_err(|e| IpcError::storage(format!("写入审计链尾锚序号失败: {e}")))?;
        conn.execute(
            "INSERT INTO _meta (key, value) VALUES (?1, ?2) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
            params![META_AUDIT_CHAIN_TAIL_HASH, entry_hash],
        )
        .map_err(|e| IpcError::storage(format!("写入审计链尾锚哈希失败: {e}")))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = conn.execute_batch(
            "ROLLBACK TO SAVEPOINT av_audit_chain_append; RELEASE SAVEPOINT av_audit_chain_append;",
        );
        return Err(err);
    }

    conn.execute_batch("RELEASE SAVEPOINT av_audit_chain_append;")
        .map_err(|e| IpcError::storage(format!("提交审计链保存点失败: {e}")))?;

    Ok(AuditChainEntryDto {
        seq,
        id,
        action_kind: action_kind.to_string(),
        actor: actor.to_string(),
        target_id: target_id.map(str::to_string),
        summary_json,
        prev_hash,
        entry_hash,
        occurred_at,
    })
}

/// 先落盘后销毁协议：先写入审计回执并确认落盘，再执行物理销毁回调。
#[allow(dead_code)]
pub fn execute_with_audit_before_destroy<T, F>(
    conn: &Connection,
    action_kind: &str,
    actor: &str,
    target_id: Option<&str>,
    summary: &serde_json::Value,
    occurred_at: i64,
    destroy_fn: F,
) -> Result<(AuditChainEntryDto, T), IpcError>
where
    F: FnOnce() -> Result<T, IpcError>,
{
    let receipt = append_audit_event(conn, action_kind, actor, target_id, summary, occurred_at)?;
    // 确认回执已在 SQLCipher 中可读落盘后再触发物理销毁
    let persisted: i64 = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM audit_chain_events WHERE seq = ?1 AND entry_hash = ?2);",
            params![receipt.seq as i64, receipt.entry_hash],
            |r| r.get(0),
        )
        .map_err(|e| IpcError::storage(format!("校验审计回执落盘失败: {e}")))?;
    if persisted == 0 {
        return Err(IpcError::storage(
            "审计回执未可靠落盘，已中止物理销毁操作",
        ));
    }
    let outcome = destroy_fn()?;
    Ok((receipt, outcome))
}

enum TailAnchorState {
    Absent,
    Valid(u64, String),
    Corrupted(String),
}

fn read_tail_anchor_readonly(conn: &Connection) -> Result<TailAnchorState, IpcError> {
    let has_meta: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = '_meta';",
            [],
            |r| r.get(0),
        )
        .map_err(|e| IpcError::storage(format!("探测 _meta 失败: {e}")))?;
    if has_meta == 0 {
        return Ok(TailAnchorState::Absent);
    }

    let raw_seq: Option<String> = conn
        .query_row(
            "SELECT value FROM _meta WHERE key = ?1;",
            params![META_AUDIT_CHAIN_TAIL_SEQ],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| IpcError::storage(format!("读取审计链尾锚序号失败: {e}")))?;
    let raw_hash: Option<String> = conn
        .query_row(
            "SELECT value FROM _meta WHERE key = ?1;",
            params![META_AUDIT_CHAIN_TAIL_HASH],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| IpcError::storage(format!("读取审计链尾锚哈希失败: {e}")))?;

    match (raw_seq, raw_hash) {
        (None, None) => Ok(TailAnchorState::Absent),
        (Some(seq_str), Some(hash_str)) => {
            let trimmed_hash = hash_str.trim().to_string();
            match seq_str.trim().parse::<u64>() {
                Ok(seq) if seq >= 1 && trimmed_hash.len() == 64 => {
                    Ok(TailAnchorState::Valid(seq, trimmed_hash))
                }
                _ => Ok(TailAnchorState::Corrupted(
                    "审计链 _meta 尾锚格式损坏，疑似被非法篡改".to_string(),
                )),
            }
        }
        _ => Ok(TailAnchorState::Corrupted(
            "审计链 _meta 尾锚键不完整（序号或哈希缺失），疑似被非法篡改".to_string(),
        )),
    }
}

/// 全量校验防篡改审计链完整性（严格只读，绝不写 `_meta`）；每次开库自动触发，也可由界面按需复检。
/// 对尚无 `_meta` 尾锚的历史旧库平滑兼容；一旦尾锚存在，则删除末尾行或整表清空必报 `tail_truncated`。
pub fn verify_audit_chain(
    conn: &Connection,
    now_ms: i64,
) -> Result<AuditIntegrityAlertDto, IpcError> {
    let tail_anchor = read_tail_anchor_readonly(conn)?;

    let mut stmt = conn
        .prepare(
            "SELECT seq, id, action_kind, actor, target_id, summary_json, prev_hash, entry_hash, occurred_at \
             FROM audit_chain_events ORDER BY seq ASC;",
        )
        .map_err(|e| IpcError::storage(format!("读取审计链失败: {e}")))?;

    let rows = stmt
        .query_map([], |r| {
            Ok(AuditChainEntryDto {
                seq: r.get::<_, i64>(0)? as u64,
                id: r.get(1)?,
                action_kind: r.get(2)?,
                actor: r.get(3)?,
                target_id: r.get(4)?,
                summary_json: r.get(5)?,
                prev_hash: r.get(6)?,
                entry_hash: r.get(7)?,
                occurred_at: r.get(8)?,
            })
        })
        .map_err(|e| IpcError::storage(format!("遍历审计链失败: {e}")))?;

    let mut checked = 0u64;
    let mut expected_seq = 1u64;
    let mut expected_prev_hash = GENESIS_PREV_HASH.to_string();
    let mut last_verified_event_id: Option<String> = None;

    let default_recommendations = audit_integrity_recommendations();

    for row in rows {
        let entry = row.map_err(|e| IpcError::storage(format!("解析审计行失败: {e}")))?;

        if expected_seq == 1 && (entry.seq != 1 || entry.prev_hash != GENESIS_PREV_HASH) {
            return Ok(AuditIntegrityAlertDto {
                status: "broken".to_string(),
                checked_count: checked,
                broken_at_seq: Some(entry.seq),
                broken_event_id: Some(entry.id),
                reason_code: Some("missing_genesis".to_string()),
                human_reason: Some(format!(
                    "审计链起始锚点异常（首条序号为 #{}），疑似早期审计记录被人为删除",
                    entry.seq
                )),
                recommended_actions: default_recommendations,
                verified_at_ms: now_ms,
            });
        }

        if entry.seq != expected_seq || entry.prev_hash != expected_prev_hash {
            return Ok(AuditIntegrityAlertDto {
                status: "broken".to_string(),
                checked_count: checked,
                broken_at_seq: Some(entry.seq),
                broken_event_id: Some(entry.id),
                reason_code: Some("prev_hash_gap".to_string()),
                human_reason: Some(format!(
                    "审计链在第 #{} 条处出现断层（期望前置序号 #{}），疑似中间记录被删除或替换",
                    entry.seq, expected_seq
                )),
                recommended_actions: default_recommendations,
                verified_at_ms: now_ms,
            });
        }

        let recomputed = compute_entry_hash(
            entry.seq,
            &entry.id,
            &entry.action_kind,
            &entry.actor,
            entry.target_id.as_deref(),
            &entry.summary_json,
            entry.occurred_at,
            &entry.prev_hash,
        );
        if recomputed != entry.entry_hash {
            return Ok(AuditIntegrityAlertDto {
                status: "broken".to_string(),
                checked_count: checked,
                broken_at_seq: Some(entry.seq),
                broken_event_id: Some(entry.id),
                reason_code: Some("hash_mismatch".to_string()),
                human_reason: Some(format!(
                    "第 #{} 条审计记录的内容校验指纹不匹配，磁盘记录疑似被外部篡改",
                    entry.seq
                )),
                recommended_actions: default_recommendations,
                verified_at_ms: now_ms,
            });
        }

        checked += 1;
        expected_seq += 1;
        expected_prev_hash = entry.entry_hash;
        last_verified_event_id = Some(entry.id);
    }

    match tail_anchor {
        TailAnchorState::Corrupted(reason) => {
            return Ok(AuditIntegrityAlertDto {
                status: "broken".to_string(),
                checked_count: checked,
                broken_at_seq: if checked > 0 { Some(checked) } else { None },
                broken_event_id: last_verified_event_id,
                reason_code: Some("tail_truncated".to_string()),
                human_reason: Some(reason),
                recommended_actions: default_recommendations,
                verified_at_ms: now_ms,
            });
        }
        TailAnchorState::Valid(anchor_seq, anchor_hash) => {
            if checked == 0 {
                return Ok(AuditIntegrityAlertDto {
                    status: "broken".to_string(),
                    checked_count: 0,
                    broken_at_seq: Some(anchor_seq),
                    broken_event_id: None,
                    reason_code: Some("tail_truncated".to_string()),
                    human_reason: Some(format!(
                        "审计链 _meta 尾锚记录至第 #{anchor_seq} 条，但审计表为空，疑似整表被人为清空"
                    )),
                    recommended_actions: default_recommendations,
                    verified_at_ms: now_ms,
                });
            }
            if checked != anchor_seq || expected_prev_hash != anchor_hash {
                return Ok(AuditIntegrityAlertDto {
                    status: "broken".to_string(),
                    checked_count: checked,
                    broken_at_seq: Some(anchor_seq),
                    broken_event_id: last_verified_event_id,
                    reason_code: Some("tail_truncated".to_string()),
                    human_reason: Some(format!(
                        "审计链尾节点（#{checked}）与 _meta 尾锚（#{anchor_seq}）不一致，疑似末尾审计记录被人为截断或替换"
                    )),
                    recommended_actions: default_recommendations,
                    verified_at_ms: now_ms,
                });
            }
        }
        TailAnchorState::Absent => {}
    }

    Ok(AuditIntegrityAlertDto {
        status: if checked == 0 {
            "empty".to_string()
        } else {
            "ok".to_string()
        },
        checked_count: checked,
        broken_at_seq: None,
        broken_event_id: None,
        reason_code: None,
        human_reason: None,
        recommended_actions: Vec::new(),
        verified_at_ms: now_ms,
    })
}

/// 列出最近 N 条防篡改审计记录（仅含非敏摘要）。
pub fn list_audit_chain_events(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<AuditChainEntryDto>, IpcError> {
    let cap = limit.clamp(1, 500) as i64;
    let mut stmt = conn
        .prepare(
            "SELECT seq, id, action_kind, actor, target_id, summary_json, prev_hash, entry_hash, occurred_at \
             FROM audit_chain_events ORDER BY seq DESC LIMIT ?1;",
        )
        .map_err(|e| IpcError::storage(format!("查询审计链列表失败: {e}")))?;
    let rows = stmt
        .query_map(params![cap], |r| {
            Ok(AuditChainEntryDto {
                seq: r.get::<_, i64>(0)? as u64,
                id: r.get(1)?,
                action_kind: r.get(2)?,
                actor: r.get(3)?,
                target_id: r.get(4)?,
                summary_json: r.get(5)?,
                prev_hash: r.get(6)?,
                entry_hash: r.get(7)?,
                occurred_at: r.get(8)?,
            })
        })
        .map_err(|e| IpcError::storage(format!("遍历审计链列表失败: {e}")))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| IpcError::storage(format!("解析审计项失败: {e}")))?);
    }
    Ok(out)
}

/// 计算被拒提案的不可逆防回流 HMAC 指纹（使用由 DEK 派生的 pwd_hmac 密钥，
/// 主口令轮换后 DEK 保持不变，且多机同步共享同一 DEK，因此跨同步与改密均稳定命中）。
pub fn compute_proposal_tombstone_hmac(
    pwd_hmac_key: &[u8; 32],
    source: &str,
    action: &str,
    target_entity_id: Option<&str>,
    canonical_payload: &str,
) -> String {
    let mut msg = String::with_capacity(
        32 + source.len() + action.len() + target_entity_id.map_or(0, str::len) + canonical_payload.len(),
    );
    msg.push_str("AV_REJECT_TOMBSTONE_V1|");
    msg.push_str(source.trim());
    msg.push('|');
    msg.push_str(action.trim());
    msg.push('|');
    msg.push_str(target_entity_id.unwrap_or(""));
    msg.push('|');
    msg.push_str(canonical_payload);
    crypto::hmac_sha256_hex(pwd_hmac_key, msg.as_bytes())
}

/// 写入被拒提案墓碑（仅存 64-hex 不可逆指纹，绝不保存被拒明文）。
pub fn record_rejected_proposal_tombstone(
    conn: &Connection,
    fingerprint_hmac: &str,
    source: &str,
    action: &str,
    rejected_by: &str,
    now_ms: i64,
) -> Result<(), IpcError> {
    conn.execute(
        "INSERT INTO rejected_proposal_tombstones \
         (fingerprint_hmac, source, action, rejected_by, rejected_at) \
         VALUES (?1, ?2, ?3, ?4, ?5) \
         ON CONFLICT(fingerprint_hmac) DO UPDATE SET rejected_at = excluded.rejected_at, rejected_by = excluded.rejected_by;",
        params![fingerprint_hmac, source, action, rejected_by, now_ms],
    )
    .map_err(|e| IpcError::storage(format!("写入被拒提案墓碑失败: {e}")))?;
    Ok(())
}

/// 检查提案指纹是否已被用户明确拒绝过（命中则拦截回流）。
pub fn is_proposal_tombstoned(
    conn: &Connection,
    fingerprint_hmac: &str,
) -> Result<bool, IpcError> {
    let hit: i64 = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM rejected_proposal_tombstones WHERE fingerprint_hmac = ?1);",
            params![fingerprint_hmac],
            |r| r.get(0),
        )
        .map_err(|e| IpcError::storage(format!("查询被拒提案墓碑失败: {e}")))?;
    Ok(hit != 0)
}

/// R5-4 底座：写入或更新机器身份台账记录。
pub fn upsert_machine_identity(
    conn: &Connection,
    req: &UpsertMachineIdentityRequest,
    now_ms: i64,
) -> Result<MachineIdentityDto, IpcError> {
    let display_name = req.display_name.trim();
    let issuer = req.issuer.trim();
    if display_name.is_empty() || issuer.is_empty() {
        return Err(IpcError::validation_failed(
            "machine_identity 的 display_name 与 issuer 不能为空",
        ));
    }
    let status = req.status.as_deref().unwrap_or("active");
    let id = match req.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(existing) => existing.to_string(),
        None => new_audit_id("mid")?,
    };
    let declared_json = serde_json::to_string(&req.declared_scopes)
        .map_err(|e| IpcError::storage(format!("序列化 declared_scopes 失败: {e}")))?;
    let observed_json = serde_json::to_string(&req.observed_scopes)
        .map_err(|e| IpcError::storage(format!("序列化 observed_scopes 失败: {e}")))?;

    conn.execute(
        "INSERT INTO machine_identities \
         (id, owner_entity_id, display_name, issuer, credential_kind, declared_scopes_json, observed_scopes_json, status, expires_at, last_observed_at, created_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11) \
         ON CONFLICT(id) DO UPDATE SET \
            owner_entity_id = excluded.owner_entity_id, \
            display_name = excluded.display_name, \
            issuer = excluded.issuer, \
            credential_kind = excluded.credential_kind, \
            declared_scopes_json = excluded.declared_scopes_json, \
            observed_scopes_json = excluded.observed_scopes_json, \
            status = excluded.status, \
            expires_at = excluded.expires_at, \
            last_observed_at = excluded.last_observed_at, \
            updated_at = excluded.updated_at;",
        params![
            id,
            req.owner_entity_id,
            display_name,
            issuer,
            req.credential_kind,
            declared_json,
            observed_json,
            status,
            req.expires_at,
            req.last_observed_at,
            now_ms,
        ],
    )
    .map_err(|e| IpcError::storage(format!("写入机器身份台账失败: {e}")))?;

    Ok(MachineIdentityDto {
        id,
        owner_entity_id: req.owner_entity_id.clone(),
        display_name: display_name.to_string(),
        issuer: issuer.to_string(),
        credential_kind: req.credential_kind.clone(),
        declared_scopes: req.declared_scopes.clone(),
        observed_scopes: req.observed_scopes.clone(),
        status: status.to_string(),
        expires_at: req.expires_at,
        last_observed_at: req.last_observed_at,
        created_at: now_ms,
        updated_at: now_ms,
    })
}

/// R5-4 底座：列出机器身份台账记录。
pub fn list_machine_identities(conn: &Connection) -> Result<Vec<MachineIdentityDto>, IpcError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, owner_entity_id, display_name, issuer, credential_kind, \
                    declared_scopes_json, observed_scopes_json, status, expires_at, last_observed_at, created_at, updated_at \
             FROM machine_identities ORDER BY updated_at DESC;",
        )
        .map_err(|e| IpcError::storage(format!("查询机器身份台账失败: {e}")))?;
    let rows = stmt
        .query_map([], |r| {
            let declared_raw: String = r.get(5)?;
            let observed_raw: String = r.get(6)?;
            Ok(MachineIdentityDto {
                id: r.get(0)?,
                owner_entity_id: r.get(1)?,
                display_name: r.get(2)?,
                issuer: r.get(3)?,
                credential_kind: r.get(4)?,
                declared_scopes: serde_json::from_str(&declared_raw).unwrap_or_default(),
                observed_scopes: serde_json::from_str(&observed_raw).unwrap_or_default(),
                status: r.get(7)?,
                expires_at: r.get(8)?,
                last_observed_at: r.get(9)?,
                created_at: r.get(10)?,
                updated_at: r.get(11)?,
            })
        })
        .map_err(|e| IpcError::storage(format!("遍历机器身份台账失败: {e}")))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| IpcError::storage(format!("解析机器身份失败: {e}")))?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::storage::sqlcipher::SqlCipherDb;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDb {
        dir: PathBuf,
        db: SqlCipherDb,
    }
    impl TempDb {
        fn new(tag: &str) -> Self {
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "anchor_vault_audit_chain_{tag}_{}_{n}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("mkdir");
            let mut db = SqlCipherDb::open(&dir.join("vault.db"), &[0x33u8; 32]).expect("open");
            db.initialize().expect("migrate to v10");
            Self { dir, db }
        }
    }
    impl Drop for TempDb {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn adv14_audit_chain_detects_single_record_tamper_and_deletion() {
        let t = TempDb::new("tamper");
        let e1 = append_audit_event(
            t.db.conn(),
            "secret_reveal",
            "user",
            Some("ent_1"),
            &serde_json::json!({ "field": "password" }),
            1000,
        )
        .expect("e1");
        let e2 = append_audit_event(
            t.db.conn(),
            "emergency_kit_export",
            "user",
            None,
            &serde_json::json!({ "paper": "a4" }),
            2000,
        )
        .expect("e2");
        let _e3 = append_audit_event(
            t.db.conn(),
            "secret_rotate",
            "user",
            Some("ent_1"),
            &serde_json::json!({ "rotated": true }),
            3000,
        )
        .expect("e3");
        assert_eq!(e1.seq, 1);
        assert_eq!(e2.prev_hash, e1.entry_hash);

        let ok = verify_audit_chain(t.db.conn(), 4000).expect("verify ok");
        assert_eq!(ok.status, "ok");
        assert_eq!(ok.checked_count, 3);

        // 模拟人工篡改磁盘第 2 条记录
        t.db.conn()
            .execute(
                "UPDATE audit_chain_events SET summary_json = '{\"paper\":\"tampered\"}' WHERE seq = 2;",
                [],
            )
            .expect("tamper row 2");
        let broken = verify_audit_chain(t.db.conn(), 5000).expect("verify broken");
        assert_eq!(broken.status, "broken");
        assert_eq!(broken.broken_at_seq, Some(2));
        assert_eq!(broken.reason_code.as_deref(), Some("hash_mismatch"));
        assert!(!broken.recommended_actions.is_empty());

        // 模拟直接删除第 2 条记录（导致第 3 条 prev_hash 断层）
        t.db.conn()
            .execute("DELETE FROM audit_chain_events WHERE seq = 2;", [])
            .expect("delete row 2");
        let gap = verify_audit_chain(t.db.conn(), 6000).expect("verify gap");
        assert_eq!(gap.status, "broken");
        assert_eq!(gap.broken_at_seq, Some(3));
        assert_eq!(gap.reason_code.as_deref(), Some("prev_hash_gap"));
    }

    #[test]
    fn audit_before_destroy_persists_before_running_destruction() {
        let t = TempDb::new("destroy_order");
        let mut destroyed_after_persist = false;
        let (receipt, _) = execute_with_audit_before_destroy(
            t.db.conn(),
            "secure_shred",
            "user",
            Some("ent_shred_1"),
            &serde_json::json!({ "passes": 1 }),
            1234,
            || {
                let count: i64 = t
                    .db
                    .conn()
                    .query_row("SELECT COUNT(1) FROM audit_chain_events;", [], |r| r.get(0))
                    .unwrap();
                assert_eq!(count, 1, "物理销毁执行时审计回执必须已落盘");
                destroyed_after_persist = true;
                Ok(())
            },
        )
        .expect("audit before destroy");
        assert!(destroyed_after_persist);
        assert_eq!(receipt.seq, 1);
    }

    #[test]
    fn rejected_tombstone_survives_and_stores_zero_plaintext() {
        let t = TempDb::new("tombstone");
        let dek_hmac_key = [0x77u8; 32];
        let fp = compute_proposal_tombstone_hmac(
            &dek_hmac_key,
            "ai_assistant",
            "create",
            None,
            "{\"display_name\":\"Sensitive Secret Corp\"}",
        );
        record_rejected_proposal_tombstone(
            t.db.conn(),
            &fp,
            "ai_assistant",
            "create",
            "user",
            1000,
        )
        .expect("record tombstone");
        assert!(is_proposal_tombstoned(t.db.conn(), &fp).expect("check hit"));

        // 校验表内绝不含明文
        let stored: String = t
            .db
            .conn()
            .query_row(
                "SELECT fingerprint_hmac FROM rejected_proposal_tombstones LIMIT 1;",
                [],
                |r| r.get(0),
            )
            .expect("read fp");
        assert_eq!(stored.len(), 64);
        assert!(!stored.contains("Sensitive"));
    }

    #[test]
    fn machine_identity_foundation_roundtrip() {
        let t = TempDb::new("machine_id");
        let saved = upsert_machine_identity(
            t.db.conn(),
            &UpsertMachineIdentityRequest {
                id: None,
                owner_entity_id: None,
                display_name: "GitHub Actions Deploy Token".to_string(),
                issuer: "github".to_string(),
                credential_kind: "api_key".to_string(),
                declared_scopes: vec!["repo:read".to_string()],
                observed_scopes: vec!["repo:read".to_string(), "packages:write".to_string()],
                status: Some("drifted".to_string()),
                expires_at: Some(9_999_999_999_000),
                last_observed_at: Some(1_750_000_000_000),
            },
            1_750_000_000_000,
        )
        .expect("upsert machine id");
        let listed = list_machine_identities(t.db.conn()).expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, saved.id);
        assert_eq!(listed[0].status, "drifted");
    }

    #[test]
    fn adv14_mcp_session_boundary_blocks_cross_profile_exfiltration() {
        use crate::core::mcp_server::{asset_tools, McpSessionBoundary};
        let t = TempDb::new("mcp_scope");
        let now = 1_750_000_000_000i64;
        t.db.conn()
            .execute(
                "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, profile_id, created_at, updated_at) \
                 VALUES ('ent_p1', 'platform_account', 'Work OpenAI', 'normal', '{}', 'prf_work', ?1, ?1), \
                        ('ent_p2', 'platform_account', 'Personal Bank', 'normal', '{}', 'prf_personal', ?1, ?1);",
                params![now],
            )
            .expect("seed 2 profiles");

        let boundary = McpSessionBoundary {
            bound_profile_id: Some("prf_work".to_string()),
            bound_project_scope: Some("proj_alpha".to_string()),
        };

        // 1) 未传 profile_id 时也只返回 prf_work 资产，绝不泄露 prf_personal
        let scoped = asset_tools::vault_query_scoped(
            &t.db,
            &serde_json::json!({ "mode": "entities" }),
            &[],
            now,
            Some(&boundary),
        )
        .expect("scoped query ok");
        let items = scoped["items"].as_array().expect("items array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["id"], "ent_p1");

        // 2) 外部 AI 传参试探读取另一档案 prf_personal -> 100% 拦截且写入审计链
        let err = asset_tools::vault_query_scoped(
            &t.db,
            &serde_json::json!({ "mode": "entities", "profile_id": "prf_personal" }),
            &[],
            now + 100,
            Some(&boundary),
        )
        .expect_err("cross-profile must fail");
        assert!(err.message.contains("SCOPE_VIOLATION"));

        let alert = verify_audit_chain(t.db.conn(), now + 200).expect("verify chain");
        assert_eq!(alert.status, "ok");
        assert_eq!(alert.checked_count, 1);
    }

    #[test]
    fn verification_error_alert_is_fail_closed() {
        let alert = verification_error_alert(777);
        assert_eq!(alert.status, "broken");
        assert_eq!(alert.checked_count, 0);
        assert_eq!(alert.broken_at_seq, None);
        assert_eq!(alert.broken_event_id, None);
        assert_eq!(alert.reason_code.as_deref(), Some("verification_error"));
        assert!(alert.human_reason.is_some());
        assert_eq!(alert.recommended_actions.len(), 3);
        assert_eq!(alert.verified_at_ms, 777);
    }

    #[test]
    fn adv14_audit_chain_detects_tail_deletion_via_meta_anchor() {
        let t = TempDb::new("tail_delete");
        for i in 1..=3 {
            append_audit_event(
                t.db.conn(),
                "secret_reveal",
                "user",
                Some(&format!("ent_{i}")),
                &serde_json::json!({ "step": i }),
                i * 1000,
            )
            .expect("append");
        }
        let ok = verify_audit_chain(t.db.conn(), 4000).expect("verify ok");
        assert_eq!(ok.status, "ok");
        assert_eq!(ok.checked_count, 3);

        // 物理删除第 3 条尾行：即使前 2 条链式哈希完好，_meta 尾锚仍须检出 tail_truncated。
        t.db.conn()
            .execute("DELETE FROM audit_chain_events WHERE seq = 3;", [])
            .expect("delete tail row");
        let truncated = verify_audit_chain(t.db.conn(), 5000).expect("verify truncated");
        assert_eq!(truncated.status, "broken");
        assert_eq!(truncated.checked_count, 2);
        assert_eq!(truncated.broken_at_seq, Some(3));
        assert_eq!(truncated.reason_code.as_deref(), Some("tail_truncated"));
        assert!(!truncated.recommended_actions.is_empty());
    }

    #[test]
    fn adv14_audit_chain_detects_full_wipe_and_keeps_legacy_unanchored_readonly() {
        let t = TempDb::new("full_wipe");
        for i in 1..=2 {
            append_audit_event(
                t.db.conn(),
                "secret_rotate",
                "user",
                Some(&format!("ent_{i}")),
                &serde_json::json!({ "step": i }),
                i * 1000,
            )
            .expect("append");
        }

        // 1) 清空旧库 _meta 尾锚后，verify_audit_chain 须保持纯只读不写回 _meta 且平滑通过。
        t.db.conn()
            .execute(
                "DELETE FROM _meta WHERE key IN (?1, ?2);",
                params![META_AUDIT_CHAIN_TAIL_SEQ, META_AUDIT_CHAIN_TAIL_HASH],
            )
            .expect("clear meta anchor");
        let legacy_ok = verify_audit_chain(t.db.conn(), 3000).expect("verify legacy");
        assert_eq!(legacy_ok.status, "ok");
        assert_eq!(legacy_ok.checked_count, 2);
        let anchor_rows: i64 = t
            .db
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM _meta WHERE key IN (?1, ?2);",
                params![META_AUDIT_CHAIN_TAIL_SEQ, META_AUDIT_CHAIN_TAIL_HASH],
                |r| r.get(0),
            )
            .expect("count anchor rows");
        assert_eq!(anchor_rows, 0, "verify_audit_chain 不得在只读验链时写回 _meta 尾锚");

        // 2) 再次 append 建立新尾锚后若整表被清空，必须硬报 tail_truncated。
        append_audit_event(
            t.db.conn(),
            "secret_rotate",
            "user",
            Some("ent_3"),
            &serde_json::json!({ "step": 3 }),
            4000,
        )
        .expect("append 3");
        t.db.conn()
            .execute("DELETE FROM audit_chain_events;", [])
            .expect("wipe table");
        let wiped = verify_audit_chain(t.db.conn(), 5000).expect("verify wiped");
        assert_eq!(wiped.status, "broken");
        assert_eq!(wiped.checked_count, 0);
        assert_eq!(wiped.broken_at_seq, Some(3));
        assert_eq!(wiped.reason_code.as_deref(), Some("tail_truncated"));
    }
}
