//! Wave R4-10 · M04 v3.0 正交资产与控制工具执行器（零新增网络出口）。
//!
//! 补齐 6 个统一正交工具，全部复用既有 Rust 内核：
//! 1. `vault.query`（L0）：entities / topology / audit / billing / recovery / rotation_impact
//! 2. `vault.scan`（L0/L1）：project_secrets（白名单 + `.anchorvault.json` 差异，严禁浏览器与系统密料路径）与 parse_text（Airlock 脱敏）
//! 3. `vault.probe`（L0/L2）：network_health / ai_provider / credential_health（全复用既有出口）
//! 4. `vault.stage`（L1）：幂等 `idempotency_key` 防重放暂存提案入口（强标 `StagingSource::Mcp` / `Ide`）
//! 5. `vault.compile`（L0）：零明文多语言接入代码片段、`.anchorvault.json` 模板与应急轮换清单
//! 6. `control.provider`（L0）：AI Provider 状态、今日 Token 预算余量、最近 Trace 与 `admin_curator` 默认切换

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use rusqlite::params;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::core::ai_provider;
use crate::core::entities::SecretKind;
use crate::core::mcp_server::{blind_exec, compute_credential_sha256_12, http_proxy};
use crate::core::net_probe;
use crate::core::paste_compiler;
use crate::core::risk;
use crate::core::shred_scanner;
use crate::core::spend_guard;
use crate::core::staging;
use crate::core::storage::cold::ColdStore;
use crate::core::storage::sqlcipher::repo;
use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::{
    CreateStagingProposalRequest, IpcError, IpcErrorCode, McpClientProfile, StagingAction,
    StagingSource, UpsertAiProviderRequest,
};
use crate::local_engine::airlock;
use crate::runtime::VaultSession;

const MAX_PARSE_TEXT_BYTES: usize = 32 * 1024;
const MAX_IDEMPOTENCY_CACHE_ENTRIES: usize = 256;
const DAY_MS: i64 = 86_400_000;
const STALE_CREDENTIAL_DAYS: i64 = 180;

const SENSITIVE_KEY_TOKENS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "totp",
    "cvv",
    "cvc",
    "pan_ref",
    "payment_pin",
    "private_key",
    "backup_code",
    "recovery_key",
    "session_state",
    "credential",
    "oauth_token",
    "access_token",
    "refresh_token",
    "api_key",
    "verification_code",
    "cold_blob_id",
    "blob_id",
    "mail_channel",
];

fn stage_idempotency_cache() -> &'static Mutex<HashMap<String, Value>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Value>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn stage_queue_mutex() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

pub(crate) fn clear_stage_idempotency_cache() {
    let mut guard = stage_idempotency_cache()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    guard.clear();
}

#[cfg(test)]
pub(crate) fn clear_stage_idempotency_cache_for_test() {
    clear_stage_idempotency_cache();
}

fn strip_sensitive_keys(node: &mut Value) {
    match node {
        Value::Object(map) => {
            if map.contains_key("cold_blob_id") || map.contains_key("blob_id") {
                *node = Value::String("[REDACTED:SECRET_REF]".to_string());
                return;
            }
            let keys: Vec<String> = map.keys().cloned().collect();
            for k in keys {
                let lower = k.to_ascii_lowercase();
                if SENSITIVE_KEY_TOKENS.iter().any(|bad| lower.contains(bad)) {
                    map.remove(&k);
                } else if let Some(v) = map.get_mut(&k) {
                    strip_sensitive_keys(v);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                strip_sensitive_keys(item);
            }
        }
        _ => {}
    }
}

fn sanitize_value_airlock(node: &mut Value, active_mail_otps: &[Zeroizing<String>]) {
    match node {
        Value::String(s) => {
            let air = airlock::sanitize_outbound(s, active_mail_otps, &[] as &[&str]);
            if air.redacted_count > 0 || air.blocked_otp {
                *s = air.sanitized_text;
            }
        }
        Value::Array(items) => {
            for item in items {
                sanitize_value_airlock(item, active_mail_otps);
            }
        }
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if matches!(
                    k.as_str(),
                    "id" | "entity_id"
                        | "from_entity_id"
                        | "to_entity_id"
                        | "affected_entity_ids"
                        | "impacted_entities"
                        | "provider_id"
                        | "proposal_id"
                ) {
                    continue;
                }
                sanitize_value_airlock(v, active_mail_otps);
            }
        }
        _ => {}
    }
}

fn entity_in_locked_profile(db: &SqlCipherDb, entity_id: &str, locked_profile_id: &str) -> bool {
    db.conn()
        .query_row(
            "SELECT 1 FROM entities WHERE id = ?1 AND archived_at IS NULL AND profile_id = ?2 LIMIT 1;",
            params![entity_id, locked_profile_id],
            |_| Ok(()),
        )
        .is_ok()
}

fn query_overview(
    db: &SqlCipherDb,
    locked_profile_id: Option<&str>,
) -> Result<Value, IpcError> {
    let mut stmt = db
        .conn()
        .prepare(
            "SELECT entity_type, COUNT(*) FROM entities \
             WHERE archived_at IS NULL AND (?1 IS NULL OR profile_id = ?1) \
             GROUP BY entity_type;",
        )
        .map_err(|e| IpcError::storage(format!("查询金库概览失败: {e}")))?;
    let rows = stmt
        .query_map(params![locked_profile_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })
        .map_err(|e| IpcError::storage(format!("读取金库概览行失败: {e}")))?;
    let mut by_type = serde_json::Map::new();
    let mut total: i64 = 0;
    for (kind, count) in rows.flatten() {
        total = total.saturating_add(count);
        by_type.insert(kind, json!(count));
    }
    let edges_total: i64 = db
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM edges e \
             JOIN entities ef ON ef.id = e.from_entity_id \
             JOIN entities et ON et.id = e.to_entity_id \
             WHERE (?1 IS NULL OR (ef.profile_id = ?1 AND et.profile_id = ?1));",
            params![locked_profile_id],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let pending_proposals: i64 = db
        .conn()
        .query_row(
            "SELECT COUNT(1) FROM staging_proposals sp \
             LEFT JOIN entities e ON e.id = sp.target_entity_id \
             WHERE sp.status = 'pending' AND (?1 IS NULL OR e.profile_id = ?1);",
            params![locked_profile_id],
            |r| r.get(0),
        )
        .unwrap_or(0);
    Ok(json!({
        "entities_total": total,
        "by_type": Value::Object(by_type),
        "edges_total": edges_total,
        "pending_proposals": pending_proposals,
    }))
}

/// 实体环境变量绑定摘要：档案边界在 SQL 层先过滤再 LIMIT，避免先 LIMIT 200 再过滤造成漏项/计数漂移。
pub fn env_bindings_summary_scoped(
    db: &SqlCipherDb,
    locked_profile_id: Option<&str>,
) -> Result<Value, IpcError> {
    let mut stmt = db
        .conn()
        .prepare(
            "SELECT id, entity_type, display_name, attributes_json FROM entities \
             WHERE archived_at IS NULL AND entity_type != 'email' \
               AND (?1 IS NULL OR profile_id = ?1) \
             ORDER BY updated_at DESC LIMIT 200;",
        )
        .map_err(|e| IpcError::storage(format!("查询环境绑定摘要失败: {e}")))?;
    let rows = stmt
        .query_map(params![locked_profile_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })
        .map_err(|e| IpcError::storage(format!("读取环境绑定摘要行失败: {e}")))?;
    let mut bindings = Vec::new();
    for (id, entity_type, display_name, attr_raw) in rows.flatten() {
        let attr_val: Value = serde_json::from_str(&attr_raw).unwrap_or(Value::Null);
        let allowed_domains = http_proxy::extract_entity_allowed_domains(&attr_val);
        let env_hint = display_name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' })
            .collect::<String>()
            .trim_matches('_')
            .to_string();
        let env_var_hint = if env_hint.is_empty() {
            "AV_SECRET".to_string()
        } else {
            format!("AV_{env_hint}")
        };
        bindings.push(json!({
            "entity_id": id,
            "entity_type": entity_type,
            "display_name": display_name,
            "env_var_hint": env_var_hint,
            "allowed_domains": allowed_domains,
        }));
    }
    Ok(json!({ "bindings": bindings, "count": bindings.len() }))
}

/// 1. `vault.query`（L0）：统一多维只读查询（零密料、零邮件正文）。
pub fn vault_query(
    db: &SqlCipherDb,
    args: &Value,
    active_mail_otps: &[Zeroizing<String>],
    now_ms: i64,
) -> Result<Value, IpcError> {
    vault_query_scoped(db, args, active_mail_otps, now_ms, None)
}

/// Wave R5-1 · 受外部 AI 会话强隔离边界约束的只读查询入口：
/// 若会话建立时锁死了 `bound_profile_id`，则：
/// 1. 请求参数中夹带其它 `profile_id` / `profile` / `"all"` / `"*"` 试探越权时 100% 硬拦截并写入防篡改审计链；
/// 2. 即使请求省略 `profile_id`，底层查询仍强制只返回该会话绑定的单档案资产。
pub fn vault_query_scoped(
    db: &SqlCipherDb,
    args: &Value,
    active_mail_otps: &[Zeroizing<String>],
    now_ms: i64,
    boundary: Option<&super::McpSessionBoundary>,
) -> Result<Value, IpcError> {
    let locked_profile_id = boundary
        .and_then(|b| b.bound_profile_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(locked_pid) = locked_profile_id {
        if let Some(requested_pid) = args
            .get("profile_id")
            .or_else(|| args.get("profile"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if requested_pid != locked_pid {
                let _ = crate::core::audit_chain::append_audit_event(
                    db.conn(),
                    "mcp_scope_violation",
                    "mcp_client",
                    Some(locked_pid),
                    &json!({
                        "locked_profile_id": locked_pid,
                        "attempted_profile_id": requested_pid,
                    }),
                    now_ms,
                );
                return Err(IpcError::validation_failed(format!(
                    "SCOPE_VIOLATION: 外部 AI 会话边界已锁死于档案 {locked_pid}，禁止越权访问 {requested_pid}"
                )));
            }
        }
    }

    let mode = args
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("entities")
        .trim()
        .to_ascii_lowercase();

    if let Some(locked_pid) = locked_profile_id {
        if matches!(mode.as_str(), "topology" | "rotation_impact") {
            if let Some(eid) = args
                .get("entity_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if !entity_in_locked_profile(db, eid, locked_pid) {
                    let _ = crate::core::audit_chain::append_audit_event(
                        db.conn(),
                        "mcp_scope_violation",
                        "mcp_client",
                        Some(locked_pid),
                        &json!({
                            "locked_profile_id": locked_pid,
                            "attempted_entity_id": eid,
                            "mode": mode,
                        }),
                        now_ms,
                    );
                    return Err(IpcError::validation_failed(format!(
                        "SCOPE_VIOLATION: 外部 AI 会话边界已锁死于档案 {locked_pid}，禁止访问其它档案实体 {eid}"
                    )));
                }
            }
        }
    }

    let mut out = match mode.as_str() {
        "entities" => query_entities(db, args, locked_profile_id)?,
        "topology" => query_topology(db, args, locked_profile_id)?,
        "audit" => query_audit(db, now_ms, locked_profile_id)?,
        "billing" => query_billing(db, now_ms, locked_profile_id)?,
        "recovery" => query_recovery(db, locked_profile_id)?,
        "rotation_impact" => query_rotation_impact(db, args, locked_profile_id)?,
        "overview" => query_overview(db, locked_profile_id)?,
        "env_bindings" => env_bindings_summary_scoped(db, locked_profile_id)?,
        "nhi_drift" => query_nhi_drift(db, now_ms, locked_profile_id)?,
        "risk_propagation" => {
            let entity_id = args
                .get("entity_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    IpcError::invalid_argument("vault.query(risk_propagation) 缺少 entity_id")
                })?;
            let report = risk::compute_risk_propagation_scoped(db, entity_id, locked_profile_id)?;
            serde_json::to_value(report)
                .map_err(|e| IpcError::storage(format!("序列化风险传导报告失败: {e}")))?
        }
        other => {
            return Err(IpcError::invalid_argument(format!(
                "不支持的 vault.query mode: {other}"
            )));
        }
    };

    sanitize_value_airlock(&mut out, active_mail_otps);
    Ok(out)
}

fn query_entities(
    db: &SqlCipherDb,
    args: &Value,
    locked_profile_id: Option<&str>,
) -> Result<Value, IpcError> {
    let keyword = args
        .get("query")
        .or_else(|| args.get("q"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let entity_type = args
        .get("entity_type")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let tag_filter = args
        .get("tag")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let status_filter = args
        .get("status")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let region_filter = args
        .get("region_code")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let exact_id = args
        .get("exact_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let limit = args
        .get("limit")
        .and_then(|v| v.as_u64())
        .unwrap_or(50)
        .clamp(1, 200) as usize;

    let mut stmt = db
        .conn()
        .prepare(
            "SELECT id, entity_type, display_name, region_code, tags_json, lifecycle_status, updated_at, profile_id
             FROM entities
             WHERE archived_at IS NULL
               AND (?1 IS NULL OR profile_id = ?1)
               AND (?2 IS NULL OR id = ?2)
             ORDER BY updated_at DESC;",
        )
        .map_err(|e| IpcError::storage(format!("查询 entities 失败: {e}")))?;

    let rows = stmt
        .query_map(params![locked_profile_id, exact_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, i64>(6)?,
            ))
        })
        .map_err(|e| IpcError::storage(format!("读取 entities 行失败: {e}")))?;

    let mut items = Vec::new();
    for row in rows.flatten() {
        let (id, etype, name, region, tags_raw, status, updated_at) = row;
        if let Some(ref want_type) = entity_type {
            if etype.to_ascii_lowercase() != *want_type {
                continue;
            }
        }
        if let Some(ref want_status) = status_filter {
            if status.to_ascii_lowercase() != *want_status {
                continue;
            }
        }
        if let Some(ref want_region) = region_filter {
            if region.as_deref().unwrap_or("").to_ascii_lowercase() != *want_region {
                continue;
            }
        }
        let tags: Vec<String> = serde_json::from_str(&tags_raw).unwrap_or_default();
        if let Some(ref want_tag) = tag_filter {
            if !tags.iter().any(|t| t.to_ascii_lowercase() == *want_tag) {
                continue;
            }
        }
        if let Some(ref kw) = keyword {
            let hit_name = name.to_ascii_lowercase().contains(kw);
            let hit_id = id.to_ascii_lowercase().contains(kw);
            let hit_tag = tags.iter().any(|t| t.to_ascii_lowercase().contains(kw));
            if !hit_name && !hit_id && !hit_tag {
                continue;
            }
        }
        items.push(json!({
            "id": id,
            "entity_type": etype,
            "display_name": name,
            "region_code": region,
            "tags": tags,
            "lifecycle_status": status,
            "updated_at": updated_at,
        }));
        if items.len() >= limit {
            break;
        }
    }

    Ok(json!({
        "mode": "entities",
        "count": items.len(),
        "items": items,
    }))
}

fn query_topology(
    db: &SqlCipherDb,
    args: &Value,
    locked_profile_id: Option<&str>,
) -> Result<Value, IpcError> {
    let entity_id = args
        .get("entity_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| IpcError::invalid_argument("vault.query(topology) 缺少 entity_id"))?;
    let max_depth = args
        .get("depth")
        .and_then(|v| v.as_u64())
        .unwrap_or(2)
        .clamp(1, 2) as usize;

    let root = repo::get_entity(db, entity_id)?;
    if let Some(locked_pid) = locked_profile_id {
        if !entity_in_locked_profile(db, &root.entity.id, locked_pid) {
            return Err(IpcError::validation_failed(format!(
                "SCOPE_VIOLATION: 实体 {entity_id} 不属于已锁定档案 {locked_pid}"
            )));
        }
    }
    let risk_report = risk::compute_risk_propagation_scoped(db, entity_id, locked_profile_id)?;

    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    visited.insert(root.entity.id.clone());
    queue.push_back((root.entity.id.clone(), 0));

    let mut collected_edges = Vec::new();
    let mut seen_edge_ids: BTreeSet<String> = BTreeSet::new();

    while let Some((cur, depth)) = queue.pop_front() {
        if depth >= max_depth {
            continue;
        }
        let mut stmt = db
            .conn()
            .prepare(
                "SELECT id, from_entity_id, to_entity_id, relation
                 FROM edges
                 WHERE from_entity_id = ?1 OR to_entity_id = ?1;",
            )
            .map_err(|e| IpcError::storage(format!("查询拓扑边失败: {e}")))?;
        let rows = stmt
            .query_map(params![&cur], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
        })
        .map_err(|e| IpcError::storage(format!("读取拓扑边失败: {e}")))?;
        for (eid, src, dst, rel) in rows.flatten() {
            let neighbor_ref = if src == cur { dst.as_str() } else { src.as_str() };
            if let Some(locked_pid) = locked_profile_id {
                if !entity_in_locked_profile(db, neighbor_ref, locked_pid) {
                    continue;
                }
            }
            if seen_edge_ids.insert(eid.clone()) {
                collected_edges.push(json!({
                    "id": eid,
                    "from_entity_id": src,
                    "to_entity_id": dst,
                    "relation": rel,
                }));
            }
            let neighbor = neighbor_ref.to_string();
            if visited.insert(neighbor.clone()) {
                queue.push_back((neighbor, depth + 1));
            }
        }
    }

    let mut nodes = Vec::new();
    for nid in &visited {
        if let Ok(row) = db.conn().query_row(
            "SELECT id, entity_type, display_name, lifecycle_status FROM entities \
             WHERE id = ?1 AND (?2 IS NULL OR profile_id = ?2);",
            params![nid, locked_profile_id],
            |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "entity_type": r.get::<_, String>(1)?,
                    "display_name": r.get::<_, String>(2)?,
                    "lifecycle_status": r.get::<_, String>(3)?,
                }))
            },
        ) {
            nodes.push(row);
        }
    }

    Ok(json!({
        "mode": "topology",
        "entity_id": root.entity.id,
        "display_name": root.entity.display_name,
        "depth": max_depth,
        "node_count": nodes.len(),
        "edge_count": collected_edges.len(),
        "nodes": nodes,
        "edges": collected_edges,
        "blast_radius": {
            "max_weight": risk_report.max_weight,
            "affected_count": risk_report.affected_entity_ids.len(),
            "affected_entity_ids": risk_report.affected_entity_ids,
        }
    }))
}

fn query_audit(
    db: &SqlCipherDb,
    now_ms: i64,
    locked_profile_id: Option<&str>,
) -> Result<Value, IpcError> {
    let stale_cutoff = now_ms - STALE_CREDENTIAL_DAYS * DAY_MS;

    let total_entities: i64 = db
        .conn()
        .query_row(
            "SELECT COUNT(1) FROM entities WHERE archived_at IS NULL AND (?1 IS NULL OR profile_id = ?1);",
            params![locked_profile_id],
            |r| r.get(0),
        )
        .unwrap_or(0);

    let pending_proposals: i64 = db
        .conn()
        .query_row(
            "SELECT COUNT(1) FROM staging_proposals sp \
             LEFT JOIN entities e ON e.id = sp.target_entity_id \
             WHERE sp.status = 'pending' AND (?1 IS NULL OR e.profile_id = ?1);",
            params![locked_profile_id],
            |r| r.get(0),
        )
        .unwrap_or(0);

    let mut findings = Vec::new();

    let mut reuse_groups = 0usize;
    if let Ok(mut stmt) = db.conn().prepare(
        "SELECT pwd_hmac, COUNT(1) AS cnt
         FROM entities
         WHERE archived_at IS NULL AND pwd_hmac IS NOT NULL AND pwd_hmac != ''
           AND (?1 IS NULL OR profile_id = ?1)
         GROUP BY pwd_hmac
         HAVING cnt > 1;",
    ) {
        if let Ok(rows) = stmt.query_map(params![locked_profile_id], |r| Ok(r.get::<_, i64>(1)?)) {
            for cnt in rows.flatten() {
                reuse_groups += 1;
                findings.push(json!({
                    "dimension": "password_reuse",
                    "severity": "high",
                    "detail": format!("检测到 {cnt} 个实体共用同一密码指纹，建议尽快轮换隔离"),
                }));
            }
        }
    }

    let mut stale_ids = Vec::new();
    if let Ok(mut stmt) = db.conn().prepare(
        "SELECT id, display_name, entity_type
         FROM entities
         WHERE archived_at IS NULL AND updated_at > 0 AND updated_at < ?1
           AND (?2 IS NULL OR profile_id = ?2)
         ORDER BY updated_at ASC LIMIT 30;",
    ) {
        if let Ok(rows) = stmt.query_map(params![stale_cutoff, locked_profile_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        }) {
            for (id, name, etype) in rows.flatten() {
                stale_ids.push(id.clone());
                findings.push(json!({
                    "dimension": "stale_credential",
                    "severity": "medium",
                    "entity_id": id,
                    "detail": format!("{name} ({etype}) 超过 {STALE_CREDENTIAL_DAYS} 天未更新"),
                }));
            }
        }
    }

    if pending_proposals > 0 {
        findings.push(json!({
            "dimension": "pending_staging",
            "severity": "info",
            "detail": format!("当前有 {pending_proposals} 条待人工审批的暂存提案"),
        }));
    }

    let penalty = (reuse_groups as i64 * 15 + stale_ids.len() as i64 * 3).min(70);
    let score = (100 - penalty).max(0);

    Ok(json!({
        "mode": "audit",
        "score": score,
        "total_entities": total_entities,
        "pending_proposals": pending_proposals,
        "reuse_groups": reuse_groups,
        "stale_count": stale_ids.len(),
        "findings": findings,
    }))
}

fn query_billing(
    db: &SqlCipherDb,
    _now_ms: i64,
    locked_profile_id: Option<&str>,
) -> Result<Value, IpcError> {
    let mut stmt = db
        .conn()
        .prepare(
            "SELECT id, entity_type, display_name, attributes_json, lifecycle_status
             FROM entities
             WHERE archived_at IS NULL
               AND (?1 IS NULL OR profile_id = ?1)
             ORDER BY updated_at DESC;",
        )
        .map_err(|e| IpcError::storage(format!("查询 billing 实体失败: {e}")))?;

    let rows = stmt
        .query_map(params![locked_profile_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        })
        .map_err(|e| IpcError::storage(format!("读取 billing 行失败: {e}")))?;

    let mut items = Vec::new();
    // WO-P0-03 · 彻底消除 f64 累加与 /100.0：按币种累加最小货币单位整数，双栏输出 major/minor
    let mut totals_minor_by_currency: BTreeMap<String, i64> = BTreeMap::new();
    let mut totals_major_by_currency: BTreeMap<String, String> = BTreeMap::new();

    for (id, etype, name, attrs_raw, status) in rows.flatten() {
        let mut attrs: Value = serde_json::from_str(&attrs_raw).unwrap_or_else(|_| json!({}));
        strip_sensitive_keys(&mut attrs);

        let billing_cycle = find_string_field(&attrs, &["billing_cycle", "cycle", "plan_cycle"]);
        let renewal_date = find_string_field(
            &attrs,
            &["renewal_date", "next_billing_date", "expires_at", "expiry_date"],
        );
        let currency = find_string_field(&attrs, &["currency", "billing_currency"])
            .unwrap_or_else(|| "USD".to_string())
            .trim()
            .to_ascii_uppercase();
        let amount_minor: Option<i64> = find_decimal_text_field(&attrs, &["amount_minor"])
            .and_then(|raw| parse_minor_text(&raw))
            .or_else(|| {
                find_decimal_text_field(
                    &attrs,
                    &["amount", "price", "monthly_cost", "annual_cost"],
                )
                .and_then(|raw| spend_guard::parse_amount_major_to_minor(&currency, &raw).ok())
            });
        let amount_major: Option<String> = amount_minor
            .and_then(|minor| spend_guard::format_amount_minor_to_major(&currency, minor).ok());
        let plan = find_string_field(&attrs, &["plan", "tier", "subscription_plan"]);

        let is_billing_relevant = billing_cycle.is_some()
            || renewal_date.is_some()
            || amount_minor.is_some()
            || plan.is_some()
            || matches!(etype.as_str(), "card" | "server" | "domain");

        if !is_billing_relevant {
            continue;
        }
        if let Some(minor) = amount_minor {
            let entry = totals_minor_by_currency
                .entry(currency.clone())
                .or_insert(0);
            *entry = entry.saturating_add(minor);
        }
        items.push(json!({
            "entity_id": id,
            "entity_type": etype,
            "display_name": name,
            "lifecycle_status": status,
            "plan": plan,
            "billing_cycle": billing_cycle,
            "renewal_date": renewal_date,
            "currency": currency,
            "amount_minor": amount_minor,
            "amount_major": amount_major,
        }));
    }
    for (currency, minor) in &totals_minor_by_currency {
        if let Ok(major) = spend_guard::format_amount_minor_to_major(currency, *minor) {
            totals_major_by_currency.insert(currency.clone(), major);
        }
    }

    Ok(json!({
        "mode": "billing",
        "total_count": items.len(),
        "totals_by_currency": totals_major_by_currency,
        "totals_major_by_currency": totals_major_by_currency,
        "totals_minor_by_currency": totals_minor_by_currency,
        "items": items,
    }))
}

fn query_recovery(
    db: &SqlCipherDb,
    locked_profile_id: Option<&str>,
) -> Result<Value, IpcError> {
    let mut stmt = db
        .conn()
        .prepare(
            "SELECT id, entity_type, display_name, attributes_json
             FROM entities
             WHERE archived_at IS NULL
               AND (?1 IS NULL OR profile_id = ?1)
             ORDER BY updated_at DESC;",
        )
        .map_err(|e| IpcError::storage(format!("查询 recovery 实体失败: {e}")))?;

    let rows = stmt
        .query_map(params![locked_profile_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })
        .map_err(|e| IpcError::storage(format!("读取 recovery 行失败: {e}")))?;

    let mut total_checked = 0usize;
    let mut with_2fa = 0usize;
    let mut with_recovery = 0usize;
    let mut gaps = Vec::new();

    for (id, etype, name, attrs_raw) in rows.flatten() {
        if !matches!(
            etype.as_str(),
            "platform_account" | "account" | "email" | "domain" | "server" | "crypto_wallet"
        ) {
            continue;
        }
        total_checked += 1;
        let lower = attrs_raw.to_ascii_lowercase();
        let has_totp = lower.contains("totp_secret_ref")
            || lower.contains("\"has_totp\":true")
            || lower.contains("\"mfa_enabled\":true")
            || lower.contains("\"2fa_enabled\":true");
        let has_recovery = lower.contains("backup_codes_ref")
            || lower.contains("recovery_codes_ref")
            || lower.contains("recovery_key_ref")
            || lower.contains("recovery_email");

        if has_totp {
            with_2fa += 1;
        }
        if has_recovery {
            with_recovery += 1;
        }
        if !has_totp || !has_recovery {
            gaps.push(json!({
                "entity_id": id,
                "entity_type": etype,
                "display_name": name,
                "has_2fa": has_totp,
                "has_recovery": has_recovery,
            }));
        }
    }

    let coverage_pct = if total_checked == 0 {
        100.0
    } else {
        ((with_2fa as f64 + with_recovery as f64) / (2.0 * total_checked as f64) * 100.0).round()
    };

    Ok(json!({
        "mode": "recovery",
        "total_checked": total_checked,
        "with_2fa": with_2fa,
        "with_recovery": with_recovery,
        "coverage_pct": coverage_pct,
        "gap_count": gaps.len(),
        "gaps": gaps,
    }))
}

fn query_rotation_impact(
    db: &SqlCipherDb,
    args: &Value,
    locked_profile_id: Option<&str>,
) -> Result<Value, IpcError> {
    let entity_id = args
        .get("entity_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            IpcError::invalid_argument("vault.query(rotation_impact) 缺少 entity_id")
        })?;

    let detail = repo::get_entity(db, entity_id)?;
    if let Some(locked_pid) = locked_profile_id {
        if !entity_in_locked_profile(db, &detail.entity.id, locked_pid) {
            return Err(IpcError::validation_failed(format!(
                "SCOPE_VIOLATION: 实体 {entity_id} 不属于已锁定档案 {locked_pid}"
            )));
        }
    }
    let report = risk::compute_risk_propagation_scoped(db, entity_id, locked_profile_id)?;

    let mut steps = vec![
        format!("1. 为 {} ({}) 生成新凭据并暂存轮换提案", detail.entity.display_name, detail.entity.id),
        "2. 核对所有 .anchorvault.json 绑定与 CI/CD 环境变量指针".to_string(),
    ];
    if !report.affected_entity_ids.is_empty() {
        steps.push(format!(
            "3. 逐一检查并同步 {} 个下游关联实体的凭据或授权状态",
            report.affected_entity_ids.len()
        ));
    }
    steps.push("4. 确认新凭据探活通过后吊销旧凭据并完成暂存合库".to_string());

    Ok(json!({
        "mode": "rotation_impact",
        "entity_id": detail.entity.id,
        "entity_name": detail.entity.display_name,
        "entity_type": detail.entity.entity_type,
        "risk_max_weight": report.max_weight,
        "impacted_count": report.affected_entity_ids.len(),
        "impacted_entities": report.affected_entity_ids,
        "recommended_steps": steps,
    }))
}

/// NHI 治理只读投影：复用 core/nhi.rs 的巡检与台账聚合，但在进入投影前按会话档案边界裁掉
/// 其他档案及无主身份；仅返回非敏元数据，不读取冷块、不返回 av:// 指针或任何密料。
fn query_nhi_drift(
    db: &SqlCipherDb,
    now_ms: i64,
    locked_profile_id: Option<&str>,
) -> Result<Value, IpcError> {
    let report = crate::core::nhi::audit_nhi_governance_scoped(
        db.conn(),
        now_ms,
        locked_profile_id,
    )?;
    let details =
        crate::core::nhi::list_nhi_ledger_scoped(db.conn(), now_ms, locked_profile_id)?;
    let identities: Vec<Value> = details
        .iter()
        .map(|item| {
            json!({
                "id": item.id,
                "owner_entity_id": item.owner_entity_id,
                "display_name": item.display_name,
                "issuer": item.issuer,
                "credential_kind": item.credential_kind,
                "status": item.status,
                "declared_scopes": item.declared_scopes,
                "observed_scopes": item.observed_scopes,
                "unused_declared_scopes": item.unused_declared_scopes,
                "expires_at_ms": item.expires_at_ms,
                "last_observed_at_ms": item.last_observed_at_ms,
                "risk_flags": item.risk_flags.iter().map(|flag| flag.as_str()).collect::<Vec<_>>(),
            })
        })
        .collect();
    let count_kind = |kind: crate::core::nhi::NhiRiskKind| {
        report
            .findings
            .iter()
            .filter(|finding| finding.risk_kind == kind)
            .count()
    };
    let unused_scope_count: usize = details
        .iter()
        .map(|item| item.unused_declared_scopes.len())
        .sum();
    let high_risk_permission_count = details
        .iter()
        .filter(|item| {
            item.risk_flags
                .contains(&crate::core::nhi::NhiRiskKind::ScopeDrift)
        })
        .count();

    let mut out = serde_json::to_value(&report)
        .map_err(|e| IpcError::storage(format!("序列化 NHI 治理报告失败: {e}")))?;
    if let Some(obj) = out.as_object_mut() {
        obj.insert("mode".to_string(), json!("nhi_drift"));
        obj.insert("zero_plaintext".to_string(), json!(true));
        obj.insert(
            "expiring_soon_days".to_string(),
            json!(crate::core::nhi::EXPIRING_SOON_DAYS),
        );
        if let Some(pid) = locked_profile_id {
            obj.insert("boundary_profile_id".to_string(), json!(pid));
        }
        obj.insert(
            "expired_count".to_string(),
            json!(count_kind(crate::core::nhi::NhiRiskKind::Expired)),
        );
        obj.insert(
            "expiring_soon_count".to_string(),
            json!(count_kind(crate::core::nhi::NhiRiskKind::ExpiringSoon)),
        );
        obj.insert(
            "scope_drift_count".to_string(),
            json!(count_kind(crate::core::nhi::NhiRiskKind::ScopeDrift)),
        );
        obj.insert(
            "high_risk_permission_count".to_string(),
            json!(high_risk_permission_count),
        );
        obj.insert(
            "unused_declared_scope_count".to_string(),
            json!(unused_scope_count),
        );
        obj.insert("identities".to_string(), Value::Array(identities));
    }
    Ok(out)
}

fn find_string_field(node: &Value, keys: &[&str]) -> Option<String> {
    match node {
        Value::Object(map) => {
            for k in keys {
                if let Some(v) = map.get(*k).and_then(|v| v.as_str()) {
                    let t = v.trim();
                    if !t.is_empty() {
                        return Some(t.to_string());
                    }
                }
            }
            for (_, v) in map {
                if v.is_object() {
                    if let Some(found) = find_string_field(v, keys) {
                        return Some(found);
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn find_decimal_text_field(node: &Value, keys: &[&str]) -> Option<String> {
    match node {
        Value::Object(map) => {
            for k in keys {
                if let Some(v) = map.get(*k) {
                    match v {
                        Value::String(s) => {
                            let trimmed = s.trim();
                            if !trimmed.is_empty() {
                                return Some(trimmed.to_string());
                            }
                        }
                        Value::Number(n) => return Some(n.to_string()),
                        _ => {}
                    }
                }
            }
            for (_, v) in map {
                if v.is_object() || v.is_array() {
                    if let Some(found) = find_decimal_text_field(v, keys) {
                        return Some(found);
                    }
                }
            }
            None
        }
        Value::Array(items) => items
            .iter()
            .find_map(|item| find_decimal_text_field(item, keys)),
        _ => None,
    }
}

fn parse_minor_text(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed.bytes().all(|b| b.is_ascii_digit())
        || trimmed.len() > 18
    {
        return None;
    }
    trimmed.parse::<i64>().ok().filter(|v| *v > 0)
}

/// 2. `vault.scan`（L0/L1）：白名单项目密钥扫描 + `.anchorvault.json` 差异 / Airlock 文本解析。
pub fn vault_scan(
    db: &SqlCipherDb,
    args: &Value,
    active_mail_otps: &[Zeroizing<String>],
    now_ms: i64,
) -> Result<Value, IpcError> {
    let mode = args
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("project_secrets")
        .trim()
        .to_ascii_lowercase();

    match mode.as_str() {
        "project_secrets" => scan_project_secrets(db, args, active_mail_otps),
        "parse_text" => scan_parse_text(args, active_mail_otps, now_ms),
        other => Err(IpcError::invalid_argument(format!(
            "不支持的 vault.scan mode: {other}"
        ))),
    }
}

fn scan_project_secrets(
    db: &SqlCipherDb,
    args: &Value,
    active_mail_otps: &[Zeroizing<String>],
) -> Result<Value, IpcError> {
    let explicit_path = args
        .get("path")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(raw_path) = explicit_path {
        if shred_scanner::is_forbidden_browser_or_dpapi_path(raw_path) {
            return Err(IpcError {
                code: IpcErrorCode::Forbidden,
                message: "安全红线拒绝：严禁扫描浏览器配置或系统受保护凭据目录".to_string(),
                detail: Some("MCP_SCAN_FORBIDDEN_PATH".to_string()),
            });
        }
    }

    let roots = repo::list_scan_whitelist_roots(db)?;
    let safe_roots: Vec<_> = roots
        .into_iter()
        .filter(|r| !shred_scanner::is_forbidden_browser_or_dpapi_path(&r.canonical_path))
        .collect();

    let requested_root_ids: Vec<String> = args
        .get("root_ids")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::trim))
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let mut target_root_ids = requested_root_ids;
    let mut anchorvault_dirs: Vec<String> = Vec::new();

    if let Some(raw_path) = explicit_path {
        let norm_target = shred_scanner::normalize_path_string(raw_path)?;
        let matched = safe_roots.iter().find(|r| {
            if let Ok(norm_root) = shred_scanner::normalize_path_string(&r.canonical_path) {
                norm_target == norm_root
                    || norm_target.starts_with(&format!("{norm_root}/"))
                    || norm_target.starts_with(&format!("{norm_root}\\"))
            } else {
                false
            }
        });
        let Some(root) = matched else {
            return Err(IpcError {
                code: IpcErrorCode::Forbidden,
                message: "目标路径不在已授权的目录扫描白名单内".to_string(),
                detail: Some("MCP_SCAN_PATH_NOT_WHITELISTED".to_string()),
            });
        };
        if target_root_ids.is_empty() {
            target_root_ids.push(root.id.clone());
        }
        anchorvault_dirs.push(raw_path.to_string());
    } else {
        for r in &safe_roots {
            if target_root_ids.is_empty() || target_root_ids.contains(&r.id) {
                anchorvault_dirs.push(r.canonical_path.clone());
            }
        }
    }

    let scan_output = if safe_roots.is_empty() {
        None
    } else {
        Some(shred_scanner::scan_roots(&safe_roots, &target_root_ids)?)
    };

    let mut binding_diffs = Vec::new();
    for dir in &anchorvault_dirs {
        if let Some(diff) = inspect_anchorvault_json_bindings(db, Path::new(dir)) {
            binding_diffs.push(diff);
        }
    }

    let (scanned_files, findings_count, findings_summary) = match scan_output {
        Some(out) => {
            let summary: Vec<Value> = out
                .findings
                .iter()
                .take(100)
                .map(|f| {
                    json!({
                        "file_path": f.relative_path,
                        "file_size": f.file_size,
                        "file_sha256_prefix": &f.file_sha256[..f.file_sha256.len().min(12)],
                        "detected_summary": format!("{:?}", f.detected),
                    })
                })
                .collect();
            (out.scanned_files, out.findings.len(), summary)
        }
        None => (0, 0, Vec::new()),
    };

    let mut result = json!({
        "mode": "project_secrets",
        "whitelist_roots_count": safe_roots.len(),
        "scanned_files": scanned_files,
        "findings_count": findings_count,
        "findings": findings_summary,
        "anchorvault_binding_diffs": binding_diffs,
    });
    sanitize_value_airlock(&mut result, active_mail_otps);
    Ok(result)
}

fn inspect_anchorvault_json_bindings(db: &SqlCipherDb, dir: &Path) -> Option<Value> {
    let manifest_path = if dir.is_file() {
        dir.parent()?.join(".anchorvault.json")
    } else {
        dir.join(".anchorvault.json")
    };
    if !manifest_path.is_file() {
        return None;
    }
    let raw = std::fs::read_to_string(&manifest_path).ok()?;
    let parsed: Value = serde_json::from_str(&raw).ok()?;
    let bindings_obj = parsed
        .get("bindings")
        .or_else(|| parsed.get("env"))
        .and_then(|v| v.as_object())?;

    let mut valid_bindings = Vec::new();
    let mut missing_entities = Vec::new();

    for (env_var, val) in bindings_obj {
        let raw_ref = val
            .as_str()
            .or_else(|| val.get("pointer").and_then(|v| v.as_str()))
            .or_else(|| val.get("entity_id").and_then(|v| v.as_str()))
            .unwrap_or_default()
            .trim();
        if raw_ref.is_empty() {
            missing_entities.push(json!({ "env_var": env_var, "entity_id": "", "reason": "empty_entity_id" }));
            continue;
        }
        let (entity_id, pointer_field) = if raw_ref.starts_with("av://") {
            match crate::core::mcp_server::parse_av_pointer(raw_ref) {
                Ok(ptr) => (ptr.entity_id, Some(ptr.field)),
                Err(reason) => {
                    missing_entities.push(json!({
                        "env_var": env_var,
                        "pointer": raw_ref,
                        "reason": format!("invalid_av_pointer: {reason}")
                    }));
                    continue;
                }
            }
        } else {
            (raw_ref.to_string(), None)
        };
        let exists: bool = db
            .conn()
            .query_row(
                "SELECT 1 FROM entities WHERE id = ?1 AND archived_at IS NULL LIMIT 1;",
                params![entity_id],
                |_| Ok(true),
            )
            .unwrap_or(false);
        if exists {
            let mut item = json!({
                "env_var": env_var,
                "entity_id": entity_id,
                "pointer": format!("av://entity/{entity_id}/{}", pointer_field.as_deref().unwrap_or("api_key")),
            });
            if let Some(f) = pointer_field {
                item["field"] = json!(f);
            }
            valid_bindings.push(item);
        } else {
            missing_entities.push(json!({
                "env_var": env_var,
                "entity_id": entity_id,
                "reason": "entity_not_found_in_vault"
            }));
        }
    }

    Some(json!({
        "manifest_path": manifest_path.to_string_lossy(),
        "total_bindings": bindings_obj.len(),
        "valid_count": valid_bindings.len(),
        "missing_count": missing_entities.len(),
        "valid_bindings": valid_bindings,
        "missing_entities": missing_entities,
    }))
}

fn scan_parse_text(
    args: &Value,
    active_mail_otps: &[Zeroizing<String>],
    now_ms: i64,
) -> Result<Value, IpcError> {
    let raw = args
        .get("text")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    if raw.trim().is_empty() {
        return Err(IpcError::invalid_argument("vault.scan(parse_text) 缺少 text"));
    }
    if raw.len() > MAX_PARSE_TEXT_BYTES {
        return Err(IpcError::validation_failed("待解析文本超过 32 KiB 上限"));
    }

    let outcome = paste_compiler::compile_text(raw, Some(now_ms / 1000))?;
    let resp = outcome.to_response(0, None, None);

    // 提取 KEY=VALUE 中疑似密料值送入 Airlock 额外红线集合，确保绝不回吐明文
    let mut extra_secrets: Vec<String> = Vec::new();
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=').or_else(|| line.split_once(':')) {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim().trim_matches('"').trim_matches('\'');
            if vt.len() >= 8
                && (kl.contains("key")
                    || kl.contains("secret")
                    || kl.contains("token")
                    || kl.contains("pass")
                    || kl.contains("pwd")
                    || vt.starts_with("sk-")
                    || vt.starts_with("ghp_")
                    || vt.starts_with("AKIA"))
            {
                extra_secrets.push(vt.to_string());
            }
        }
    }
    let extra_refs: Vec<&str> = extra_secrets.iter().map(String::as_str).collect();
    let air = airlock::sanitize_outbound(raw, active_mail_otps, &extra_refs);
    let preview: String = air.sanitized_text.chars().take(240).collect();

    let field_hints: Vec<Value> = resp
        .fields
        .iter()
        .map(|f| {
            let safe_val = if f.sensitive {
                "[REDACTED:SECRET]".to_string()
            } else {
                airlock::sanitize_outbound(&f.masked_value, active_mail_otps, &extra_refs)
                    .sanitized_text
            };
            json!({
                "key": f.key,
                "label": f.label,
                "sensitive": f.sensitive,
                "value": safe_val,
            })
        })
        .collect();

    Ok(json!({
        "mode": "parse_text",
        "format": resp.format,
        "confidence": resp.confidence,
        "suggested_entity_type": resp.suggested_entity_type,
        "airlock_redacted_count": air.redacted_count,
        "sanitized_preview": preview,
        "field_hints": field_hints,
        "secret_omitted": true,
    }))
}

/// 3. `vault.probe`（L0/L2）：网络健康 / AI Provider 连通性 / 凭据域锁定只读探活（零新增网络出口）。
pub fn vault_probe(
    session: &VaultSession,
    args: &Value,
    active_mail_otps: &[Zeroizing<String>],
    now_ms: i64,
) -> Result<Value, IpcError> {
    let mode = args
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("network_health")
        .trim()
        .to_ascii_lowercase();

    match mode.as_str() {
        "network_health" => {
            let url = args
                .get("url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    IpcError::invalid_argument("vault.probe(network_health) 缺少 url")
                })?;
            let timeout_ms = args.get("timeout_ms").and_then(|v| v.as_u64());
            let probe = net_probe::run_public_https_probe(url, timeout_ms, now_ms)?;
            Ok(json!({
                "mode": "network_health",
                "probe": probe,
            }))
        }
        "ai_provider" => {
            let provider = match args
                .get("provider_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(pid) => repo::ai_provider::get_ai_provider(&session.db, pid)?
                    .ok_or_else(|| IpcError::not_found(format!("未找到 AI Provider: {pid}")))?,
                None => repo::ai_provider::get_default_ai_provider(&session.db)?
                    .ok_or_else(|| IpcError::not_found("未配置默认 AI Provider"))?,
            };
            let result = ai_provider::test_provider_connection(session, &provider, now_ms)?;
            Ok(json!({
                "mode": "ai_provider",
                "provider_id": provider.id,
                "result": result,
            }))
        }
        "credential_health" => {
            let entity_id = args
                .get("entity_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    IpcError::invalid_argument("vault.probe(credential_health) 缺少 entity_id")
                })?;
            let url = args
                .get("url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    IpcError::invalid_argument("vault.probe(credential_health) 缺少 url")
                })?;
            let method = args
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("GET")
                .trim()
                .to_ascii_uppercase();
            if !matches!(method.as_str(), "GET" | "HEAD") {
                return Err(IpcError::invalid_argument(
                    "vault.probe(credential_health) 仅允许只读 GET / HEAD 方法",
                ));
            }
            let header_name = args
                .get("header_name")
                .and_then(|v| v.as_str())
                .unwrap_or("Authorization");
            let header_prefix = args
                .get("header_prefix")
                .and_then(|v| v.as_str())
                .unwrap_or("Bearer ");
            let secret_kind_val = args
                .get("secret_kind")
                .cloned()
                .unwrap_or_else(|| json!("api_key"));
            let kind: SecretKind = serde_json::from_value(secret_kind_val)
                .map_err(|_| IpcError::invalid_argument("secret_kind 非法"))?;
            blind_exec::validate_blind_secret_kind(&kind)?;

            let detail = repo::get_entity(&session.db, entity_id)?;
            let attr_val = serde_json::to_value(&detail.entity.attributes)
                .map_err(|e| IpcError::storage(format!("序列化实体属性失败: {e}")))?;
            let allowed_domains = http_proxy::extract_entity_allowed_domains(&attr_val);
            let secret = blind_exec::resolve_entity_secret_for_blind_exec(
                &session.db,
                &session.cold,
                entity_id,
                &kind,
            )?;
            let cred_fp = compute_credential_sha256_12(secret.as_str());
            let http_result = http_proxy::execute_domain_locked_http(
                &method,
                url,
                &allowed_domains,
                header_name,
                header_prefix,
                &secret,
                None,
                active_mail_otps,
            )?;
            Ok(json!({
                "mode": "credential_health",
                "entity_id": entity_id,
                "cred_sha256_prefix": cred_fp,
                "http_result": http_result,
            }))
        }
        other => Err(IpcError::invalid_argument(format!(
            "不支持的 vault.probe mode: {other}"
        ))),
    }
}

const STATIC_STAGE_REQUEST_KEYS: &[&str] = &[
    "default",
    "static",
    "global",
    "const",
    "constant",
    "retry",
    "idempotent",
    "fixed",
    "none",
    "null",
    "undefined",
    "key",
    "request_key",
    "idempotency_key",
    "placeholder",
];

fn stage_validation_error(message: impl Into<String>, detail: &str) -> IpcError {
    IpcError {
        code: IpcErrorCode::ValidationFailed,
        message: message.into(),
        detail: Some(detail.to_string()),
    }
}

/// WO-P0-03 · 校验 `vault.stage` 逐次请求幂等键（`request_key` / 兼容 `idempotency_key`）：
/// 拒绝空值、过短（< 8）或明显静态常量键（default/static/global/const/retry 等）。
pub fn validate_stage_request_key(raw: &str) -> Result<String, IpcError> {
    let key = raw.trim();
    if key.is_empty() {
        return Err(stage_validation_error(
            "request_key 不能为空",
            "STAGE_REQUEST_KEY_INVALID",
        ));
    }
    if key.len() < 8 || key.len() > 128 {
        return Err(stage_validation_error(
            "request_key 长度须为 8..=128 字符（逐次请求唯一，禁止复用静态常量键）",
            "STAGE_REQUEST_KEY_INVALID",
        ));
    }
    let lower = key.to_ascii_lowercase();
    if STATIC_STAGE_REQUEST_KEYS.contains(&lower.as_str()) {
        return Err(stage_validation_error(
            format!("request_key 禁止使用明显静态常量键: {key}"),
            "STAGE_REQUEST_KEY_INVALID",
        ));
    }
    let mut chars = key.chars();
    if let Some(first) = chars.next() {
        if chars.all(|c| c == first) {
            return Err(stage_validation_error(
                "request_key 不得为单字符重复（低熵静态键）",
                "STAGE_REQUEST_KEY_INVALID",
            ));
        }
    }
    Ok(key.to_string())
}

fn extract_stage_request_key(args: &Value) -> Result<Option<String>, IpcError> {
    let Some(raw_val) = args
        .get("request_key")
        .or_else(|| args.get("idempotency_key"))
    else {
        return Ok(None);
    };
    if raw_val.is_null() {
        return Ok(None);
    }
    let raw = raw_val.as_str().ok_or_else(|| {
        stage_validation_error("request_key 必须为字符串", "STAGE_REQUEST_KEY_INVALID")
    })?;
    validate_stage_request_key(raw).map(Some)
}

fn proposal_target_entity_ids(req: &CreateStagingProposalRequest) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(target) = req
        .target_entity_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out.push(target.to_string());
    }
    for item in &req.payload.entity_items {
        if item.action == StagingAction::Create {
            continue;
        }
        if let Some(target) = item
            .target_entity_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.push(target.to_string());
        }
    }
    out.sort();
    out.dedup();
    out
}

/// 4. `vault.stage`（L1）：逐次 `request_key` 幂等 + `expected_etag` 乐观并发锁暂存入口（防重复刷单与静默覆盖人类改动）。
pub fn vault_stage(
    db: &SqlCipherDb,
    cold: &ColdStore,
    args: &Value,
    default_source: StagingSource,
) -> Result<Value, IpcError> {
    // 轴 2：`vault.stage` 永久锁死 `each`，standing/session 降级一律 Fail-Closed。
    if let Some(raw_tier) = args
        .get("approval_tier")
        .or_else(|| args.get("approval_mode"))
        .and_then(Value::as_str)
    {
        let tier = http_proxy::ApprovalTier::parse(raw_tier).ok_or_else(|| {
            stage_validation_error("approval_tier 非法", "APPROVAL_TIER_INVALID")
        })?;
        http_proxy::assert_tool_approval_tier("vault.stage", tier, args)?;
    }

    let request_key = extract_stage_request_key(args)?;
    let client_namespace = args
        .get("client_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("mcp");
    let cache_key = request_key
        .as_ref()
        .map(|key| format!("{client_namespace}::{key}"));

    if let Some(ref key) = cache_key {
        let guard = stage_idempotency_cache()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(cached) = guard.get(key) {
            let mut replay = cached.clone();
            if let Some(obj) = replay.as_object_mut() {
                obj.insert("deduplicated".to_string(), Value::Bool(true));
            }
            return Ok(replay);
        }
    }

    let proposal_val = args
        .get("proposal")
        .cloned()
        .ok_or_else(|| IpcError::invalid_argument("vault.stage 缺少 proposal 对象"))?;
    let mut req: CreateStagingProposalRequest = serde_json::from_value(proposal_val)
        .map_err(|e| IpcError::invalid_argument(format!("vault.stage proposal 非法: {e}")))?;

    let requested_source = args
        .get("source")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase());
    req.source = match requested_source.as_deref() {
        Some("ide") => StagingSource::Ide,
        Some("mcp") => StagingSource::Mcp,
        _ => match default_source {
            StagingSource::Ide => StagingSource::Ide,
            _ => StagingSource::Mcp,
        },
    };

    let expected_etag = args
        .get("expected_etag")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let mut resolved_target_etag: Option<String> = None;
    if let Some(ref etag) = expected_etag {
        if etag.chars().count() > 128 {
            return Err(stage_validation_error(
                "expected_etag 长度不得超过 128 字符",
                "STAGE_ETAG_INVALID",
            ));
        }
        let targets = proposal_target_entity_ids(&req);
        if targets.is_empty() {
            return Err(stage_validation_error(
                "expected_etag 需要提案包含至少一个已存在目标实体",
                "STAGE_ETAG_INVALID",
            ));
        }
        for target in &targets {
            let current_etag = staging::entity_etag(db.conn(), target)?;
            if &current_etag != etag {
                return Err(staging::stale_entity_etag_conflict(format!(
                    "目标实体 {target} 的 expected_etag 已过期（期望 {etag}，当前 {current_etag}），拒绝静默覆盖人类改动"
                )));
            }
            resolved_target_etag = Some(current_etag);
            let current_rev = staging::entity_revision(db.conn(), target)?;
            if req
                .target_entity_id
                .as_deref()
                .map(str::trim)
                .is_some_and(|t| t == target.as_str())
            {
                match req.expected_target_revision.as_deref().map(str::trim) {
                    Some(existing) if existing != current_rev => {
                        return Err(staging::stale_entity_etag_conflict(format!(
                            "目标实体 {target} 版本锚点已过期（期望 {existing}，当前 {current_rev}）"
                        )));
                    }
                    Some(_) => {}
                    None => req.expected_target_revision = Some(current_rev.clone()),
                }
            }
            for item in req.payload.entity_items.iter_mut() {
                if item.action == StagingAction::Create {
                    continue;
                }
                if item.target_entity_id.as_deref().map(str::trim) != Some(target.as_str()) {
                    continue;
                }
                match item
                    .expected_target_revision
                    .as_deref()
                    .map(str::trim)
                {
                    Some(existing) if existing != current_rev => {
                        return Err(staging::stale_entity_etag_conflict(format!(
                            "目标实体 {target} 项版本锚点已过期（期望 {existing}，当前 {current_rev}）"
                        )));
                    }
                    Some(_) => {}
                    None => item.expected_target_revision = Some(current_rev.clone()),
                }
            }
        }
    }

    if resolved_target_etag.is_none() {
        if let Some(target) = proposal_target_entity_ids(&req).first() {
            resolved_target_etag = staging::entity_etag(db.conn(), target).ok();
        }
    }

    let _queue_guard = stage_queue_mutex()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let proposal = staging::create_staging_proposal(db, cold, &req)?;

    let receipt = json!({
        "proposal_id": proposal.id,
        "status": proposal.status,
        "source": proposal.source,
        "action": proposal.action,
        "request_key": request_key,
        "idempotency_key": request_key,
        "expected_etag": expected_etag,
        "etag": resolved_target_etag,
        "deduplicated": false,
        "created_at": proposal.created_at,
    });

    if let Some(key) = cache_key {
        let mut guard = stage_idempotency_cache()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if guard.len() >= MAX_IDEMPOTENCY_CACHE_ENTRIES {
            guard.clear();
        }
        guard.insert(key, receipt.clone());
    }

    Ok(receipt)
}

/// 5. `vault.compile`（L0）：生成零明文接入代码片段、`.anchorvault.json` 指针模板与应急轮换清单。
pub fn vault_compile(db: &SqlCipherDb, args: &Value) -> Result<Value, IpcError> {
    let target = args
        .get("target")
        .and_then(|v| v.as_str())
        .unwrap_or("node")
        .trim()
        .to_ascii_lowercase();
    let rotation_entity_id: Option<String> = if target == "rotation_playbook" {
        Some(
            args.get("entity_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    IpcError::invalid_argument(
                        "vault.compile(rotation_playbook) 缺少 entity_id",
                    )
                })?
                .to_string(),
        )
    } else {
        None
    };
    let project_name = args
        .get("project_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("anchor-project");

    let mut entity_ids: Vec<String> = args
        .get("entity_ids")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::trim))
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    if let Some(single) = args
        .get("entity_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !entity_ids.iter().any(|id| id == single) {
            entity_ids.push(single.to_string());
        }
    }

    let mut bindings: Vec<(String, String, String)> = Vec::new();
    for eid in &entity_ids {
        let (name, etype) = db
            .conn()
            .query_row(
                "SELECT display_name, entity_type FROM entities WHERE id = ?1 AND archived_at IS NULL;",
                params![eid],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .unwrap_or_else(|_| (eid.clone(), "account".to_string()));
        let env_var = to_env_var_name(&name);
        bindings.push((env_var, eid.clone(), format!("{name} ({etype})")));
    }
    if let Some(requested_vars) = args.get("env_vars").and_then(|v| v.as_array()) {
        for raw_var in requested_vars {
            if let Some(name) = raw_var.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                let env_var = to_env_var_name(name);
                if !bindings.iter().any(|(v, _, _)| v == &env_var) {
                    bindings.push((
                        env_var.clone(),
                        format!("env_ref_{}", env_var.to_ascii_lowercase()),
                        format!("{env_var} (env_ref)"),
                    ));
                }
            }
        }
    }
    if bindings.is_empty() {
        bindings.push((
            "ANCHOR_API_KEY".to_string(),
            "ent_placeholder".to_string(),
            "Default API Credential".to_string(),
        ));
    }

    let mut template_map = serde_json::Map::new();
    for (var, eid, _) in &bindings {
        template_map.insert(
            var.clone(),
            json!({
                "pointer": format!("av://entity/{eid}/api_key"),
                "entity_id": eid,
                "secret_kind": "api_key"
            }),
        );
    }
    let anchorvault_template = json!({
        "schema_version": "1.0",
        "project": project_name,
        "delivery": "blind_env",
        "bindings": template_map,
    });

    let env_vars: Vec<String> = bindings.iter().map(|(v, _, _)| v.clone()).collect();
    let first_var = &bindings[0].0;

    let snippet = match target.as_str() {
        "node" => {
            let lines: Vec<String> = bindings
                .iter()
                .map(|(v, eid, _)| {
                    format!("const {v} = process.env.{v}; // Anchor Vault pointer: {eid}")
                })
                .collect();
            format!(
                "// Launch with: av exec -- node index.mjs\n{}\nif (!{first_var}) throw new Error(\"Missing {first_var} injected by Anchor Vault\");",
                lines.join("\n")
            )
        }
        "python" => {
            let lines: Vec<String> = bindings
                .iter()
                .map(|(v, eid, _)| format!("{v} = os.environ[\"{v}\"]  # Anchor Vault pointer: {eid}"))
                .collect();
            format!(
                "# Launch with: av exec -- python main.py\nimport os\n{}",
                lines.join("\n")
            )
        }
        "rust" => {
            let lines: Vec<String> = bindings
                .iter()
                .map(|(v, eid, _)| {
                    format!("let {lower} = std::env::var(\"{v}\")?; // Anchor Vault pointer: {eid}", lower = v.to_ascii_lowercase())
                })
                .collect();
            format!(
                "// Launch with: av exec -- cargo run\n{}",
                lines.join("\n")
            )
        }
        "go" => {
            let lines: Vec<String> = bindings
                .iter()
                .map(|(v, eid, _)| {
                    format!("val{v} := os.Getenv(\"{v}\") // Anchor Vault pointer: {eid}")
                })
                .collect();
            format!(
                "// Launch with: av exec -- go run .\npackage main\nimport \"os\"\nfunc loadEnv() {{\n    {}\n}}",
                lines.join("\n    ")
            )
        }
        "shell" => {
            let checks: Vec<String> = bindings
                .iter()
                .map(|(v, eid, _)| format!(": \"${{{v}:?Missing Anchor Vault pointer {eid}}}\""))
                .collect();
            format!(
                "# Run via: av exec -- ./run.sh\nset -eu\n{}",
                checks.join("\n")
            )
        }
        "docker_compose" => {
            let envs: Vec<String> = bindings
                .iter()
                .map(|(v, _, _)| format!("      - {v}=${{{v}:?inject via av exec}}"))
                .collect();
            format!(
                "# Launch with: av exec -- docker compose up\nservices:\n  app:\n    environment:\n{}",
                envs.join("\n")
            )
        }
        "anchorvault_json" => serde_json::to_string_pretty(&anchorvault_template)
            .unwrap_or_else(|_| "{}".to_string()),
        "rotation_checklist" => {
            let mut items = Vec::new();
            for (idx, (v, eid, label)) in bindings.iter().enumerate() {
                items.push(format!(
                    "{}. [ ] 轮换 {label} (`{eid}` / `${v}`): 生成新密料 -> 暂存提案 -> 探活验证 -> 吊销旧凭据",
                    idx + 1
                ));
            }
            items.join("\n")
        }
        "rotation_playbook" => {
            let entity_id = rotation_entity_id
                .as_deref()
                .ok_or_else(|| {
                    IpcError::invalid_argument(
                        "vault.compile(rotation_playbook) 缺少 entity_id",
                    )
                })?;
            let playbook = crate::core::nhi::build_rotation_playbook_readonly(
                db.conn(),
                entity_id,
                0,
            )?;
            let mut value = serde_json::to_value(playbook)
                .map_err(|e| IpcError::storage(format!("序列化轮换剧本失败: {e}")))?;
            if let Some(obj) = value.as_object_mut() {
                obj.insert("auto_rotate".to_string(), json!(false));
                obj.insert("plaintext_included".to_string(), json!(false));
                obj.insert("double_phase_overlap_required".to_string(), json!(true));
            }
            serde_json::to_string_pretty(&value)
                .map_err(|e| IpcError::storage(format!("格式化轮换剧本失败: {e}")))?
        }
        "agents_md" => {
            let var_list = bindings
                .iter()
                .map(|(v, _, _)| format!("`{v}`"))
                .collect::<Vec<_>>()
                .join(", ");
            let pointer_list = bindings
                .iter()
                .take(4)
                .map(|(v, eid, _)| {
                    format!("- `{v}` -> `av://entity/{eid}/api_key` (names only, zero plaintext)")
                })
                .collect::<Vec<_>>()
                .join("\n");
            format!(
                "# Anchor Vault Zero-Plaintext Agent Rules (`{project_name}`)\n\
                 \n\
                 ## Managed Vault Bindings (`.anchorvault.json`)\n\
                 - Managed env vars: {var_list}\n\
                 {pointer_list}\n\
                 - Treat every bound value as opaque; never request, cache, or inline raw material.\n\
                 \n\
                 ## Forbidden Actions\n\
                 - Do NOT read, open, parse, or cat `.env`, `.env.*`, or local dotenv files.\n\
                 - Do NOT print, `echo`, `console.log`, or serialize managed env vars to stdout/stderr.\n\
                 - Do NOT bypass blind execution with shell wrappers (`sh`, `bash`, `cmd`, `powershell`, `pwsh`).\n\
                 \n\
                 ## Approved Execution Workflow\n\
                 1. Connect to Anchor Vault over local IPC via `anchor-mcp-bridge --stdio`.\n\
                 2. Resolve entity pointers with `vault.query` and request approval via `vault.request_blind_handle`.\n\
                 3. Execute CLI tools via `exec.cli` (cleanroom env + single-var blind injection + 4-encoding scrub).\n\
                 4. Perform authenticated API calls via `exec.http` (domain-locked blind header injection).\n\
                 5. Stage new or rotated bindings via `vault.stage` instead of writing `.env` files."
            )
        }
        other => {
            return Err(IpcError::invalid_argument(format!(
                "不支持的 vault.compile target: {other}"
            )));
        }
    };

    Ok(json!({
        "target": target,
        "project": project_name,
        "zero_plaintext": true,
        "env_vars": env_vars,
        "snippet": snippet,
        "anchorvault_template": anchorvault_template,
    }))
}

fn to_env_var_name(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_sep = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
            prev_sep = false;
        } else if !prev_sep && !out.is_empty() {
            out.push('_');
            prev_sep = true;
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "ANCHOR_SECRET".to_string()
    } else if trimmed.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        format!("AV_{trimmed}")
    } else {
        trimmed
    }
}

/// 6. `control.provider`（L0）：查询/切换默认 AI Provider、今日 Token 预算余量与最近 `ai_traces`。
pub fn control_provider(
    db: &SqlCipherDb,
    profile: McpClientProfile,
    args: &Value,
    now_ms: i64,
) -> Result<Value, IpcError> {
    let action = args
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("list")
        .trim()
        .to_ascii_lowercase();

    match action.as_str() {
        "list" | "status" => {
            let day_start_ms = now_ms - now_ms.rem_euclid(DAY_MS);
            let providers = repo::ai_provider::list_ai_providers(db)?;
            let mut default_provider_id = None;
            let mut items = Vec::with_capacity(providers.len());

            for p in &providers {
                if p.is_default && p.enabled {
                    default_provider_id = Some(p.id.clone());
                }
                let used_today =
                    repo::ai_provider::sum_provider_tokens_since(db, &p.id, day_start_ms)?;
                let remaining_today = if p.daily_token_limit == 0 {
                    None
                } else {
                    Some(p.daily_token_limit.saturating_sub(used_today))
                };
                items.push(json!({
                    "id": p.id,
                    "name": p.name,
                    "protocol": p.protocol,
                    "model_id": p.model_id,
                    "fast_model_id": p.fast_model_id,
                    "is_default": p.is_default,
                    "enabled": p.enabled,
                    "daily_token_limit": p.daily_token_limit,
                    "tokens_used_today": used_today,
                    "tokens_remaining_today": remaining_today,
                }));
            }

            let trace_limit = args
                .get("trace_limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(10)
                .clamp(1, 50) as u32;
            let filter_pid = args
                .get("provider_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let traces = repo::ai_provider::list_ai_traces(db, filter_pid, trace_limit)?;

            Ok(json!({
                "action": action,
                "default_provider_id": default_provider_id,
                "providers_count": items.len(),
                "providers": items,
                "recent_traces": traces,
            }))
        }
        "set_default" => {
            if profile != McpClientProfile::AdminCurator {
                return Err(IpcError {
                    code: IpcErrorCode::Forbidden,
                    message: "仅 admin_curator Profile 允许切换默认 AI Provider".to_string(),
                    detail: Some("MCP_PROFILE_FORBIDDEN".to_string()),
                });
            }
            let provider_id = args
                .get("provider_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    IpcError::invalid_argument("control.provider(set_default) 缺少 provider_id")
                })?;
            let existing = repo::ai_provider::get_ai_provider(db, provider_id)?
                .ok_or_else(|| IpcError::not_found(format!("未找到 AI Provider: {provider_id}")))?;
            if !existing.enabled {
                return Err(IpcError::validation_failed(
                    "目标 AI Provider 已禁用，无法设为默认",
                ));
            }
            let updated = repo::ai_provider::upsert_ai_provider(
                db,
                &UpsertAiProviderRequest {
                    id: Some(existing.id),
                    name: existing.name,
                    protocol: existing.protocol,
                    base_url: existing.base_url,
                    model_id: existing.model_id,
                    fast_model_id: existing.fast_model_id,
                    credential_entity_id: existing.credential_entity_id,
                    proxy_mode: existing.proxy_mode,
                    proxy_url: existing.proxy_url,
                    timeout_ms: Some(existing.timeout_ms),
                    max_tokens: Some(existing.max_tokens),
                    daily_token_limit: Some(existing.daily_token_limit),
                    is_default: true,
                    enabled: existing.enabled,
                    sync_scope: existing.sync_scope,
                },
                now_ms,
            )?;
            Ok(json!({
                "action": "set_default",
                "default_provider_id": updated.id,
                "provider": updated,
            }))
        }
        other => Err(IpcError::invalid_argument(format!(
            "不支持的 control.provider action: {other}"
        ))),
    }
}
