//! CH-02 独立 AI 零信任写入闸：真实 SQLCipher `staging_proposals` 审批合库。
//!
//! 红线：
//! * 提案只承载非密元数据与 `SecretRef` / `ColdBlobRef` 白名单指针，绝不接受明文密料；
//! * 创建、列表、审批全部走参数化 SQL；审批在单事务 `BEGIN IMMEDIATE` 内原子完成；
//! * 部分批准时保留残余项并维持 `pending`，全部批准后才置 `approved`；
//! * 目标实体并发修改由 `expected_target_revision`（`rev_{version}`）与边 `edge_rev_{version}` 乐观锁拦截；
//! * 更新既有实体时同事务写 `field_history`，高敏字段只落掩码与冷块指针。

use std::collections::{BTreeMap, BTreeSet, HashSet};

use rusqlite::types::{Type, Value as SqlValue};
use rusqlite::{
    params, params_from_iter, Connection, OptionalExtension, Row, Transaction, TransactionBehavior,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::core::crypto::{self, PwdHmacKey};
use crate::core::entities::{
    Actor, CardAttributes, ChangeSource, ColdBlobRef, Edge, EdgeMetadata, EdgeRelation, Entity,
    EntityAttributes, EntityType, FieldHistoryEntry, RiskStatus, SecretKind, SecretRef,
};
use crate::core::fingerprint;
use crate::core::storage::cold::ColdStore;
use crate::core::storage::sqlcipher::repo;
use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::{
    AllowedMetadataFieldPath, ColdBlobPointerField, CreateStagingProposalRequest, IpcError,
    IpcErrorCode, ListStagingQuery, MetadataPatchValue, MutationDomain, MutationReceipt, Page,
    PageRequest, ResolveStagingAction, ResolveStagingRequest, ResolveStagingResponse,
    StagingAction, StagingColdBlobSlot, StagingDiffSummary, StagingEdgeItem, StagingEntityItem,
    StagingFieldPatch, StagingFieldPatchOp, StagingPayload, StagingProposal, StagingSelection,
    StagingSource, StagingStatus, SyncConflictChoiceMode, SyncConflictDetail,
    SyncConflictFieldChoice, SyncConflictKind,
};

const PAGE_MAX: usize = 200;
const ID_MAX: usize = 128;
const MASK: &str = "••••••";

const PROPOSAL_COLUMNS: &str = "id, source, actor, target_entity_id, expected_target_revision, \
     action, payload_json, diff_summary_json, status, created_at, resolved_at, resolved_by";

// ---------------------------------------------------------------------------
// 基础工具
// ---------------------------------------------------------------------------

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

fn new_id(prefix: &str) -> Result<String, IpcError> {
    let bytes = crypto::random_bytes::<16>()
        .map_err(|err| IpcError::storage(format!("安全随机数不可用: {err}")))?;
    Ok(format!("{prefix}_{}", crypto::hex_encode(&bytes)))
}

fn enum_key<T: Serialize>(value: &T) -> Result<String, IpcError> {
    match serde_json::to_value(value).map_err(|err| IpcError::storage(err.to_string()))? {
        Value::String(text) => Ok(text),
        other => Err(IpcError::storage(format!("枚举序列化异常: {other}"))),
    }
}

fn parse_enum<T: DeserializeOwned>(raw: String, index: usize) -> rusqlite::Result<T> {
    serde_json::from_value(Value::String(raw))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(index, Type::Text, Box::new(err)))
}

fn parse_json<T: DeserializeOwned>(raw: String, index: usize) -> rusqlite::Result<T> {
    serde_json::from_str(&raw)
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(index, Type::Text, Box::new(err)))
}

fn to_json<T: Serialize>(value: &T) -> Result<String, IpcError> {
    serde_json::to_string(value).map_err(|err| IpcError::storage(err.to_string()))
}

fn validate_id(value: &str, label: &str) -> Result<(), IpcError> {
    let trimmed = value.trim();
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() || bytes.len() > ID_MAX {
        return Err(IpcError::invalid_argument(format!(
            "{label} 长度必须在 1..={ID_MAX} 之间"
        )));
    }
    let first_ok = bytes[0].is_ascii_alphanumeric();
    let rest_ok = bytes[1..]
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'_' | b'.' | b':' | b'-'));
    if !first_ok || !rest_ok {
        return Err(IpcError::invalid_argument(format!(
            "{label} 必须匹配 ^[A-Za-z0-9][A-Za-z0-9_.:-]*$"
        )));
    }
    Ok(())
}

fn page_limit(page: &PageRequest) -> usize {
    (page.limit as usize).clamp(1, PAGE_MAX)
}

fn page_offset(page: &PageRequest) -> Result<usize, IpcError> {
    match page.cursor.as_deref() {
        None => Ok(0),
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| IpcError::invalid_argument("分页游标必须是十进制偏移量")),
    }
}

pub(crate) fn entity_revision(conn: &Connection, entity_id: &str) -> Result<String, IpcError> {
    let version: i64 = conn
        .query_row(
            "SELECT version FROM entities WHERE id = ?1;",
            params![entity_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| IpcError::storage(err.to_string()))?
        .ok_or_else(|| IpcError::not_found(format!("目标实体不存在: {entity_id}")))?;
    Ok(format!("rev_{version}"))
}

/// WO-P0-03 · 实体乐观并发锁 ETag：绑定当前 `version` 与 `updated_at` 双维指纹。
pub const STALE_ENTITY_ETAG: &str = "STALE_ENTITY_ETAG";

pub(crate) fn entity_etag(conn: &Connection, entity_id: &str) -> Result<String, IpcError> {
    let (version, updated_at): (i64, i64) = conn
        .query_row(
            "SELECT version, updated_at FROM entities WHERE id = ?1;",
            params![entity_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|err| IpcError::storage(err.to_string()))?
        .ok_or_else(|| IpcError::not_found(format!("目标实体不存在: {entity_id}")))?;
    Ok(format!("etag_v{version}_{updated_at}"))
}

/// WO-P0-03 · 目标实体版本/ETag 漂移的统一 Conflict 错误（`detail = STALE_ENTITY_ETAG`）。
pub(crate) fn stale_entity_etag_conflict(message: impl Into<String>) -> IpcError {
    IpcError {
        code: IpcErrorCode::Conflict,
        message: message.into(),
        detail: Some(STALE_ENTITY_ETAG.to_string()),
    }
}

fn edge_revision(conn: &Connection, edge_id: &str) -> Result<Option<String>, IpcError> {
    let version: Option<i64> = conn
        .query_row(
            "SELECT version FROM edges WHERE id = ?1;",
            params![edge_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| IpcError::storage(err.to_string()))?;
    Ok(version.map(|value| format!("edge_rev_{value}")))
}

// ---------------------------------------------------------------------------
// 行映射与读取
// ---------------------------------------------------------------------------

fn map_proposal(row: &Row<'_>) -> rusqlite::Result<StagingProposal> {
    let mut source: StagingSource = parse_enum(row.get(1)?, 1)?;
    let payload: StagingPayload = parse_json(row.get(6)?, 6)?;
    if source == StagingSource::Ide
        && payload
            .note
            .as_deref()
            .is_some_and(|n| n.starts_with("coding_shield_takeover:"))
    {
        source = StagingSource::CodingShield;
    }
    Ok(StagingProposal {
        id: row.get(0)?,
        source,
        actor: parse_enum(row.get(2)?, 2)?,
        target_entity_id: row.get(3)?,
        expected_target_revision: row.get(4)?,
        action: parse_enum(row.get(5)?, 5)?,
        payload,
        diff_summary: parse_json(row.get(7)?, 7)?,
        status: parse_enum(row.get(8)?, 8)?,
        created_at: row.get(9)?,
        resolved_at: row.get(10)?,
        resolved_by: row.get(11)?,
    })
}

fn load_proposal(conn: &Connection, id: &str) -> Result<Option<StagingProposal>, IpcError> {
    conn.query_row(
        &format!("SELECT {PROPOSAL_COLUMNS} FROM staging_proposals WHERE id = ?1;"),
        params![id],
        map_proposal,
    )
    .optional()
    .map_err(|err| IpcError::storage(err.to_string()))
}

fn group_ids_for(conn: &Connection, entity_id: &str) -> rusqlite::Result<Vec<String>> {
    let mut stmt = conn
        .prepare("SELECT group_id FROM entity_groups WHERE entity_id = ?1 ORDER BY group_id;")?;
    let rows = stmt.query_map(params![entity_id], |row| row.get::<_, String>(0))?;
    rows.collect()
}

fn map_entity(conn: &Connection, row: &Row<'_>) -> rusqlite::Result<Entity> {
    let id: String = row.get(0)?;
    let entity_type: EntityType = parse_enum(row.get(1)?, 1)?;
    let status: RiskStatus = parse_enum(row.get(4)?, 4)?;
    let group_ids = group_ids_for(conn, &id)?;
    Ok(Entity {
        id,
        entity_type,
        display_name: row.get(2)?,
        region_code: row.get(3)?,
        group_ids,
        status,
        risk_propagation: parse_json(row.get(6)?, 6)?,
        tags: parse_json(row.get(7)?, 7)?,
        attributes: parse_json(row.get(5)?, 5)?,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
        archived_at: row.get(10)?,
    })
}

fn load_entity(conn: &Connection, id: &str) -> Result<Option<Entity>, IpcError> {
    conn.query_row(
        "SELECT id, entity_type, display_name, region_code, status, attributes_json, risk_json, \
         tags_json, created_at, updated_at, archived_at FROM entities WHERE id = ?1;",
        params![id],
        |row| map_entity(conn, row),
    )
    .optional()
    .map_err(|err| IpcError::storage(err.to_string()))
}

fn load_edge(conn: &Connection, id: &str) -> Result<Option<Edge>, IpcError> {
    conn.query_row(
        "SELECT id, from_entity_id, to_entity_id, relation, group_id, first_seen_at, last_seen_at, \
         metadata_json, risk_json, created_at FROM edges WHERE id = ?1;",
        params![id],
        |row| {
            let relation: EdgeRelation = parse_enum(row.get(3)?, 3)?;
            let metadata_json: String = row.get(7)?;
            let metadata = if metadata_json.trim().is_empty() || metadata_json.trim() == "{}" {
                None
            } else {
                Some(parse_json::<EdgeMetadata>(metadata_json, 7)?)
            };
            Ok(Edge {
                id: row.get(0)?,
                from_entity_id: row.get(1)?,
                to_entity_id: row.get(2)?,
                relation,
                group_id: row.get(4)?,
                first_seen_at: row.get(5)?,
                last_seen_at: row.get(6)?,
                metadata,
                risk_propagation: parse_json(row.get(8)?, 8)?,
                created_at: row.get(9)?,
            })
        },
    )
    .optional()
    .map_err(|err| IpcError::storage(err.to_string()))
}

// ---------------------------------------------------------------------------
// 列表
// ---------------------------------------------------------------------------

pub fn list_staging_proposals(
    db: &SqlCipherDb,
    query: &ListStagingQuery,
) -> Result<Page<StagingProposal>, IpcError> {
    let conn = db.conn();
    let mut where_parts: Vec<&str> = Vec::new();
    let mut filters: Vec<SqlValue> = Vec::new();
    if let Some(status) = &query.status {
        where_parts.push("status = ?");
        filters.push(SqlValue::Text(enum_key(status)?));
    }
    if let Some(source) = &query.source {
        if *source == StagingSource::CodingShield {
            where_parts.push("source = 'ide' AND payload_json LIKE '%coding_shield_takeover:%'");
        } else {
            where_parts.push("source = ?");
            filters.push(SqlValue::Text(enum_key(source)?));
        }
    }
    if let Some(target) = &query.target_entity_id {
        validate_id(target, "target_entity_id")?;
        where_parts.push("target_entity_id = ?");
        filters.push(SqlValue::Text(target.clone()));
    }
    let where_sql = if where_parts.is_empty() {
        "1 = 1".to_string()
    } else {
        where_parts.join(" AND ")
    };
    let limit = page_limit(&query.page);
    let offset = page_offset(&query.page)?;

    let count_sql = format!("SELECT COUNT(*) FROM staging_proposals WHERE {where_sql};");
    let total: i64 = conn
        .query_row(&count_sql, params_from_iter(filters.iter()), |row| {
            row.get(0)
        })
        .map_err(|err| IpcError::storage(err.to_string()))?;

    let list_sql = format!(
        "SELECT {PROPOSAL_COLUMNS} FROM staging_proposals WHERE {where_sql} \
         ORDER BY created_at DESC, id ASC LIMIT ? OFFSET ?;"
    );
    let mut list_params = filters;
    list_params.push(SqlValue::Integer((limit + 1) as i64));
    list_params.push(SqlValue::Integer(offset as i64));
    let mut stmt = conn
        .prepare(&list_sql)
        .map_err(|err| IpcError::storage(err.to_string()))?;
    let rows = stmt
        .query_map(params_from_iter(list_params.iter()), map_proposal)
        .map_err(|err| IpcError::storage(err.to_string()))?;
    let mut items = Vec::new();
    for row in rows {
        items.push(row.map_err(|err| IpcError::storage(err.to_string()))?);
    }
    let has_more = items.len() > limit;
    if has_more {
        items.truncate(limit);
    }
    Ok(Page {
        items,
        next_cursor: has_more.then(|| (offset + limit).to_string()),
        total: total.max(0) as u64,
    })
}

// ---------------------------------------------------------------------------
// 创建提案
// ---------------------------------------------------------------------------

fn validate_payload(payload: &StagingPayload) -> Result<(), IpcError> {
    let total = payload.entity_items.len() + payload.edge_items.len();
    if total == 0 {
        return Err(IpcError::invalid_argument(
            "entity_items 与 edge_items 至少需要 1 项",
        ));
    }
    if payload
        .note
        .as_ref()
        .is_some_and(|note| note.chars().count() > 1024)
    {
        return Err(IpcError::invalid_argument("payload.note 不得超过 1024 个字符"));
    }
    let mut seen = HashSet::new();
    for item in &payload.entity_items {
        validate_id(&item.item_id, "entity item_id")?;
        if !seen.insert(item.item_id.clone()) {
            return Err(IpcError::invalid_argument(format!(
                "item_id 重复: {}",
                item.item_id
            )));
        }
        if item.action == StagingAction::Create && item.attributes.is_none() {
            return Err(IpcError::invalid_argument(format!(
                "create 项 {} 必须提供 attributes",
                item.item_id
            )));
        }
        if item.action != StagingAction::Create
            && item.target_entity_id.as_deref().is_some_and(|id| id.trim().is_empty())
        {
            return Err(IpcError::invalid_argument("target_entity_id 不得为空"));
        }
        if let Some(target) = &item.target_entity_id {
            validate_id(target, "entity target_entity_id")?;
        }
        if item.action != StagingAction::Create
            && item.target_entity_id.is_some()
            && item.expected_target_revision.is_none()
        {
            return Err(IpcError::invalid_argument(format!(
                "非 create 项 {} 必须提供 expected_target_revision",
                item.item_id
            )));
        }
        if let Some(revision) = &item.expected_target_revision {
            let revision = revision.trim();
            if revision.is_empty() || revision.chars().count() > 128 {
                return Err(IpcError::invalid_argument(format!(
                    "项 {} 的 expected_target_revision 必须为 1..=128 个字符",
                    item.item_id
                )));
            }
        }
        if item
            .display_name
            .as_ref()
            .is_some_and(|name| name.chars().count() > 256)
        {
            return Err(IpcError::invalid_argument(format!(
                "项 {} 的 display_name 不得超过 256 个字符",
                item.item_id
            )));
        }
        let mut tags = HashSet::new();
        for tag in &item.tags {
            if tag.chars().count() > 64 || !tags.insert(tag.clone()) {
                return Err(IpcError::invalid_argument(format!(
                    "项 {} 的 tags 必须唯一且不超过 64 个字符",
                    item.item_id
                )));
            }
        }
        for group_id in &item.group_ids {
            validate_id(group_id, "group_id")?;
        }
        for patch in &item.field_patches {
            match patch.op {
                StagingFieldPatchOp::Set if patch.value.is_none() => {
                    return Err(IpcError::invalid_argument("set 补丁必须携带 value"))
                }
                StagingFieldPatchOp::Clear if patch.value.is_some() => {
                    return Err(IpcError::invalid_argument("clear 补丁不得携带 value"))
                }
                _ => {}
            }
            if let Some(MetadataPatchValue::Text(text)) = &patch.value {
                if text.chars().count() > 2048 {
                    return Err(IpcError::invalid_argument(
                        "字段补丁文本不得超过 2048 个字符",
                    ));
                }
            }
        }
        for slot in &item.cold_blob_refs {
            if slot.secret_ref.is_some() == slot.cold_blob_ref.is_some() {
                return Err(IpcError::invalid_argument(
                    "cold_blob_refs 单项必须且只能提供 secret_ref 或 cold_blob_ref",
                ));
            }
        }
    }
    for item in &payload.edge_items {
        validate_id(&item.item_id, "edge item_id")?;
        if !seen.insert(item.item_id.clone()) {
            return Err(IpcError::invalid_argument(format!(
                "item_id 重复: {}",
                item.item_id
            )));
        }
        validate_id(&item.from_entity_id, "from_entity_id")?;
        validate_id(&item.to_entity_id, "to_entity_id")?;
        if item.from_entity_id == item.to_entity_id {
            return Err(IpcError::invalid_argument("边两端不得为同一实体"));
        }
        if let Some(target) = &item.target_edge_id {
            validate_id(target, "target_edge_id")?;
        }
        if item.action != StagingAction::Create && item.target_edge_id.is_none() {
            return Err(IpcError::invalid_argument(format!(
                "非 create 边项 {} 必须提供 target_edge_id",
                item.item_id
            )));
        }
        if let Some(revision) = &item.expected_target_revision {
            let revision = revision.trim();
            if revision.is_empty() || revision.chars().count() > 128 {
                return Err(IpcError::invalid_argument(format!(
                    "边项 {} 的 expected_target_revision 必须为 1..=128 个字符",
                    item.item_id
                )));
            }
        }
        if let Some(group_id) = &item.group_id {
            validate_id(group_id, "edge group_id")?;
        }
        if let Some(metadata) = &item.metadata {
            if metadata.weight.is_some_and(|weight| !(0.0..=1.0).contains(&weight)) {
                return Err(IpcError::invalid_argument(format!(
                    "边项 {} 的 metadata.weight 必须在 0..=1 之间",
                    item.item_id
                )));
            }
        }
    }
    Ok(())
}

fn generate_diff_summary(payload: &StagingPayload) -> StagingDiffSummary {
    let mut entity_creates = 0_u32;
    let mut entity_updates = 0_u32;
    let mut entity_merges = 0_u32;
    let mut entity_archives = 0_u32;
    let mut changed_fields = BTreeSet::new();
    let mut cold_blob_pointer_count = 0_u32;
    for item in &payload.entity_items {
        match item.action {
            StagingAction::Create => entity_creates += 1,
            StagingAction::Update => entity_updates += 1,
            StagingAction::Merge => entity_merges += 1,
            StagingAction::Archive => entity_archives += 1,
        }
        for patch in &item.field_patches {
            if let Ok(Value::String(path)) = serde_json::to_value(&patch.field_path) {
                changed_fields.insert(path);
            }
        }
        cold_blob_pointer_count += item.cold_blob_refs.len() as u32;
    }
    let total_items = (payload.entity_items.len() + payload.edge_items.len()) as u32;
    StagingDiffSummary {
        total_items,
        entity_creates: Some(entity_creates),
        entity_updates: Some(entity_updates),
        entity_merges: Some(entity_merges),
        entity_archives: Some(entity_archives),
        edge_changes: Some(payload.edge_items.len() as u32),
        changed_fields: changed_fields.into_iter().collect(),
        cold_blob_pointer_count: Some(cold_blob_pointer_count),
        summary_text: Some(format!(
            "{total_items} 项待审变更（实体 {} / 边 {}）",
            payload.entity_items.len(),
            payload.edge_items.len()
        )),
        warnings: Vec::new(),
        sync_conflict: None,
    }
}

fn validate_payload_cold_refs(cold: &ColdStore, payload: &StagingPayload) -> Result<(), IpcError> {
    for item in &payload.entity_items {
        if let Some(attributes) = &item.attributes {
            repo::validate_entity_attributes(cold, attributes).map_err(IpcError::from)?;
        }
        for slot in &item.cold_blob_refs {
            if let Some(secret) = &slot.secret_ref {
                repo::validate_secret_ref(cold, secret, "提案密料指针").map_err(IpcError::from)?;
            }
            if let Some(blob) = &slot.cold_blob_ref {
                repo::validate_cold_blob_ref(cold, blob, "提案冷块指针").map_err(IpcError::from)?;
            }
        }
        for patch in &item.field_patches {
            if patch.field_path == AllowedMetadataFieldPath::AttributesLast4 {
                match (&patch.op, &patch.value) {
                    (StagingFieldPatchOp::Set, Some(MetadataPatchValue::Text(last4))) => {
                        repo::validate_last4(last4).map_err(IpcError::from)?;
                    }
                    _ => {
                        return Err(IpcError::validation_failed(
                            "attributes.last4 补丁必须 set 4 位数字文本",
                        ))
                    }
                }
            }
        }
    }
    Ok(())
}

fn capture_edge_revisions(
    conn: &Connection,
    payload: &mut StagingPayload,
) -> Result<(), IpcError> {
    for item in &mut payload.edge_items {
        if item.action == StagingAction::Create {
            continue;
        }
        let target = item
            .target_edge_id
            .clone()
            .ok_or_else(|| IpcError::invalid_argument("非 create 边项必须提供 target_edge_id"))?;
        let current = edge_revision(conn, &target)?
            .ok_or_else(|| IpcError::not_found(format!("边不存在: {target}")))?;
        match &item.expected_target_revision {
            Some(expected) if expected.trim() != current => {
                return Err(IpcError::conflict(
                    "边版本与 expected_target_revision 不一致",
                ))
            }
            Some(_) => {}
            None => item.expected_target_revision = Some(current),
        }
    }
    Ok(())
}

pub fn create_staging_proposal(
    db: &SqlCipherDb,
    cold: &ColdStore,
    request: &CreateStagingProposalRequest,
) -> Result<StagingProposal, IpcError> {
    insert_proposal_in_tx(db.conn(), cold, request)
}

/// Wave R5-1：带被拒提案墓碑防回流校验的提案入闸入口（零明文指纹，跨同步与主口令轮换不回流）。
pub fn create_staging_proposal_with_tombstone(
    db: &SqlCipherDb,
    cold: &ColdStore,
    pwd_hmac: &PwdHmacKey,
    request: &CreateStagingProposalRequest,
) -> Result<StagingProposal, IpcError> {
    let canonical = serde_json::to_string(&request.payload)
        .map_err(|e| IpcError::storage(format!("序列化提案载荷失败: {e}")))?;
    let source_str = serde_json::to_string(&request.source)
        .unwrap_or_default()
        .trim_matches('"')
        .to_string();
    let action_str = serde_json::to_string(&request.action)
        .unwrap_or_default()
        .trim_matches('"')
        .to_string();
    let fp = crate::core::audit_chain::compute_proposal_tombstone_hmac(
        pwd_hmac.as_bytes(),
        &source_str,
        &action_str,
        request.target_entity_id.as_deref(),
        &canonical,
    );
    if crate::core::audit_chain::is_proposal_tombstoned(db.conn(), &fp)? {
        return Err(IpcError::conflict(
            "PROPOSAL_TOMBSTONED: 该提案已被用户明确拒绝，系统已拦截重复回流",
        ));
    }
    insert_proposal_in_tx(db.conn(), cold, request)
}

#[allow(dead_code)]
pub(crate) fn insert_proposal_in_tx(
    conn: &Connection,
    cold: &ColdStore,
    request: &CreateStagingProposalRequest,
) -> Result<StagingProposal, IpcError> {
    validate_payload(&request.payload)?;
    validate_payload_cold_refs(cold, &request.payload)?;
    let mut payload = request.payload.clone();
    capture_edge_revisions(conn, &mut payload)?;
    let expected_target_revision = request
        .expected_target_revision
        .as_deref()
        .map(str::trim)
        .map(str::to_string);
    if let Some(revision) = &expected_target_revision {
        if revision.is_empty() || revision.chars().count() > 128 {
            return Err(IpcError::invalid_argument(
                "expected_target_revision 必须为 1..=128 个字符",
            ));
        }
    }
    if request.action != StagingAction::Create && request.target_entity_id.is_some() {
        if expected_target_revision.is_none() {
            return Err(IpcError::invalid_argument(
                "非 create 提案指定 target_entity_id 时必须提供 expected_target_revision",
            ));
        }
    }
    if let Some(target) = &request.target_entity_id {
        validate_id(target, "target_entity_id")?;
        if load_entity(conn, target)?.is_none() {
            return Err(IpcError::not_found(format!("目标实体不存在: {target}")));
        }
        if let Some(expected) = &expected_target_revision {
            if entity_revision(conn, target)? != *expected {
                return Err(stale_entity_etag_conflict(
                    "目标实体版本与 expected_target_revision 不一致",
                ));
            }
        }
    }
    let diff_summary = match &request.diff_summary {
        Some(summary) => {
            if summary.total_items as usize != payload.entity_items.len() + payload.edge_items.len()
            {
                return Err(IpcError::invalid_argument(
                    "diff_summary.total_items 与实际条目数不一致",
                ));
            }
            summary.clone()
        }
        None => generate_diff_summary(&payload),
    };

    let id = new_id("stage")?;
    let created_at = now_millis();
    insert_proposal_row(
        conn,
        request,
        &payload,
        &diff_summary,
        &id,
        expected_target_revision.as_deref(),
        created_at,
    )?;

    load_proposal(conn, &id)?
        .ok_or_else(|| IpcError::storage("暂存提案写入后回读失败"))
}

fn insert_proposal_row(
    conn: &Connection,
    request: &CreateStagingProposalRequest,
    payload: &StagingPayload,
    diff_summary: &StagingDiffSummary,
    id: &str,
    expected_target_revision: Option<&str>,
    created_at: i64,
) -> Result<(), IpcError> {
    let payload_json = to_json(payload)?;
    let diff_json = to_json(diff_summary)?;
    let db_source = if request.source == StagingSource::CodingShield {
        "ide".to_string()
    } else {
        enum_key(&request.source)?
    };
    conn.execute(
        "INSERT INTO staging_proposals (id, source, actor, target_entity_id, \
         expected_target_revision, action, payload_json, diff_summary_json, status, created_at, \
         resolved_at, resolved_by) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', ?9, NULL, NULL);",
        params![
            id,
            db_source,
            enum_key(&request.actor)?,
            request.target_entity_id,
            expected_target_revision,
            enum_key(&request.action)?,
            payload_json,
            diff_json,
            created_at,
        ],
    )
    .map_err(|err| IpcError::storage(err.to_string()))?;
    Ok(())
}

/// Stage 2 每项与粉碎回执的绑定元数据；与提案同事务写入 `_meta`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShredPendingBinding {
    pub whitelist_root_id: String,
    pub canonical_path: String,
    pub volume_serial: u64,
    pub file_index_hi: u64,
    pub file_index_lo: u64,
    pub file_sha256: String,
    pub cold_blob_id: String,
}

impl ShredPendingBinding {
    fn validate(&self) -> Result<(), IpcError> {
        validate_id(&self.whitelist_root_id, "whitelist_root_id")?;
        if self.canonical_path.trim().is_empty() || self.canonical_path.chars().count() > 4096 {
            return Err(IpcError::invalid_argument(
                "shred binding canonical_path 必须为 1..=4096 个字符",
            ));
        }
        if self.file_sha256.len() != 64
            || !self.file_sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(IpcError::validation_failed(
                "shred binding file_sha256 必须是 64 位十六进制",
            ));
        }
        if self.cold_blob_id.len() != 64
            || !self.cold_blob_id.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(IpcError::validation_failed(
                "shred binding cold_blob_id 必须是 64 位十六进制",
            ));
        }
        Ok(())
    }
}

fn shred_pending_key(proposal_id: &str, item_id: &str) -> String {
    format!("shred_pending:{proposal_id}:{item_id}")
}

/// 创建提案并在**同一 `BEGIN IMMEDIATE` 事务**内写入 `shred_pending:*` 绑定。
pub fn create_staging_proposal_with_shred_bindings(
    db: &SqlCipherDb,
    cold: &ColdStore,
    request: &CreateStagingProposalRequest,
    bindings: &[(String, ShredPendingBinding)],
) -> Result<StagingProposal, IpcError> {
    validate_payload(&request.payload)?;
    validate_payload_cold_refs(cold, &request.payload)?;
    let known_items: HashSet<&str> = request
        .payload
        .entity_items
        .iter()
        .map(|item| item.item_id.as_str())
        .collect();
    let mut seen_items = HashSet::new();
    for (item_id, binding) in bindings {
        binding.validate()?;
        if !known_items.contains(item_id.as_str()) {
            return Err(IpcError::invalid_argument(format!(
                "shred binding 指向未知实体条目: {item_id}"
            )));
        }
        if !seen_items.insert(item_id.clone()) {
            return Err(IpcError::invalid_argument(format!(
                "shred binding 重复: {item_id}"
            )));
        }
    }

    let mut payload = request.payload.clone();
    capture_edge_revisions(db.conn(), &mut payload)?;
    let expected_target_revision = request
        .expected_target_revision
        .as_deref()
        .map(str::trim)
        .map(str::to_string);
    if request.action != StagingAction::Create && request.target_entity_id.is_some() {
        if expected_target_revision.is_none() {
            return Err(IpcError::invalid_argument(
                "非 create 提案指定 target_entity_id 时必须提供 expected_target_revision",
            ));
        }
    }
    let diff_summary = match &request.diff_summary {
        Some(summary) => {
            if summary.total_items as usize != payload.entity_items.len() + payload.edge_items.len()
            {
                return Err(IpcError::invalid_argument(
                    "diff_summary.total_items 与实际条目数不一致",
                ));
            }
            summary.clone()
        }
        None => generate_diff_summary(&payload),
    };

    let id = new_id("stage")?;
    let created_at = now_millis();
    let tx = Transaction::new_unchecked(db.conn(), TransactionBehavior::Immediate)
        .map_err(|err| IpcError::storage(format!("开启 BEGIN IMMEDIATE 事务失败: {err}")))?;
    insert_proposal_row(
        &tx,
        request,
        &payload,
        &diff_summary,
        &id,
        expected_target_revision.as_deref(),
        created_at,
    )?;
    for (item_id, binding) in bindings {
        let key = shred_pending_key(&id, item_id);
        tx.execute(
            "INSERT INTO _meta (key, value) VALUES (?1, ?2);",
            params![key, to_json(binding)?],
        )
        .map_err(|err| IpcError::storage(err.to_string()))?;
    }
    tx.commit()
        .map_err(|err| IpcError::storage(format!("提交暂存提案事务失败: {err}")))?;

    load_proposal(db.conn(), &id)?
        .ok_or_else(|| IpcError::storage("暂存提案写入后回读失败"))
}

// ---------------------------------------------------------------------------
// 审批合库
// ---------------------------------------------------------------------------

fn selection_non_empty(selection: Option<&StagingSelection>) -> bool {
    selection.is_some_and(|selection| {
        !selection.entity_item_ids.is_empty() || !selection.edge_item_ids.is_empty()
    })
}

fn selected_ids(
    proposal: &StagingProposal,
    selection: Option<&StagingSelection>,
) -> Result<(HashSet<String>, HashSet<String>), IpcError> {
    let entity_ids: HashSet<String> = proposal
        .payload
        .entity_items
        .iter()
        .map(|item| item.item_id.clone())
        .collect();
    let edge_ids: HashSet<String> = proposal
        .payload
        .edge_items
        .iter()
        .map(|item| item.item_id.clone())
        .collect();

    match selection {
        None => Ok((entity_ids, edge_ids)),
        Some(selection) => {
            if selection.entity_item_ids.is_empty() && selection.edge_item_ids.is_empty() {
                return Err(IpcError::invalid_argument("selection 不得为全空"));
            }
            let mut selected_entities = HashSet::new();
            for id in &selection.entity_item_ids {
                if !entity_ids.contains(id) {
                    return Err(IpcError::invalid_argument(format!(
                        "selection 含未知实体条目: {id}"
                    )));
                }
                if !selected_entities.insert(id.clone()) {
                    return Err(IpcError::invalid_argument(format!(
                        "selection 实体条目重复: {id}"
                    )));
                }
            }
            let mut selected_edges = HashSet::new();
            for id in &selection.edge_item_ids {
                if !edge_ids.contains(id) {
                    return Err(IpcError::invalid_argument(format!(
                        "selection 含未知边条目: {id}"
                    )));
                }
                if !selected_edges.insert(id.clone()) {
                    return Err(IpcError::invalid_argument(format!(
                        "selection 边条目重复: {id}"
                    )));
                }
            }
            Ok((selected_entities, selected_edges))
        }
    }
}

fn default_display_name(entity_type: &EntityType, attributes: &EntityAttributes) -> String {
    let name = match attributes {
        EntityAttributes::Identity(identity) => identity
            .chinese_name
            .clone()
            .or_else(|| identity.first_name.clone())
            .unwrap_or_else(|| "身份".to_string()),
        EntityAttributes::Address(address) => address
            .label
            .clone()
            .unwrap_or_else(|| format!("{} {}", address.country_code, address.postal_code)),
        EntityAttributes::Card(card) => card
            .label
            .clone()
            .unwrap_or_else(|| format!("卡尾号 {}", card.last4)),
        EntityAttributes::Phone(phone) => phone
            .number_formatted
            .clone()
            .unwrap_or_else(|| format!("{}{}", phone.country_code, phone.number_digits)),
        EntityAttributes::Email(email) => email.address.clone(),
        EntityAttributes::ProxyNode(proxy) => proxy.name.clone(),
        EntityAttributes::BrowserContainer(container) => container.label.clone(),
        EntityAttributes::PlatformAccount(platform) => platform.platform_name.clone(),
        EntityAttributes::CloudAccount(cloud) => cloud.console_url.clone(),
        EntityAttributes::SshKey(ssh) => format!("SSH {}", ssh.fingerprint),
    };
    let name = name.trim().to_string();
    if name.is_empty() {
        format!("{entity_type:?}")
    } else {
        name
    }
}

fn ensure_group_row(conn: &Connection, group_id: &str, now: i64) -> Result<(), IpcError> {
    validate_id(group_id, "group_id")?;
    conn.execute(
        "INSERT OR IGNORE INTO groups (id, name, cross_group_isolation, sort_order, created_at, updated_at) \
         VALUES (?1, ?1, 0, 0, ?2, ?2);",
        params![group_id, now],
    )
    .map_err(|err| IpcError::storage(err.to_string()))?;
    Ok(())
}

fn normalize_group_ids(
    conn: &Connection,
    group_ids: &mut Vec<String>,
    now: i64,
) -> Result<(), IpcError> {
    let mut seen = BTreeSet::new();
    group_ids.retain(|id| seen.insert(id.clone()));
    for group_id in group_ids.iter() {
        ensure_group_row(conn, group_id, now)?;
    }
    Ok(())
}

fn replace_entity_groups(
    conn: &Connection,
    entity_id: &str,
    group_ids: &[String],
) -> Result<(), IpcError> {
    conn.execute(
        "DELETE FROM entity_groups WHERE entity_id = ?1;",
        params![entity_id],
    )
    .map_err(|err| IpcError::storage(err.to_string()))?;
    for group_id in group_ids {
        conn.execute(
            "INSERT OR IGNORE INTO entity_groups (entity_id, group_id) VALUES (?1, ?2);",
            params![entity_id, group_id],
        )
        .map_err(|err| IpcError::storage(err.to_string()))?;
    }
    Ok(())
}

fn write_entity_row(conn: &Connection, entity: &Entity) -> Result<(), IpcError> {
    conn.execute(
        "INSERT INTO entities (id, entity_type, display_name, region_code, status, attributes_json, \
         risk_json, tags_json, created_at, updated_at, archived_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
         ON CONFLICT(id) DO UPDATE SET entity_type = excluded.entity_type, \
             display_name = excluded.display_name, region_code = excluded.region_code, \
             status = excluded.status, attributes_json = excluded.attributes_json, \
             risk_json = excluded.risk_json, tags_json = excluded.tags_json, \
             created_at = excluded.created_at, updated_at = excluded.updated_at, \
             archived_at = excluded.archived_at, version = entities.version + 1;",
        params![
            entity.id,
            enum_key(&entity.entity_type)?,
            entity.display_name,
            entity.region_code,
            enum_key(&entity.status)?,
            to_json(&entity.attributes)?,
            to_json(&entity.risk_propagation)?,
            to_json(&entity.tags)?,
            entity.created_at,
            entity.updated_at,
            entity.archived_at,
        ],
    )
    .map_err(|err| IpcError::storage(err.to_string()))?;
    Ok(())
}

fn fill_address_fingerprint(attributes: &mut EntityAttributes) {
    if let EntityAttributes::Address(address) = attributes {
        let parts = [
            address.country_code.as_str(),
            address.region_code.as_deref().unwrap_or(""),
            address.admin_area.as_deref().unwrap_or(""),
            address.city.as_deref().unwrap_or(""),
            address.line1.as_deref().unwrap_or(""),
            address.line2.as_deref().unwrap_or(""),
            address.postal_code.as_str(),
        ];
        let composed = parts
            .iter()
            .filter(|part| !part.is_empty())
            .copied()
            .collect::<Vec<_>>()
            .join(" ");
        let (algo, _normalized, fingerprint) =
            fingerprint::fingerprint_address(&address.country_code, &composed);
        address.fingerprint = Some(fingerprint);
        address.fingerprint_algo = Some(algo);
    }
}

fn validate_card_billing(conn: &Connection, attributes: &EntityAttributes) -> Result<(), IpcError> {
    if let EntityAttributes::Card(CardAttributes {
        billing_address_id,
        ..
    }) = attributes
    {
        let billing = load_entity(conn, billing_address_id)?.ok_or_else(|| {
            IpcError::validation_failed(format!(
                "billing_address_id 指向的地址不存在: {billing_address_id}"
            ))
        })?;
        if !matches!(billing.attributes, EntityAttributes::Address(_)) {
            return Err(IpcError::validation_failed(format!(
                "billing_address_id 必须指向 address 实体: {billing_address_id}"
            )));
        }
    }
    Ok(())
}

fn json_path(path: &str) -> Vec<&str> {
    path.split('.').collect()
}

fn set_json_path(root: &mut Value, path: &str, value: Value) -> Result<(), IpcError> {
    let segments = json_path(path);
    let (last, parents) = segments
        .split_last()
        .ok_or_else(|| IpcError::invalid_argument("字段路径不得为空"))?;
    let mut current = root;
    for segment in parents {
        if let Ok(index) = segment.parse::<usize>() {
            let array = current.as_array_mut().ok_or_else(|| {
                IpcError::validation_failed(format!("字段路径数组下标非法: {path}"))
            })?;
            current = array.get_mut(index).ok_or_else(|| {
                IpcError::validation_failed(format!("字段路径数组下标越界: {path}"))
            })?;
        } else {
            let object = if current.is_null() {
                *current = Value::Object(Map::new());
                current
                    .as_object_mut()
                    .ok_or_else(|| IpcError::validation_failed(format!("字段路径不可写: {path}")))?
            } else {
                current
                    .as_object_mut()
                    .ok_or_else(|| IpcError::validation_failed(format!("字段路径不可写: {path}")))?
            };
            current = object
                .entry((*segment).to_string())
                .or_insert_with(|| Value::Object(Map::new()));
        }
    }
    if let Ok(index) = last.parse::<usize>() {
        let array = current
            .as_array_mut()
            .ok_or_else(|| IpcError::validation_failed(format!("字段路径数组下标非法: {path}")))?;
        let slot = array.get_mut(index).ok_or_else(|| {
            IpcError::validation_failed(format!("字段路径数组下标越界: {path}"))
        })?;
        *slot = value;
        return Ok(());
    }
    let object = current
        .as_object_mut()
        .ok_or_else(|| IpcError::validation_failed(format!("字段路径不可写: {path}")))?;
    object.insert((*last).to_string(), value);
    Ok(())
}

fn clear_json_path(root: &mut Value, path: &str) {
    let segments = json_path(path);
    let Some((last, parents)) = segments.split_last() else {
        return;
    };
    let mut current = root;
    for segment in parents {
        if let Ok(index) = segment.parse::<usize>() {
            let Some(array) = current.as_array_mut() else {
                return;
            };
            let Some(child) = array.get_mut(index) else {
                return;
            };
            current = child;
        } else {
            let Some(object) = current.as_object_mut() else {
                return;
            };
            let Some(child) = object.get_mut(*segment) else {
                return;
            };
            current = child;
        }
    }
    if let Ok(index) = last.parse::<usize>() {
        if let Some(array) = current.as_array_mut() {
            if index < array.len() {
                array.remove(index);
            }
        }
        return;
    }
    if let Some(object) = current.as_object_mut() {
        object.remove(*last);
    }
}

fn patch_value(patch: &StagingFieldPatch) -> Result<Value, IpcError> {
    match (&patch.op, &patch.value) {
        (StagingFieldPatchOp::Clear, None) => Ok(Value::Null),
        (StagingFieldPatchOp::Clear, Some(_)) => Err(IpcError::invalid_argument(
            "clear 补丁不得携带 value",
        )),
        (StagingFieldPatchOp::Set, None) => Err(IpcError::invalid_argument(
            "set 补丁必须携带 value",
        )),
        (StagingFieldPatchOp::Set, Some(MetadataPatchValue::Bool(value))) => {
            Ok(Value::Bool(*value))
        }
        (StagingFieldPatchOp::Set, Some(MetadataPatchValue::Integer(value))) => {
            Ok(Value::Number((*value).into()))
        }
        (StagingFieldPatchOp::Set, Some(MetadataPatchValue::Text(value))) => {
            Ok(Value::String(value.clone()))
        }
    }
}

fn apply_field_patch(
    entity_value: &mut Value,
    patch: &StagingFieldPatch,
) -> Result<(), IpcError> {
    let path = match serde_json::to_value(&patch.field_path) {
        Ok(Value::String(path)) => path,
        _ => return Err(IpcError::invalid_argument("字段补丁路径非法")),
    };
    if path == "attributes.last4" {
        match (&patch.op, &patch.value) {
            (StagingFieldPatchOp::Set, Some(MetadataPatchValue::Text(last4))) => {
                repo::validate_last4(last4).map_err(IpcError::from)?;
            }
            _ => {
                return Err(IpcError::validation_failed(
                    "attributes.last4 补丁必须 set 4 位数字文本",
                ))
            }
        }
    }
    if patch.op == StagingFieldPatchOp::Clear {
        clear_json_path(entity_value, &path);
        return Ok(());
    }
    let mut value = patch_value(patch)?;
    if matches!(path.as_str(), "tags" | "group_ids") {
        let text = value
            .as_str()
            .ok_or_else(|| IpcError::invalid_argument(format!("{path} 必须是逗号分隔文本")))?;
        let array = text
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(|item| Value::String(item.to_string()))
            .collect();
        value = Value::Array(array);
    }
    set_json_path(entity_value, &path, value)
}

fn pointer_path(field: ColdBlobPointerField) -> Result<(&'static str, bool), IpcError> {
    let path = match field {
        ColdBlobPointerField::PanRef => ("attributes.pan_ref", false),
        ColdBlobPointerField::CvvRef => ("attributes.cvv_ref", false),
        ColdBlobPointerField::PasswordRef => ("attributes.password_ref", false),
        ColdBlobPointerField::TotpSecretRef => ("attributes.totp_secret_ref", false),
        ColdBlobPointerField::BackupCodesRef => ("attributes.backup_codes_ref", false),
        ColdBlobPointerField::SessionStateRef => ("attributes.session_state_ref", false),
        ColdBlobPointerField::PrivateKeyRef => ("attributes.private_key_ref", false),
        ColdBlobPointerField::RootCredentialRef => ("attributes.root_credential_ref", false),
        ColdBlobPointerField::IamCredentialRef => ("attributes.iam_credential_refs", true),
        ColdBlobPointerField::MfaRecoveryRef => ("attributes.mfa_recovery_refs", true),
        ColdBlobPointerField::ApiExportRef => ("attributes.api_export_ref", false),
        ColdBlobPointerField::MailCredentialRef => ("attributes.mail_channel.credential_ref", false),
        ColdBlobPointerField::ProxyUsernameRef => ("attributes.username_ref", false),
        ColdBlobPointerField::ProxyPasswordRef => ("attributes.password_ref", false),
        ColdBlobPointerField::ProxyFullUriRef => ("attributes.full_uri_ref", false),
        ColdBlobPointerField::IdentityScanRef => ("attributes.documents.0.scan_ref", false),
        ColdBlobPointerField::SecurityAnswerRef => {
            ("attributes.security_questions.0.answer_ref", false)
        }
        ColdBlobPointerField::VerificationCodeRef
        | ColdBlobPointerField::RawEmlRef
        | ColdBlobPointerField::BodyTextRef
        | ColdBlobPointerField::AttachmentContentRef => {
            return Err(IpcError::invalid_argument(
                "邮件正文/验证码冷块指针不得写入实体属性提案",
            ))
        }
    };
    Ok(path)
}

fn pointer_value(slot: &StagingColdBlobSlot) -> Result<Value, IpcError> {
    match (&slot.secret_ref, &slot.cold_blob_ref) {
        (Some(secret), None) => {
            serde_json::to_value(secret).map_err(|err| IpcError::storage(err.to_string()))
        }
        (None, Some(blob)) => {
            serde_json::to_value(blob).map_err(|err| IpcError::storage(err.to_string()))
        }
        (Some(_), Some(_)) => Err(IpcError::invalid_argument(
            "cold_blob_refs 单项不得同时提供 secret_ref 与 cold_blob_ref",
        )),
        (None, None) => Err(IpcError::invalid_argument(
            "cold_blob_refs 单项必须提供 secret_ref 或 cold_blob_ref",
        )),
    }
}

fn apply_pointer_slot(
    entity_value: &mut Value,
    slot: &StagingColdBlobSlot,
) -> Result<(), IpcError> {
    let (path, append) = pointer_path(slot.pointer_field)?;
    let value = pointer_value(slot)?;
    if append {
        let attributes = entity_value
            .get_mut("attributes")
            .ok_or_else(|| IpcError::validation_failed("实体 attributes 缺失"))?;
        let object = attributes
            .as_object_mut()
            .ok_or_else(|| IpcError::validation_failed("实体 attributes 必须是对象"))?;
        let field = path.trim_start_matches("attributes.");
        let array = object
            .entry(field.to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        let array = array
            .as_array_mut()
            .ok_or_else(|| IpcError::validation_failed(format!("{field} 必须是数组")))?;
        array.push(value);
        return Ok(());
    }
    if matches!(slot.pointer_field, ColdBlobPointerField::IdentityScanRef)
        && !has_non_empty_array(entity_value, "attributes.documents")
    {
        return Err(IpcError::validation_failed(
            "identity_scan_ref 需要先提供 documents 条目",
        ));
    }
    if matches!(slot.pointer_field, ColdBlobPointerField::SecurityAnswerRef)
        && !has_non_empty_array(entity_value, "attributes.security_questions")
    {
        return Err(IpcError::validation_failed(
            "security_answer_ref 需要先提供 security_questions 条目",
        ));
    }
    if matches!(slot.pointer_field, ColdBlobPointerField::MailCredentialRef)
        && entity_value
            .pointer("/attributes/mail_channel")
            .is_none()
    {
        return Err(IpcError::validation_failed(
            "mail_credential_ref 需要先提供 attributes.mail_channel",
        ));
    }
    set_json_path(entity_value, path, value)
}

fn has_non_empty_array(root: &Value, pointer: &str) -> bool {
    root.pointer(pointer)
        .and_then(Value::as_array)
        .is_some_and(|items| !items.is_empty())
}

fn apply_entity_patches(
    entity: &mut Entity,
    item: &StagingEntityItem,
) -> Result<(), IpcError> {
    let mut value = serde_json::to_value(&*entity)
        .map_err(|err| IpcError::storage(err.to_string()))?;
    for patch in &item.field_patches {
        apply_field_patch(&mut value, patch)?;
    }
    for slot in &item.cold_blob_refs {
        apply_pointer_slot(&mut value, slot)?;
    }
    let updated: Entity = serde_json::from_value(value).map_err(|err| {
        IpcError::validation_failed(format!("提案字段补丁与实体契约不兼容: {err}"))
    })?;
    *entity = updated;
    Ok(())
}

fn is_sensitive_attribute(key: &str) -> bool {
    let lowered = key.to_lowercase();
    lowered.contains("password")
        || lowered.contains("secret")
        || lowered.contains("credential")
        || lowered.contains("token")
        || lowered.ends_with("_ref")
        || lowered.ends_with("_refs")
        || matches!(
            lowered.as_str(),
            "pan_ref"
                | "cvv_ref"
                | "private_key_ref"
                | "session_state_ref"
                | "backup_codes_ref"
                | "documents"
                | "security_questions"
                | "mail_channel"
        )
}

fn extract_cold_ref(value: &Value) -> Option<ColdBlobRef> {
    let object = value.as_object()?;
    if let (Some(blob_id), Some(byte_len), Some(created_at)) = (
        object.get("blob_id").and_then(Value::as_str),
        object.get("byte_len").and_then(Value::as_u64),
        object.get("created_at").and_then(Value::as_i64),
    ) {
        return Some(ColdBlobRef {
            blob_id: blob_id.to_string(),
            byte_len,
            mime: object
                .get("mime")
                .and_then(Value::as_str)
                .map(str::to_string),
            created_at,
        });
    }
    if let Some(blob_id) = object.get("cold_blob_id").and_then(Value::as_str) {
        return Some(ColdBlobRef {
            blob_id: blob_id.to_string(),
            byte_len: 0,
            mime: None,
            created_at: 0,
        });
    }
    None
}

fn masked_value(value: Option<&Value>, sensitive: bool) -> Option<String> {
    let value = value?;
    if sensitive {
        return Some(MASK.to_string());
    }
    let rendered = match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    Some(rendered.chars().take(256).collect())
}

fn history_entries(
    old: &Entity,
    new: &Entity,
    actor: &Actor,
    batch_id: &str,
    note: Option<String>,
    now: i64,
) -> Result<Vec<FieldHistoryEntry>, IpcError> {
    let mut entries = Vec::new();
    let mut push = |field_path: String,
                    old_masked: Option<String>,
                    new_masked: Option<String>,
                    old_ref: Option<ColdBlobRef>,
                    new_ref: Option<ColdBlobRef>| {
        entries.push(FieldHistoryEntry {
            id: String::new(),
            entity_id: new.id.clone(),
            field_path,
            old_value_masked: old_masked,
            new_value_masked: new_masked,
            old_value_ref: old_ref,
            new_value_ref: new_ref,
            change_source: ChangeSource::AiProposal,
            actor: actor.clone(),
            changed_at: now,
            batch_id: Some(batch_id.to_string()),
            restored_from_id: None,
            note: note.clone(),
        });
    };

    if old.display_name != new.display_name {
        push(
            "display_name".to_string(),
            Some(old.display_name.chars().take(256).collect()),
            Some(new.display_name.chars().take(256).collect()),
            None,
            None,
        );
    }
    if old.region_code != new.region_code {
        push(
            "region_code".to_string(),
            old.region_code.clone(),
            new.region_code.clone(),
            None,
            None,
        );
    }
    if old.status != new.status {
        push(
            "status".to_string(),
            Some(enum_key(&old.status)?),
            Some(enum_key(&new.status)?),
            None,
            None,
        );
    }
    if old.tags != new.tags {
        push(
            "tags".to_string(),
            masked_value(Some(&Value::Array(old.tags.iter().cloned().map(Value::String).collect())), false),
            masked_value(Some(&Value::Array(new.tags.iter().cloned().map(Value::String).collect())), false),
            None,
            None,
        );
    }
    if old.group_ids != new.group_ids {
        push(
            "group_ids".to_string(),
            masked_value(Some(&Value::Array(old.group_ids.iter().cloned().map(Value::String).collect())), false),
            masked_value(Some(&Value::Array(new.group_ids.iter().cloned().map(Value::String).collect())), false),
            None,
            None,
        );
    }

    let old_attrs = serde_json::to_value(&old.attributes)
        .map_err(|err| IpcError::storage(err.to_string()))?;
    let new_attrs = serde_json::to_value(&new.attributes)
        .map_err(|err| IpcError::storage(err.to_string()))?;
    let empty = Map::new();
    let old_map = old_attrs.as_object().unwrap_or(&empty);
    let new_map = new_attrs.as_object().unwrap_or(&empty);
    let mut keys = BTreeSet::new();
    keys.extend(old_map.keys().cloned());
    keys.extend(new_map.keys().cloned());
    for key in keys {
        if key == "kind" {
            continue;
        }
        let old_value = old_map.get(&key);
        let new_value = new_map.get(&key);
        if old_value == new_value {
            continue;
        }
        let sensitive = is_sensitive_attribute(&key);
        push(
            format!("attributes.{key}"),
            masked_value(old_value, sensitive),
            masked_value(new_value, sensitive),
            old_value.and_then(extract_cold_ref),
            new_value.and_then(extract_cold_ref),
        );
    }

    for entry in &mut entries {
        entry.id = new_id("hist")?;
    }
    Ok(entries)
}

fn insert_history_row(conn: &Connection, entry: &FieldHistoryEntry) -> Result<(), IpcError> {
    conn.execute(
        "INSERT INTO field_history (id, entity_id, field_path, old_value_masked, new_value_masked, \
         old_value_ref_json, new_value_ref_json, change_source, actor, changed_at, batch_id, \
         restored_from_id, note) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13);",
        params![
            entry.id,
            entry.entity_id,
            entry.field_path,
            entry.old_value_masked,
            entry.new_value_masked,
            entry.old_value_ref.as_ref().map(to_json).transpose()?,
            entry.new_value_ref.as_ref().map(to_json).transpose()?,
            enum_key(&entry.change_source)?,
            enum_key(&entry.actor)?,
            entry.changed_at,
            entry.batch_id,
            entry.restored_from_id,
            entry.note,
        ],
    )
    .map_err(|err| IpcError::storage(err.to_string()))?;
    Ok(())
}

fn normalize_tags(tags: &mut Vec<String>) {
    let mut seen = BTreeSet::new();
    tags.retain(|tag| {
        let tag = tag.trim();
        !tag.is_empty() && tag.chars().count() <= 64 && seen.insert(tag.to_string())
    });
    for tag in tags.iter_mut() {
        *tag = tag.trim().to_string();
    }
}

/// 更新实体时保留既有 Cookie TTL 摘要；只有显式写入的新摘要才覆盖。
fn preserve_cookie_ttl_summary(old: &EntityAttributes, next: &mut EntityAttributes) {
    match (old, next) {
        (
            EntityAttributes::BrowserContainer(old_container),
            EntityAttributes::BrowserContainer(next_container),
        ) => {
            if next_container.cookie_ttl_summary.is_none() {
                next_container.cookie_ttl_summary = old_container.cookie_ttl_summary.clone();
            }
        }
        (
            EntityAttributes::PlatformAccount(old_platform),
            EntityAttributes::PlatformAccount(next_platform),
        ) => {
            if next_platform.cookie_ttl_summary.is_none() {
                next_platform.cookie_ttl_summary = old_platform.cookie_ttl_summary.clone();
            }
        }
        _ => {}
    }
}

fn get_json_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = root;
    for segment in json_path(path) {
        if let Ok(index) = segment.parse::<usize>() {
            current = current.as_array()?.get(index)?;
        } else {
            current = current.as_object()?.get(segment)?;
        }
    }
    Some(current)
}

fn secret_kind_for_conflict_path(path: &str) -> Option<SecretKind> {
    let lower = path.to_ascii_lowercase();
    if lower.contains("password_ref") || lower.contains("root_credential_ref") {
        Some(SecretKind::Password)
    } else if lower.contains("totp_secret_ref") {
        Some(SecretKind::TotpSecret)
    } else if lower.contains("backup_codes_ref") {
        Some(SecretKind::BackupCodes)
    } else if lower.contains("pan_ref") || lower.contains("number_ref") {
        Some(SecretKind::Pan)
    } else if lower.contains("cvv_ref") {
        Some(SecretKind::Cvv)
    } else if lower.contains("private_key_ref") {
        Some(SecretKind::PrivateKey)
    } else if lower.contains("session_state_ref") {
        Some(SecretKind::SessionState)
    } else if lower.contains("credential_ref") || lower.contains("iam_credential_refs") {
        Some(SecretKind::OauthToken)
    } else if lower.contains("security_questions") {
        Some(SecretKind::SecurityAnswer)
    } else {
        None
    }
}

fn apply_sync_conflict_manual_value(
    cold: &ColdStore,
    merged_value: &mut Value,
    field: &str,
    sensitive: bool,
    manual_value: Option<&str>,
    now: i64,
) -> Result<(), IpcError> {
    if field == "status" {
        let raw = manual_value
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| IpcError::invalid_argument("status 手工裁决不得为空"))?;
        let parsed: RiskStatus =
            serde_json::from_value(Value::String(raw.to_ascii_lowercase())).map_err(|_| {
                IpcError::validation_failed(
                    "status 手工裁决仅支持 normal / suspicious / compromised / archived",
                )
            })?;
        set_json_path(merged_value, "status", enum_key(&parsed).map(Value::String)?)?;
        if parsed == RiskStatus::Archived {
            set_json_path(merged_value, "archived_at", Value::Number(now.into()))?;
        } else {
            set_json_path(merged_value, "archived_at", Value::Null)?;
        }
        return Ok(());
    }

    if sensitive || field.ends_with(".cold_blob_id") || field.ends_with(".blob_id") || field.ends_with("_ref")
    {
        let secret = Zeroizing::new(
            manual_value
                .ok_or_else(|| IpcError::invalid_argument(format!("{field} 手工密料不得为空")))?
                .to_string(),
        );
        if secret.trim().is_empty() {
            return Err(IpcError::validation_failed(format!(
                "{field} 手工密料不得为空"
            )));
        }
        let blob = cold
            .put(secret.as_bytes(), None)
            .map_err(|err| IpcError::storage(format!("加密写入同步冲突手工密料失败: {err}")))?;
        if let Some(parent_ref_path) = field.strip_suffix(".cold_blob_id") {
            let existing_parent = get_json_path(merged_value, parent_ref_path).cloned();
            match existing_parent {
                Some(Value::Object(mut map)) => {
                    map.insert("cold_blob_id".to_string(), Value::String(blob.blob_id));
                    return set_json_path(merged_value, parent_ref_path, Value::Object(map));
                }
                _ => {
                    let kind = secret_kind_for_conflict_path(parent_ref_path)
                        .unwrap_or(SecretKind::Password);
                    let secret_ref = SecretRef {
                        kind,
                        cold_blob_id: blob.blob_id,
                        hint: None,
                    };
                    let secret_val = serde_json::to_value(&secret_ref)
                        .map_err(|err| IpcError::storage(err.to_string()))?;
                    return set_json_path(merged_value, parent_ref_path, secret_val);
                }
            }
        }
        if let Some(parent_blob_path) = field.strip_suffix(".blob_id") {
            let blob_ref = ColdBlobRef {
                blob_id: blob.blob_id,
                byte_len: blob.byte_len,
                mime: None,
                created_at: now,
            };
            let blob_val = serde_json::to_value(&blob_ref)
                .map_err(|err| IpcError::storage(err.to_string()))?;
            return set_json_path(merged_value, parent_blob_path, blob_val);
        }
        if let Some(kind) = secret_kind_for_conflict_path(field) {
            let secret_ref = SecretRef {
                kind,
                cold_blob_id: blob.blob_id,
                hint: None,
            };
            let secret_val = serde_json::to_value(&secret_ref)
                .map_err(|err| IpcError::storage(err.to_string()))?;
            return set_json_path(merged_value, field, secret_val);
        }
        let blob_ref = ColdBlobRef {
            blob_id: blob.blob_id,
            byte_len: blob.byte_len,
            mime: None,
            created_at: now,
        };
        let blob_val = serde_json::to_value(&blob_ref)
            .map_err(|err| IpcError::storage(err.to_string()))?;
        return set_json_path(merged_value, field, blob_val);
    }

    let raw_text = manual_value
        .ok_or_else(|| IpcError::invalid_argument(format!("{field} 手工裁决不得为空")))?;
    let value = match field {
        "tags" | "group_ids" => {
            let arr = raw_text
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(|item| Value::String(item.to_string()))
                .collect();
            Value::Array(arr)
        }
        "region_code" => {
            let trimmed = raw_text.trim();
            if trimmed.is_empty() {
                Value::Null
            } else {
                Value::String(trimmed.to_ascii_uppercase())
            }
        }
        _ => match get_json_path(merged_value, field) {
            Some(Value::Bool(_)) => raw_text
                .trim()
                .parse::<bool>()
                .map(Value::Bool)
                .map_err(|_| IpcError::validation_failed(format!("{field} 必须是布尔值")))?,
            Some(Value::Number(_)) => raw_text
                .trim()
                .parse::<i64>()
                .map(|n| Value::Number(n.into()))
                .map_err(|_| IpcError::validation_failed(format!("{field} 必须是整数")))?,
            _ => Value::String(raw_text.to_string()),
        },
    };
    set_json_path(merged_value, field, value)
}

#[allow(clippy::too_many_arguments)]
fn apply_sync_conflict_item(
    conn: &Connection,
    cold: &ColdStore,
    pwd_hmac: Option<&PwdHmacKey>,
    proposal: &StagingProposal,
    item: &StagingEntityItem,
    detail: &SyncConflictDetail,
    choices: &[SyncConflictFieldChoice],
    now: i64,
    note: Option<&str>,
) -> Result<String, IpcError> {
    let target = item
        .target_entity_id
        .as_deref()
        .or(proposal.target_entity_id.as_deref())
        .ok_or_else(|| IpcError::invalid_argument("同步冲突提案缺少 target_entity_id"))?;
    validate_id(target, "target_entity_id")?;
    let current_ver: i64 = conn
        .query_row("SELECT version FROM entities WHERE id = ?1;", [target], |r| {
            r.get(0)
        })
        .optional()
        .map_err(|err| IpcError::storage(err.to_string()))?
        .ok_or_else(|| IpcError::not_found(format!("目标实体不存在: {target}")))?;
    if current_ver != detail.local_version as i64 {
        return Err(IpcError::conflict(
            "目标实体已被并发修改，同步冲突提案版本锚点已过期",
        ));
    }

    let old_entity = load_entity(conn, target)?
        .ok_or_else(|| IpcError::not_found(format!("目标实体不存在: {target}")))?;
    if old_entity.entity_type != item.entity_type {
        return Err(IpcError::validation_failed(format!(
            "既有实体类型 {:?} 与冲突提案类型 {:?} 不一致",
            old_entity.entity_type, item.entity_type
        )));
    }

    let mut choice_map: BTreeMap<&str, &SyncConflictFieldChoice> = BTreeMap::new();
    for choice in choices {
        let trimmed = choice.field.trim();
        if trimmed.is_empty() {
            return Err(IpcError::invalid_argument("conflict_resolutions.field 不得为空"));
        }
        if choice_map.insert(trimmed, choice).is_some() {
            return Err(IpcError::invalid_argument(format!(
                "conflict_resolutions 存在重复字段: {trimmed}"
            )));
        }
        if !detail.field_diffs.iter().any(|diff| diff.field == trimmed) {
            return Err(IpcError::invalid_argument(format!(
                "字段 {trimmed} 不在当前同步冲突 Diff 列表中"
            )));
        }
    }

    // 重建提案携带的远端候选实体。
    let mut remote_entity = if item.action == StagingAction::Archive {
        Entity {
            status: RiskStatus::Archived,
            archived_at: Some(now),
            updated_at: now,
            ..old_entity.clone()
        }
    } else {
        Entity {
            entity_type: item.entity_type.clone(),
            display_name: item
                .display_name
                .clone()
                .filter(|name| !name.trim().is_empty())
                .unwrap_or_else(|| old_entity.display_name.clone()),
            region_code: item
                .region_code
                .clone()
                .or_else(|| old_entity.region_code.clone()),
            group_ids: if item.group_ids.is_empty() {
                old_entity.group_ids.clone()
            } else {
                item.group_ids.clone()
            },
            status: item.status.clone().unwrap_or_else(|| old_entity.status.clone()),
            tags: if item.tags.is_empty() {
                old_entity.tags.clone()
            } else {
                item.tags.clone()
            },
            attributes: item
                .attributes
                .clone()
                .unwrap_or_else(|| old_entity.attributes.clone()),
            updated_at: now,
            archived_at: None,
            ..old_entity.clone()
        }
    };
    preserve_cookie_ttl_summary(&old_entity.attributes, &mut remote_entity.attributes);
    if item.action != StagingAction::Archive {
        apply_entity_patches(&mut remote_entity, item)?;
    }

    let mut entity = if choice_map.is_empty() {
        remote_entity
    } else {
        let old_value = serde_json::to_value(&old_entity)
            .map_err(|err| IpcError::storage(err.to_string()))?;
        let remote_value = serde_json::to_value(&remote_entity)
            .map_err(|err| IpcError::storage(err.to_string()))?;
        let status_choice = choice_map.get("status").map(|c| c.choice);
        // 若是 DeleteVsEdit 且用户选择保留本地归档态，基线取 old_value；其余以远端为默认合成起点再按选定字段覆写。
        let mut merged_value = if detail.conflict_kind == SyncConflictKind::DeleteVsEdit
            && status_choice == Some(SyncConflictChoiceMode::KeepLocal)
        {
            old_value.clone()
        } else {
            remote_value.clone()
        };

        for diff in &detail.field_diffs {
            let Some(choice) = choice_map.get(diff.field.as_str()) else {
                continue;
            };
            match choice.choice {
                SyncConflictChoiceMode::KeepLocal => {
                    if diff.field == "status" {
                        if let Some(status_val) = old_value.get("status").cloned() {
                            set_json_path(&mut merged_value, "status", status_val)?;
                        }
                        if let Some(archived_val) = old_value.get("archived_at").cloned() {
                            set_json_path(&mut merged_value, "archived_at", archived_val)?;
                        } else {
                            clear_json_path(&mut merged_value, "archived_at");
                        }
                    } else {
                        match get_json_path(&old_value, &diff.field).cloned() {
                            Some(val) => set_json_path(&mut merged_value, &diff.field, val)?,
                            None => clear_json_path(&mut merged_value, &diff.field),
                        }
                    }
                }
                SyncConflictChoiceMode::UseRemote => {
                    if diff.field == "status" {
                        if let Some(status_val) = remote_value.get("status").cloned() {
                            set_json_path(&mut merged_value, "status", status_val)?;
                        }
                        if let Some(archived_val) = remote_value.get("archived_at").cloned() {
                            set_json_path(&mut merged_value, "archived_at", archived_val)?;
                        } else {
                            clear_json_path(&mut merged_value, "archived_at");
                        }
                    } else {
                        match get_json_path(&remote_value, &diff.field).cloned() {
                            Some(val) => set_json_path(&mut merged_value, &diff.field, val)?,
                            None => clear_json_path(&mut merged_value, &diff.field),
                        }
                    }
                }
                SyncConflictChoiceMode::ManualValue => {
                    apply_sync_conflict_manual_value(
                        cold,
                        &mut merged_value,
                        &diff.field,
                        diff.sensitive,
                        choice.manual_value.as_deref(),
                        now,
                    )?;
                }
            }
        }
        serde_json::from_value::<Entity>(merged_value).map_err(|err| {
            IpcError::validation_failed(format!("冲突裁决合成后的实体字段不合法: {err}"))
        })?
    };

    fill_address_fingerprint(&mut entity.attributes);
    validate_card_billing(conn, &entity.attributes)?;
    if entity.entity_type != entity.attributes.entity_type() {
        return Err(IpcError::validation_failed(format!(
            "entity_type {:?} 与 attributes.kind {:?} 不一致",
            entity.entity_type,
            entity.attributes.entity_type()
        )));
    }
    normalize_group_ids(conn, &mut entity.group_ids, now)?;
    normalize_tags(&mut entity.tags);
    if entity.status == RiskStatus::Archived {
        entity.archived_at.get_or_insert(now);
    } else {
        entity.archived_at = None;
    }
    entity.created_at = old_entity.created_at;
    entity.updated_at = now;
    if entity.display_name.trim().is_empty() {
        return Err(IpcError::invalid_argument("display_name 不得为空"));
    }
    if entity.display_name.chars().count() > 256 {
        return Err(IpcError::invalid_argument(
            "display_name 不得超过 256 个字符",
        ));
    }
    repo::validate_entity_attributes(cold, &entity.attributes).map_err(IpcError::from)?;

    write_entity_row(conn, &entity)?;
    replace_entity_groups(conn, &entity.id, &entity.group_ids)?;
    for entry in history_entries(
        &old_entity,
        &entity,
        &proposal.actor,
        &proposal.id,
        note.map(str::to_string),
        now,
    )? {
        insert_history_row(conn, &entry)?;
    }
    if let Some(pwd) = pwd_hmac {
        repo::refresh_entity_current_password_fingerprints(conn, cold, &entity, pwd)
            .map_err(IpcError::from)?;
    }
    Ok(entity.id)
}

fn apply_entity_item(
    conn: &Connection,
    cold: &ColdStore,
    proposal: &StagingProposal,
    item: &StagingEntityItem,
    now: i64,
    note: Option<&str>,
) -> Result<String, IpcError> {
    let mut old_entity: Option<Entity> = None;
    let mut entity = match item.action {
        StagingAction::Create => {
            if let Some(target) = &item.target_entity_id {
                validate_id(target, "target_entity_id")?;
                if load_entity(conn, target)?.is_some() {
                    return Err(IpcError::conflict(format!(
                        "create 目标实体已存在: {target}"
                    )));
                }
            }
            let attributes = item
                .attributes
                .clone()
                .ok_or_else(|| IpcError::invalid_argument("create 项必须提供 attributes"))?;
            if attributes.entity_type() != item.entity_type {
                return Err(IpcError::validation_failed(format!(
                    "entity_type {:?} 与 attributes.kind {:?} 不一致",
                    item.entity_type,
                    attributes.entity_type()
                )));
            }
            let id = match &item.target_entity_id {
                Some(target) => target.clone(),
                None => new_id("ent")?,
            };
            let display_name = item
                .display_name
                .clone()
                .filter(|name| !name.trim().is_empty())
                .unwrap_or_else(|| default_display_name(&item.entity_type, &attributes));
            Entity {
                id,
                entity_type: item.entity_type.clone(),
                display_name,
                region_code: item.region_code.clone(),
                group_ids: item.group_ids.clone(),
                status: item.status.clone().unwrap_or(RiskStatus::Normal),
                risk_propagation: Vec::new(),
                tags: item.tags.clone(),
                attributes,
                created_at: now,
                updated_at: now,
                archived_at: None,
            }
        }
        StagingAction::Update | StagingAction::Merge | StagingAction::Archive => {
            let target = item
                .target_entity_id
                .as_deref()
                .or(proposal.target_entity_id.as_deref())
                .ok_or_else(|| IpcError::invalid_argument("更新/归档项必须提供 target_entity_id"))?;
            validate_id(target, "target_entity_id")?;
            let existing = load_entity(conn, target)?
                .ok_or_else(|| IpcError::not_found(format!("目标实体不存在: {target}")))?;
            if existing.entity_type != item.entity_type {
                return Err(IpcError::validation_failed(format!(
                    "既有实体类型 {:?} 与提案类型 {:?} 不一致",
                    existing.entity_type, item.entity_type
                )));
            }
            old_entity = Some(existing.clone());
            if item.action == StagingAction::Archive {
                Entity {
                    status: RiskStatus::Archived,
                    archived_at: Some(now),
                    updated_at: now,
                    ..existing
                }
            } else {
                Entity {
                    entity_type: item.entity_type.clone(),
                    display_name: item
                        .display_name
                        .clone()
                        .filter(|name| !name.trim().is_empty())
                        .unwrap_or(existing.display_name),
                    region_code: item.region_code.clone().or(existing.region_code),
                    group_ids: if item.group_ids.is_empty() {
                        existing.group_ids
                    } else {
                        item.group_ids.clone()
                    },
                    status: item.status.clone().unwrap_or(existing.status),
                    tags: if item.tags.is_empty() {
                        existing.tags
                    } else {
                        item.tags.clone()
                    },
                    attributes: item.attributes.clone().unwrap_or(existing.attributes),
                    updated_at: now,
                    archived_at: None,
                    ..existing
                }
            }
        }
    };

    if let Some(old) = old_entity.as_ref() {
        preserve_cookie_ttl_summary(&old.attributes, &mut entity.attributes);
    }

    if item.action != StagingAction::Archive {
        apply_entity_patches(&mut entity, item)?;
        fill_address_fingerprint(&mut entity.attributes);
        validate_card_billing(conn, &entity.attributes)?;
    }
    if entity.entity_type != entity.attributes.entity_type() {
        return Err(IpcError::validation_failed(format!(
            "entity_type {:?} 与 attributes.kind {:?} 不一致",
            entity.entity_type,
            entity.attributes.entity_type()
        )));
    }
    normalize_group_ids(conn, &mut entity.group_ids, now)?;
    normalize_tags(&mut entity.tags);
    if entity.status == RiskStatus::Archived {
        entity.archived_at.get_or_insert(now);
    } else {
        entity.archived_at = None;
    }
    if old_entity.is_some() {
        entity.created_at = old_entity.as_ref().map(|old| old.created_at).unwrap_or(now);
    }
    if entity.display_name.trim().is_empty() {
        return Err(IpcError::invalid_argument("display_name 不得为空"));
    }
    if entity.display_name.chars().count() > 256 {
        return Err(IpcError::invalid_argument(
            "display_name 不得超过 256 个字符",
        ));
    }
    repo::validate_entity_attributes(cold, &entity.attributes).map_err(IpcError::from)?;

    write_entity_row(conn, &entity)?;
    replace_entity_groups(conn, &entity.id, &entity.group_ids)?;
    if let Some(old) = &old_entity {
        for entry in history_entries(
            old,
            &entity,
            &proposal.actor,
            &proposal.id,
            note.map(str::to_string),
            now,
        )? {
            insert_history_row(conn, &entry)?;
        }
    }
    Ok(entity.id)
}

fn validate_edge_endpoints(
    conn: &Connection,
    from_entity_id: &str,
    to_entity_id: &str,
) -> Result<(), IpcError> {
    if from_entity_id == to_entity_id {
        return Err(IpcError::invalid_argument("边两端不得为同一实体"));
    }
    if load_entity(conn, from_entity_id)?.is_none() {
        return Err(IpcError::not_found(format!(
            "边起点实体不存在: {from_entity_id}"
        )));
    }
    if load_entity(conn, to_entity_id)?.is_none() {
        return Err(IpcError::not_found(format!(
            "边终点实体不存在: {to_entity_id}"
        )));
    }
    Ok(())
}

fn write_edge_row(conn: &Connection, edge: &Edge) -> Result<(), IpcError> {
    conn.execute(
        "INSERT INTO edges (id, from_entity_id, to_entity_id, relation, group_id, first_seen_at, \
         last_seen_at, metadata_json, risk_json, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) \
         ON CONFLICT(id) DO UPDATE SET from_entity_id = excluded.from_entity_id, \
             to_entity_id = excluded.to_entity_id, relation = excluded.relation, \
             group_id = excluded.group_id, first_seen_at = excluded.first_seen_at, \
             last_seen_at = excluded.last_seen_at, metadata_json = excluded.metadata_json, \
             risk_json = excluded.risk_json, version = edges.version + 1;",
        params![
            edge.id,
            edge.from_entity_id,
            edge.to_entity_id,
            enum_key(&edge.relation)?,
            edge.group_id,
            edge.first_seen_at,
            edge.last_seen_at,
            edge.metadata
                .as_ref()
                .map(to_json)
                .transpose()?
                .unwrap_or_else(|| "{}".to_string()),
            to_json(&edge.risk_propagation)?,
            edge.created_at,
        ],
    )
    .map_err(|err| IpcError::storage(err.to_string()))?;
    Ok(())
}

fn apply_edge_item(
    conn: &Connection,
    item: &StagingEdgeItem,
    now: i64,
) -> Result<String, IpcError> {
    match item.action {
        StagingAction::Create => {
            let id = item
                .target_edge_id
                .clone()
                .unwrap_or(new_id("edge")?);
            validate_id(&id, "edge_id")?;
            if load_edge(conn, &id)?.is_some() {
                return Err(IpcError::conflict(format!("边已存在: {id}")));
            }
            validate_edge_endpoints(conn, &item.from_entity_id, &item.to_entity_id)?;
            if let Some(group_id) = &item.group_id {
                ensure_group_row(conn, group_id, now)?;
            }
            let edge = Edge {
                id: id.clone(),
                from_entity_id: item.from_entity_id.clone(),
                to_entity_id: item.to_entity_id.clone(),
                relation: item.relation.clone(),
                group_id: item.group_id.clone(),
                first_seen_at: None,
                last_seen_at: None,
                metadata: item.metadata.clone(),
                risk_propagation: Vec::new(),
                created_at: now,
            };
            write_edge_row(conn, &edge)?;
            Ok(id)
        }
        StagingAction::Update | StagingAction::Merge => {
            let target = item
                .target_edge_id
                .as_deref()
                .ok_or_else(|| IpcError::invalid_argument("更新边项必须提供 target_edge_id"))?;
            let existing = load_edge(conn, target)?
                .ok_or_else(|| IpcError::not_found(format!("边不存在: {target}")))?;
            validate_edge_endpoints(conn, &item.from_entity_id, &item.to_entity_id)?;
            if let Some(group_id) = &item.group_id {
                ensure_group_row(conn, group_id, now)?;
            }
            let edge = Edge {
                from_entity_id: item.from_entity_id.clone(),
                to_entity_id: item.to_entity_id.clone(),
                relation: item.relation.clone(),
                group_id: item.group_id.clone().or(existing.group_id),
                metadata: item.metadata.clone().or(existing.metadata),
                ..existing
            };
            write_edge_row(conn, &edge)?;
            Ok(target.to_string())
        }
        StagingAction::Archive => {
            let target = item
                .target_edge_id
                .as_deref()
                .ok_or_else(|| IpcError::invalid_argument("归档边项必须提供 target_edge_id"))?;
            if load_edge(conn, target)?.is_none() {
                return Err(IpcError::not_found(format!("边不存在: {target}")));
            }
            conn.execute("DELETE FROM edges WHERE id = ?1;", params![target])
                .map_err(|err| IpcError::storage(err.to_string()))?;
            Ok(target.to_string())
        }
    }
}

fn remaining_payload(
    payload: &StagingPayload,
    selected_entity_ids: &HashSet<String>,
    selected_edge_ids: &HashSet<String>,
) -> StagingPayload {
    StagingPayload {
        entity_items: payload
            .entity_items
            .iter()
            .filter(|item| !selected_entity_ids.contains(&item.item_id))
            .cloned()
            .collect(),
        edge_items: payload
            .edge_items
            .iter()
            .filter(|item| !selected_edge_ids.contains(&item.item_id))
            .cloned()
            .collect(),
        note: payload.note.clone(),
    }
}

fn dedupe_preserve_order(values: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    values
        .into_iter()
        .filter(|value| seen.insert(value.clone()))
        .collect()
}

fn insert_resolution_log(
    conn: &Connection,
    proposal_id: &str,
    action: &str,
    applied_entity_ids: &[String],
    applied_edge_ids: &[String],
    resolved_by: &str,
    resolved_at: i64,
    note: Option<&str>,
) -> Result<(), IpcError> {
    let id = new_id("slog")?;
    conn.execute(
        "INSERT INTO staging_resolution_logs (id, proposal_id, action, applied_entity_ids_json, \
         applied_edge_ids_json, resolved_by, resolved_at, note) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);",
        params![
            id,
            proposal_id,
            action,
            to_json(&applied_entity_ids)?,
            to_json(&applied_edge_ids)?,
            resolved_by,
            resolved_at,
            note,
        ],
    )
    .map_err(|err| IpcError::storage(err.to_string()))?;
    Ok(())
}

/// 审批合库同事务签发 `ready` 粉碎回执；任何校验失败都会回滚整个审批事务。
fn issue_shred_receipt(
    conn: &Connection,
    cold: &ColdStore,
    proposal_id: &str,
    item_id: &str,
    entity_id: &str,
    now: i64,
) -> Result<bool, IpcError> {
    let key = shred_pending_key(proposal_id, item_id);
    let raw: Option<String> = conn
        .query_row(
            "SELECT value FROM _meta WHERE key = ?1;",
            params![key],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| IpcError::storage(err.to_string()))?;
    let Some(raw) = raw else {
        return Ok(false);
    };
    let binding: ShredPendingBinding = serde_json::from_str(&raw).map_err(|_| {
        IpcError::validation_failed("粉碎绑定元数据损坏，已拒绝合库")
    })?;
    binding.validate()?;

    let bytes = cold.get(&binding.cold_blob_id).map_err(|_| {
        IpcError::validation_failed("粉碎绑定的冷块不可解密或已丢失，已拒绝合库")
    })?;
    if crypto::sha256_hex(&bytes) != binding.file_sha256 {
        return Err(IpcError::validation_failed(
            "粉碎绑定的冷块内容与文件 SHA-256 不一致，已拒绝合库",
        ));
    }
    let root_exists: i64 = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM scan_whitelist_roots WHERE id = ?1);",
            params![binding.whitelist_root_id],
            |row| row.get(0),
        )
        .map_err(|err| IpcError::storage(err.to_string()))?;
    if root_exists == 0 {
        return Err(IpcError::validation_failed(
            "粉碎绑定指向的白名单根不存在，已拒绝合库",
        ));
    }
    let entity_exists: i64 = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM entities WHERE id = ?1);",
            params![entity_id],
            |row| row.get(0),
        )
        .map_err(|err| IpcError::storage(err.to_string()))?;
    if entity_exists == 0 {
        return Err(IpcError::validation_failed(
            "粉碎绑定指向的实体不存在，已拒绝合库",
        ));
    }

    let receipt_id = new_id("shred")?;
    conn.execute(
        "INSERT INTO shred_receipts (id, whitelist_root_id, canonical_path, volume_serial, \
         file_index_hi, file_index_lo, file_sha256, entity_id, cold_blob_id, status, created_at, \
         updated_at, shredded_at, error_message) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'ready', ?10, ?10, NULL, NULL);",
        params![
            receipt_id,
            binding.whitelist_root_id,
            binding.canonical_path,
            binding.volume_serial as i64,
            binding.file_index_hi as i64,
            binding.file_index_lo as i64,
            binding.file_sha256,
            entity_id,
            binding.cold_blob_id,
            now,
        ],
    )
    .map_err(|err| IpcError::storage(err.to_string()))?;
    conn.execute(
        "DELETE FROM _meta WHERE key = ?1;",
        params![key],
    )
    .map_err(|err| IpcError::storage(err.to_string()))?;
    Ok(true)
}

#[allow(dead_code)]
pub fn resolve_staging_proposal(
    db: &SqlCipherDb,
    cold: &ColdStore,
    request: &ResolveStagingRequest,
) -> Result<ResolveStagingResponse, IpcError> {
    resolve_staging_proposal_with_pwd_hmac(db, cold, None, request)
}

pub fn resolve_staging_proposal_with_pwd_hmac(
    db: &SqlCipherDb,
    cold: &ColdStore,
    pwd_hmac: Option<&PwdHmacKey>,
    request: &ResolveStagingRequest,
) -> Result<ResolveStagingResponse, IpcError> {
    validate_id(&request.proposal_id, "proposal_id")?;
    if let Some(revision) = &request.expected_target_revision {
        let revision = revision.trim();
        if revision.is_empty() || revision.chars().count() > 128 {
            return Err(IpcError::invalid_argument(
                "expected_target_revision 必须为 1..=128 个字符",
            ));
        }
    }
    let tx = Transaction::new_unchecked(db.conn(), TransactionBehavior::Immediate)
        .map_err(|err| IpcError::storage(format!("开启 BEGIN IMMEDIATE 事务失败: {err}")))?;

    let mut proposal = load_proposal(&tx, &request.proposal_id)?
        .ok_or_else(|| IpcError::not_found(format!("暂存提案不存在: {}", request.proposal_id)))?;
    if proposal.status != StagingStatus::Pending {
        return Err(IpcError::conflict("暂存提案已处理，不能重复审批"));
    }
    if proposal.source != StagingSource::SyncConflict && !request.conflict_resolutions.is_empty() {
        return Err(IpcError::invalid_argument(
            "仅 source = 'sync_conflict' 的提案可提交 conflict_resolutions",
        ));
    }

    let resolved_by = request
        .resolved_by
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("human")
        .to_string();
    if resolved_by.chars().count() > 128 {
        return Err(IpcError::invalid_argument("resolved_by 不得超过 128 个字符"));
    }
    if request
        .note
        .as_deref()
        .is_some_and(|note| note.chars().count() > 512)
    {
        return Err(IpcError::invalid_argument("note 不得超过 512 个字符"));
    }
    let now = now_millis();

    if request.action == ResolveStagingAction::Reject {
        if selection_non_empty(request.selection.as_ref()) {
            return Err(IpcError::invalid_argument("驳回动作不得携带非空 selection"));
        }
        // 驳回：按条目精确清理该提案全部未消费的粉碎绑定，绝不签发任何回执。
        // 使用精确 key 而不是 LIKE，避免 proposal id 中的 `_` 被当成通配符。
        for item in &proposal.payload.entity_items {
            tx.execute(
                "DELETE FROM _meta WHERE key = ?1;",
                params![shred_pending_key(&proposal.id, &item.item_id)],
            )
            .map_err(|err| IpcError::storage(err.to_string()))?;
        }
        tx.execute(
            "UPDATE staging_proposals SET status = 'rejected', resolved_at = ?1, resolved_by = ?2 \
             WHERE id = ?3;",
            params![now, resolved_by, proposal.id],
        )
        .map_err(|err| IpcError::storage(err.to_string()))?;
        insert_resolution_log(
            &tx,
            &proposal.id,
            "reject",
            &[],
            &[],
            &resolved_by,
            now,
            request.note.as_deref(),
        )?;
        // Wave R5-1：被拒提案只落不可逆 HMAC 指纹墓碑（绝不存明文），并串入防篡改审计链
        let source_str = serde_json::to_string(&proposal.source)
            .unwrap_or_default()
            .trim_matches('"')
            .to_string();
        let action_str = serde_json::to_string(&proposal.action)
            .unwrap_or_default()
            .trim_matches('"')
            .to_string();
        if let Some(hmac_key) = pwd_hmac {
            if let Ok(canonical) = serde_json::to_string(&proposal.payload) {
                let fp = crate::core::audit_chain::compute_proposal_tombstone_hmac(
                    hmac_key.as_bytes(),
                    &source_str,
                    &action_str,
                    proposal.target_entity_id.as_deref(),
                    &canonical,
                );
                crate::core::audit_chain::record_rejected_proposal_tombstone(
                    &tx,
                    &fp,
                    &source_str,
                    &action_str,
                    &resolved_by,
                    now,
                )?;
            }
        }
        let _ = crate::core::audit_chain::append_audit_event(
            &tx,
            "staging_resolve",
            &resolved_by,
            Some(&proposal.id),
            &serde_json::json!({
                "decision": "reject",
                "source": source_str,
                "action": action_str,
            }),
            now,
        );
        proposal.status = StagingStatus::Rejected;
        proposal.resolved_at = Some(now);
        proposal.resolved_by = Some(resolved_by);
        let mutation_revision = repo::next_mutation_revision_in_conn(&tx)?;
        let primary_entity_id = proposal.target_entity_id.clone();
        tx.commit()
            .map_err(|err| IpcError::storage(format!("提交审批事务失败: {err}")))?;
        return Ok(ResolveStagingResponse {
            proposal,
            applied_entity_ids: Vec::new(),
            applied_edge_ids: Vec::new(),
            remaining_items: 0,
            receipt: Some(MutationReceipt {
                revision: mutation_revision,
                domains: vec![MutationDomain::Staging],
                affected_entity_ids: Vec::new(),
                primary_entity_id,
                summary: Some("暂存提案已驳回".to_string()),
            }),
        });
    }

    let expected_revision = match (
        proposal.expected_target_revision.as_deref(),
        request.expected_target_revision.as_deref(),
    ) {
        (Some(left), Some(right)) if left.trim() != right.trim() => {
            return Err(IpcError::conflict(
                "请求版本锚点与提案版本锚点不一致",
            ))
        }
        (Some(revision), _) | (_, Some(revision)) => Some(revision.trim().to_string()),
        (None, None) => None,
    };

    let (selected_entities, selected_edges) =
        selected_ids(&proposal, request.selection.as_ref())?;

    let sync_conflict_detail = if proposal.source == StagingSource::SyncConflict {
        let detail = proposal.diff_summary.sync_conflict.as_ref().ok_or_else(|| {
            IpcError::validation_failed("sync_conflict 提案缺少 diff_summary.sync_conflict 明细")
        })?;
        Some(detail)
    } else {
        None
    };

    let mut pre_entity_revisions: BTreeMap<String, String> = BTreeMap::new();
    for item in proposal
        .payload
        .entity_items
        .iter()
        .filter(|item| selected_entities.contains(&item.item_id))
    {
        if item.action == StagingAction::Create {
            continue;
        }
        let target = item
            .target_entity_id
            .as_deref()
            .or(proposal.target_entity_id.as_deref())
            .ok_or_else(|| IpcError::invalid_argument("更新/归档项必须提供 target_entity_id"))?;
        validate_id(target, "target_entity_id")?;
        let current = entity_revision(&tx, target)?;
        let expected = item.expected_target_revision.as_deref().or_else(|| {
            if proposal.target_entity_id.as_deref() == Some(target) {
                expected_revision.as_deref()
            } else {
                None
            }
        });
        if let Some(expected) = expected {
            if expected.trim() != current {
                return Err(stale_entity_etag_conflict(
                    "目标实体已被并发修改，提案版本锚点已过期",
                ));
            }
        } else {
            return Err(stale_entity_etag_conflict(
                "实体项缺少版本锚点，拒绝静默覆盖并发修改",
            ));
        }
        if let Some(detail) = sync_conflict_detail {
            let sync_expected = format!("rev_{}", detail.local_version);
            if current != sync_expected {
                return Err(IpcError::conflict(
                    "目标实体已被并发修改，同步冲突提案版本已过期",
                ));
            }
        }
        pre_entity_revisions.insert(target.to_string(), current);
    }

    let mut pre_edge_revisions: BTreeMap<String, String> = BTreeMap::new();
    for item in proposal
        .payload
        .edge_items
        .iter()
        .filter(|item| selected_edges.contains(&item.item_id))
    {
        if item.action == StagingAction::Create {
            continue;
        }
        let target = item
            .target_edge_id
            .as_deref()
            .ok_or_else(|| IpcError::invalid_argument("更新边项必须提供 target_edge_id"))?;
        let current = edge_revision(&tx, target)?
            .ok_or_else(|| IpcError::not_found(format!("边不存在: {target}")))?;
        let expected = item.expected_target_revision.as_deref().ok_or_else(|| {
            IpcError::conflict("边项缺少版本锚点，拒绝静默覆盖并发修改")
        })?;
        if expected.trim() != current {
            return Err(IpcError::conflict(
                "边已被并发修改，提案版本锚点已过期",
            ));
        }
        pre_edge_revisions.insert(target.to_string(), current);
    }

    let mut applied_entity_ids = Vec::new();
    let mut shred_applied_items: Vec<(String, String)> = Vec::new();
    for item in proposal
        .payload
        .entity_items
        .iter()
        .filter(|item| selected_entities.contains(&item.item_id))
    {
        let entity_id = if let Some(detail) = sync_conflict_detail {
            apply_sync_conflict_item(
                &tx,
                cold,
                pwd_hmac,
                &proposal,
                item,
                detail,
                &request.conflict_resolutions,
                now,
                request.note.as_deref(),
            )?
        } else {
            apply_entity_item(
                &tx,
                cold,
                &proposal,
                item,
                now,
                request.note.as_deref(),
            )?
        };
        if item.action != StagingAction::Archive {
            shred_applied_items.push((item.item_id.clone(), entity_id.clone()));
        }
        applied_entity_ids.push(entity_id);
    }
    // 仅对实际选中且成功合库（非 archive）的条目，在同事务内签发 ready 回执。
    // 未选中条目的 `_meta` 绑定原样保留，绝不提前签发。
    let mut shred_receipts_issued = 0usize;
    for (item_id, entity_id) in &shred_applied_items {
        if issue_shred_receipt(&tx, cold, &proposal.id, item_id, entity_id, now)? {
            shred_receipts_issued += 1;
        }
    }
    let applied_has_cookie_ttl = applied_entity_ids.iter().any(|entity_id| {
        load_entity(&tx, entity_id)
            .ok()
            .flatten()
            .is_some_and(|entity| match entity.attributes {
                EntityAttributes::BrowserContainer(attrs) => attrs.cookie_ttl_summary.is_some(),
                EntityAttributes::PlatformAccount(attrs) => attrs.cookie_ttl_summary.is_some(),
                _ => false,
            })
    });
    let mut applied_edge_ids = Vec::new();
    for item in proposal
        .payload
        .edge_items
        .iter()
        .filter(|item| selected_edges.contains(&item.item_id))
    {
        applied_edge_ids.push(apply_edge_item(&tx, item, now)?);
    }

    let mut remaining = remaining_payload(&proposal.payload, &selected_entities, &selected_edges);
    let remaining_items = remaining.entity_items.len() + remaining.edge_items.len();
    let mut next_expected = proposal.expected_target_revision.clone();

    if remaining_items > 0 {
        let mut post_entity_revisions: BTreeMap<String, (String, String)> = BTreeMap::new();
        for (target, pre) in &pre_entity_revisions {
            if let Ok(post) = entity_revision(&tx, target) {
                post_entity_revisions.insert(target.clone(), (pre.clone(), post));
            }
        }
        let mut post_edge_revisions: BTreeMap<String, (String, String)> = BTreeMap::new();
        for (target, pre) in &pre_edge_revisions {
            if let Ok(Some(post)) = edge_revision(&tx, target) {
                post_edge_revisions.insert(target.clone(), (pre.clone(), post));
            }
        }
        for item in &mut remaining.entity_items {
            if item.action == StagingAction::Create {
                continue;
            }
            let target = item
                .target_entity_id
                .as_deref()
                .or(proposal.target_entity_id.as_deref());
            let Some(target) = target else {
                continue;
            };
            if let Some((pre, post)) = post_entity_revisions.get(target) {
                if item.expected_target_revision.as_deref() == Some(pre.as_str()) {
                    item.expected_target_revision = Some(post.clone());
                }
            }
        }
        for item in &mut remaining.edge_items {
            if item.action == StagingAction::Create {
                continue;
            }
            let Some(target) = item.target_edge_id.as_deref() else {
                continue;
            };
            if let Some((pre, post)) = post_edge_revisions.get(target) {
                if item.expected_target_revision.as_deref() == Some(pre.as_str()) {
                    item.expected_target_revision = Some(post.clone());
                }
            }
        }
        if let Some(target) = proposal.target_entity_id.as_deref() {
            if let Some((pre, post)) = post_entity_revisions.get(target) {
                if next_expected.as_deref() == Some(pre.as_str()) {
                    next_expected = Some(post.clone());
                }
            }
        }
    }

    let (payload_json, diff_json, status, stored_expected, resolved_at, resolved_by_value) =
        if remaining_items > 0 {
            (
                to_json(&remaining)?,
                to_json(&generate_diff_summary(&remaining))?,
                "pending",
                next_expected.clone(),
                None,
                None,
            )
        } else {
            (
                to_json(&proposal.payload)?,
                to_json(&proposal.diff_summary)?,
                "approved",
                proposal.expected_target_revision.clone(),
                Some(now),
                Some(resolved_by.clone()),
            )
        };
    tx.execute(
        "UPDATE staging_proposals SET payload_json = ?1, diff_summary_json = ?2, \
         expected_target_revision = ?3, status = ?4, resolved_at = ?5, resolved_by = ?6 \
         WHERE id = ?7;",
        params![
            payload_json,
            diff_json,
            stored_expected,
            status,
            resolved_at,
            resolved_by_value,
            proposal.id
        ],
    )
    .map_err(|err| IpcError::storage(err.to_string()))?;
    insert_resolution_log(
        &tx,
        &proposal.id,
        "approve",
        &applied_entity_ids,
        &applied_edge_ids,
        &resolved_by,
        now,
        request.note.as_deref(),
    )?;

    // Wave R5-3：来自编码护盾配置的提案经人工批准落库时，自动归档为机器身份台账（NHI 供数）并串入防篡改审计链。
    if matches!(proposal.source, StagingSource::Ide | StagingSource::CodingShield) {
        let selected_items: Vec<&StagingEntityItem> = proposal
            .payload
            .entity_items
            .iter()
            .filter(|item| selected_entities.contains(&item.item_id))
            .collect();
        for (idx, entity_id) in applied_entity_ids.iter().enumerate() {
            if let Some(item) = selected_items.get(idx) {
                let is_machine = item
                    .tags
                    .iter()
                    .any(|t| t == "machine_identity" || t == "coding_shield");
                if is_machine {
                    let issuer = item
                        .tags
                        .iter()
                        .find_map(|t| t.strip_prefix("issuer:"))
                        .unwrap_or("coding_shield")
                        .to_string();
                    let display_name = item
                        .display_name
                        .clone()
                        .unwrap_or_else(|| entity_id.clone());
                    let _ = crate::core::audit_chain::upsert_machine_identity(
                        &tx,
                        &crate::core::audit_chain::UpsertMachineIdentityRequest {
                            id: Some(format!("nhi_{entity_id}")),
                            owner_entity_id: Some(entity_id.clone()),
                            display_name,
                            issuer,
                            credential_kind: "api_key".to_string(),
                            declared_scopes: vec!["coding_shield:inject_env".to_string()],
                            observed_scopes: vec![],
                            status: Some("active".to_string()),
                            expires_at: None,
                            last_observed_at: Some(now),
                        },
                        now,
                    );
                }
            }
        }
        let _ = crate::core::audit_chain::append_audit_event(
            &tx,
            "staging_resolve",
            &resolved_by,
            Some(&proposal.id),
            &serde_json::json!({
                "decision": "approve",
                "source": "ide",
                "applied_count": applied_entity_ids.len(),
            }),
            now,
        );
    }

    if remaining_items > 0 {
        proposal.payload = remaining;
        proposal.diff_summary = generate_diff_summary(&proposal.payload);
        proposal.expected_target_revision = next_expected;
    }
    // 全量批准时保留原 payload 作为审计快照：`StagingPayload` Schema 要求至少 1 项，
    // 且已应用的条目仍需可追溯，因此不写入空 payload。
    proposal.status = if remaining_items > 0 {
        StagingStatus::Pending
    } else {
        StagingStatus::Approved
    };
    proposal.resolved_at = (remaining_items == 0).then_some(now);
    proposal.resolved_by = (remaining_items == 0).then_some(resolved_by);
    let mutation_revision = repo::next_mutation_revision_in_conn(&tx)?;
    tx.commit()
        .map_err(|err| IpcError::storage(format!("提交审批事务失败: {err}")))?;

    let applied_entity_ids = dedupe_preserve_order(applied_entity_ids);
    let applied_edge_ids = dedupe_preserve_order(applied_edge_ids);
    let mut receipt_domains = vec![MutationDomain::Staging];
    if !applied_entity_ids.is_empty() {
        receipt_domains.push(MutationDomain::Entities);
        receipt_domains.push(MutationDomain::Overview);
        receipt_domains.push(MutationDomain::Graph);
        receipt_domains.push(MutationDomain::Risk);
    } else if !applied_edge_ids.is_empty() {
        receipt_domains.push(MutationDomain::Overview);
        receipt_domains.push(MutationDomain::Graph);
        receipt_domains.push(MutationDomain::Risk);
    }
    if shred_receipts_issued > 0 {
        receipt_domains.push(MutationDomain::ShredReceipts);
    }
    if applied_has_cookie_ttl {
        receipt_domains.push(MutationDomain::CookieTtl);
    }
    let primary_entity_id = if applied_entity_ids.len() == 1 {
        Some(applied_entity_ids[0].clone())
    } else {
        proposal.target_entity_id.clone()
    };
    let receipt = Some(MutationReceipt {
        revision: mutation_revision,
        domains: receipt_domains,
        affected_entity_ids: applied_entity_ids.clone(),
        primary_entity_id,
        summary: Some(format!(
            "暂存提案审批：实体 {} 项 / 边 {} 项 / 剩余 {} 项",
            applied_entity_ids.len(),
            applied_edge_ids.len(),
            remaining_items
        )),
    });

    Ok(ResolveStagingResponse {
        proposal,
        applied_entity_ids,
        applied_edge_ids,
        remaining_items,
        receipt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::entities::{
        Actor as EntityActor, AddressAttributes, BrowserContainerAttributes, ContainerKind,
        ContainerStatus, CookieTtlSummary as EntityCookieTtlSummary, EmailAttributes,
        PlatformAccountAttributes, PlatformAccountStatus, SecretKind, SecretRef, ServiceType,
    };
    use crate::core::storage::cold::ColdStore;
    use crate::core::storage::sqlcipher::SqlCipherDb;
    use crate::ipc::{
        AllowedMetadataFieldPath, CreateStagingProposalRequest, ListStagingQuery, PageRequest,
        ResolveStagingAction, ResolveStagingRequest, StagingAction, StagingEntityItem, StagingPayload,
        StagingSelection, StagingSource, UpsertEntityRequest,
    };

    struct Harness {
        dir: std::path::PathBuf,
        db: SqlCipherDb,
        cold: ColdStore,
    }

    impl Harness {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "anchor-vault-staging-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let mut db = SqlCipherDb::open(&dir.join("vault.db"), &[6u8; 32]).unwrap();
            db.initialize().unwrap();
            let cold = ColdStore::new(&dir, [8u8; 32]).unwrap();
            Self { dir, db, cold }
        }

        fn reopen(&mut self) {
            let dir = self.dir.clone();
            let path = dir.join("vault.db");
            let db = SqlCipherDb::open(&path, &[6u8; 32]).unwrap();
            self.db = db;
        }

        fn insert_platform(&self, id: &str, platform: &str, updated_at: i64) {
            let attributes = EntityAttributes::PlatformAccount(PlatformAccountAttributes {
                platform_name: platform.to_string(),
                service_type: ServiceType::Subscriptions,
                login_url: None,
                login_method: None,
                primary_email_id: None,
                handle: None,
                password_ref: None,
                password_hint: None,
                totp_secret_ref: None,
                backup_codes_ref: None,
                security_questions: Vec::new(),
                registration_identity_id: None,
                registration_address_snapshot: None,
                registration_postal_code: None,
                registration_ip_snapshot_id: None,
                registered_at: None,
                container_id: None,
                status: Some(PlatformAccountStatus::Active),
                subscription: None,
                session_state_ref: None,
                cookie_ttl_summary: None,
                notes: None,
            });
            self.db
                .conn()
                .execute(
                    "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, \
                     created_at, updated_at) VALUES (?1, 'platform_account', ?2, 'normal', ?3, 1, ?4);",
                    params![id, platform, serde_json::to_string(&attributes).unwrap(), updated_at],
                )
                .unwrap();
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn email_item(item_id: &str, address: &str) -> StagingEntityItem {
        StagingEntityItem {
            item_id: item_id.to_string(),
            action: StagingAction::Create,
            target_entity_id: None,
            expected_target_revision: None,
            entity_type: EntityType::Email,
            display_name: Some(address.to_string()),
            region_code: None,
            group_ids: Vec::new(),
            status: None,
            tags: Vec::new(),
            attributes: Some(EntityAttributes::Email(EmailAttributes {
                address: address.to_string(),
                provider: None,
                login_method: None,
                recovery_email: None,
                recovery_phone: None,
                totp_secret_ref: None,
                backup_codes_ref: None,
                session_state_ref: None,
                owner_identity_id: None,
                mail_channel: None,
                notes: None,
            })),
            field_patches: Vec::new(),
            cold_blob_refs: Vec::new(),
        }
    }

    fn create_request(items: Vec<StagingEntityItem>) -> CreateStagingProposalRequest {
        CreateStagingProposalRequest {
            source: StagingSource::Parser,
            actor: EntityActor::Agent,
            target_entity_id: None,
            expected_target_revision: None,
            action: StagingAction::Create,
            payload: StagingPayload {
                entity_items: items,
                edge_items: Vec::new(),
                note: Some("batch test".to_string()),
            },
            diff_summary: None,
        }
    }

    fn list_all(harness: &Harness) -> Page<StagingProposal> {
        list_staging_proposals(
            &harness.db,
            &ListStagingQuery {
                status: None,
                source: None,
                target_entity_id: None,
                page: PageRequest::default(),
            },
        )
        .unwrap()
    }

    #[test]
    fn create_list_and_filter_proposals() {
        let harness = Harness::new("list");
        let proposal = create_staging_proposal(
            &harness.db,
            &harness.cold,
            &create_request(vec![email_item("item_1", "a@example.com")]),
        )
        .unwrap();
        assert_eq!(proposal.status, StagingStatus::Pending);
        assert_eq!(proposal.diff_summary.total_items, 1);
        assert_eq!(proposal.diff_summary.entity_creates, Some(1));

        let page = list_all(&harness);
        assert_eq!(page.total, 1);
        assert_eq!(page.items[0].id, proposal.id);

        let filtered = list_staging_proposals(
            &harness.db,
            &ListStagingQuery {
                status: Some(StagingStatus::Approved),
                source: Some(StagingSource::Parser),
                target_entity_id: None,
                page: PageRequest::default(),
            },
        )
        .unwrap();
        assert_eq!(filtered.total, 0);

        let invalid = create_staging_proposal(&harness.db, &harness.cold, &create_request(Vec::new()))
            .unwrap_err();
        assert_eq!(invalid.code, crate::ipc::IpcErrorCode::InvalidArgument);
    }

    #[test]
    fn partial_approval_keeps_residue_then_full_approval() {
        let harness = Harness::new("partial");
        let proposal = create_staging_proposal(
            &harness.db,
            &harness.cold,
            &create_request(vec![
                email_item("item_1", "a@example.com"),
                email_item("item_2", "b@example.com"),
            ]),
        )
        .unwrap();

        let first = resolve_staging_proposal(
            &harness.db,
            &harness.cold,
            &ResolveStagingRequest {
                proposal_id: proposal.id.clone(),
                action: ResolveStagingAction::Approve,
                selection: Some(StagingSelection {
                    entity_item_ids: vec!["item_1".to_string()],
                    edge_item_ids: Vec::new(),
                }),
                expected_target_revision: None,
                resolved_by: Some("human:tester".to_string()),
                note: None,
                conflict_resolutions: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(first.remaining_items, 1);
        assert_eq!(first.proposal.status, StagingStatus::Pending);
        assert_eq!(first.proposal.payload.entity_items.len(), 1);
        assert!(first.proposal.resolved_at.is_none());
        assert_eq!(first.applied_entity_ids.len(), 1);
        assert_eq!(
            harness
                .db
                .query_i64("SELECT COUNT(*) FROM entities;")
                .unwrap(),
            1
        );

        let second = resolve_staging_proposal(
            &harness.db,
            &harness.cold,
            &ResolveStagingRequest {
                proposal_id: proposal.id.clone(),
                action: ResolveStagingAction::Approve,
                selection: None,
                expected_target_revision: None,
                resolved_by: Some("human:tester".to_string()),
                note: None,
                conflict_resolutions: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(second.remaining_items, 0);
        assert_eq!(second.proposal.status, StagingStatus::Approved);
        assert!(second.proposal.resolved_at.is_some());
        assert_eq!(second.proposal.resolved_by.as_deref(), Some("human:tester"));
        assert_eq!(
            second.proposal.payload.entity_items.len(),
            1,
            "全量批准必须保留原 payload 作为非空审计快照"
        );
        assert_eq!(
            harness
                .db
                .query_i64("SELECT COUNT(*) FROM entities;")
                .unwrap(),
            2
        );
    }

    #[test]
    fn reject_rejects_non_empty_selection() {
        let harness = Harness::new("reject");
        let proposal = create_staging_proposal(
            &harness.db,
            &harness.cold,
            &create_request(vec![email_item("item_1", "a@example.com")]),
        )
        .unwrap();
        let err = resolve_staging_proposal(
            &harness.db,
            &harness.cold,
            &ResolveStagingRequest {
                proposal_id: proposal.id.clone(),
                action: ResolveStagingAction::Reject,
                selection: Some(StagingSelection {
                    entity_item_ids: vec!["item_1".to_string()],
                    edge_item_ids: Vec::new(),
                }),
                expected_target_revision: None,
                resolved_by: None,
                note: None,
                conflict_resolutions: Vec::new(),
            },
        )
        .unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::InvalidArgument);

        let rejected = resolve_staging_proposal(
            &harness.db,
            &harness.cold,
            &ResolveStagingRequest {
                proposal_id: proposal.id,
                action: ResolveStagingAction::Reject,
                selection: None,
                expected_target_revision: None,
                resolved_by: None,
                note: Some("not acceptable".to_string()),
                conflict_resolutions: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(rejected.proposal.status, StagingStatus::Rejected);
        assert_eq!(rejected.proposal.resolved_by.as_deref(), Some("human"));
    }

    #[test]
    fn version_conflict_is_rejected() {
        let harness = Harness::new("revision");
        harness.insert_platform("ent_platform", "Acme", 1_000);

        let request = CreateStagingProposalRequest {
            source: StagingSource::Mcp,
            actor: EntityActor::Agent,
            target_entity_id: Some("ent_platform".to_string()),
            expected_target_revision: Some("rev_1".to_string()),
            action: StagingAction::Update,
            payload: StagingPayload {
                entity_items: vec![StagingEntityItem {
                    action: StagingAction::Update,
                    target_entity_id: Some("ent_platform".to_string()),
                    expected_target_revision: Some("rev_1".to_string()),
                    attributes: None,
                    ..email_item("item_update", "a@example.com")
                }],
                edge_items: Vec::new(),
                note: None,
            },
            diff_summary: None,
        };
        let proposal = create_staging_proposal(&harness.db, &harness.cold, &request).unwrap();

        harness
            .db
            .conn()
            .execute(
                "UPDATE entities SET version = 2 WHERE id = 'ent_platform';",
                [],
            )
            .unwrap();

        let err = resolve_staging_proposal(
            &harness.db,
            &harness.cold,
            &ResolveStagingRequest {
                proposal_id: proposal.id,
                action: ResolveStagingAction::Approve,
                selection: None,
                expected_target_revision: Some("rev_1".to_string()),
                resolved_by: Some("human:tester".to_string()),
                note: None,
                conflict_resolutions: Vec::new(),
            },
        )
        .unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::Conflict);
    }

    #[test]
    fn proposal_persists_across_sqlcipher_reopen() {
        let mut harness = Harness::new("reopen");
        let proposal = create_staging_proposal(
            &harness.db,
            &harness.cold,
            &create_request(vec![email_item("item_1", "persist@example.com")]),
        )
        .unwrap();
        harness.reopen();
        let page = list_all(&harness);
        assert_eq!(page.total, 1);
        assert_eq!(page.items[0].id, proposal.id);
        assert_eq!(page.items[0].payload.entity_items.len(), 1);
    }

    #[test]
    fn sensitive_pointer_never_writes_plaintext() {
        let harness = Harness::new("secret");
        harness.insert_platform("ent_platform", "Acme", 1_000);

        let sealed = harness
            .cold
            .put(b"SuperSecret-Plaintext", Some("text/plain"))
            .unwrap();
        let secret = SecretRef {
            kind: SecretKind::Password,
            cold_blob_id: sealed.blob_id.clone(),
            hint: Some("hint-only".to_string()),
        };
        let request = CreateStagingProposalRequest {
            source: StagingSource::Mcp,
            actor: EntityActor::Agent,
            target_entity_id: Some("ent_platform".to_string()),
            expected_target_revision: Some("rev_1".to_string()),
            action: StagingAction::Update,
            payload: StagingPayload {
                entity_items: vec![StagingEntityItem {
                    item_id: "item_secret".to_string(),
                    action: StagingAction::Update,
                    target_entity_id: Some("ent_platform".to_string()),
                    expected_target_revision: Some("rev_1".to_string()),
                    entity_type: EntityType::PlatformAccount,
                    display_name: None,
                    region_code: None,
                    group_ids: Vec::new(),
                    status: None,
                    tags: Vec::new(),
                    attributes: None,
                    field_patches: vec![StagingFieldPatch {
                        field_path: AllowedMetadataFieldPath::AttributesNotes,
                        op: StagingFieldPatchOp::Set,
                        value: Some(MetadataPatchValue::Text("rotated via proposal".to_string())),
                    }],
                    cold_blob_refs: vec![StagingColdBlobSlot {
                        pointer_field: ColdBlobPointerField::PasswordRef,
                        secret_ref: Some(secret),
                        cold_blob_ref: None,
                    }],
                }],
                edge_items: Vec::new(),
                note: None,
            },
            diff_summary: None,
        };
        let proposal = create_staging_proposal(&harness.db, &harness.cold, &request).unwrap();
        let response = resolve_staging_proposal(
            &harness.db,
            &harness.cold,
            &ResolveStagingRequest {
                proposal_id: proposal.id,
                action: ResolveStagingAction::Approve,
                selection: None,
                expected_target_revision: Some("rev_1".to_string()),
                resolved_by: Some("human:tester".to_string()),
                note: None,
                conflict_resolutions: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(response.remaining_items, 0);

        let attributes: String = harness
            .db
            .conn()
            .query_row(
                "SELECT attributes_json FROM entities WHERE id = 'ent_platform';",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(attributes.contains("cold_blob_id"));
        assert!(attributes.contains(&sealed.blob_id));
        assert!(!attributes.contains("SuperSecret"));
        assert!(attributes.contains("rotated via proposal"));

        let history: Vec<(Option<String>, Option<String>)> = {
            let mut stmt = harness
                .db
                .conn()
                .prepare(
                    "SELECT old_value_masked, new_value_masked FROM field_history \
                     WHERE entity_id = 'ent_platform' AND field_path = 'attributes.password_ref';",
                )
                .unwrap();
            let rows = stmt
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap();
            rows.map(|row| row.unwrap()).collect()
        };
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].0, None);
        assert_eq!(history[0].1.as_deref(), Some(MASK));
        assert!(!history[0]
            .1
            .as_deref()
            .unwrap_or_default()
            .contains(&sealed.blob_id));
    }

    #[test]
    fn edge_items_create_apply_in_same_transaction() {
        let harness = Harness::new("edge");
        harness.insert_platform("ent_a", "Acme", 1_000);
        harness.insert_platform("ent_b", "Bravo", 1_000);
        let request = CreateStagingProposalRequest {
            source: StagingSource::Import,
            actor: EntityActor::Import,
            target_entity_id: None,
            expected_target_revision: None,
            action: StagingAction::Create,
            payload: StagingPayload {
                entity_items: Vec::new(),
                edge_items: vec![StagingEdgeItem {
                    item_id: "edge_item_1".to_string(),
                    action: StagingAction::Create,
                    target_edge_id: Some("edge_created".to_string()),
                    expected_target_revision: None,
                    from_entity_id: "ent_a".to_string(),
                    to_entity_id: "ent_b".to_string(),
                    relation: EdgeRelation::Owns,
                    group_id: None,
                    metadata: None,
                }],
                note: None,
            },
            diff_summary: None,
        };
        let proposal = create_staging_proposal(&harness.db, &harness.cold, &request).unwrap();
        let response = resolve_staging_proposal(
            &harness.db,
            &harness.cold,
            &ResolveStagingRequest {
                proposal_id: proposal.id,
                action: ResolveStagingAction::Approve,
                selection: None,
                expected_target_revision: None,
                resolved_by: None,
                note: None,
                conflict_resolutions: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(response.applied_edge_ids, vec!["edge_created".to_string()]);
        assert_eq!(
            harness
                .db
                .query_i64("SELECT COUNT(*) FROM edges WHERE id = 'edge_created';")
                .unwrap(),
            1
        );
    }

    #[test]
    fn duplicate_item_ids_are_rejected() {
        let harness = Harness::new("duplicate");
        let err = create_staging_proposal(
            &harness.db,
            &harness.cold,
            &create_request(vec![
                email_item("item_same", "a@example.com"),
                email_item("item_same", "b@example.com"),
            ]),
        )
        .unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::InvalidArgument);
    }

    #[test]
    fn address_fingerprint_is_recomputed_and_card_billing_validated() {
        let harness = Harness::new("address");
        let address_item = StagingEntityItem {
            item_id: "item_addr".to_string(),
            action: StagingAction::Create,
            target_entity_id: Some("ent_addr".to_string()),
            expected_target_revision: None,
            entity_type: EntityType::Address,
            display_name: Some("Billing".to_string()),
            region_code: None,
            group_ids: Vec::new(),
            status: None,
            tags: Vec::new(),
            attributes: Some(EntityAttributes::Address(AddressAttributes {
                label: None,
                country_code: "US".to_string(),
                region_code: Some("CA".to_string()),
                admin_area: None,
                city: Some("San Francisco".to_string()),
                line1: Some("1 Market St".to_string()),
                line2: None,
                postal_code: "94107".to_string(),
                fingerprint: None,
                fingerprint_algo: None,
                is_default_billing: None,
                notes: None,
            })),
            field_patches: Vec::new(),
            cold_blob_refs: Vec::new(),
        };
        let proposal = create_staging_proposal(
            &harness.db,
            &harness.cold,
            &create_request(vec![address_item]),
        )
        .unwrap();
        resolve_staging_proposal(
            &harness.db,
            &harness.cold,
            &ResolveStagingRequest {
                proposal_id: proposal.id,
                action: ResolveStagingAction::Approve,
                selection: None,
                expected_target_revision: None,
                resolved_by: None,
                note: None,
                conflict_resolutions: Vec::new(),
            },
        )
        .unwrap();
        let attributes: String = harness
            .db
            .conn()
            .query_row(
                "SELECT attributes_json FROM entities WHERE id = 'ent_addr';",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let parsed: EntityAttributes = serde_json::from_str(&attributes).unwrap();
        match parsed {
            EntityAttributes::Address(address) => {
                assert!(address.fingerprint.is_some());
                assert!(address.fingerprint_algo.is_some());
            }
            other => panic!("unexpected attributes: {other:?}"),
        }
    }

    fn entity_patch_item(
        item_id: &str,
        target: &str,
        expected: &str,
        field_path: AllowedMetadataFieldPath,
        text: &str,
    ) -> StagingEntityItem {
        StagingEntityItem {
            item_id: item_id.to_string(),
            action: StagingAction::Update,
            target_entity_id: Some(target.to_string()),
            expected_target_revision: Some(expected.to_string()),
            entity_type: EntityType::PlatformAccount,
            display_name: None,
            region_code: None,
            group_ids: Vec::new(),
            status: None,
            tags: Vec::new(),
            attributes: None,
            field_patches: vec![StagingFieldPatch {
                field_path,
                op: StagingFieldPatchOp::Set,
                value: Some(MetadataPatchValue::Text(text.to_string())),
            }],
            cold_blob_refs: Vec::new(),
        }
    }

    #[test]
    fn partial_approval_advances_residual_anchor_and_persists_audit() {
        let mut harness = Harness::new("partial_audit");
        harness.insert_platform("ent_platform", "Acme", 1_000);
        harness.insert_platform("ent_other", "Bravo", 1_000);
        let request = CreateStagingProposalRequest {
            source: StagingSource::Mcp,
            actor: EntityActor::Agent,
            target_entity_id: Some("ent_platform".to_string()),
            expected_target_revision: Some("rev_1".to_string()),
            action: StagingAction::Update,
            payload: StagingPayload {
                entity_items: vec![
                    entity_patch_item(
                        "item_patch_1",
                        "ent_platform",
                        "rev_1",
                        AllowedMetadataFieldPath::AttributesNotes,
                        "first patch",
                    ),
                    entity_patch_item(
                        "item_patch_2",
                        "ent_platform",
                        "rev_1",
                        AllowedMetadataFieldPath::AttributesLoginUrl,
                        "https://two.example.com",
                    ),
                    entity_patch_item(
                        "item_other",
                        "ent_other",
                        "rev_1",
                        AllowedMetadataFieldPath::AttributesNotes,
                        "independent target",
                    ),
                ],
                edge_items: Vec::new(),
                note: None,
            },
            diff_summary: None,
        };
        let proposal = create_staging_proposal(&harness.db, &harness.cold, &request).unwrap();

        let first = resolve_staging_proposal(
            &harness.db,
            &harness.cold,
            &ResolveStagingRequest {
                proposal_id: proposal.id.clone(),
                action: ResolveStagingAction::Approve,
                selection: Some(StagingSelection {
                    entity_item_ids: vec!["item_patch_1".to_string()],
                    edge_item_ids: Vec::new(),
                }),
                expected_target_revision: Some("rev_1".to_string()),
                resolved_by: Some("human:tester".to_string()),
                note: Some("first batch".to_string()),
                conflict_resolutions: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(first.remaining_items, 2);
        assert_eq!(first.proposal.status, StagingStatus::Pending);
        assert_eq!(
            first.proposal.expected_target_revision.as_deref(),
            Some("rev_2")
        );
        assert_eq!(
            first.proposal.payload.entity_items[0]
                .expected_target_revision
                .as_deref(),
            Some("rev_2"),
            "部分批准必须将同目标残项锚点推进到 post_rev"
        );
        assert_eq!(
            first.proposal.payload.entity_items[1]
                .expected_target_revision
                .as_deref(),
            Some("rev_1"),
            "不得误改无冲突的独立目标锚点"
        );
        assert_eq!(
            harness
                .db
                .query_i64("SELECT version FROM entities WHERE id = 'ent_other';")
                .unwrap(),
            1,
            "未应用目标不得被版本推进"
        );
        assert_eq!(
            harness
                .db
                .query_i64(
                    "SELECT version FROM entities WHERE id = 'ent_platform';"
                )
                .unwrap(),
            2
        );
        let log_count = harness
            .db
            .query_i64(&format!(
                "SELECT COUNT(*) FROM staging_resolution_logs WHERE proposal_id = '{}';",
                proposal.id
            ))
            .unwrap();
        assert_eq!(log_count, 1);
        let (entity_ids, resolved_by): (String, String) = harness
            .db
            .conn()
            .query_row(
                "SELECT applied_entity_ids_json, resolved_by FROM staging_resolution_logs \
                 WHERE proposal_id = ?1 ORDER BY resolved_at DESC LIMIT 1;",
                params![proposal.id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert!(entity_ids.contains("ent_platform"));
        assert_eq!(resolved_by, "human:tester");

        harness.reopen();
        let payload_json: String = harness
            .db
            .conn()
            .query_row(
                "SELECT payload_json FROM staging_proposals WHERE id = ?1;",
                params![proposal.id],
                |row| row.get(0),
            )
            .unwrap();
        let persisted: StagingPayload = serde_json::from_str(&payload_json).unwrap();
        assert_eq!(
            persisted.entity_items[0].expected_target_revision.as_deref(),
            Some("rev_2"),
            "重开 SQLCipher 后残项锚点必须仍然有效"
        );
        assert_eq!(
            harness
                .db
                .query_i64(&format!(
                    "SELECT COUNT(*) FROM staging_resolution_logs WHERE proposal_id = '{}';",
                    proposal.id
                ))
                .unwrap(),
            1
        );

        let second = resolve_staging_proposal(
            &harness.db,
            &harness.cold,
            &ResolveStagingRequest {
                proposal_id: proposal.id.clone(),
                action: ResolveStagingAction::Approve,
                selection: None,
                expected_target_revision: None,
                resolved_by: Some("human:tester".to_string()),
                note: Some("second batch".to_string()),
                conflict_resolutions: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(second.remaining_items, 0);
        assert_eq!(second.proposal.status, StagingStatus::Approved);
        assert_eq!(
            harness
                .db
                .query_i64(
                    "SELECT version FROM entities WHERE id = 'ent_platform';"
                )
                .unwrap(),
            3
        );
        assert_eq!(
            harness
                .db
                .query_i64("SELECT version FROM entities WHERE id = 'ent_other';")
                .unwrap(),
            2
        );
        assert_eq!(
            harness
                .db
                .query_i64(&format!(
                    "SELECT COUNT(*) FROM staging_resolution_logs WHERE proposal_id = '{}';",
                    proposal.id
                ))
                .unwrap(),
            2
        );
    }

    #[test]
    fn stale_approval_conflicts_but_reject_still_succeeds() {
        let harness = Harness::new("stale_reject");
        harness.insert_platform("ent_platform", "Acme", 1_000);
        let proposal = create_staging_proposal(
            &harness.db,
            &harness.cold,
            &CreateStagingProposalRequest {
                source: StagingSource::Mcp,
                actor: EntityActor::Agent,
                target_entity_id: Some("ent_platform".to_string()),
                expected_target_revision: Some("rev_1".to_string()),
                action: StagingAction::Update,
                payload: StagingPayload {
                    entity_items: vec![entity_patch_item(
                        "item_patch",
                        "ent_platform",
                        "rev_1",
                        AllowedMetadataFieldPath::AttributesNotes,
                        "stale write",
                    )],
                    edge_items: Vec::new(),
                    note: None,
                },
                diff_summary: None,
            },
        )
        .unwrap();

        harness
            .db
            .conn()
            .execute(
                "UPDATE entities SET version = 2 WHERE id = 'ent_platform';",
                [],
            )
            .unwrap();
        let err = resolve_staging_proposal(
            &harness.db,
            &harness.cold,
            &ResolveStagingRequest {
                proposal_id: proposal.id.clone(),
                action: ResolveStagingAction::Approve,
                selection: None,
                expected_target_revision: Some("rev_1".to_string()),
                resolved_by: None,
                note: None,
                conflict_resolutions: Vec::new(),
            },
        )
        .unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::Conflict);

        let rejected = resolve_staging_proposal(
            &harness.db,
            &harness.cold,
            &ResolveStagingRequest {
                proposal_id: proposal.id.clone(),
                action: ResolveStagingAction::Reject,
                selection: None,
                expected_target_revision: Some("rev_1".to_string()),
                resolved_by: Some("human:tester".to_string()),
                note: Some("stale proposal rejected".to_string()),
                conflict_resolutions: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(rejected.proposal.status, StagingStatus::Rejected);
        assert_eq!(
            harness
                .db
                .query_i64(&format!(
                    "SELECT COUNT(*) FROM staging_resolution_logs \
                     WHERE proposal_id = '{}' AND action = 'reject';",
                    proposal.id
                ))
                .unwrap(),
            1
        );
        assert_eq!(
            harness
                .db
                .query_i64("SELECT version FROM entities WHERE id = 'ent_platform';")
                .unwrap(),
            2,
            "驳回不得改写目标实体版本"
        );
    }

    #[test]
    fn entity_etag_binds_version_and_updated_at_and_stale_commit_returns_stale_entity_etag() {
        let harness = Harness::new("etag_lock");
        harness.insert_platform("ent_etag", "Acme", 1_000);
        let before = entity_etag(harness.db.conn(), "ent_etag").unwrap();
        assert_eq!(before, "etag_v1_1000");

        // 任一维变化（version / updated_at）都导致 ETag 漂移
        harness
            .db
            .conn()
            .execute("UPDATE entities SET version = 2 WHERE id = 'ent_etag';", [])
            .unwrap();
        let after_version = entity_etag(harness.db.conn(), "ent_etag").unwrap();
        assert_ne!(before, after_version);
        harness
            .db
            .conn()
            .execute("UPDATE entities SET updated_at = 2000 WHERE id = 'ent_etag';", [])
            .unwrap();
        let after_updated = entity_etag(harness.db.conn(), "ent_etag").unwrap();
        assert_ne!(after_version, after_updated);

        // 复位到 rev_1 / updated_at=1000 后按旧 ETag 正常暂存
        harness
            .db
            .conn()
            .execute(
                "UPDATE entities SET version = 1, updated_at = 1000 WHERE id = 'ent_etag';",
                [],
            )
            .unwrap();
        assert_eq!(entity_etag(harness.db.conn(), "ent_etag").unwrap(), before);
        let proposal = create_staging_proposal(
            &harness.db,
            &harness.cold,
            &CreateStagingProposalRequest {
                source: StagingSource::Mcp,
                actor: EntityActor::Agent,
                target_entity_id: Some("ent_etag".to_string()),
                expected_target_revision: Some("rev_1".to_string()),
                action: StagingAction::Update,
                payload: StagingPayload {
                    entity_items: vec![entity_patch_item(
                        "item_etag_patch",
                        "ent_etag",
                        "rev_1",
                        AllowedMetadataFieldPath::AttributesNotes,
                        "etag write",
                    )],
                    edge_items: Vec::new(),
                    note: None,
                },
                diff_summary: None,
            },
        )
        .unwrap();

        // 人类原地编辑导致实体现行版本漂移：提交时 100% 返回 Conflict(STALE_ENTITY_ETAG)
        harness
            .db
            .conn()
            .execute(
                "UPDATE entities SET version = 2, updated_at = 2_000 WHERE id = 'ent_etag';",
                [],
            )
            .unwrap();
        let err = resolve_staging_proposal(
            &harness.db,
            &harness.cold,
            &ResolveStagingRequest {
                proposal_id: proposal.id.clone(),
                action: ResolveStagingAction::Approve,
                selection: None,
                expected_target_revision: Some("rev_1".to_string()),
                resolved_by: None,
                note: None,
                conflict_resolutions: Vec::new(),
            },
        )
        .unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::Conflict);
        assert_eq!(err.detail.as_deref(), Some(STALE_ENTITY_ETAG));
    }

    #[test]
    fn same_millisecond_writes_use_strict_monotonic_versions_and_block_stale_edge_approval() {
        let harness = Harness::new("monotonic");
        harness.insert_platform("ent_mono", "Acme", 1_000);
        harness.insert_platform("ent_peer", "Bravo", 1_000);

        repo::delete_entity(
            &harness.db,
            &crate::ipc::DeleteEntityRequest {
                entity_id: "ent_mono".to_string(),
                reason: None,
                hard_delete: None,
            },
        )
        .unwrap();
        assert_eq!(
            harness
                .db
                .query_i64("SELECT version FROM entities WHERE id = 'ent_mono';")
                .unwrap(),
            2
        );
        repo::restore_entity(
            &harness.db,
            &crate::ipc::RestoreEntityRequest {
                entity_id: "ent_mono".to_string(),
                restore_status: None,
            },
        )
        .unwrap();
        assert_eq!(
            harness
                .db
                .query_i64("SELECT version FROM entities WHERE id = 'ent_mono';")
                .unwrap(),
            3
        );

        let edge_request = crate::ipc::UpsertEdgeRequest {
            id: Some("edge_mono".to_string()),
            from_entity_id: "ent_mono".to_string(),
            to_entity_id: "ent_peer".to_string(),
            relation: EdgeRelation::Owns,
            group_id: None,
            metadata: None,
        };
        repo::upsert_edge(&harness.db, &edge_request).unwrap();
        repo::upsert_edge(&harness.db, &edge_request).unwrap();
        assert_eq!(
            harness
                .db
                .query_i64("SELECT version FROM edges WHERE id = 'edge_mono';")
                .unwrap(),
            2
        );

        let proposal = create_staging_proposal(
            &harness.db,
            &harness.cold,
            &CreateStagingProposalRequest {
                source: StagingSource::Mcp,
                actor: EntityActor::Agent,
                target_entity_id: None,
                expected_target_revision: None,
                action: StagingAction::Update,
                payload: StagingPayload {
                    entity_items: Vec::new(),
                    edge_items: vec![StagingEdgeItem {
                        item_id: "edge_update".to_string(),
                        action: StagingAction::Update,
                        target_edge_id: Some("edge_mono".to_string()),
                        expected_target_revision: None,
                        from_entity_id: "ent_mono".to_string(),
                        to_entity_id: "ent_peer".to_string(),
                        relation: EdgeRelation::Owns,
                        group_id: None,
                        metadata: None,
                    }],
                    note: None,
                },
                diff_summary: None,
            },
        )
        .unwrap();
        assert_eq!(
            proposal.payload.edge_items[0]
                .expected_target_revision
                .as_deref(),
            Some("edge_rev_2"),
            "入闸时必须捕获当前边真实版本锚点"
        );

        repo::upsert_edge(&harness.db, &edge_request).unwrap();
        assert_eq!(
            harness
                .db
                .query_i64("SELECT version FROM edges WHERE id = 'edge_mono';")
                .unwrap(),
            3
        );
        let err = resolve_staging_proposal(
            &harness.db,
            &harness.cold,
            &ResolveStagingRequest {
                proposal_id: proposal.id,
                action: ResolveStagingAction::Approve,
                selection: None,
                expected_target_revision: None,
                resolved_by: None,
                note: None,
                conflict_resolutions: Vec::new(),
            },
        )
        .unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::Conflict);
    }

    fn platform_attrs(name: &str) -> PlatformAccountAttributes {
        PlatformAccountAttributes {
            platform_name: name.to_string(),
            service_type: ServiceType::Subscriptions,
            login_url: None,
            login_method: None,
            primary_email_id: None,
            handle: None,
            password_ref: None,
            password_hint: None,
            totp_secret_ref: None,
            backup_codes_ref: None,
            security_questions: Vec::new(),
            registration_identity_id: None,
            registration_address_snapshot: None,
            registration_postal_code: None,
            registration_ip_snapshot_id: None,
            registered_at: None,
            container_id: None,
            status: Some(PlatformAccountStatus::Active),
            subscription: None,
            session_state_ref: None,
            cookie_ttl_summary: None,
            notes: None,
        }
    }

    fn browser_attrs() -> BrowserContainerAttributes {
        BrowserContainerAttributes {
            label: "container".to_string(),
            container_kind: Some(ContainerKind::Other),
            profile_hint: None,
            fingerprint_hash: None,
            group_id: None,
            status: Some(ContainerStatus::Active),
            session_state_ref: None,
            cookie_ttl_summary: None,
            notes: None,
        }
    }

    #[test]
    fn session_state_ref_pointer_passes_validation_for_browser_and_platform() {
        let harness = Harness::new("sessionstate");
        let sealed = harness
            .cold
            .put(b"{\"cookies\":[],\"origins\":[]}", Some("application/json"))
            .unwrap();
        let secret = SecretRef {
            kind: SecretKind::SessionState,
            cold_blob_id: sealed.blob_id,
            hint: Some("session".to_string()),
        };

        for (tag, entity_type, attributes) in [
            (
                "browser",
                EntityType::BrowserContainer,
                EntityAttributes::BrowserContainer(browser_attrs()),
            ),
            (
                "platform",
                EntityType::PlatformAccount,
                EntityAttributes::PlatformAccount(platform_attrs("Acme")),
            ),
        ] {
            let item = StagingEntityItem {
                item_id: format!("item_{tag}"),
                action: StagingAction::Create,
                target_entity_id: None,
                expected_target_revision: None,
                entity_type,
                display_name: Some(tag.to_string()),
                region_code: None,
                group_ids: Vec::new(),
                status: None,
                tags: Vec::new(),
                attributes: Some(attributes),
                field_patches: Vec::new(),
                cold_blob_refs: vec![StagingColdBlobSlot {
                    pointer_field: ColdBlobPointerField::SessionStateRef,
                    secret_ref: Some(secret.clone()),
                    cold_blob_ref: None,
                }],
            };
            let proposal = create_staging_proposal(
                &harness.db,
                &harness.cold,
                &CreateStagingProposalRequest {
                    source: StagingSource::Parser,
                    actor: EntityActor::Agent,
                    target_entity_id: None,
                    expected_target_revision: None,
                    action: StagingAction::Create,
                    payload: StagingPayload {
                        entity_items: vec![item],
                        edge_items: Vec::new(),
                        note: None,
                    },
                    diff_summary: None,
                },
            )
            .unwrap();
            let response = resolve_staging_proposal(
                &harness.db,
                &harness.cold,
                &ResolveStagingRequest {
                    proposal_id: proposal.id,
                    action: ResolveStagingAction::Approve,
                    selection: None,
                    expected_target_revision: None,
                    resolved_by: None,
                    note: None,
                    conflict_resolutions: Vec::new(),
                },
            )
            .unwrap();
            assert_eq!(response.applied_entity_ids.len(), 1);
            let entity_id = &response.applied_entity_ids[0];
            let stored = harness
                .db
                .conn()
                .query_row(
                    "SELECT attributes_json FROM entities WHERE id = ?1;",
                    params![entity_id],
                    |row| row.get::<_, String>(0),
                )
                .unwrap();
            let attributes: EntityAttributes = serde_json::from_str(&stored).unwrap();
            let pointer = match attributes {
                EntityAttributes::BrowserContainer(container) => container.session_state_ref,
                EntityAttributes::PlatformAccount(platform) => platform.session_state_ref,
                _ => panic!("unexpected entity type"),
            }
            .expect("SessionStateRef must be applied");
            assert_eq!(pointer.cold_blob_id, secret.cold_blob_id);
        }
    }

    fn binding(item: &str, root_id: &str, sha: &str, blob_id: &str) -> ShredPendingBinding {
        ShredPendingBinding {
            whitelist_root_id: root_id.to_string(),
            canonical_path: format!(r"C:\whitelist\{item}.env"),
            volume_serial: 11,
            file_index_hi: 22,
            file_index_lo: 33,
            file_sha256: sha.to_string(),
            cold_blob_id: blob_id.to_string(),
        }
    }

    fn binding_request(items: Vec<StagingEntityItem>) -> CreateStagingProposalRequest {
        CreateStagingProposalRequest {
            source: StagingSource::Parser,
            actor: EntityActor::Agent,
            target_entity_id: None,
            expected_target_revision: None,
            action: StagingAction::Create,
            payload: StagingPayload {
                entity_items: items,
                edge_items: Vec::new(),
                note: Some("shred binding test".to_string()),
            },
            diff_summary: None,
        }
    }

    #[test]
    fn reject_cleans_bindings_and_never_issues_receipts() {
        let harness = Harness::new("shred-reject");
        let root = repo::add_scan_whitelist_root(&harness.db, r"C:\whitelist", None, 1).unwrap();
        let bytes = b"API_KEY=real-secret";
        let blob = harness
            .cold
            .put(bytes, Some("application/octet-stream"))
            .unwrap();
        let sha = crate::core::crypto::sha256_hex(bytes);
        let request = binding_request(vec![email_item("item_reject", "reject@example.com")]);
        let proposal = create_staging_proposal_with_shred_bindings(
            &harness.db,
            &harness.cold,
            &request,
            &[(
                "item_reject".to_string(),
                binding("item_reject", &root.id, &sha, &blob.blob_id),
            )],
        )
        .unwrap();
        assert_eq!(
            harness
                .db
                .query_i64("SELECT COUNT(*) FROM _meta WHERE key LIKE 'shred_pending:%';")
                .unwrap(),
            1
        );

        resolve_staging_proposal(
            &harness.db,
            &harness.cold,
            &ResolveStagingRequest {
                proposal_id: proposal.id,
                action: ResolveStagingAction::Reject,
                selection: None,
                expected_target_revision: None,
                resolved_by: Some("tester".to_string()),
                note: None,
                conflict_resolutions: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(
            harness
                .db
                .query_i64("SELECT COUNT(*) FROM _meta WHERE key LIKE 'shred_pending:%';")
                .unwrap(),
            0
        );
        assert_eq!(
            harness
                .db
                .query_i64("SELECT COUNT(*) FROM shred_receipts;")
                .unwrap(),
            0
        );
    }

    #[test]
    fn partial_approval_issues_receipt_only_for_selected_entity() {
        let harness = Harness::new("shred-partial");
        let root = repo::add_scan_whitelist_root(&harness.db, r"C:\whitelist", None, 1).unwrap();
        let bytes_a = b"API_KEY=selected";
        let bytes_b = b"API_KEY=unselected";
        let blob_a = harness
            .cold
            .put(bytes_a, Some("application/octet-stream"))
            .unwrap();
        let blob_b = harness
            .cold
            .put(bytes_b, Some("application/octet-stream"))
            .unwrap();
        let sha_a = crate::core::crypto::sha256_hex(bytes_a);
        let sha_b = crate::core::crypto::sha256_hex(bytes_b);
        let request = binding_request(vec![
            email_item("item_a", "a@example.com"),
            email_item("item_b", "b@example.com"),
        ]);
        let proposal = create_staging_proposal_with_shred_bindings(
            &harness.db,
            &harness.cold,
            &request,
            &[
                (
                    "item_a".to_string(),
                    binding("item_a", &root.id, &sha_a, &blob_a.blob_id),
                ),
                (
                    "item_b".to_string(),
                    binding("item_b", &root.id, &sha_b, &blob_b.blob_id),
                ),
            ],
        )
        .unwrap();

        let response = resolve_staging_proposal(
            &harness.db,
            &harness.cold,
            &ResolveStagingRequest {
                proposal_id: proposal.id.clone(),
                action: ResolveStagingAction::Approve,
                selection: Some(StagingSelection {
                    entity_item_ids: vec!["item_a".to_string()],
                    edge_item_ids: Vec::new(),
                }),
                expected_target_revision: None,
                resolved_by: Some("tester".to_string()),
                note: None,
                conflict_resolutions: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(response.applied_entity_ids.len(), 1);
        let applied_entity_id = &response.applied_entity_ids[0];
        assert_eq!(
            harness
                .db
                .query_i64("SELECT COUNT(*) FROM shred_receipts;")
                .unwrap(),
            1
        );
        let ready_count: i64 = harness
            .db
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM shred_receipts WHERE entity_id = ?1 AND status = 'ready';",
                params![applied_entity_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(ready_count, 1);
        assert_eq!(
            harness
                .db
                .query_i64("SELECT COUNT(*) FROM _meta WHERE key LIKE 'shred_pending:%';")
                .unwrap(),
            1
        );

        // 残余条目被驳回：只清理其绑定，绝不新增回执。
        resolve_staging_proposal(
            &harness.db,
            &harness.cold,
            &ResolveStagingRequest {
                proposal_id: proposal.id,
                action: ResolveStagingAction::Reject,
                selection: None,
                expected_target_revision: None,
                resolved_by: Some("tester".to_string()),
                note: None,
                conflict_resolutions: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(
            harness
                .db
                .query_i64("SELECT COUNT(*) FROM _meta WHERE key LIKE 'shred_pending:%';")
                .unwrap(),
            0
        );
        assert_eq!(
            harness
                .db
                .query_i64("SELECT COUNT(*) FROM shred_receipts;")
                .unwrap(),
            1
        );
    }

    #[test]
    fn approval_fails_closed_when_cold_blob_no_longer_matches_file_sha() {
        let harness = Harness::new("shred-tamper");
        let root = repo::add_scan_whitelist_root(&harness.db, r"C:\whitelist", None, 1).unwrap();
        let blob = harness
            .cold
            .put(b"original", Some("application/octet-stream"))
            .unwrap();
        let wrong_sha = crate::core::crypto::sha256_hex(b"different");
        let request = binding_request(vec![email_item("item_tamper", "tamper@example.com")]);
        let proposal = create_staging_proposal_with_shred_bindings(
            &harness.db,
            &harness.cold,
            &request,
            &[(
                "item_tamper".to_string(),
                binding("item_tamper", &root.id, &wrong_sha, &blob.blob_id),
            )],
        )
        .unwrap();
        let error = resolve_staging_proposal(
            &harness.db,
            &harness.cold,
            &ResolveStagingRequest {
                proposal_id: proposal.id,
                action: ResolveStagingAction::Approve,
                selection: None,
                expected_target_revision: None,
                resolved_by: Some("tester".to_string()),
                note: None,
                conflict_resolutions: Vec::new(),
            },
        )
        .unwrap_err();
        assert_eq!(error.code, crate::ipc::IpcErrorCode::ValidationFailed);
        assert_eq!(
            harness
                .db
                .query_i64("SELECT COUNT(*) FROM shred_receipts;")
                .unwrap(),
            0
        );
        assert_eq!(
            harness
                .db
                .query_i64("SELECT COUNT(*) FROM entities WHERE display_name = 'tamper@example.com';")
                .unwrap(),
            0
        );
        assert_eq!(
            harness
                .db
                .query_i64("SELECT COUNT(*) FROM _meta WHERE key LIKE 'shred_pending:%';")
                .unwrap(),
            1
        );
    }

    #[test]
    fn resolve_staging_proposal_preserves_cookie_ttl_and_returns_mutation_receipt() {
        let harness = Harness::new("resolve-receipt");
        let mut initial = platform_attrs("Acme");
        initial.cookie_ttl_summary = Some(EntityCookieTtlSummary {
            domain_count: 1,
            cookie_count: 2,
            expired_count: 1,
            expiring_soon_count: 0,
            session_only_count: 0,
            earliest_expires_at: Some(1_760_000_000_000),
        });
        let entity = repo::upsert_entity(
            &harness.db,
            &harness.cold,
            &UpsertEntityRequest {
                id: None,
                display_name: "Acme".to_string(),
                region_code: None,
                group_ids: Vec::new(),
                status: None,
                tags: Vec::new(),
                attributes: EntityAttributes::PlatformAccount(initial),
                change_source: None,
                note: None,
            },
        )
        .unwrap();
        let expected_revision = entity_revision(harness.db.conn(), &entity.id).unwrap();

        let proposal = create_staging_proposal(
            &harness.db,
            &harness.cold,
            &CreateStagingProposalRequest {
                source: StagingSource::Parser,
                actor: EntityActor::Agent,
                target_entity_id: Some(entity.id.clone()),
                expected_target_revision: Some(expected_revision.clone()),
                action: StagingAction::Update,
                payload: StagingPayload {
                    entity_items: vec![StagingEntityItem {
                        item_id: "item_update_ttl".to_string(),
                        action: StagingAction::Update,
                        target_entity_id: Some(entity.id.clone()),
                        expected_target_revision: Some(expected_revision),
                        entity_type: EntityType::PlatformAccount,
                        display_name: Some("Acme Renamed".to_string()),
                        region_code: None,
                        group_ids: Vec::new(),
                        status: None,
                        tags: Vec::new(),
                        // 显式不携带 summary，必须由 apply_entity_item 保留旧值。
                        attributes: Some(EntityAttributes::PlatformAccount(
                            platform_attrs("Acme Renamed"),
                        )),
                        field_patches: Vec::new(),
                        cold_blob_refs: Vec::new(),
                    }],
                    edge_items: Vec::new(),
                    note: None,
                },
                diff_summary: None,
            },
        )
        .unwrap();

        let resolved = resolve_staging_proposal(
            &harness.db,
            &harness.cold,
            &ResolveStagingRequest {
                proposal_id: proposal.id,
                action: ResolveStagingAction::Approve,
                selection: None,
                expected_target_revision: None,
                resolved_by: Some("human:tester".to_string()),
                note: None,
                conflict_resolutions: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(resolved.applied_entity_ids, vec![entity.id.clone()]);
        let receipt = resolved.receipt.expect("resolve must return receipt");
        assert!(receipt.revision >= 1);
        for domain in [
            MutationDomain::Staging,
            MutationDomain::Entities,
            MutationDomain::Overview,
            MutationDomain::Graph,
            MutationDomain::Risk,
            MutationDomain::CookieTtl,
        ] {
            assert!(
                receipt.domains.contains(&domain),
                "receipt missing domain {domain:?}"
            );
        }

        let detail = repo::get_entity(&harness.db, &entity.id).unwrap();
        let EntityAttributes::PlatformAccount(updated) = detail.entity.attributes else {
            panic!("entity type changed");
        };
        assert_eq!(updated.platform_name, "Acme Renamed");
        let summary = updated
            .cookie_ttl_summary
            .expect("cookie ttl summary must be preserved");
        assert_eq!(summary.cookie_count, 2);
    }

    #[test]
    fn sync_conflict_manual_resolution_supports_keep_local_use_remote_and_manual_secret() {
        let harness = Harness::new("sync_conflict_field_edit");
        let pwd_hmac = PwdHmacKey::from_bytes([0x55; 32]);
        let local_blob = harness.cold.put(b"LocalSecret#1", None).unwrap();
        let remote_blob = harness.cold.put(b"RemoteSecret#2", None).unwrap();

        let local_attrs = EntityAttributes::PlatformAccount(PlatformAccountAttributes {
            platform_name: "LocalAcme".to_string(),
            service_type: ServiceType::Subscriptions,
            login_url: Some("https://acme.example".to_string()),
            login_method: None,
            primary_email_id: None,
            handle: Some("alice".to_string()),
            password_ref: Some(SecretRef {
                kind: SecretKind::Password,
                cold_blob_id: local_blob.blob_id.clone(),
                hint: None,
            }),
            password_hint: None,
            totp_secret_ref: None,
            backup_codes_ref: None,
            security_questions: Vec::new(),
            registration_identity_id: None,
            registration_address_snapshot: None,
            registration_postal_code: None,
            registration_ip_snapshot_id: None,
            registered_at: None,
            container_id: None,
            status: Some(PlatformAccountStatus::Active),
            subscription: None,
            session_state_ref: None,
            cookie_ttl_summary: None,
            notes: Some("local-note".to_string()),
        });
        harness
            .db
            .conn()
            .execute(
                "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, \
                 created_at, updated_at, version) \
                 VALUES ('ent_sc_1', 'platform_account', 'LocalAcme', 'normal', ?1, 10, 20, 2);",
                params![serde_json::to_string(&local_attrs).unwrap()],
            )
            .unwrap();

        let mut remote_attrs = match local_attrs.clone() {
            EntityAttributes::PlatformAccount(p) => p,
            _ => unreachable!(),
        };
        remote_attrs.platform_name = "RemoteAcme".to_string();
        remote_attrs.notes = Some("remote-note".to_string());
        remote_attrs.password_ref = Some(SecretRef {
            kind: SecretKind::Password,
            cold_blob_id: remote_blob.blob_id.clone(),
            hint: None,
        });
        let remote_entity_attrs = EntityAttributes::PlatformAccount(remote_attrs);

        let proposal = create_staging_proposal(
            &harness.db,
            &harness.cold,
            &CreateStagingProposalRequest {
                source: StagingSource::SyncConflict,
                actor: EntityActor::System,
                target_entity_id: Some("ent_sc_1".to_string()),
                expected_target_revision: Some("rev_2".to_string()),
                action: StagingAction::Update,
                payload: StagingPayload {
                    entity_items: vec![StagingEntityItem {
                        item_id: "item_sc_1".to_string(),
                        action: StagingAction::Update,
                        target_entity_id: Some("ent_sc_1".to_string()),
                        expected_target_revision: Some("rev_2".to_string()),
                        entity_type: EntityType::PlatformAccount,
                        display_name: Some("RemoteAcme".to_string()),
                        region_code: None,
                        group_ids: Vec::new(),
                        status: Some(RiskStatus::Normal),
                        tags: Vec::new(),
                        attributes: Some(remote_entity_attrs),
                        field_patches: Vec::new(),
                        cold_blob_refs: Vec::new(),
                    }],
                    edge_items: Vec::new(),
                    note: None,
                },
                diff_summary: Some(StagingDiffSummary {
                    total_items: 1,
                    entity_creates: None,
                    entity_updates: Some(1),
                    entity_merges: None,
                    entity_archives: None,
                    edge_changes: None,
                    changed_fields: vec![
                        "display_name".to_string(),
                        "attributes.notes".to_string(),
                        "attributes.password_ref.cold_blob_id".to_string(),
                    ],
                    cold_blob_pointer_count: Some(1),
                    summary_text: Some("同步冲突".to_string()),
                    warnings: Vec::new(),
                    sync_conflict: Some(crate::ipc::SyncConflictDetail {
                        entity_id: "ent_sc_1".to_string(),
                        display_name: "LocalAcme".to_string(),
                        remote_device_id: "devRemote".to_string(),
                        remote_device_name: "Remote".to_string(),
                        remote_updated_at: 30,
                        base_version: 1,
                        local_version: 2,
                        conflict_kind: SyncConflictKind::FieldEdit,
                        field_diffs: vec![
                            crate::ipc::SyncConflictFieldDiff {
                                field: "display_name".to_string(),
                                local_value: Some("LocalAcme".to_string()),
                                remote_value: Some("RemoteAcme".to_string()),
                                sensitive: false,
                                local_secret_ref: None,
                                remote_secret_ref: None,
                                local_cold_blob_ref: None,
                                remote_cold_blob_ref: None,
                            },
                            crate::ipc::SyncConflictFieldDiff {
                                field: "attributes.notes".to_string(),
                                local_value: Some("local-note".to_string()),
                                remote_value: Some("remote-note".to_string()),
                                sensitive: false,
                                local_secret_ref: None,
                                remote_secret_ref: None,
                                local_cold_blob_ref: None,
                                remote_cold_blob_ref: None,
                            },
                            crate::ipc::SyncConflictFieldDiff {
                                field: "attributes.password_ref.cold_blob_id".to_string(),
                                local_value: None,
                                remote_value: None,
                                sensitive: true,
                                local_secret_ref: None,
                                remote_secret_ref: None,
                                local_cold_blob_ref: Some(crate::core::entities::ColdBlobRef {
                                    blob_id: local_blob.blob_id.clone(),
                                    byte_len: 0,
                                    mime: None,
                                    created_at: 0,
                                }),
                                remote_cold_blob_ref: Some(crate::core::entities::ColdBlobRef {
                                    blob_id: remote_blob.blob_id.clone(),
                                    byte_len: 0,
                                    mime: None,
                                    created_at: 0,
                                }),
                            },
                        ],
                    }),
                }),
            },
        )
        .unwrap();

        let resolved = resolve_staging_proposal_with_pwd_hmac(
            &harness.db,
            &harness.cold,
            Some(&pwd_hmac),
            &ResolveStagingRequest {
                proposal_id: proposal.id.clone(),
                action: ResolveStagingAction::Approve,
                selection: None,
                expected_target_revision: Some("rev_2".to_string()),
                resolved_by: Some("human:resolver".to_string()),
                note: Some("manual merge".to_string()),
                conflict_resolutions: vec![
                    SyncConflictFieldChoice {
                        field: "display_name".to_string(),
                        choice: SyncConflictChoiceMode::KeepLocal,
                        manual_value: None,
                    },
                    SyncConflictFieldChoice {
                        field: "attributes.notes".to_string(),
                        choice: SyncConflictChoiceMode::UseRemote,
                        manual_value: None,
                    },
                    SyncConflictFieldChoice {
                        field: "attributes.password_ref.cold_blob_id".to_string(),
                        choice: SyncConflictChoiceMode::ManualValue,
                        manual_value: Some("UserChosen!Secret#42".to_string()),
                    },
                ],
            },
        )
        .unwrap();

        assert_eq!(resolved.proposal.status, StagingStatus::Approved);
        assert_eq!(resolved.applied_entity_ids, vec!["ent_sc_1".to_string()]);
        let detail = repo::get_entity(&harness.db, "ent_sc_1").unwrap();
        assert_eq!(detail.entity.display_name, "LocalAcme");
        assert_eq!(entity_revision(harness.db.conn(), "ent_sc_1").unwrap(), "rev_3");
        let EntityAttributes::PlatformAccount(attrs) = detail.entity.attributes else {
            panic!("expected platform account");
        };
        assert_eq!(attrs.notes.as_deref(), Some("remote-note"));
        let new_blob_id = attrs.password_ref.unwrap().cold_blob_id;
        assert_ne!(new_blob_id, local_blob.blob_id);
        assert_ne!(new_blob_id, remote_blob.blob_id);
        assert_eq!(harness.cold.get(&new_blob_id).unwrap(), b"UserChosen!Secret#42");

        // 密码指纹已随新密码刷新，且明文秘钥绝未落盘 SQLite。
        let stored_hmac: String = harness
            .db
            .query_text("SELECT hmac_hex FROM password_fingerprints WHERE entity_id = 'ent_sc_1';")
            .unwrap();
        assert_eq!(
            stored_hmac,
            crypto::hmac_sha256_hex(pwd_hmac.as_bytes(), b"UserChosen!Secret#42")
        );
        let attrs_raw: String = harness
            .db
            .query_text("SELECT attributes_json FROM entities WHERE id = 'ent_sc_1';")
            .unwrap();
        assert!(!attrs_raw.contains("UserChosen!Secret#42"));
    }

    #[test]
    fn sync_conflict_delete_vs_edit_and_stale_version_lock() {
        let harness = Harness::new("sync_conflict_delete_stale");
        harness.insert_platform("ent_dve_1", "KeepOrArchive", 10);

        let make_archive_conflict = |id: &str| {
            create_staging_proposal(
                &harness.db,
                &harness.cold,
                &CreateStagingProposalRequest {
                    source: StagingSource::SyncConflict,
                    actor: EntityActor::System,
                    target_entity_id: Some("ent_dve_1".to_string()),
                    expected_target_revision: Some("rev_1".to_string()),
                    action: StagingAction::Archive,
                    payload: StagingPayload {
                        entity_items: vec![StagingEntityItem {
                            item_id: format!("item_{id}"),
                            action: StagingAction::Archive,
                            target_entity_id: Some("ent_dve_1".to_string()),
                            expected_target_revision: Some("rev_1".to_string()),
                            entity_type: EntityType::PlatformAccount,
                            display_name: Some("KeepOrArchive".to_string()),
                            region_code: None,
                            group_ids: Vec::new(),
                            status: Some(RiskStatus::Archived),
                            tags: Vec::new(),
                            attributes: None,
                            field_patches: Vec::new(),
                            cold_blob_refs: Vec::new(),
                        }],
                        edge_items: Vec::new(),
                        note: None,
                    },
                    diff_summary: Some(StagingDiffSummary {
                        total_items: 1,
                        entity_creates: None,
                        entity_updates: None,
                        entity_merges: None,
                        entity_archives: Some(1),
                        edge_changes: None,
                        changed_fields: vec!["status".to_string()],
                        cold_blob_pointer_count: Some(0),
                        summary_text: Some("删改冲突".to_string()),
                        warnings: Vec::new(),
                        sync_conflict: Some(crate::ipc::SyncConflictDetail {
                            entity_id: "ent_dve_1".to_string(),
                            display_name: "KeepOrArchive".to_string(),
                            remote_device_id: "devR".to_string(),
                            remote_device_name: "Remote".to_string(),
                            remote_updated_at: 20,
                            base_version: 0,
                            local_version: 1,
                            conflict_kind: SyncConflictKind::DeleteVsEdit,
                            field_diffs: vec![crate::ipc::SyncConflictFieldDiff {
                                field: "status".to_string(),
                                local_value: Some("normal".to_string()),
                                remote_value: Some("archived".to_string()),
                                sensitive: false,
                                local_secret_ref: None,
                                remote_secret_ref: None,
                                local_cold_blob_ref: None,
                                remote_cold_blob_ref: None,
                            }],
                        }),
                    }),
                },
            )
            .unwrap()
        };

        let p1 = make_archive_conflict("keep");
        // 先保留本机（normal），实体 version 升到 2。
        resolve_staging_proposal_with_pwd_hmac(
            &harness.db,
            &harness.cold,
            None,
            &ResolveStagingRequest {
                proposal_id: p1.id,
                action: ResolveStagingAction::Approve,
                selection: None,
                expected_target_revision: Some("rev_1".to_string()),
                resolved_by: None,
                note: None,
                conflict_resolutions: vec![SyncConflictFieldChoice {
                    field: "status".to_string(),
                    choice: SyncConflictChoiceMode::KeepLocal,
                    manual_value: None,
                }],
            },
        )
        .unwrap();
        let after_keep = repo::get_entity(&harness.db, "ent_dve_1").unwrap();
        assert_eq!(after_keep.entity.status, RiskStatus::Normal);
        assert_eq!(
            entity_revision(harness.db.conn(), "ent_dve_1").unwrap(),
            "rev_2"
        );

        // 模拟本地已发生新修改，再用旧锚点 sync_conflict_detail(local_version=1) 构造的过期提案必被拒。
        harness
            .db
            .conn()
            .execute(
                "INSERT INTO staging_proposals (id, source, actor, target_entity_id, \
                 expected_target_revision, action, payload_json, diff_summary_json, status, created_at) \
                 VALUES ('stage_stale_sc', 'sync_conflict', 'system', 'ent_dve_1', 'rev_2', 'archive', \
                 ?1, ?2, 'pending', 100);",
                params![
                    serde_json::to_string(&StagingPayload {
                        entity_items: vec![StagingEntityItem {
                            item_id: "item_stale".to_string(),
                            action: StagingAction::Archive,
                            target_entity_id: Some("ent_dve_1".to_string()),
                            expected_target_revision: Some("rev_2".to_string()),
                            entity_type: EntityType::PlatformAccount,
                            display_name: Some("KeepOrArchive".to_string()),
                            region_code: None,
                            group_ids: Vec::new(),
                            status: Some(RiskStatus::Archived),
                            tags: Vec::new(),
                            attributes: None,
                            field_patches: Vec::new(),
                            cold_blob_refs: Vec::new(),
                        }],
                        edge_items: Vec::new(),
                        note: None,
                    }).unwrap(),
                    serde_json::to_string(&StagingDiffSummary {
                        total_items: 1,
                        entity_creates: None,
                        entity_updates: None,
                        entity_merges: None,
                        entity_archives: Some(1),
                        edge_changes: None,
                        changed_fields: vec!["status".to_string()],
                        cold_blob_pointer_count: Some(0),
                        summary_text: Some("过期删改冲突".to_string()),
                        warnings: Vec::new(),
                        sync_conflict: Some(crate::ipc::SyncConflictDetail {
                            entity_id: "ent_dve_1".to_string(),
                            display_name: "KeepOrArchive".to_string(),
                            remote_device_id: "devR".to_string(),
                            remote_device_name: "Remote".to_string(),
                            remote_updated_at: 20,
                            base_version: 0,
                            local_version: 1,
                            conflict_kind: SyncConflictKind::DeleteVsEdit,
                            field_diffs: vec![crate::ipc::SyncConflictFieldDiff {
                                field: "status".to_string(),
                                local_value: Some("normal".to_string()),
                                remote_value: Some("archived".to_string()),
                                sensitive: false,
                                local_secret_ref: None,
                                remote_secret_ref: None,
                                local_cold_blob_ref: None,
                                remote_cold_blob_ref: None,
                            }],
                        }),
                    }).unwrap(),
                ],
            )
            .unwrap();

        let err = resolve_staging_proposal_with_pwd_hmac(
            &harness.db,
            &harness.cold,
            None,
            &ResolveStagingRequest {
                proposal_id: "stage_stale_sc".to_string(),
                action: ResolveStagingAction::Approve,
                selection: None,
                expected_target_revision: Some("rev_2".to_string()),
                resolved_by: None,
                note: None,
                conflict_resolutions: vec![SyncConflictFieldChoice {
                    field: "status".to_string(),
                    choice: SyncConflictChoiceMode::UseRemote,
                    manual_value: None,
                }],
            },
        )
        .unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::Conflict);
        let untouched = repo::get_entity(&harness.db, "ent_dve_1").unwrap();
        assert_eq!(untouched.entity.status, RiskStatus::Normal);
        assert_eq!(
            entity_revision(harness.db.conn(), "ent_dve_1").unwrap(),
            "rev_2"
        );

        // 当版本锚点对齐时，UseRemote 正常将 DeleteVsEdit 归档合库。
        let p_valid = create_staging_proposal(
            &harness.db,
            &harness.cold,
            &CreateStagingProposalRequest {
                source: StagingSource::SyncConflict,
                actor: EntityActor::System,
                target_entity_id: Some("ent_dve_1".to_string()),
                expected_target_revision: Some("rev_2".to_string()),
                action: StagingAction::Archive,
                payload: StagingPayload {
                    entity_items: vec![StagingEntityItem {
                        item_id: "item_adopt_archive".to_string(),
                        action: StagingAction::Archive,
                        target_entity_id: Some("ent_dve_1".to_string()),
                        expected_target_revision: Some("rev_2".to_string()),
                        entity_type: EntityType::PlatformAccount,
                        display_name: Some("KeepOrArchive".to_string()),
                        region_code: None,
                        group_ids: Vec::new(),
                        status: Some(RiskStatus::Archived),
                        tags: Vec::new(),
                        attributes: None,
                        field_patches: Vec::new(),
                        cold_blob_refs: Vec::new(),
                    }],
                    edge_items: Vec::new(),
                    note: None,
                },
                diff_summary: Some(StagingDiffSummary {
                    total_items: 1,
                    entity_creates: None,
                    entity_updates: None,
                    entity_merges: None,
                    entity_archives: Some(1),
                    edge_changes: None,
                    changed_fields: vec!["status".to_string()],
                    cold_blob_pointer_count: Some(0),
                    summary_text: Some("采纳远端归档".to_string()),
                    warnings: Vec::new(),
                    sync_conflict: Some(crate::ipc::SyncConflictDetail {
                        entity_id: "ent_dve_1".to_string(),
                        display_name: "KeepOrArchive".to_string(),
                        remote_device_id: "devR".to_string(),
                        remote_device_name: "Remote".to_string(),
                        remote_updated_at: 20,
                        base_version: 0,
                        local_version: 2,
                        conflict_kind: SyncConflictKind::DeleteVsEdit,
                        field_diffs: vec![crate::ipc::SyncConflictFieldDiff {
                            field: "status".to_string(),
                            local_value: Some("normal".to_string()),
                            remote_value: Some("archived".to_string()),
                            sensitive: false,
                            local_secret_ref: None,
                            remote_secret_ref: None,
                            local_cold_blob_ref: None,
                            remote_cold_blob_ref: None,
                        }],
                    }),
                }),
            },
        )
        .unwrap();
        resolve_staging_proposal_with_pwd_hmac(
            &harness.db,
            &harness.cold,
            None,
            &ResolveStagingRequest {
                proposal_id: p_valid.id,
                action: ResolveStagingAction::Approve,
                selection: None,
                expected_target_revision: Some("rev_2".to_string()),
                resolved_by: None,
                note: None,
                conflict_resolutions: vec![SyncConflictFieldChoice {
                    field: "status".to_string(),
                    choice: SyncConflictChoiceMode::UseRemote,
                    manual_value: None,
                }],
            },
        )
        .unwrap();
        let archived = repo::get_entity(&harness.db, "ent_dve_1").unwrap();
        assert_eq!(archived.entity.status, RiskStatus::Archived);
        assert_eq!(
            entity_revision(harness.db.conn(), "ent_dve_1").unwrap(),
            "rev_3"
        );
    }
}
