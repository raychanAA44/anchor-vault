//! CH-02 SQLCipher 单真源仓储层。
//!
//! 约束：
//! * 所有用户输入一律经 `rusqlite::params!` / `params_from_iter` 绑定，禁止字符串拼接；
//! * 所有多步写入使用显式事务，异常整体回滚；
//! * 敏感原文只进入 `ColdStore`，关系表与 `field_history` 只保留掩码与冷块指针；
//! * `Locked` 态由 `VaultRuntime::with_session` 在进入本层前拦截，绝不触达 SQL。

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::types::Type;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension, Row};
use rusqlite::types::Value as SqlValue;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::core::crypto;
use crate::core::entities::{
    Actor, AppealLog, AppealLogType, AppealStatus, CardAttributes, CardBrand, ChangeSource,
    ColdBlobRef, DraftStatus, Edge, EdgeMetadata, EdgeRelation, Entity, EntityAttributes, EntityType,
    FieldHistoryEntry, FormMode, Group, IdentityAttributes, IpSnapshot, IpSource, MailAttachment,
    MailEventClass, MailFrom, MailLinkStatus, MailMessage, NetworkType, RegistrationDraft,
    RiskPropagation, RiskStatus, RiskTier, SecretKind, SecretRef, SubjectType, TempAsset, UsageAction,
    UsageContext, UsageEvent, UsageKind,
};
use crate::core::fingerprint;
use crate::core::risk;
use crate::core::storage::cold::ColdStore;
use crate::core::storage::sqlcipher::{DbError, SqlCipherDb};
use crate::ipc::{
    CommitRegistrationRequest, CommitRegistrationResponse, DeleteEdgeRequest, DeleteEdgeResponse,
    DeleteEntityRequest, DeleteEntityResponse, EdgeNeighborhood,
    EdgeQuery, EntityDetail, EntityQuery, EntitySummary, FieldHistoryQuery, IpcError, IpSnapshotQuery,
    MailHubSnapshot, MailMessageQuery, OverviewSnapshot, Page, PageRequest, PreflightScoreRequest,
    RebindEdgeRequest, RebindEdgeResponse, RecordUsageEventRequest, RegistrationDraftQuery,
    RestoreEntityRequest, RevealSecretRequest, RevealSecretResponse, RiskBuckets, RiskSummary,
    RollbackFieldRequest, RollbackFieldResponse, SaveRegistrationDraftRequest, SealSecretRequest,
    UpsertEdgeRequest, UpsertEntityRequest, UpsertGroupRequest, UsageEventQuery,
};

#[derive(Debug, thiserror::Error)]
pub enum RepoError {
    #[error(transparent)]
    Db(#[from] DbError),
    #[error("{0}")]
    InvalidArgument(String),
    #[error("{0}")]
    ValidationFailed(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Storage(String),
}

impl From<RepoError> for IpcError {
    fn from(err: RepoError) -> Self {
        match err {
            RepoError::Db(db) => IpcError::storage(db.to_string()),
            RepoError::InvalidArgument(message) => IpcError::invalid_argument(message),
            RepoError::ValidationFailed(message) => IpcError::validation_failed(message),
            RepoError::NotFound(message) => IpcError::not_found(message),
            RepoError::Conflict(message) => IpcError::conflict(message),
            RepoError::Storage(message) => IpcError::storage(message),
        }
    }
}

pub type RepoResult<T> = Result<T, RepoError>;

/// 邻接索引构建快照：`(edge_id, from, to)` 与 `(entity_id, group_id)`。
pub struct AdjacencySnapshot {
    pub edges: Vec<(String, String, String)>,
    pub groups: Vec<(String, String)>,
}

const DAY_MS: i64 = 86_400_000;
const RETENTION_MS: i64 = 30 * DAY_MS;
const PAGE_MAX: usize = 200;
const SENSITIVE_MASK: &str = "••••••";

// ---------------------------------------------------------------------------
// 通用辅助
// ---------------------------------------------------------------------------

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn new_id(prefix: &str) -> RepoResult<String> {
    let bytes = crypto::random_bytes::<16>()
        .map_err(|err| RepoError::Storage(format!("安全随机数不可用: {err}")))?;
    Ok(format!("{prefix}_{}", crypto::hex_encode(&bytes)))
}

fn validate_prefixed_id(value: &str, label: &str, max_len: usize) -> RepoResult<()> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > max_len {
        return Err(RepoError::InvalidArgument(format!(
            "{label} 长度必须在 1..={max_len} 之间"
        )));
    }
    let first_ok = bytes[0].is_ascii_alphanumeric();
    let rest_ok = bytes[1..].iter().all(|b| {
        b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'.' | b':' | b'-')
    });
    if !first_ok || !rest_ok {
        return Err(RepoError::InvalidArgument(format!(
            "{label} 必须匹配 ^[A-Za-z0-9][A-Za-z0-9_.:-]*$"
        )));
    }
    Ok(())
}

fn validate_entity_id(value: &str) -> RepoResult<()> {
    validate_prefixed_id(value, "entity_id", 128)
}

fn validate_group_id(value: &str) -> RepoResult<()> {
    validate_prefixed_id(value, "group_id", 64)
}

fn validate_region_code(value: &str) -> RepoResult<()> {
    let bytes = value.as_bytes();
    if bytes.len() < 2 || bytes.len() > 6 {
        return Err(RepoError::InvalidArgument(
            "region_code 必须形如 US / US-CA / JP-TYO".to_string(),
        ));
    }
    if !bytes[0].is_ascii_uppercase() || !bytes[1].is_ascii_uppercase() {
        return Err(RepoError::InvalidArgument(
            "region_code 必须以两位大写国家码开头".to_string(),
        ));
    }
    if bytes.len() > 2 {
        if bytes[2] != b'-' || bytes.len() == 3 {
            return Err(RepoError::InvalidArgument(
                "region_code 细分区域必须以 - 连接 1..=3 位大写字母/数字".to_string(),
            ));
        }
        if !bytes[3..]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return Err(RepoError::InvalidArgument(
                "region_code 细分区域只允许大写字母与数字".to_string(),
            ));
        }
    }
    Ok(())
}

fn enum_key<T: Serialize>(value: &T) -> RepoResult<String> {
    match serde_json::to_value(value).map_err(|err| RepoError::Storage(err.to_string()))? {
        Value::String(text) => Ok(text),
        other => Err(RepoError::Storage(format!("枚举序列化异常: {other}"))),
    }
}

fn page_limit(page: &PageRequest) -> usize {
    (page.limit as usize).clamp(1, PAGE_MAX)
}

fn page_offset(page: &PageRequest) -> RepoResult<usize> {
    match page.cursor.as_deref() {
        None => Ok(0),
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| RepoError::InvalidArgument("分页游标必须是十进制偏移量".to_string())),
    }
}

fn fetch_page<T>(
    conn: &Connection,
    count_sql: &str,
    list_sql: &str,
    filters: &[SqlValue],
    page: &PageRequest,
    mapper: impl Fn(&Row<'_>) -> rusqlite::Result<T>,
) -> RepoResult<Page<T>> {
    let limit = page_limit(page);
    let offset = page_offset(page)?;
    let total: i64 = conn
        .query_row(count_sql, params_from_iter(filters.iter()), |row| row.get(0))
        .map_err(|err| DbError::Query(err.to_string()))?;
    let mut list_params = filters.to_vec();
    list_params.push(SqlValue::Integer((limit + 1) as i64));
    list_params.push(SqlValue::Integer(offset as i64));
    let mut stmt = conn
        .prepare(list_sql)
        .map_err(|err| DbError::Query(err.to_string()))?;
    let rows = stmt
        .query_map(params_from_iter(list_params.iter()), mapper)
        .map_err(|err| DbError::Query(err.to_string()))?;
    let mut items = Vec::new();
    for row in rows {
        items.push(row.map_err(|err| DbError::Query(err.to_string()))?);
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

fn parse_json_text<T: DeserializeOwned>(raw: Option<String>) -> rusqlite::Result<Option<T>> {
    match raw {
        None => Ok(None),
        Some(text) => serde_json::from_str(&text)
            .map(Some)
            .map_err(|err| rusqlite::Error::FromSqlConversionFailure(0, Type::Text, Box::new(err))),
    }
}

fn parse_json_required<T: DeserializeOwned>(raw: String) -> rusqlite::Result<T> {
    serde_json::from_str(&raw)
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(0, Type::Text, Box::new(err)))
}

fn to_json<T: Serialize>(value: &T) -> RepoResult<String> {
    serde_json::to_string(value).map_err(|err| RepoError::Storage(err.to_string()))
}

fn max_risk(propagation: &[RiskPropagation]) -> f64 {
    propagation
        .iter()
        .fold(0.0_f64, |acc, item| acc.max(item.weight))
}

fn group_ids_for(conn: &Connection, entity_id: &str) -> rusqlite::Result<Vec<String>> {
    let mut stmt = conn
        .prepare("SELECT group_id FROM entity_groups WHERE entity_id = ?1 ORDER BY group_id;")
        .map_err(|err| rusqlite::Error::ToSqlConversionFailure(Box::new(err)))?;
    let rows = stmt
        .query_map(params![entity_id], |row| row.get::<_, String>(0))
        .map_err(|err| rusqlite::Error::ToSqlConversionFailure(Box::new(err)))?;
    rows.collect()
}

fn ensure_entity_exists(conn: &Connection, entity_id: &str) -> RepoResult<()> {
    validate_entity_id(entity_id)?;
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM entities WHERE id = ?1;",
            params![entity_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| DbError::Query(err.to_string()))?;
    if exists.is_none() {
        return Err(RepoError::NotFound(format!("实体不存在: {entity_id}")));
    }
    Ok(())
}

fn ensure_group_row(conn: &Connection, group_id: &str, now: i64) -> RepoResult<()> {
    validate_group_id(group_id)?;
    conn.execute(
        "INSERT OR IGNORE INTO groups (id, name, cross_group_isolation, sort_order, created_at, updated_at) \
         VALUES (?1, ?1, 0, 0, ?2, ?2);",
        params![group_id, now],
    )
    .map_err(|err| DbError::Exec(err.to_string()))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 行映射
// ---------------------------------------------------------------------------

const ENTITY_COLUMNS: &str = "id, entity_type, display_name, region_code, status, risk_json, tags_json, \
     attributes_json, created_at, updated_at, archived_at";

fn map_entity(conn: &Connection, row: &Row<'_>) -> rusqlite::Result<Entity> {
    let id: String = row.get(0)?;
    let entity_type: EntityType = serde_json::from_value(Value::String(row.get(1)?))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(0, Type::Text, Box::new(err)))?;
    let status: RiskStatus = serde_json::from_value(Value::String(row.get(4)?))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(0, Type::Text, Box::new(err)))?;
    let risk_json: String = row.get(5)?;
    let tags_json: String = row.get(6)?;
    let attributes_json: String = row.get(7)?;
    let archived_at: Option<i64> = row.get(10)?;
    Ok(Entity {
        id: id.clone(),
        entity_type,
        display_name: row.get(2)?,
        region_code: row.get(3)?,
        group_ids: group_ids_for(conn, &id)?,
        status,
        risk_propagation: parse_json_required(risk_json)?,
        tags: parse_json_required(tags_json)?,
        attributes: parse_json_required(attributes_json)?,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
        archived_at,
    })
}

fn load_entity_by_id(conn: &Connection, entity_id: &str) -> RepoResult<Option<Entity>> {
    let entity = conn
        .query_row(
            &format!("SELECT {ENTITY_COLUMNS} FROM entities WHERE id = ?1;"),
            params![entity_id],
            |row| map_entity(conn, row),
        )
        .optional()
        .map_err(|err| DbError::Query(err.to_string()))?;
    Ok(entity)
}

const EDGE_COLUMNS: &str =
    "id, from_entity_id, to_entity_id, relation, group_id, first_seen_at, last_seen_at, metadata_json, risk_json, created_at";

fn map_edge(row: &Row<'_>) -> rusqlite::Result<Edge> {
    let relation: EdgeRelation = serde_json::from_value(Value::String(row.get(3)?))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(0, Type::Text, Box::new(err)))?;
    let metadata_json: String = row.get(7)?;
    let risk_json: String = row.get(8)?;
    Ok(Edge {
        id: row.get(0)?,
        from_entity_id: row.get(1)?,
        to_entity_id: row.get(2)?,
        relation,
        group_id: row.get(4)?,
        first_seen_at: row.get(5)?,
        last_seen_at: row.get(6)?,
        metadata: parse_json_text::<EdgeMetadata>(Some(metadata_json))?
            .filter(|meta| meta.registration_at.is_some() || meta.note.is_some() || meta.weight.is_some() || meta.source.is_some()),
        risk_propagation: parse_json_required(risk_json)?,
        created_at: row.get(9)?,
    })
}

fn load_edge_by_id(conn: &Connection, edge_id: &str) -> RepoResult<Option<Edge>> {
    let edge = conn
        .query_row(
            &format!("SELECT {EDGE_COLUMNS} FROM edges WHERE id = ?1;"),
            params![edge_id],
            map_edge,
        )
        .optional()
        .map_err(|err| DbError::Query(err.to_string()))?;
    Ok(edge)
}

fn map_entity_summary(conn: &Connection, row: &Row<'_>) -> rusqlite::Result<EntitySummary> {
    let id: String = row.get(0)?;
    let entity_type: EntityType = serde_json::from_value(Value::String(row.get(1)?))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(0, Type::Text, Box::new(err)))?;
    let status: RiskStatus = serde_json::from_value(Value::String(row.get(4)?))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(0, Type::Text, Box::new(err)))?;
    let risk_json: String = row.get(5)?;
    let propagation: Vec<RiskPropagation> = parse_json_required(risk_json)?;
    Ok(EntitySummary {
        id: id.clone(),
        entity_type,
        display_name: row.get(2)?,
        region_code: row.get(3)?,
        status,
        group_ids: group_ids_for(conn, &id)?,
        risk_weight_max: max_risk(&propagation),
        updated_at: row.get(6)?,
    })
}

fn map_mail(row: &Row<'_>) -> rusqlite::Result<MailMessage> {
    let from_address: Option<String> = row.get(4)?;
    let from_name: Option<String> = row.get(5)?;
    let from = match from_address {
        None => None,
        Some(address) => Some(MailFrom {
            address,
            name: from_name,
        }),
    };
    let event_class: MailEventClass = serde_json::from_value(Value::String(row.get(8)?))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(8, Type::Text, Box::new(err)))?;
    let link_status: MailLinkStatus = serde_json::from_value(Value::String(row.get(16)?))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(16, Type::Text, Box::new(err)))?;
    Ok(MailMessage {
        id: row.get(0)?,
        mailbox_entity_id: row.get(1)?,
        remote_uid: row.get(2)?,
        folder: row.get(3)?,
        from,
        to_addresses: parse_json_required(row.get::<_, String>(6)?)?,
        subject: row.get(7)?,
        received_at: row.get(9)?,
        event_class,
        extracted_summary: parse_json_text(row.get(10)?)?,
        verification_code_ref: parse_json_text(row.get(11)?)?,
        verification_expires_at: row.get(12)?,
        raw_eml_ref: parse_json_text(row.get(13)?)?,
        body_text_ref: parse_json_text(row.get(14)?)?,
        attachments: parse_json_required::<Vec<MailAttachment>>(row.get(15)?)?,
        linked_platform_ids: parse_json_required(row.get(17)?)?,
        link_status,
        risk_flags: parse_json_required(row.get(18)?)?,
        is_read: row.get::<_, i64>(19)? != 0,
        labels: parse_json_required(row.get(20)?)?,
        created_at: row.get(21)?,
    })
}

fn map_ip(row: &Row<'_>) -> rusqlite::Result<IpSnapshot> {
    let network_type: NetworkType = serde_json::from_value(Value::String(row.get(5)?))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(5, Type::Text, Box::new(err)))?;
    let source: IpSource = serde_json::from_value(Value::String(row.get(12)?))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(12, Type::Text, Box::new(err)))?;
    Ok(IpSnapshot {
        id: row.get(0)?,
        exact_ip: row.get(1)?,
        cidr: row.get(2)?,
        asn: row.get(3)?,
        asn_org: row.get(4)?,
        network_type,
        risk_score: row.get::<_, i64>(6)?.clamp(0, 100) as u8,
        country_code: row.get(7)?,
        region_code: row.get(8)?,
        city: row.get(9)?,
        postal_code: row.get(10)?,
        captured_at: row.get(11)?,
        source,
        proxy_node_id: row.get(13)?,
        bound_platform_ids: parse_json_required(row.get(14)?)?,
        bound_registration_draft_ids: parse_json_required(row.get(15)?)?,
        created_at: row.get(16)?,
    })
}

fn map_usage(row: &Row<'_>) -> rusqlite::Result<UsageEvent> {
    let action: UsageAction = serde_json::from_value(Value::String(row.get(1)?))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(1, Type::Text, Box::new(err)))?;
    let kind: UsageKind = serde_json::from_value(Value::String(row.get(2)?))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(2, Type::Text, Box::new(err)))?;
    let context: UsageContext = serde_json::from_value(Value::String(row.get(7)?))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(7, Type::Text, Box::new(err)))?;
    Ok(UsageEvent {
        id: row.get(0)?,
        action,
        kind,
        target_entity_id: row.get(3)?,
        target_field: row.get(4)?,
        platform_id: row.get(5)?,
        group_id: row.get(6)?,
        context,
        occurred_at: row.get(8)?,
        session_id: row.get(9)?,
        detail: row.get(10)?,
    })
}

fn map_history(row: &Row<'_>) -> rusqlite::Result<FieldHistoryEntry> {
    let change_source: ChangeSource = serde_json::from_value(Value::String(row.get(7)?))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(7, Type::Text, Box::new(err)))?;
    let actor: Actor = serde_json::from_value(Value::String(row.get(8)?))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(8, Type::Text, Box::new(err)))?;
    Ok(FieldHistoryEntry {
        id: row.get(0)?,
        entity_id: row.get(1)?,
        field_path: row.get(2)?,
        old_value_masked: row.get(3)?,
        new_value_masked: row.get(4)?,
        old_value_ref: parse_json_text(row.get(5)?)?,
        new_value_ref: parse_json_text(row.get(6)?)?,
        change_source,
        actor,
        changed_at: row.get(9)?,
        batch_id: row.get(10)?,
        restored_from_id: row.get(11)?,
        note: row.get(12)?,
    })
}

fn map_appeal(row: &Row<'_>) -> rusqlite::Result<AppealLog> {
    let log_type: AppealLogType = serde_json::from_value(Value::String(row.get(1)?))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(1, Type::Text, Box::new(err)))?;
    let status: AppealStatus = serde_json::from_value(Value::String(row.get(5)?))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(5, Type::Text, Box::new(err)))?;
    Ok(AppealLog {
        id: row.get(0)?,
        log_type,
        platform_entity_id: row.get(2)?,
        error_code: row.get(3)?,
        ticket_no: row.get(4)?,
        status,
        opened_at: row.get(6)?,
        closed_at: row.get(7)?,
        timeline: parse_json_required(row.get(8)?)?,
        template: parse_json_text(row.get(9)?)?,
        sensitive_audit: row.get::<_, i64>(10)? != 0,
        related_usage_event_ids: parse_json_required(row.get(11)?)?,
        summary: row.get(12)?,
        notes: row.get(13)?,
        created_at: row.get(14)?,
    })
}

fn map_draft(row: &Row<'_>) -> rusqlite::Result<RegistrationDraft> {
    let status: DraftStatus = serde_json::from_value(Value::String(row.get(4)?))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(4, Type::Text, Box::new(err)))?;
    let form_mode: FormMode = serde_json::from_value(Value::String(row.get(6)?))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(6, Type::Text, Box::new(err)))?;
    let risk_tier: Option<RiskTier> = match row.get::<_, Option<String>>(12)? {
        None => None,
        Some(raw) => Some(serde_json::from_value(Value::String(raw)).map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(12, Type::Text, Box::new(err))
        })?),
    };
    Ok(RegistrationDraft {
        id: row.get(0)?,
        title: row.get(1)?,
        target_platform_name: row.get(2)?,
        platform_entity_id: row.get(3)?,
        status,
        checklist: parse_json_required(row.get(5)?)?,
        form_mode,
        fields: parse_json_required(row.get(7)?)?,
        password_policy: parse_json_text(row.get(8)?)?,
        temp_assets: parse_json_required(row.get(9)?)?,
        receipt: parse_json_text(row.get(10)?)?,
        risk_tier,
        promoted_entity_id: row.get(11)?,
        created_at: row.get(13)?,
        updated_at: row.get(14)?,
    })
}

fn map_group(row: &Row<'_>) -> rusqlite::Result<Group> {
    Ok(Group {
        id: row.get(0)?,
        name: row.get(1)?,
        cross_group_isolation: row.get::<_, i64>(2)? != 0,
        sort_order: row.get::<_, Option<i64>>(3)?.map(|value| value.max(0) as u64),
        created_at: row.get(4)?,
        updated_at: row.get(5)?,
    })
}

// ---------------------------------------------------------------------------
// 邻接索引快照
// ---------------------------------------------------------------------------

pub fn adjacency_snapshot(db: &SqlCipherDb) -> RepoResult<AdjacencySnapshot> {
    let conn = db.conn();
    let mut edges = Vec::new();
    {
        let mut stmt = conn
            .prepare("SELECT id, from_entity_id, to_entity_id FROM edges;")
            .map_err(|err| DbError::Query(err.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(|err| DbError::Query(err.to_string()))?;
        for row in rows {
            edges.push(row.map_err(|err| DbError::Query(err.to_string()))?);
        }
    }
    let mut groups = Vec::new();
    {
        let mut stmt = conn
            .prepare("SELECT entity_id, group_id FROM entity_groups;")
            .map_err(|err| DbError::Query(err.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|err| DbError::Query(err.to_string()))?;
        for row in rows {
            groups.push(row.map_err(|err| DbError::Query(err.to_string()))?);
        }
    }
    Ok(AdjacencySnapshot { edges, groups })
}

// ---------------------------------------------------------------------------
// 读查询
// ---------------------------------------------------------------------------

pub fn list_entities(db: &SqlCipherDb, query: &EntityQuery) -> RepoResult<Page<EntitySummary>> {
    let mut where_parts = vec!["1 = 1".to_string()];
    let mut filters: Vec<SqlValue> = Vec::new();

    if let Some(entity_type) = &query.entity_type {
        where_parts.push("entity_type = ?".to_string());
        filters.push(SqlValue::Text(enum_key(entity_type)?));
    }
    if let Some(group_id) = &query.group_id {
        validate_group_id(group_id)?;
        where_parts.push(
            "EXISTS (SELECT 1 FROM entity_groups eg WHERE eg.entity_id = entities.id AND eg.group_id = ?)"
                .to_string(),
        );
        filters.push(SqlValue::Text(group_id.clone()));
    }
    if let Some(region_code) = &query.region_code {
        validate_region_code(region_code)?;
        where_parts.push("region_code = ?".to_string());
        filters.push(SqlValue::Text(region_code.to_uppercase()));
    }
    if let Some(status) = &query.status {
        where_parts.push("status = ?".to_string());
        filters.push(SqlValue::Text(enum_key(status)?));
    }
    if let Some(text) = &query.text {
        let needle = text.trim();
        if needle.is_empty() {
            return Err(RepoError::InvalidArgument("text 不得为空白".to_string()));
        }
        where_parts.push("display_name LIKE ? ESCAPE '\\'".to_string());
        filters.push(SqlValue::Text(format!("%{}%", escape_like(needle))));
    }
    let status_is_archived = query.status.as_ref() == Some(&RiskStatus::Archived);
    if query.only_archived.unwrap_or(false) {
        where_parts.push("status = 'archived'".to_string());
    } else if !query.include_archived.unwrap_or(false) && !status_is_archived {
        where_parts.push("status <> 'archived'".to_string());
    }

    let where_sql = where_parts.join(" AND ");
    let count_sql = format!("SELECT COUNT(*) FROM entities WHERE {where_sql};");
    let list_sql = format!(
        "SELECT id, entity_type, display_name, region_code, status, risk_json, updated_at \
         FROM entities WHERE {where_sql} ORDER BY updated_at DESC, id ASC LIMIT ? OFFSET ?;"
    );
    let conn = db.conn();
    fetch_page(&conn, &count_sql, &list_sql, &filters, &query.page, |row| {
        map_entity_summary(&conn, row)
    })
}

fn escape_like(input: &str) -> String {
    input.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
}

pub fn get_entity(db: &SqlCipherDb, entity_id: &str) -> RepoResult<EntityDetail> {
    let conn = db.conn();
    let entity = load_entity_by_id(&conn, entity_id)?
        .ok_or_else(|| RepoError::NotFound(format!("实体不存在: {entity_id}")))?;
    let mut edges = Vec::new();
    {
        let sql = format!(
            "SELECT {EDGE_COLUMNS} FROM edges WHERE from_entity_id = ?1 OR to_entity_id = ?1 ORDER BY created_at DESC;"
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|err| DbError::Query(err.to_string()))?;
        let rows = stmt
            .query_map(params![entity_id], map_edge)
            .map_err(|err| DbError::Query(err.to_string()))?;
        for row in rows {
            edges.push(row.map_err(|err| DbError::Query(err.to_string()))?);
        }
    }
    Ok(EntityDetail {
        risk: RiskSummary {
            max_weight: max_risk(&entity.risk_propagation),
            sources: entity.risk_propagation.clone(),
        },
        entity,
        edges,
    })
}

pub fn query_edges(db: &SqlCipherDb, query: &EdgeQuery) -> RepoResult<EdgeNeighborhood> {
    if !(1..=4).contains(&query.depth) {
        return Err(RepoError::InvalidArgument(
            "depth 必须在 1..=4 之间".to_string(),
        ));
    }
    validate_entity_id(&query.entity_id)?;
    let conn = db.conn();
    ensure_entity_exists(&conn, &query.entity_id)?;

    let relation_keys: Vec<String> = query
        .relations
        .iter()
        .map(enum_key)
        .collect::<RepoResult<Vec<_>>>()?;

    let mut visited_edges: BTreeSet<String> = BTreeSet::new();
    let mut visited_nodes: BTreeSet<String> = BTreeSet::new();
    visited_nodes.insert(query.entity_id.clone());
    let mut frontier: Vec<String> = vec![query.entity_id.clone()];

    for _ in 0..query.depth {
        if frontier.is_empty() {
            break;
        }
        let placeholders = vec!["?"; frontier.len()].join(", ");
        let mut sql = format!(
            "SELECT {EDGE_COLUMNS} FROM edges WHERE (from_entity_id IN ({placeholders}) OR to_entity_id IN ({placeholders}))"
        );
        let mut filters: Vec<SqlValue> = frontier
            .iter()
            .map(|id| SqlValue::Text(id.clone()))
            .collect();
        filters.extend(frontier.iter().map(|id| SqlValue::Text(id.clone())));
        if !relation_keys.is_empty() {
            let rel_placeholders = vec!["?"; relation_keys.len()].join(", ");
            sql.push_str(&format!(" AND relation IN ({rel_placeholders})"));
            filters.extend(relation_keys.iter().map(|key| SqlValue::Text(key.clone())));
        }
        sql.push_str(" ORDER BY created_at ASC;");
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|err| DbError::Query(err.to_string()))?;
        let rows = stmt
            .query_map(params_from_iter(filters.iter()), map_edge)
            .map_err(|err| DbError::Query(err.to_string()))?;
        let mut next_frontier = Vec::new();
        for row in rows {
            let edge = row.map_err(|err| DbError::Query(err.to_string()))?;
            if visited_edges.insert(edge.id.clone()) {
                for node in [&edge.from_entity_id, &edge.to_entity_id] {
                    if visited_nodes.insert(node.clone()) {
                        next_frontier.push(node.clone());
                    }
                }
            }
        }
        frontier = next_frontier;
    }

    let mut edges = Vec::with_capacity(visited_edges.len());
    for edge_id in &visited_edges {
        if let Some(edge) = load_edge_by_id(&conn, edge_id)? {
            edges.push(edge);
        }
    }
    edges.sort_by(|a, b| b.created_at.cmp(&a.created_at).then_with(|| a.id.cmp(&b.id)));

    let limit = page_limit(&query.page);
    let offset = page_offset(&query.page)?;
    let edges = edges.into_iter().skip(offset).take(limit).collect::<Vec<_>>();

    let mut entities = Vec::with_capacity(visited_nodes.len());
    for node in &visited_nodes {
        if let Some(entity) = load_entity_by_id(&conn, node)? {
            entities.push(EntitySummary {
                id: entity.id.clone(),
                entity_type: entity.entity_type,
                display_name: entity.display_name,
                region_code: entity.region_code,
                status: entity.status,
                group_ids: entity.group_ids,
                risk_weight_max: max_risk(&entity.risk_propagation),
                updated_at: entity.updated_at,
            });
        }
    }

    Ok(EdgeNeighborhood {
        center_id: query.entity_id.clone(),
        depth: query.depth,
        entities,
        edges,
    })
}

pub fn list_mail_messages(
    db: &SqlCipherDb,
    query: &MailMessageQuery,
) -> RepoResult<Page<MailMessage>> {
    let mut where_parts = vec!["1 = 1".to_string()];
    let mut filters = Vec::new();
    if let Some(mailbox) = &query.mailbox_entity_id {
        validate_entity_id(mailbox)?;
        where_parts.push("mailbox_entity_id = ?".to_string());
        filters.push(SqlValue::Text(mailbox.clone()));
    }
    if let Some(link_status) = &query.link_status {
        where_parts.push("link_status = ?".to_string());
        filters.push(SqlValue::Text(enum_key(link_status)?));
    }
    if let Some(event_class) = &query.event_class {
        where_parts.push("event_class = ?".to_string());
        filters.push(SqlValue::Text(enum_key(event_class)?));
    }
    let where_sql = where_parts.join(" AND ");
    let count_sql = format!("SELECT COUNT(*) FROM mail_messages WHERE {where_sql};");
    let list_sql = format!(
        "SELECT id, mailbox_entity_id, remote_uid, folder, from_address, from_name, to_addresses_json, \
         subject, event_class, received_at, extracted_summary_json, verification_code_ref_json, \
         verification_expires_at, raw_eml_ref_json, body_text_ref_json, attachments_json, link_status, \
         linked_platform_ids_json, risk_flags_json, is_read, labels_json, created_at \
         FROM mail_messages WHERE {where_sql} ORDER BY received_at DESC, id ASC LIMIT ? OFFSET ?;"
    );
    fetch_page(&db.conn(), &count_sql, &list_sql, &filters, &query.page, map_mail)
}

pub fn list_ip_snapshots(db: &SqlCipherDb, query: &IpSnapshotQuery) -> RepoResult<Page<IpSnapshot>> {
    let mut where_parts = vec!["1 = 1".to_string()];
    let mut filters = Vec::new();
    if let Some(platform_id) = &query.platform_entity_id {
        validate_entity_id(platform_id)?;
        where_parts.push(
            "EXISTS (SELECT 1 FROM json_each(ip_snapshots.bound_platform_ids_json) WHERE json_each.value = ?)"
                .to_string(),
        );
        filters.push(SqlValue::Text(platform_id.clone()));
    }
    if let Some(cidr) = &query.cidr {
        let cidr = cidr.trim();
        if cidr.is_empty() {
            return Err(RepoError::InvalidArgument("cidr 不得为空白".to_string()));
        }
        where_parts.push("cidr = ?".to_string());
        filters.push(SqlValue::Text(cidr.to_string()));
    }
    let where_sql = where_parts.join(" AND ");
    let count_sql = format!("SELECT COUNT(*) FROM ip_snapshots WHERE {where_sql};");
    let list_sql = format!(
        "SELECT id, exact_ip, cidr, asn, asn_org, network_type, risk_score, country_code, region_code, \
         city, postal_code, captured_at, source, proxy_node_id, bound_platform_ids_json, \
         bound_registration_draft_ids_json, created_at \
         FROM ip_snapshots WHERE {where_sql} ORDER BY captured_at DESC, id ASC LIMIT ? OFFSET ?;"
    );
    fetch_page(&db.conn(), &count_sql, &list_sql, &filters, &query.page, map_ip)
}

pub fn list_usage_events(
    db: &SqlCipherDb,
    query: &UsageEventQuery,
) -> RepoResult<Page<UsageEvent>> {
    let mut where_parts = vec!["1 = 1".to_string()];
    let mut filters = Vec::new();
    if let Some(target) = &query.target_entity_id {
        validate_entity_id(target)?;
        where_parts.push("target_entity_id = ?".to_string());
        filters.push(SqlValue::Text(target.clone()));
    }
    if let Some(action) = &query.action {
        where_parts.push("action = ?".to_string());
        filters.push(SqlValue::Text(enum_key(action)?));
    }
    if let Some(kind) = &query.kind {
        where_parts.push("kind = ?".to_string());
        filters.push(SqlValue::Text(enum_key(kind)?));
    }
    if let Some(context) = &query.context {
        where_parts.push("context = ?".to_string());
        filters.push(SqlValue::Text(enum_key(context)?));
    }
    if let Some(from) = query.from {
        where_parts.push("occurred_at >= ?".to_string());
        filters.push(SqlValue::Integer(from));
    }
    if let Some(to) = query.to {
        where_parts.push("occurred_at <= ?".to_string());
        filters.push(SqlValue::Integer(to));
    }
    let where_sql = where_parts.join(" AND ");
    let count_sql = format!("SELECT COUNT(*) FROM usage_events WHERE {where_sql};");
    let list_sql = format!(
        "SELECT id, action, kind, target_entity_id, target_field, platform_id, group_id, context, \
         occurred_at, session_id, detail \
         FROM usage_events WHERE {where_sql} ORDER BY occurred_at DESC, id ASC LIMIT ? OFFSET ?;"
    );
    fetch_page(&db.conn(), &count_sql, &list_sql, &filters, &query.page, map_usage)
}

pub fn list_field_history(
    db: &SqlCipherDb,
    query: &FieldHistoryQuery,
) -> RepoResult<Page<FieldHistoryEntry>> {
    let mut where_parts = vec!["1 = 1".to_string()];
    let mut filters = Vec::new();
    if let Some(entity_id) = &query.entity_id {
        validate_entity_id(entity_id)?;
        where_parts.push("entity_id = ?".to_string());
        filters.push(SqlValue::Text(entity_id.clone()));
    }
    if let Some(field_path) = &query.field_path {
        if field_path.trim().is_empty() {
            return Err(RepoError::InvalidArgument("field_path 不得为空白".to_string()));
        }
        where_parts.push("field_path = ?".to_string());
        filters.push(SqlValue::Text(field_path.clone()));
    }
    let where_sql = where_parts.join(" AND ");
    let count_sql = format!("SELECT COUNT(*) FROM field_history WHERE {where_sql};");
    let list_sql = format!(
        "SELECT id, entity_id, field_path, old_value_masked, new_value_masked, old_value_ref_json, \
         new_value_ref_json, change_source, actor, changed_at, batch_id, restored_from_id, note \
         FROM field_history WHERE {where_sql} ORDER BY changed_at DESC, id ASC LIMIT ? OFFSET ?;"
    );
    fetch_page(&db.conn(), &count_sql, &list_sql, &filters, &query.page, map_history)
}

pub fn list_appeal_logs(
    db: &SqlCipherDb,
    query: &crate::ipc::AppealLogQuery,
) -> RepoResult<Page<AppealLog>> {
    let mut where_parts = vec!["1 = 1".to_string()];
    let mut filters = Vec::new();
    if let Some(platform_id) = &query.platform_entity_id {
        validate_entity_id(platform_id)?;
        where_parts.push("platform_entity_id = ?".to_string());
        filters.push(SqlValue::Text(platform_id.clone()));
    }
    if let Some(status) = &query.status {
        where_parts.push("status = ?".to_string());
        filters.push(SqlValue::Text(enum_key(status)?));
    }
    if let Some(log_type) = &query.log_type {
        where_parts.push("log_type = ?".to_string());
        filters.push(SqlValue::Text(enum_key(log_type)?));
    }
    let where_sql = where_parts.join(" AND ");
    let count_sql = format!("SELECT COUNT(*) FROM appeal_logs WHERE {where_sql};");
    let list_sql = format!(
        "SELECT id, log_type, platform_entity_id, error_code, ticket_no, status, opened_at, closed_at, \
         timeline_json, template_json, sensitive_audit, related_usage_event_ids_json, summary, notes, created_at \
         FROM appeal_logs WHERE {where_sql} ORDER BY opened_at DESC, id ASC LIMIT ? OFFSET ?;"
    );
    fetch_page(&db.conn(), &count_sql, &list_sql, &filters, &query.page, map_appeal)
}

pub fn list_registration_drafts(
    db: &SqlCipherDb,
    query: &RegistrationDraftQuery,
) -> RepoResult<Page<RegistrationDraft>> {
    let mut where_parts = vec!["1 = 1".to_string()];
    let mut filters = Vec::new();
    if let Some(status) = &query.status {
        where_parts.push("status = ?".to_string());
        filters.push(SqlValue::Text(enum_key(status)?));
    }
    let where_sql = where_parts.join(" AND ");
    let count_sql = format!("SELECT COUNT(*) FROM registration_drafts WHERE {where_sql};");
    let list_sql = format!(
        "SELECT id, title, target_platform_name, platform_entity_id, status, checklist_json, form_mode, \
         fields_json, password_policy_json, temp_assets_json, receipt_json, promoted_entity_id, risk_tier, \
         created_at, updated_at \
         FROM registration_drafts WHERE {where_sql} ORDER BY updated_at DESC, id ASC LIMIT ? OFFSET ?;"
    );
    fetch_page(&db.conn(), &count_sql, &list_sql, &filters, &query.page, map_draft)
}

pub fn get_registration_draft(db: &SqlCipherDb, draft_id: &str) -> RepoResult<RegistrationDraft> {
    validate_entity_id(draft_id)?;
    db.conn()
        .query_row(
            "SELECT id, title, target_platform_name, platform_entity_id, status, checklist_json, form_mode, \
             fields_json, password_policy_json, temp_assets_json, receipt_json, promoted_entity_id, risk_tier, \
             created_at, updated_at FROM registration_drafts WHERE id = ?1;",
            params![draft_id],
            map_draft,
        )
        .optional()
        .map_err(|err| DbError::Query(err.to_string()))?
        .ok_or_else(|| RepoError::NotFound(format!("注册草稿不存在: {draft_id}")))
}

pub fn overview_snapshot(db: &SqlCipherDb) -> RepoResult<OverviewSnapshot> {
    let conn = db.conn();
    let mut entity_counts = BTreeMap::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT entity_type, COUNT(*) FROM entities WHERE status <> 'archived' GROUP BY entity_type;",
            )
            .map_err(|err| DbError::Query(err.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .map_err(|err| DbError::Query(err.to_string()))?;
        for row in rows {
            let (entity_type, count) = row.map_err(|err| DbError::Query(err.to_string()))?;
            entity_counts.insert(entity_type, count.max(0) as u64);
        }
    }

    let mut risk_buckets = RiskBuckets::default();
    {
        let mut stmt = conn
            .prepare("SELECT status, COUNT(*) FROM entities GROUP BY status;")
            .map_err(|err| DbError::Query(err.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .map_err(|err| DbError::Query(err.to_string()))?;
        for row in rows {
            let (status, count) = row.map_err(|err| DbError::Query(err.to_string()))?;
            let count = count.max(0) as u64;
            match status.as_str() {
                "normal" => risk_buckets.normal = count,
                "expiring" => risk_buckets.expiring = count,
                "appealing" => risk_buckets.appealing = count,
                "banned" => risk_buckets.banned = count,
                "risk_hold" => risk_buckets.risk_hold = count,
                "archived" => risk_buckets.archived = count,
                _ => {}
            }
        }
    }

    let now = now_millis();
    let today = now / DAY_MS;
    let start_day = today - 59;
    let mut pulse = vec![0u32; 60];
    {
        let mut stmt = conn
            .prepare(
                "SELECT occurred_at / 86400000 AS day, COUNT(*) FROM usage_events \
                 WHERE occurred_at >= ?1 GROUP BY day;",
            )
            .map_err(|err| DbError::Query(err.to_string()))?;
        let rows = stmt
            .query_map(params![start_day * DAY_MS], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
            })
            .map_err(|err| DbError::Query(err.to_string()))?;
        for row in rows {
            let (day, count) = row.map_err(|err| DbError::Query(err.to_string()))?;
            let index = day - start_day;
            if (0..60).contains(&index) {
                pulse[index as usize] = count.max(0) as u32;
            }
        }
    }

    let mut recent_usage = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT id, action, kind, target_entity_id, target_field, platform_id, group_id, context, \
                 occurred_at, session_id, detail FROM usage_events ORDER BY occurred_at DESC, id ASC LIMIT 20;",
            )
            .map_err(|err| DbError::Query(err.to_string()))?;
        let rows = stmt
            .query_map([], map_usage)
            .map_err(|err| DbError::Query(err.to_string()))?;
        for row in rows {
            recent_usage.push(row.map_err(|err| DbError::Query(err.to_string()))?);
        }
    }

    let cross_group_conflicts: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM edges e \
             WHERE EXISTS (SELECT 1 FROM entity_groups eg JOIN groups g ON g.id = eg.group_id \
                           WHERE eg.entity_id = e.from_entity_id AND g.cross_group_isolation = 1) \
               AND EXISTS (SELECT 1 FROM entity_groups eg JOIN groups g ON g.id = eg.group_id \
                           WHERE eg.entity_id = e.to_entity_id AND g.cross_group_isolation = 1) \
               AND NOT EXISTS (SELECT 1 FROM entity_groups a \
                               JOIN entity_groups b ON a.group_id = b.group_id \
                               JOIN groups g ON g.id = a.group_id AND g.cross_group_isolation = 1 \
                               WHERE a.entity_id = e.from_entity_id AND b.entity_id = e.to_entity_id);",
            [],
            |row| row.get(0),
        )
        .map_err(|err| DbError::Query(err.to_string()))?;

    Ok(OverviewSnapshot {
        entity_counts,
        risk_buckets,
        usage_pulse_60d: pulse,
        recent_usage,
        cross_group_conflicts: cross_group_conflicts.max(0) as u64,
    })
}

pub fn mail_hub_snapshot(db: &SqlCipherDb) -> RepoResult<MailHubSnapshot> {
    let conn = db.conn();
    let mailbox_count = conn
        .query_row(
            "SELECT COUNT(*) FROM entities WHERE entity_type = 'email' AND status <> 'archived';",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map_err(|err| DbError::Query(err.to_string()))?;
    let unread_count = conn
        .query_row(
            "SELECT COUNT(*) FROM mail_messages WHERE is_read = 0;",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map_err(|err| DbError::Query(err.to_string()))?;
    let pending_link_count = conn
        .query_row(
            "SELECT COUNT(*) FROM mail_messages WHERE link_status = 'pending';",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map_err(|err| DbError::Query(err.to_string()))?;
    let last_sync_at: Option<i64> = conn
        .query_row("SELECT MAX(received_at) FROM mail_messages;", [], |row| {
            row.get(0)
        })
        .map_err(|err| DbError::Query(err.to_string()))?;
    Ok(MailHubSnapshot {
        mailbox_count: mailbox_count.max(0) as u64,
        unread_count: unread_count.max(0) as u64,
        pending_link_count: pending_link_count.max(0) as u64,
        last_sync_at,
    })
}

// ---------------------------------------------------------------------------
// 分组与密料
// ---------------------------------------------------------------------------

pub fn list_groups(db: &SqlCipherDb) -> RepoResult<Vec<Group>> {
    let conn = db.conn();
    let mut stmt = conn
        .prepare(
            "SELECT id, name, cross_group_isolation, sort_order, created_at, updated_at \
             FROM groups ORDER BY sort_order ASC, created_at ASC, id ASC;",
        )
        .map_err(|err| DbError::Query(err.to_string()))?;
    let rows = stmt
        .query_map([], map_group)
        .map_err(|err| DbError::Query(err.to_string()))?;
    let mut groups = Vec::new();
    for row in rows {
        groups.push(row.map_err(|err| DbError::Query(err.to_string()))?);
    }
    Ok(groups)
}

pub fn upsert_group(db: &SqlCipherDb, request: &UpsertGroupRequest) -> RepoResult<Group> {
    let name = request.name.trim();
    if name.is_empty() {
        return Err(RepoError::InvalidArgument("分组名称不得为空".to_string()));
    }
    if name.chars().count() > 64 {
        return Err(RepoError::InvalidArgument(
            "分组名称不得超过 64 个字符".to_string(),
        ));
    }
    let id = match &request.id {
        Some(id) => {
            validate_group_id(id)?;
            id.clone()
        }
        None => new_id("grp")?,
    };
    let now = now_millis();
    let sort_order = request.sort_order.unwrap_or(0).min(i64::MAX as u64) as i64;
    let tx = begin(db)?;
    let existing: Option<i64> = tx
        .query_row(
            "SELECT created_at FROM groups WHERE id = ?1;",
            params![id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| DbError::Query(err.to_string()))?;
    let created_at = existing.unwrap_or(now);
    tx.execute(
        "INSERT INTO groups (id, name, cross_group_isolation, sort_order, created_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, \
             cross_group_isolation = excluded.cross_group_isolation, \
             sort_order = excluded.sort_order, updated_at = excluded.updated_at;",
        params![
            id,
            name,
            if request.cross_group_isolation { 1 } else { 0 },
            sort_order,
            created_at,
            now
        ],
    )
    .map_err(|err| DbError::Exec(err.to_string()))?;
    let group = tx
        .query_row(
            "SELECT id, name, cross_group_isolation, sort_order, created_at, updated_at \
             FROM groups WHERE id = ?1;",
            params![id],
            map_group,
        )
        .map_err(|err| DbError::Query(err.to_string()))?;
    tx.commit()
        .map_err(|err| DbError::Exec(format!("提交分组事务失败: {err}")))?;
    Ok(group)
}

pub fn seal_secret(cold: &ColdStore, request: &SealSecretRequest) -> RepoResult<SecretRef> {
    if request.plaintext.trim().is_empty() {
        return Err(RepoError::InvalidArgument("明文不得为空".to_string()));
    }
    let blob = cold
        .put(request.plaintext.as_bytes(), Some("application/octet-stream"))
        .map_err(RepoError::Storage)?;
    Ok(SecretRef {
        kind: request.kind.clone(),
        cold_blob_id: blob.blob_id,
        hint: request.hint.clone(),
    })
}

pub fn reveal_secret(
    db: &SqlCipherDb,
    cold: &ColdStore,
    request: &RevealSecretRequest,
) -> RepoResult<RevealSecretResponse> {
    if request.cold_blob_id.trim().is_empty() {
        return Err(RepoError::InvalidArgument(
            "cold_blob_id 不得为空".to_string(),
        ));
    }
    if let Some(entity_id) = &request.target_entity_id {
        ensure_entity_exists(db.conn(), entity_id)?;
    }
    if cold.stat(&request.cold_blob_id).is_err() {
        return Err(RepoError::NotFound(format!(
            "冷块不存在: {}",
            request.cold_blob_id
        )));
    }
    let bytes = Zeroizing::new(
        cold.get(&request.cold_blob_id)
            .map_err(RepoError::Storage)?,
    );
    let plaintext = std::str::from_utf8(bytes.as_slice())
        .map(str::to_owned)
        .map_err(|_| RepoError::ValidationFailed("冷块明文不是合法 UTF-8 文本".to_string()))?;
    Ok(RevealSecretResponse {
        cold_blob_id: request.cold_blob_id.clone(),
        plaintext,
    })
}

// ---------------------------------------------------------------------------
// 写事务基础设施
// ---------------------------------------------------------------------------

fn begin(db: &SqlCipherDb) -> RepoResult<rusqlite::Transaction<'_>> {
    db.conn()
        .unchecked_transaction()
        .map_err(|err| RepoError::Db(DbError::Exec(format!("开启写事务失败: {err}"))))
}

fn commit(tx: rusqlite::Transaction<'_>) -> RepoResult<()> {
    tx.commit()
        .map_err(|err| RepoError::Db(DbError::Exec(format!("提交写事务失败: {err}"))))
}

fn mask_text(value: &str) -> String {
    value.chars().take(256).collect()
}

fn mask_json(value: &Value) -> String {
    mask_text(&value.to_string())
}

fn is_sensitive_attribute(key: &str) -> bool {
    const SENSITIVE_KEYS: &[&str] = &[
        "password_ref",
        "password_hint",
        "totp_secret_ref",
        "backup_codes_ref",
        "session_state_ref",
        "pan_ref",
        "cvv_ref",
        "private_key_ref",
        "root_credential_ref",
        "iam_credential_refs",
        "mfa_recovery_refs",
        "api_export_ref",
        "api_export_format",
        "security_questions",
        "documents",
        "username_ref",
        "full_uri_ref",
        "verification_code_ref",
        "raw_eml_ref",
        "body_text_ref",
        "payload_ref",
        "screenshot_ref",
        "answer_ref",
        "scan_ref",
    ];
    SENSITIVE_KEYS.contains(&key)
        || key.ends_with("_ref")
        || key.ends_with("_refs")
        || key.contains("password")
        || key.contains("credential")
}

fn value_has_secret_pointer(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(key, child)| {
            matches!(key.as_str(), "cold_blob_id" | "blob_id" | "answer_ref" | "scan_ref")
                || value_has_secret_pointer(child)
        }),
        Value::Array(items) => items.iter().any(value_has_secret_pointer),
        _ => false,
    }
}

fn collect_blob_ids(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if matches!(key.as_str(), "cold_blob_id" | "blob_id") {
                    if let Some(text) = child.as_str() {
                        out.push(text.to_string());
                    }
                } else {
                    collect_blob_ids(child, out);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_blob_ids(item, out);
            }
        }
        _ => {}
    }
}

fn cold_refs_for(cold: &ColdStore, value: &Value) -> (Option<ColdBlobRef>, Option<ColdBlobRef>) {
    let mut ids = Vec::new();
    collect_blob_ids(value, &mut ids);
    let old = ids.first().and_then(|id| cold.stat(id).ok());
    let new = ids.last().and_then(|id| cold.stat(id).ok());
    (old, new)
}

/// 卡尾号唯一校验入口：仅接受 4 位 ASCII 数字，拒绝完整卡号或伪占位。
pub(crate) fn validate_last4(value: &str) -> RepoResult<()> {
    if value.len() == 4 && value.bytes().all(|byte| byte.is_ascii_digit()) {
        Ok(())
    } else {
        Err(RepoError::ValidationFailed(
            "last4 必须为 4 位 ASCII 数字，禁止完整卡号或占位符".to_string(),
        ))
    }
}

/// 冷块指针唯一校验入口：必须真实存在且头部/内容寻址合法。
pub(crate) fn validate_cold_blob_exists(
    cold: &ColdStore,
    blob_id: &str,
    label: &str,
) -> RepoResult<()> {
    cold.stat(blob_id).map(|_| ()).map_err(|_| {
        RepoError::NotFound(format!("{label} 指向的冷块不存在或校验失败: {blob_id}"))
    })
}

/// 递归校验任意 JSON 值内所有 `SecretRef` / `ColdBlobRef` 的冷块存在性。
pub(crate) fn validate_cold_refs_value(cold: &ColdStore, value: &Value) -> RepoResult<()> {
    let mut ids = Vec::new();
    collect_blob_ids(value, &mut ids);
    for blob_id in ids {
        validate_cold_blob_exists(cold, &blob_id, "实体属性密料指针")?;
    }
    Ok(())
}

/// 实体属性唯一校验入口：卡尾号 + 全部密料/冷块指针存在性。
pub(crate) fn validate_entity_attributes(
    cold: &ColdStore,
    attributes: &EntityAttributes,
) -> RepoResult<()> {
    if let EntityAttributes::Card(card) = attributes {
        validate_last4(&card.last4)?;
    }
    let value =
        serde_json::to_value(attributes).map_err(|err| RepoError::Storage(err.to_string()))?;
    validate_cold_refs_value(cold, &value)
}

pub(crate) fn validate_secret_ref(
    cold: &ColdStore,
    secret: &SecretRef,
    label: &str,
) -> RepoResult<()> {
    validate_cold_blob_exists(cold, &secret.cold_blob_id, label)
}

pub(crate) fn validate_cold_blob_ref(
    cold: &ColdStore,
    blob: &ColdBlobRef,
    label: &str,
) -> RepoResult<()> {
    validate_cold_blob_exists(cold, &blob.blob_id, label)
}

fn kind_for_field(field_path: &str) -> SecretKind {
    let key = field_path.to_ascii_lowercase();
    if key.contains("password") {
        SecretKind::Password
    } else if key.contains("totp") {
        SecretKind::TotpSecret
    } else if key.contains("backup") {
        SecretKind::BackupCodes
    } else if key.contains("pan") || key.contains("card") {
        SecretKind::Pan
    } else if key.contains("cvv") {
        SecretKind::Cvv
    } else if key.contains("private_key") || key.contains("ssh") {
        SecretKind::PrivateKey
    } else if key.contains("session") {
        SecretKind::SessionState
    } else if key.contains("answer") {
        SecretKind::SecurityAnswer
    } else if key.contains("token") || key.contains("oauth") || key.contains("api") {
        SecretKind::OauthToken
    } else {
        SecretKind::ApiKey
    }
}

fn insert_history_row(conn: &Connection, entry: &FieldHistoryEntry) -> RepoResult<()> {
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
    .map_err(|err| DbError::Exec(err.to_string()))?;
    Ok(())
}

fn upsert_entity_row(conn: &Connection, entity: &Entity) -> RepoResult<()> {
    conn.execute(
        "INSERT INTO entities (id, entity_type, display_name, region_code, status, attributes_json, \
         risk_json, tags_json, created_at, updated_at, archived_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
         ON CONFLICT(id) DO UPDATE SET entity_type = excluded.entity_type, \
             display_name = excluded.display_name, region_code = excluded.region_code, \
             status = excluded.status, attributes_json = excluded.attributes_json, \
             risk_json = excluded.risk_json, tags_json = excluded.tags_json, \
             updated_at = excluded.updated_at, archived_at = excluded.archived_at, \
             version = entities.version + 1;",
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
    .map_err(|err| DbError::Exec(err.to_string()))?;
    Ok(())
}

fn replace_entity_groups(conn: &Connection, entity_id: &str, group_ids: &[String]) -> RepoResult<()> {
    conn.execute(
        "DELETE FROM entity_groups WHERE entity_id = ?1;",
        params![entity_id],
    )
    .map_err(|err| DbError::Exec(err.to_string()))?;
    for group_id in group_ids {
        conn.execute(
            "INSERT OR IGNORE INTO entity_groups (entity_id, group_id) VALUES (?1, ?2);",
            params![entity_id, group_id],
        )
        .map_err(|err| DbError::Exec(err.to_string()))?;
    }
    Ok(())
}

fn insert_edge_row(conn: &Connection, edge: &Edge) -> RepoResult<()> {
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
            edge.metadata.as_ref().map(to_json).transpose()?.unwrap_or_else(|| "{}".to_string()),
            to_json(&edge.risk_propagation)?,
            edge.created_at,
        ],
    )
    .map_err(|err| DbError::Exec(err.to_string()))?;
    Ok(())
}

fn normalize_group_ids(conn: &Connection, group_ids: &mut Vec<String>, now: i64) -> RepoResult<()> {
    let mut seen = BTreeSet::new();
    group_ids.retain(|id| seen.insert(id.clone()));
    for group_id in group_ids.iter() {
        ensure_group_row(conn, group_id, now)?;
    }
    Ok(())
}

fn validate_card_billing(conn: &Connection, attributes: &EntityAttributes) -> RepoResult<()> {
    if let EntityAttributes::Card(card) = attributes {
        let billing = load_entity_by_id(conn, &card.billing_address_id)?;
        match billing {
            Some(entity) if matches!(entity.attributes, EntityAttributes::Address(_)) => {}
            Some(_) => {
                return Err(RepoError::ValidationFailed(format!(
                    "billing_address_id 必须指向 address 实体: {}",
                    card.billing_address_id
                )))
            }
            None => {
                return Err(RepoError::ValidationFailed(format!(
                    "billing_address_id 指向的地址不存在: {}",
                    card.billing_address_id
                )))
            }
        }
    }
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
        if address.fingerprint.as_deref() != Some(fingerprint.as_str()) {
            address.fingerprint = Some(fingerprint);
            address.fingerprint_algo = Some(algo);
        }
    }
}

fn history_for_entity_update(
    old: &Entity,
    new: &Entity,
    cold: &ColdStore,
    change_source: ChangeSource,
    note: Option<String>,
    now: i64,
) -> RepoResult<Vec<FieldHistoryEntry>> {
    let mut entries = Vec::new();
    let mut push = |field_path: &str,
                    old_masked: Option<String>,
                    new_masked: Option<String>,
                    old_ref: Option<ColdBlobRef>,
                    new_ref: Option<ColdBlobRef>| {
        entries.push(FieldHistoryEntry {
            id: String::new(),
            entity_id: new.id.clone(),
            field_path: field_path.to_string(),
            old_value_masked: old_masked,
            new_value_masked: new_masked,
            old_value_ref: old_ref,
            new_value_ref: new_ref,
            change_source: change_source.clone(),
            actor: Actor::Human,
            changed_at: now,
            batch_id: None,
            restored_from_id: None,
            note: note.clone(),
        });
    };

    if old.display_name != new.display_name {
        push(
            "display_name",
            Some(mask_text(&old.display_name)),
            Some(mask_text(&new.display_name)),
            None,
            None,
        );
    }
    if old.region_code != new.region_code {
        push(
            "region_code",
            old.region_code.as_deref().map(mask_text),
            new.region_code.as_deref().map(mask_text),
            None,
            None,
        );
    }
    if old.status != new.status {
        push(
            "status",
            Some(enum_key(&old.status)?),
            Some(enum_key(&new.status)?),
            None,
            None,
        );
    }
    if old.tags != new.tags {
        push(
            "tags",
            Some(mask_text(&to_json(&old.tags)?)),
            Some(mask_text(&to_json(&new.tags)?)),
            None,
            None,
        );
    }
    if old.group_ids != new.group_ids {
        push(
            "group_ids",
            Some(mask_text(&old.group_ids.join(","))),
            Some(mask_text(&new.group_ids.join(","))),
            None,
            None,
        );
    }

    let old_attrs = serde_json::to_value(&old.attributes)
        .map_err(|err| RepoError::Storage(err.to_string()))?;
    let new_attrs = serde_json::to_value(&new.attributes)
        .map_err(|err| RepoError::Storage(err.to_string()))?;
    let empty = serde_json::Map::new();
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
        let old_val = old_value.cloned().unwrap_or(Value::Null);
        let new_val = new_value.cloned().unwrap_or(Value::Null);
        let field_path = format!("attributes.{key}");
        let sensitive = is_sensitive_attribute(&key)
            || value_has_secret_pointer(&old_val)
            || value_has_secret_pointer(&new_val);
        if sensitive {
            let (old_ref, _) = cold_refs_for(cold, &old_val);
            let (_, new_ref) = cold_refs_for(cold, &new_val);
            push(
                &field_path,
                Some(SENSITIVE_MASK.to_string()),
                Some(SENSITIVE_MASK.to_string()),
                old_ref,
                new_ref,
            );
        } else {
            push(
                &field_path,
                Some(mask_json(&old_val)),
                Some(mask_json(&new_val)),
                None,
                None,
            );
        }
    }

    for entry in &mut entries {
        entry.id = new_id("hist")?;
    }
    Ok(entries)
}

// ---------------------------------------------------------------------------
// 实体写命令
// ---------------------------------------------------------------------------

pub fn upsert_entity(
    db: &SqlCipherDb,
    cold: &ColdStore,
    request: &UpsertEntityRequest,
) -> RepoResult<Entity> {
    let display_name = request.display_name.trim();
    if display_name.is_empty() {
        return Err(RepoError::InvalidArgument("display_name 不得为空".to_string()));
    }
    if display_name.chars().count() > 256 {
        return Err(RepoError::InvalidArgument(
            "display_name 不得超过 256 个字符".to_string(),
        ));
    }
    if let Some(region) = &request.region_code {
        validate_region_code(region)?;
    }
    let mut tags = request.tags.clone();
    let mut seen_tags = BTreeSet::new();
    tags.retain(|tag| !tag.is_empty() && tag.chars().count() <= 64 && seen_tags.insert(tag.clone()));
    let now = now_millis();
    let id = match &request.id {
        Some(id) => {
            validate_entity_id(id)?;
            id.clone()
        }
        None => new_id("ent")?,
    };
    let mut attributes = request.attributes.clone();
    fill_address_fingerprint(&mut attributes);
    validate_entity_attributes(cold, &attributes)?;
    let entity_type = attributes.entity_type();
    let mut group_ids = request.group_ids.clone();
    let change_source = request.change_source.clone().unwrap_or(ChangeSource::ManualEdit);
    let note = request.note.clone();

    let tx = begin(db)?;
    normalize_group_ids(&tx, &mut group_ids, now)?;
    validate_card_billing(&tx, &attributes)?;

    let old = load_entity_by_id(&tx, &id)?;
    if let Some(old_entity) = &old {
        if old_entity.entity_type != entity_type {
            return Err(RepoError::Conflict(
                "既有实体类型不可原地变更；请归档后重建".to_string(),
            ));
        }
    }
    let status = request.status.clone().unwrap_or_else(|| {
        old.as_ref()
            .map(|entity| entity.status.clone())
            .unwrap_or(RiskStatus::Normal)
    });
    let created_at = old.as_ref().map(|entity| entity.created_at).unwrap_or(now);
    let archived_at = if status == RiskStatus::Archived {
        old.as_ref().and_then(|entity| entity.archived_at).or(Some(now))
    } else {
        None
    };
    let entity = Entity {
        id: id.clone(),
        entity_type,
        display_name: display_name.to_string(),
        region_code: request.region_code.clone().map(|value| value.to_uppercase()),
        group_ids: group_ids.clone(),
        status,
        risk_propagation: old
            .as_ref()
            .map(|entity| entity.risk_propagation.clone())
            .unwrap_or_default(),
        tags,
        attributes,
        created_at,
        updated_at: now,
        archived_at,
    };

    upsert_entity_row(&tx, &entity)?;
    replace_entity_groups(&tx, &id, &group_ids)?;
    if let Some(old_entity) = &old {
        for entry in history_for_entity_update(
            old_entity,
            &entity,
            cold,
            change_source,
            note,
            now,
        )? {
            insert_history_row(&tx, &entry)?;
        }
    }
    commit(tx)?;

    load_entity_by_id(db.conn(), &id)?
        .ok_or_else(|| RepoError::Storage("实体写入后回读失败".to_string()))
}

pub fn delete_entity(db: &SqlCipherDb, request: &DeleteEntityRequest) -> RepoResult<DeleteEntityResponse> {
    validate_entity_id(&request.entity_id)?;
    let tx = begin(db)?;
    let entity = load_entity_by_id(&tx, &request.entity_id)?
        .ok_or_else(|| RepoError::NotFound(format!("实体不存在: {}", request.entity_id)))?;
    let affected_edge_count: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM edges WHERE from_entity_id = ?1 OR to_entity_id = ?1;",
            params![request.entity_id],
            |row| row.get(0),
        )
        .map_err(|err| DbError::Query(err.to_string()))?;

    if request.hard_delete == Some(true) {
        if matches!(entity.attributes, EntityAttributes::Address(_)) {
            let referencing_cards: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM entities WHERE entity_type = 'card' \
                     AND json_valid(attributes_json) \
                     AND json_extract(attributes_json, '$.billing_address_id') = ?1;",
                    params![request.entity_id],
                    |row| row.get(0),
                )
                .map_err(|err| DbError::Query(err.to_string()))?;
            if referencing_cards > 0 {
                return Err(RepoError::Conflict(format!(
                    "地址仍被 {referencing_cards} 张银行卡作为随卡账单引用，禁止硬删"
                )));
            }
        }
        tx.execute(
            "DELETE FROM entities WHERE id = ?1;",
            params![request.entity_id],
        )
        .map_err(|err| DbError::Exec(err.to_string()))?;
        commit(tx)?;
        return Ok(DeleteEntityResponse {
            entity_id: request.entity_id.clone(),
            archived_at: None,
            purged: true,
            affected_edge_count: affected_edge_count.max(0) as usize,
        });
    }

    let now = now_millis();
    tx.execute(
        "UPDATE entities SET status = 'archived', archived_at = ?2, updated_at = ?2, \
         version = version + 1 WHERE id = ?1;",
        params![request.entity_id, now],
    )
    .map_err(|err| DbError::Exec(err.to_string()))?;
    commit(tx)?;
    Ok(DeleteEntityResponse {
        entity_id: request.entity_id.clone(),
        archived_at: Some(now),
        purged: false,
        affected_edge_count: affected_edge_count.max(0) as usize,
    })
}

pub fn restore_entity(db: &SqlCipherDb, request: &RestoreEntityRequest) -> RepoResult<Entity> {
    validate_entity_id(&request.entity_id)?;
    let now = now_millis();
    let tx = begin(db)?;
    let entity = load_entity_by_id(&tx, &request.entity_id)?
        .ok_or_else(|| RepoError::NotFound(format!("实体不存在: {}", request.entity_id)))?;
    if entity.status != RiskStatus::Archived {
        return Err(RepoError::Conflict("仅回收站中的归档实体可还原".to_string()));
    }
    let archived_at = entity
        .archived_at
        .ok_or_else(|| RepoError::Conflict("归档实体缺少 archived_at，拒绝还原".to_string()))?;
    if now.saturating_sub(archived_at) > RETENTION_MS {
        return Err(RepoError::Conflict(
            "实体已超过 30 天回收期，禁止还原".to_string(),
        ));
    }
    let restore_status = request.restore_status.clone().unwrap_or(RiskStatus::Normal);
    if restore_status == RiskStatus::Archived {
        return Err(RepoError::InvalidArgument(
            "restore_status 不得直接设置为 archived".to_string(),
        ));
    }
    tx.execute(
        "UPDATE entities SET status = ?2, archived_at = NULL, updated_at = ?3, \
         version = version + 1 WHERE id = ?1;",
        params![request.entity_id, enum_key(&restore_status)?, now],
    )
    .map_err(|err| DbError::Exec(err.to_string()))?;
    commit(tx)?;
    load_entity_by_id(db.conn(), &request.entity_id)?
        .ok_or_else(|| RepoError::Storage("实体还原后回读失败".to_string()))
}

// ---------------------------------------------------------------------------
// 边写命令
// ---------------------------------------------------------------------------

pub fn upsert_edge(db: &SqlCipherDb, request: &UpsertEdgeRequest) -> RepoResult<Edge> {
    validate_entity_id(&request.from_entity_id)?;
    validate_entity_id(&request.to_entity_id)?;
    if request.from_entity_id == request.to_entity_id {
        return Err(RepoError::InvalidArgument(
            "边的 from/to 不得为同一实体".to_string(),
        ));
    }
    let now = now_millis();
    let id = match &request.id {
        Some(id) => {
            validate_entity_id(id)?;
            id.clone()
        }
        None => new_id("edge")?,
    };
    let tx = begin(db)?;
    ensure_entity_exists(&tx, &request.from_entity_id)?;
    ensure_entity_exists(&tx, &request.to_entity_id)?;
    if let Some(group_id) = &request.group_id {
        ensure_group_row(&tx, group_id, now)?;
    }
    let existing = load_edge_by_id(&tx, &id)?;
    let edge = Edge {
        id: id.clone(),
        from_entity_id: request.from_entity_id.clone(),
        to_entity_id: request.to_entity_id.clone(),
        relation: request.relation.clone(),
        group_id: request.group_id.clone(),
        first_seen_at: existing.as_ref().and_then(|edge| edge.first_seen_at),
        last_seen_at: Some(now),
        metadata: request.metadata.clone(),
        risk_propagation: existing
            .as_ref()
            .map(|edge| edge.risk_propagation.clone())
            .unwrap_or_default(),
        created_at: existing.as_ref().map(|edge| edge.created_at).unwrap_or(now),
    };
    insert_edge_row(&tx, &edge)?;
    commit(tx)?;
    Ok(edge)
}

pub fn delete_edge(db: &SqlCipherDb, request: &DeleteEdgeRequest) -> RepoResult<DeleteEdgeResponse> {
    validate_entity_id(&request.edge_id)?;
    let tx = begin(db)?;
    let changed = tx
        .execute("DELETE FROM edges WHERE id = ?1;", params![request.edge_id])
        .map_err(|err| DbError::Exec(err.to_string()))?;
    if changed == 0 {
        return Err(RepoError::NotFound(format!("边不存在: {}", request.edge_id)));
    }
    commit(tx)?;
    Ok(DeleteEdgeResponse {
        edge_id: request.edge_id.clone(),
        deleted: true,
    })
}

pub fn rebind_edge(db: &SqlCipherDb, request: &RebindEdgeRequest) -> RepoResult<RebindEdgeResponse> {
    validate_entity_id(&request.edge_id)?;
    let now = now_millis();
    let tx = begin(db)?;
    let existing = load_edge_by_id(&tx, &request.edge_id)?
        .ok_or_else(|| RepoError::NotFound(format!("边不存在: {}", request.edge_id)))?;
    let from = request
        .new_from_entity_id
        .clone()
        .unwrap_or_else(|| existing.from_entity_id.clone());
    let to = request
        .new_to_entity_id
        .clone()
        .unwrap_or_else(|| existing.to_entity_id.clone());
    if from == to {
        return Err(RepoError::InvalidArgument(
            "换绑后边的 from/to 不得为同一实体".to_string(),
        ));
    }
    ensure_entity_exists(&tx, &from)?;
    ensure_entity_exists(&tx, &to)?;
    if let Some(group_id) = &request.group_id {
        ensure_group_row(&tx, group_id, now)?;
    }
    let edge = Edge {
        id: request.edge_id.clone(),
        from_entity_id: from,
        to_entity_id: to,
        relation: request
            .new_relation
            .clone()
            .unwrap_or_else(|| existing.relation.clone()),
        group_id: request.group_id.clone().or(existing.group_id.clone()),
        first_seen_at: existing.first_seen_at,
        last_seen_at: Some(now),
        metadata: existing.metadata.clone(),
        risk_propagation: existing.risk_propagation.clone(),
        created_at: existing.created_at,
    };
    insert_edge_row(&tx, &edge)?;
    let summary = format!(
        "{{\"from\":\"{}\",\"to\":\"{}\",\"relation\":\"{}\"}}",
        edge.from_entity_id,
        edge.to_entity_id,
        enum_key(&edge.relation)?
    );
    let entry = FieldHistoryEntry {
        id: new_id("hist")?,
        entity_id: edge.from_entity_id.clone(),
        field_path: format!("edges.{}", edge.id),
        old_value_masked: Some(mask_text(&summary)),
        new_value_masked: Some(mask_text(&summary)),
        old_value_ref: None,
        new_value_ref: None,
        change_source: ChangeSource::GraphRebind,
        actor: Actor::Human,
        changed_at: now,
        batch_id: None,
        restored_from_id: None,
        note: request.note.clone(),
    };
    insert_history_row(&tx, &entry)?;
    commit(tx)?;
    Ok(RebindEdgeResponse {
        edge,
        history_entry: entry,
    })
}

// ---------------------------------------------------------------------------
// 字段回滚
// ---------------------------------------------------------------------------

pub fn rollback_field(db: &SqlCipherDb, request: &RollbackFieldRequest) -> RepoResult<RollbackFieldResponse> {
    validate_entity_id(&request.history_id)?;
    let now = now_millis();
    let tx = begin(db)?;
    let entry = tx
        .query_row(
            "SELECT id, entity_id, field_path, old_value_masked, new_value_masked, old_value_ref_json, \
             new_value_ref_json, change_source, actor, changed_at, batch_id, restored_from_id, note \
             FROM field_history WHERE id = ?1;",
            params![request.history_id],
            map_history,
        )
        .optional()
        .map_err(|err| DbError::Query(err.to_string()))?
        .ok_or_else(|| RepoError::NotFound(format!("字段历史不存在: {}", request.history_id)))?;
    let mut entity = load_entity_by_id(&tx, &entry.entity_id)?
        .ok_or_else(|| RepoError::NotFound(format!("实体不存在: {}", entry.entity_id)))?;

    apply_rollback(&mut entity, &entry)?;
    entity.updated_at = now;
    upsert_entity_row(&tx, &entity)?;
    replace_entity_groups(&tx, &entity.id, &entity.group_ids)?;

    let new_entry = FieldHistoryEntry {
        id: new_id("hist")?,
        entity_id: entity.id.clone(),
        field_path: entry.field_path.clone(),
        old_value_masked: entry.new_value_masked.clone(),
        new_value_masked: entry.old_value_masked.clone(),
        old_value_ref: entry.new_value_ref.clone(),
        new_value_ref: entry.old_value_ref.clone(),
        change_source: ChangeSource::FieldRestore,
        actor: Actor::Human,
        changed_at: now,
        batch_id: None,
        restored_from_id: Some(entry.id.clone()),
        note: request.note.clone(),
    };
    insert_history_row(&tx, &new_entry)?;
    commit(tx)?;
    Ok(RollbackFieldResponse {
        entity,
        history_entry: new_entry,
    })
}

fn apply_rollback(entity: &mut Entity, entry: &FieldHistoryEntry) -> RepoResult<()> {
    match entry.field_path.as_str() {
        "display_name" => {
            if let Some(value) = &entry.old_value_masked {
                entity.display_name = value.clone();
            }
        }
        "region_code" => {
            entity.region_code = entry.old_value_masked.clone();
        }
        "status" => {
            if let Some(value) = &entry.old_value_masked {
                entity.status = serde_json::from_value(Value::String(value.clone()))
                    .map_err(|_| RepoError::Storage("历史状态值损坏".to_string()))?;
                if entity.status != RiskStatus::Archived {
                    entity.archived_at = None;
                }
            }
        }
        "tags" => {
            if let Some(value) = &entry.old_value_masked {
                entity.tags = serde_json::from_str(value)
                    .map_err(|_| RepoError::Storage("历史 tags 值损坏".to_string()))?;
            }
        }
        "group_ids" => {
            let raw = entry.old_value_masked.clone().unwrap_or_default();
            entity.group_ids = raw
                .split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .collect();
        }
        field_path if field_path.starts_with("attributes.") => {
            let key = field_path.trim_start_matches("attributes.");
            let mut attrs = serde_json::to_value(&entity.attributes)
                .map_err(|err| RepoError::Storage(err.to_string()))?;
            let map = attrs
                .as_object_mut()
                .ok_or_else(|| RepoError::Storage("实体属性不是 JSON 对象".to_string()))?;
            if let Some(old_ref) = &entry.old_value_ref {
                let secret_ref = SecretRef {
                    kind: kind_for_field(field_path),
                    cold_blob_id: old_ref.blob_id.clone(),
                    hint: entry.old_value_masked.clone().filter(|v| v != SENSITIVE_MASK),
                };
                let value = serde_json::to_value(&secret_ref)
                    .map_err(|err| RepoError::Storage(err.to_string()))?;
                if key.ends_with("_refs") {
                    map.insert(key.to_string(), Value::Array(vec![value]));
                } else {
                    map.insert(key.to_string(), value);
                }
            } else if let Some(masked) = &entry.old_value_masked {
                let value = serde_json::from_str::<Value>(masked).unwrap_or(Value::String(masked.clone()));
                map.insert(key.to_string(), value);
            } else {
                map.remove(key);
            }
            entity.attributes = serde_json::from_value(attrs)
                .map_err(|err| RepoError::Storage(format!("回滚后属性反序列化失败: {err}")))?;
        }
        other => {
            return Err(RepoError::InvalidArgument(format!(
                "不支持回滚字段路径: {other}"
            )))
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 注册草稿与提交
// ---------------------------------------------------------------------------

const DRAFT_MASK_PLACEHOLDERS: &[&str] = &["••••••", "***", "[REDACTED]"];

/// 草稿敏感键名闸口：密码/卡号/PIN/TOTP/恢复码等只允许冷块指针 + 固定遮码。
fn is_sensitive_draft_key(key: &str) -> bool {
    let key = key.trim().to_ascii_lowercase();
    if key.ends_with("_hint") {
        return false;
    }
    const SENSITIVE_FRAGMENTS: &[&str] = &[
        "password",
        "passphrase",
        "passwd",
        "pin",
        "cvv",
        "pan",
        "card_number",
        "cardnumber",
        "totp",
        "secret",
        "private_key",
        "privatekey",
        "otp",
        "token",
        "credential",
        "backup_codes",
        "backupcodes",
        "answer",
        "security_question",
        "seed_phrase",
        "mnemonic",
    ];
    SENSITIVE_FRAGMENTS
        .iter()
        .any(|fragment| key.contains(fragment))
}

fn validate_registration_draft_fields(
    cold: &ColdStore,
    draft: &RegistrationDraft,
) -> RepoResult<()> {
    for field in &draft.fields {
        if let Some(reference) = &field.value_ref {
            validate_secret_ref(cold, reference, "草稿字段密料指针")?;
        }
        if !is_sensitive_draft_key(&field.key) {
            continue;
        }
        let reference = field.value_ref.as_ref().ok_or_else(|| {
            RepoError::ValidationFailed(format!(
                "敏感草稿字段 {} 必须携带经冷块校验的 value_ref",
                field.key
            ))
        })?;
        validate_secret_ref(cold, reference, "敏感草稿字段密料指针")?;
        if let Some(masked) = &field.value_masked {
            if !DRAFT_MASK_PLACEHOLDERS.contains(&masked.as_str()) {
                return Err(RepoError::ValidationFailed(format!(
                    "敏感草稿字段 {} 的 value_masked 仅允许固定遮码",
                    field.key
                )));
            }
        }
    }
    for asset in &draft.temp_assets {
        if let Some(reference) = &asset.payload_ref {
            validate_cold_blob_ref(cold, reference, "临时资产冷块指针")?;
        }
        if asset.asset_type == crate::core::entities::AssetType::Card {
            if let Some(masked) = &asset.payload_masked {
                let digits = masked.chars().filter(|ch| ch.is_ascii_digit()).count();
                if digits > 4 {
                    return Err(RepoError::ValidationFailed(format!(
                        "临时银行卡资产 {} 禁止在 payload_masked 中承载完整卡号（最多 4 位尾号）",
                        asset.temp_id
                    )));
                }
            }
        }
    }
    if let Some(receipt) = &draft.receipt {
        if let Some(reference) = &receipt.screenshot_ref {
            validate_cold_blob_ref(cold, reference, "回执截图冷块指针")?;
        }
    }
    Ok(())
}

fn draft_from_request(
    request: &SaveRegistrationDraftRequest,
    id: String,
    created_at: i64,
    updated_at: i64,
) -> RepoResult<RegistrationDraft> {
    let title = request.title.trim();
    if title.is_empty() {
        return Err(RepoError::InvalidArgument("草稿标题不得为空".to_string()));
    }
    if request.target_platform_name.trim().is_empty() {
        return Err(RepoError::InvalidArgument(
            "目标平台名称不得为空".to_string(),
        ));
    }
    let status = request.status.clone().unwrap_or(DraftStatus::Draft);
    Ok(RegistrationDraft {
        id,
        title: title.to_string(),
        target_platform_name: request.target_platform_name.trim().to_string(),
        platform_entity_id: request.platform_entity_id.clone(),
        status,
        checklist: request.checklist.clone(),
        form_mode: request.form_mode.clone(),
        fields: request.fields.clone(),
        password_policy: request.password_policy.clone(),
        temp_assets: request.temp_assets.clone(),
        receipt: request.receipt.clone(),
        risk_tier: request.risk_tier.clone(),
        promoted_entity_id: None,
        created_at,
        updated_at,
    })
}

fn upsert_draft_row(conn: &Connection, draft: &RegistrationDraft) -> RepoResult<()> {
    conn.execute(
        "INSERT INTO registration_drafts (id, title, target_platform_name, platform_entity_id, status, \
         checklist_json, form_mode, fields_json, password_policy_json, temp_assets_json, receipt_json, \
         risk_tier, promoted_entity_id, created_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15) \
         ON CONFLICT(id) DO UPDATE SET title = excluded.title, \
             target_platform_name = excluded.target_platform_name, \
             platform_entity_id = excluded.platform_entity_id, status = excluded.status, \
             checklist_json = excluded.checklist_json, form_mode = excluded.form_mode, \
             fields_json = excluded.fields_json, password_policy_json = excluded.password_policy_json, \
             temp_assets_json = excluded.temp_assets_json, receipt_json = excluded.receipt_json, \
             risk_tier = excluded.risk_tier, promoted_entity_id = excluded.promoted_entity_id, \
             updated_at = excluded.updated_at;",
        params![
            draft.id,
            draft.title,
            draft.target_platform_name,
            draft.platform_entity_id,
            enum_key(&draft.status)?,
            to_json(&draft.checklist)?,
            enum_key(&draft.form_mode)?,
            to_json(&draft.fields)?,
            draft.password_policy.as_ref().map(to_json).transpose()?,
            to_json(&draft.temp_assets)?,
            draft.receipt.as_ref().map(to_json).transpose()?,
            draft.risk_tier.as_ref().map(enum_key).transpose()?,
            draft.promoted_entity_id,
            draft.created_at,
            draft.updated_at,
        ],
    )
    .map_err(|err| DbError::Exec(err.to_string()))?;
    Ok(())
}

pub fn save_registration_draft(
    db: &SqlCipherDb,
    cold: &ColdStore,
    request: &SaveRegistrationDraftRequest,
) -> RepoResult<RegistrationDraft> {
    let now = now_millis();
    let id = match &request.id {
        Some(id) => {
            validate_entity_id(id)?;
            id.clone()
        }
        None => new_id("draft")?,
    };
    let tx = begin(db)?;
    let existing = tx
        .query_row(
            "SELECT created_at FROM registration_drafts WHERE id = ?1;",
            params![id],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .map_err(|err| DbError::Query(err.to_string()))?;
    if let Some(platform_id) = &request.platform_entity_id {
        ensure_entity_exists(&tx, platform_id)?;
    }
    let draft = draft_from_request(request, id, existing.unwrap_or(now), now)?;
    if draft.status == DraftStatus::Promoted {
        return Err(RepoError::InvalidArgument(
            "不得通过保存草稿直接置为 promoted".to_string(),
        ));
    }
    validate_registration_draft_fields(cold, &draft)?;
    upsert_draft_row(&tx, &draft)?;
    commit(tx)?;
    get_registration_draft(db, &draft.id)
}

fn address_snapshot_from_entity(entity: &Entity, now: i64) -> Option<RegistrationAddressData> {
    if let EntityAttributes::Address(address) = &entity.attributes {
        let fingerprint = address.fingerprint.clone().unwrap_or_else(|| {
            let composed = [
                address.country_code.as_str(),
                address.region_code.as_deref().unwrap_or(""),
                address.city.as_deref().unwrap_or(""),
                address.line1.as_deref().unwrap_or(""),
                address.postal_code.as_str(),
            ]
            .join(" ");
            let (algo, _normalized, fingerprint) =
                fingerprint::fingerprint_address(&address.country_code, &composed);
            let _ = algo;
            fingerprint
        });
        Some(RegistrationAddressData {
            address_id: Some(entity.id.clone()),
            country_code: address.country_code.clone(),
            region_code: address.region_code.clone(),
            admin_area: address.admin_area.clone(),
            city: address.city.clone(),
            line1: address.line1.clone(),
            line2: address.line2.clone(),
            postal_code: address.postal_code.clone(),
            fingerprint,
            fingerprint_algo: address.fingerprint_algo.clone(),
            captured_at: now,
        })
    } else {
        None
    }
}

struct RegistrationAddressData {
    address_id: Option<String>,
    country_code: String,
    region_code: Option<String>,
    admin_area: Option<String>,
    city: Option<String>,
    line1: Option<String>,
    line2: Option<String>,
    postal_code: String,
    fingerprint: String,
    fingerprint_algo: Option<crate::core::entities::FingerprintAlgo>,
    captured_at: i64,
}

fn temp_asset_entity(
    asset: &TempAsset,
    billing_address_id: Option<&str>,
    now: i64,
) -> RepoResult<Entity> {
    let label = asset.label.trim();
    if label.is_empty() {
        return Err(RepoError::ValidationFailed(format!(
            "临时资产 {} 缺少标签",
            asset.temp_id
        )));
    }
    let payload = asset.payload_masked.as_deref().unwrap_or(label).trim();
    let attributes = match asset.asset_type {
        crate::core::entities::AssetType::Email => {
            if !payload.contains('@') {
                return Err(RepoError::ValidationFailed(format!(
                    "临时邮箱资产 {} 不是合法邮箱地址",
                    asset.temp_id
                )));
            }
            EntityAttributes::Email(crate::core::entities::EmailAttributes {
                address: payload.to_string(),
                provider: None,
                login_method: None,
                recovery_email: None,
                recovery_phone: None,
                totp_secret_ref: None,
                backup_codes_ref: None,
                session_state_ref: None,
                owner_identity_id: None,
                mail_channel: None,
                notes: Some(format!("注册台临时资产 {}", asset.temp_id)),
            })
        }
        crate::core::entities::AssetType::Phone => {
            let digits: String = payload.chars().filter(|ch| ch.is_ascii_digit()).collect();
            if digits.len() < 4 || digits.len() > 20 {
                return Err(RepoError::ValidationFailed(format!(
                    "临时手机资产 {} 号码位数非法",
                    asset.temp_id
                )));
            }
            EntityAttributes::Phone(crate::core::entities::PhoneAttributes {
                country_code: "+1".to_string(),
                number_digits: digits,
                number_formatted: Some(payload.to_string()),
                carrier: None,
                line_type: None,
                monthly_fee: None,
                owner_identity_id: None,
                notes: None,
            })
        }
        crate::core::entities::AssetType::IpContainer => {
            EntityAttributes::BrowserContainer(crate::core::entities::BrowserContainerAttributes {
                label: label.to_string(),
                container_kind: None,
                profile_hint: None,
                fingerprint_hash: None,
                group_id: None,
                status: None,
                notes: Some(format!("注册台临时资产 {}", asset.temp_id)),
            })
        }
        crate::core::entities::AssetType::Identity => {
            EntityAttributes::Identity(IdentityAttributes {
                chinese_name: None,
                first_name: Some(label.to_string()),
                last_name: None,
                subject_type: SubjectType::NaturalPerson,
                date_of_birth: None,
                incorporation_date: None,
                nationality: None,
                primary_address_id: None,
                documents: Vec::new(),
                notes: None,
            })
        }
        crate::core::entities::AssetType::Card => {
            let billing = billing_address_id.ok_or_else(|| {
                RepoError::ValidationFailed(format!(
                    "临时银行卡资产 {} 缺少随卡账单地址",
                    asset.temp_id
                ))
            })?;
            let digits: String = payload.chars().filter(|ch| ch.is_ascii_digit()).collect();
            if digits.len() != 4 {
                return Err(RepoError::ValidationFailed(format!(
                    "临时银行卡资产 {} 的掩码必须且只能包含 4 位卡尾号，禁止完整卡号或占位兜底",
                    asset.temp_id
                )));
            }
            validate_last4(&digits)?;
            let last4 = digits;
            EntityAttributes::Card(CardAttributes {
                label: Some(label.to_string()),
                holder_identity_id: None,
                brand: CardBrand::Other,
                last4,
                pan_ref: None,
                expiry_month: None,
                expiry_year: None,
                cvv_ref: None,
                billing_address_id: billing.to_string(),
                bin_country: None,
                currency: None,
                status: None,
                notes: None,
            })
        }
        crate::core::entities::AssetType::BillingAddress => {
            let mut tokens: Vec<&str> = payload.split_whitespace().collect();
            let country_code = tokens
                .first()
                .filter(|token| token.len() == 2 && token.chars().all(|ch| ch.is_ascii_uppercase()))
                .map(|token| token.to_string())
                .unwrap_or_else(|| "US".to_string());
            let postal_code = tokens
                .last()
                .filter(|token| token.len() >= 3 && token.len() <= 10)
                .map(|token| token.to_string())
                .unwrap_or_else(|| "00000".to_string());
            let line1 = if tokens.len() > 2 {
                tokens.remove(0);
                Some(tokens.join(" "))
            } else {
                Some(label.to_string())
            };
            let mut address = crate::core::entities::AddressAttributes {
                label: Some(label.to_string()),
                country_code,
                region_code: None,
                admin_area: None,
                city: None,
                line1,
                line2: None,
                postal_code,
                fingerprint: None,
                fingerprint_algo: None,
                is_default_billing: None,
                notes: Some(format!("注册台临时资产 {}", asset.temp_id)),
            };
            let composed = [
                address.country_code.as_str(),
                address.line1.as_deref().unwrap_or(""),
                address.postal_code.as_str(),
            ]
            .join(" ");
            let (algo, _normalized, fingerprint) =
                fingerprint::fingerprint_address(&address.country_code, &composed);
            address.fingerprint = Some(fingerprint);
            address.fingerprint_algo = Some(algo);
            EntityAttributes::Address(address)
        }
    };
    let entity_type = attributes.entity_type();
    Ok(Entity {
        id: new_id("ent")?,
        entity_type,
        display_name: label.to_string(),
        region_code: None,
        group_ids: Vec::new(),
        status: RiskStatus::Normal,
        risk_propagation: Vec::new(),
        tags: vec!["registration_temp".to_string()],
        attributes,
        created_at: now,
        updated_at: now,
        archived_at: None,
    })
}

fn edge_relation_for_asset(asset_type: &crate::core::entities::AssetType) -> EdgeRelation {
    use crate::core::entities::AssetType;
    match asset_type {
        AssetType::Email | AssetType::Phone | AssetType::Identity => EdgeRelation::RegisteredWith,
        AssetType::Card | AssetType::BillingAddress => EdgeRelation::BilledTo,
        AssetType::IpContainer => EdgeRelation::BoundTo,
    }
}

fn insert_ip_snapshot_row(conn: &Connection, snapshot: &IpSnapshot) -> RepoResult<()> {
    conn.execute(
        "INSERT INTO ip_snapshots (id, exact_ip, cidr, asn, asn_org, network_type, risk_score, \
         country_code, region_code, city, postal_code, captured_at, source, proxy_node_id, \
         bound_platform_ids_json, bound_registration_draft_ids_json, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17) \
         ON CONFLICT(id) DO UPDATE SET exact_ip = excluded.exact_ip, cidr = excluded.cidr, \
             asn = excluded.asn, asn_org = excluded.asn_org, network_type = excluded.network_type, \
             risk_score = excluded.risk_score, country_code = excluded.country_code, \
             region_code = excluded.region_code, city = excluded.city, postal_code = excluded.postal_code, \
             captured_at = excluded.captured_at, source = excluded.source, proxy_node_id = excluded.proxy_node_id, \
             bound_platform_ids_json = excluded.bound_platform_ids_json, \
             bound_registration_draft_ids_json = excluded.bound_registration_draft_ids_json;",
        params![
            snapshot.id,
            snapshot.exact_ip,
            snapshot.cidr,
            snapshot.asn,
            snapshot.asn_org,
            enum_key(&snapshot.network_type)?,
            snapshot.risk_score as i64,
            snapshot.country_code,
            snapshot.region_code,
            snapshot.city,
            snapshot.postal_code,
            snapshot.captured_at,
            enum_key(&snapshot.source)?,
            snapshot.proxy_node_id,
            to_json(&snapshot.bound_platform_ids)?,
            to_json(&snapshot.bound_registration_draft_ids)?,
            snapshot.created_at,
        ],
    )
    .map_err(|err| DbError::Exec(err.to_string()))?;
    Ok(())
}

fn enforce_registration_risk(
    conn: &Connection,
    draft: &RegistrationDraft,
    request: &CommitRegistrationRequest,
    now: i64,
) -> RepoResult<()> {
    if draft.platform_entity_id.is_none() {
        let duplicate: Option<String> = conn
            .query_row(
                "SELECT id FROM entities WHERE status <> 'archived' \
                 AND entity_type = 'platform_account' \
                 AND lower(trim(json_extract(attributes_json, '$.platform_name'))) = lower(trim(?1)) \
                 LIMIT 1;",
                params![draft.target_platform_name],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| DbError::Query(err.to_string()))?;
        if let Some(existing_id) = duplicate {
            return Err(RepoError::Conflict(format!(
                "同平台重复：已存在平台账号 {existing_id}（{}）",
                draft.target_platform_name
            )));
        }
    }

    let mut candidate_ids = Vec::new();
    for slot in [
        &draft.checklist.email,
        &draft.checklist.phone,
        &draft.checklist.ip_container,
        &draft.checklist.identity,
        &draft.checklist.card,
        &draft.checklist.billing_address,
    ] {
        if !slot.checked {
            continue;
        }
        let Some(asset_id) = &slot.asset_id else {
            continue;
        };
        let entity = load_entity_by_id(conn, asset_id)?
            .ok_or_else(|| RepoError::NotFound(format!("清单资产不存在: {asset_id}")))?;
        if entity.status != RiskStatus::Archived {
            candidate_ids.push(asset_id.clone());
        }
    }
    let mut seen = BTreeSet::new();
    candidate_ids.retain(|id| seen.insert(id.clone()));

    // 未勾选的账单地址槽位一律不参与风险指纹，避免残留 asset_id 误触发地址聚合风控。
    let address_fingerprint = if draft.checklist.billing_address.checked {
        draft
            .checklist
            .billing_address
            .asset_id
            .as_deref()
            .and_then(|id| load_entity_by_id(conn, id).ok().flatten())
            .and_then(|entity| address_snapshot_from_entity(&entity, now))
            .map(|snapshot| snapshot.fingerprint)
    } else {
        None
    };

    let preflight = risk::preflight_score_in_conn(
        conn,
        &PreflightScoreRequest {
            target_platform_name: draft.target_platform_name.clone(),
            group_id: request.group_id.clone(),
            candidate_entity_ids: candidate_ids,
            cidr: request.ip_snapshot.as_ref().map(|snapshot| snapshot.cidr.clone()),
            address_fingerprint,
        },
    )
    .map_err(|err| RepoError::Storage(err.message))?;

    if preflight.overall_tier == crate::ipc::RiskSeverityTier::Err {
        let mut reasons = preflight.blocked_reasons;
        for candidate in preflight.candidates {
            if candidate.tier == crate::ipc::RiskSeverityTier::Err {
                reasons.extend(candidate.reasons);
            }
        }
        reasons.sort();
        reasons.dedup();
        let detail = if reasons.is_empty() {
            "注册预检判定为硬阻断".to_string()
        } else {
            reasons.join("；")
        };
        return Err(RepoError::Conflict(format!("注册预检硬阻断: {detail}")));
    }
    Ok(())
}

fn draft_secret_ref(
    draft: &RegistrationDraft,
    key_fragment: &str,
    kind: SecretKind,
) -> Option<SecretRef> {
    draft
        .fields
        .iter()
        .find(|field| {
            field
                .value_ref
                .as_ref()
                .is_some_and(|reference| reference.kind == kind)
                || (!field.key.to_ascii_lowercase().contains("hint")
                    && field.key.to_ascii_lowercase().contains(key_fragment)
                    && field.value_ref.is_some())
        })
        .and_then(|field| field.value_ref.clone())
}

pub fn commit_registration(
    db: &SqlCipherDb,
    cold: &ColdStore,
    request: &CommitRegistrationRequest,
) -> RepoResult<CommitRegistrationResponse> {
    validate_entity_id(&request.draft_id)?;
    let now = now_millis();
    let tx = begin(db)?;
    if let Some(group_id) = &request.group_id {
        ensure_group_row(&tx, group_id, now)?;
    }
    let mut draft = get_registration_draft_in_conn(&tx, &request.draft_id)?;
    if matches!(draft.status, DraftStatus::Promoted | DraftStatus::Discarded) {
        return Err(RepoError::Conflict(
            "草稿已提升或已丢弃，禁止重复提交".to_string(),
        ));
    }
    validate_registration_draft_fields(cold, &draft)?;
    enforce_registration_risk(&tx, &draft, request, now)?;

    let promoted_ids: BTreeSet<String> = request.promote_temp_asset_ids.iter().cloned().collect();
    for temp_id in &promoted_ids {
        let asset = draft
            .temp_assets
            .iter()
            .find(|asset| &asset.temp_id == temp_id)
            .ok_or_else(|| RepoError::NotFound(format!("临时资产不存在: {temp_id}")))?;
        if asset.promoted_entity_id.is_some() {
            return Err(RepoError::Conflict(format!(
                "临时资产已提升，禁止重复提交: {temp_id}"
            )));
        }
        if load_entity_by_id(&tx, temp_id)?.is_some() {
            return Err(RepoError::Conflict(format!(
                "临时资产 ID 与既有实体 ID 冲突，拒绝冒充: {temp_id}"
            )));
        }
    }

    let password_ref = draft_secret_ref(&draft, "password", SecretKind::Password);
    let totp_secret_ref = draft_secret_ref(&draft, "totp", SecretKind::TotpSecret);
    let backup_codes_ref = draft_secret_ref(&draft, "backup", SecretKind::BackupCodes);
    let password_hint = draft
        .fields
        .iter()
        .find(|field| field.key.eq_ignore_ascii_case("password_hint"))
        .and_then(|field| field.value_masked.clone())
        .or_else(|| password_ref.as_ref().and_then(|reference| reference.hint.clone()));
    for reference in [&password_ref, &totp_secret_ref, &backup_codes_ref]
        .into_iter()
        .flatten()
    {
        validate_secret_ref(cold, reference, "注册提交密料指针")?;
    }

    // 先提升账单地址与银行卡，保证随卡账单 SSOT 先于卡实体存在。
    let mut promoted_entities: Vec<(String, Entity, crate::core::entities::AssetType)> = Vec::new();
    let mut promoted_billing_address_id: Option<String> = None;
    let ordered: Vec<TempAsset> = draft
        .temp_assets
        .iter()
        .filter(|asset| promoted_ids.contains(&asset.temp_id))
        .cloned()
        .collect();
    let mut remaining = ordered.clone();
    remaining.sort_by_key(|asset| match asset.asset_type {
        crate::core::entities::AssetType::BillingAddress => 0,
        _ => 1,
    });
    for asset in remaining {
        let billing = draft
            .checklist
            .billing_address
            .asset_id
            .clone()
            .or_else(|| promoted_billing_address_id.clone());
        let entity = temp_asset_entity(&asset, billing.as_deref(), now)?;
        if asset.asset_type == crate::core::entities::AssetType::BillingAddress {
            promoted_billing_address_id = Some(entity.id.clone());
        }
        validate_card_billing(&tx, &entity.attributes)?;
        validate_entity_attributes(cold, &entity.attributes)?;
        upsert_entity_row(&tx, &entity)?;
        promoted_entities.push((asset.temp_id.clone(), entity, asset.asset_type));
    }

    // 槽位写入口径：未勾选槽位绝不采纳其 asset_id（与关联边口径一致）；
    // 勾选但未显式选资产时，回落到本次提交提升出的同类型临时资产。
    let checklist_asset_id = |slot: &crate::core::entities::ChecklistSlot,
                              asset_type: crate::core::entities::AssetType|
     -> Option<String> {
        if slot.checked {
            if let Some(asset_id) = slot.asset_id.clone() {
                return Some(asset_id);
            }
        }
        promoted_entities
            .iter()
            .find(|(_, _, promoted_type)| *promoted_type == asset_type)
            .map(|(_, entity, _)| entity.id.clone())
    };

    let platform_entity = match &draft.platform_entity_id {
        Some(platform_id) => {
            let existing = load_entity_by_id(&tx, platform_id)?
                .ok_or_else(|| RepoError::NotFound(format!("平台实体不存在: {platform_id}")))?;
            if !matches!(existing.attributes, EntityAttributes::PlatformAccount(_)) {
                return Err(RepoError::ValidationFailed(
                    "草稿关联实体不是 platform_account".to_string(),
                ));
            }
            existing
        }
        None => {
            let billing_id = checklist_asset_id(
                &draft.checklist.billing_address,
                crate::core::entities::AssetType::BillingAddress,
            );
            let snapshot_data = match billing_id.as_deref() {
                Some(id) => load_entity_by_id(&tx, id)?
                    .as_ref()
                    .and_then(|entity| address_snapshot_from_entity(entity, now)),
                None => None,
            };
            let registration_postal_code = snapshot_data
                .as_ref()
                .map(|data| data.postal_code.clone());
            let platform_attributes = crate::core::entities::PlatformAccountAttributes {
                platform_name: draft.target_platform_name.clone(),
                service_type: crate::core::entities::ServiceType::SocialCustom,
                login_url: None,
                login_method: None,
                primary_email_id: checklist_asset_id(
                    &draft.checklist.email,
                    crate::core::entities::AssetType::Email,
                ),
                handle: None,
                password_ref: password_ref.clone(),
                password_hint: password_hint.clone(),
                totp_secret_ref: totp_secret_ref.clone(),
                backup_codes_ref: backup_codes_ref.clone(),
                security_questions: Vec::new(),
                registration_identity_id: checklist_asset_id(
                    &draft.checklist.identity,
                    crate::core::entities::AssetType::Identity,
                ),
                registration_address_snapshot: snapshot_data.map(|data| crate::core::entities::AddressSnapshot {
                    address_id: data.address_id,
                    country_code: data.country_code,
                    region_code: data.region_code,
                    admin_area: data.admin_area,
                    city: data.city,
                    line1: data.line1,
                    line2: data.line2,
                    postal_code: data.postal_code,
                    fingerprint: data.fingerprint,
                    fingerprint_algo: data.fingerprint_algo,
                    captured_at: data.captured_at,
                }),
                registration_postal_code,
                registration_ip_snapshot_id: request.ip_snapshot.as_ref().map(|ip| ip.id.clone()),
                registered_at: Some(now),
                container_id: checklist_asset_id(
                    &draft.checklist.ip_container,
                    crate::core::entities::AssetType::IpContainer,
                ),
                status: Some(crate::core::entities::PlatformAccountStatus::Active),
                subscription: None,
                notes: Some(format!("由注册草稿 {} 提交生成", draft.id)),
            };
            let entity = Entity::new(
                new_id("ent")?,
                draft.target_platform_name.clone(),
                EntityAttributes::PlatformAccount(platform_attributes),
                now,
            );
            if let Some(group_id) = &request.group_id {
                ensure_group_row(&tx, group_id, now)?;
            }
            let mut entity = entity;
            entity.group_ids = request.group_id.clone().into_iter().collect();
            upsert_entity_row(&tx, &entity)?;
            replace_entity_groups(&tx, &entity.id, &entity.group_ids)?;
            entity
        }
    };

    let mut created_edges = Vec::new();
    let mut linked_targets: BTreeSet<String> = BTreeSet::new();
    for (_, entity, asset_type) in &promoted_entities {
        linked_targets.insert(entity.id.clone());
        let edge = Edge {
            id: new_id("edge")?,
            from_entity_id: platform_entity.id.clone(),
            to_entity_id: entity.id.clone(),
            relation: edge_relation_for_asset(asset_type),
            group_id: request.group_id.clone(),
            first_seen_at: Some(now),
            last_seen_at: Some(now),
            metadata: None,
            risk_propagation: Vec::new(),
            created_at: now,
        };
        insert_edge_row(&tx, &edge)?;
        created_edges.push(edge);
    }
    for slot in [
        &draft.checklist.email,
        &draft.checklist.phone,
        &draft.checklist.ip_container,
        &draft.checklist.identity,
        &draft.checklist.card,
        &draft.checklist.billing_address,
    ] {
        if !slot.checked {
            continue;
        }
        if let Some(asset_id) = &slot.asset_id {
            if linked_targets.contains(asset_id) {
                continue;
            }
            if load_entity_by_id(&tx, asset_id)?.is_none() {
                return Err(RepoError::NotFound(format!("清单资产不存在: {asset_id}")));
            }
            linked_targets.insert(asset_id.clone());
            let relation = if matches!(
                &load_entity_by_id(&tx, asset_id)?.map(|entity| entity.entity_type),
                Some(EntityType::Card | EntityType::Address)
            ) {
                EdgeRelation::BilledTo
            } else {
                EdgeRelation::RegisteredWith
            };
            let edge = Edge {
                id: new_id("edge")?,
                from_entity_id: platform_entity.id.clone(),
                to_entity_id: asset_id.clone(),
                relation,
                group_id: request.group_id.clone(),
                first_seen_at: Some(now),
                last_seen_at: Some(now),
                metadata: None,
                risk_propagation: Vec::new(),
                created_at: now,
            };
            insert_edge_row(&tx, &edge)?;
            created_edges.push(edge);
        }
    }

    let mut archived_temp_entity_ids = Vec::new();
    let mut archived_assignments: Vec<(String, String)> = Vec::new();
    if request.archive_remaining_temp_assets {
        let remaining_assets: Vec<TempAsset> = draft
            .temp_assets
            .iter()
            .filter(|asset| !promoted_ids.contains(&asset.temp_id))
            .cloned()
            .collect();
        let fallback_billing = draft
            .checklist
            .billing_address
            .asset_id
            .clone()
            .or_else(|| promoted_billing_address_id.clone());
        for asset in remaining_assets {
            let mut entity = temp_asset_entity(&asset, fallback_billing.as_deref(), now)?;
            entity.display_name = format!("[临时] {}", asset.label);
            entity.status = RiskStatus::Archived;
            entity.archived_at = Some(now);
            entity.updated_at = now;
            validate_card_billing(&tx, &entity.attributes)?;
            validate_entity_attributes(cold, &entity.attributes)?;
            upsert_entity_row(&tx, &entity)?;
            archived_temp_entity_ids.push(entity.id.clone());
            archived_assignments.push((asset.temp_id, entity.id));
        }
    }
    for (temp_id, entity_id) in &archived_assignments {
        if let Some(asset) = draft
            .temp_assets
            .iter_mut()
            .find(|candidate| &candidate.temp_id == temp_id)
        {
            asset.promoted_entity_id = Some(entity_id.clone());
        }
    }

    for (temp_id, entity, _) in &promoted_entities {
        if let Some(asset) = draft
            .temp_assets
            .iter_mut()
            .find(|candidate| &candidate.temp_id == temp_id)
        {
            asset.promoted_entity_id = Some(entity.id.clone());
        }
    }

    if let Some(mut snapshot) = request.ip_snapshot.clone() {
        if snapshot.id.trim().is_empty() {
            snapshot.id = new_id("ip")?;
        }
        if !snapshot.bound_platform_ids.contains(&platform_entity.id) {
            snapshot.bound_platform_ids.push(platform_entity.id.clone());
        }
        if !snapshot.bound_registration_draft_ids.contains(&draft.id) {
            snapshot
                .bound_registration_draft_ids
                .push(draft.id.clone());
        }
        insert_ip_snapshot_row(&tx, &snapshot)?;
    }

    draft.status = DraftStatus::Promoted;
    draft.promoted_entity_id = Some(platform_entity.id.clone());
    draft.updated_at = now;
    upsert_draft_row(&tx, &draft)?;
    commit(tx)?;

    Ok(CommitRegistrationResponse {
        draft,
        platform_entity,
        created_edges,
        archived_temp_entity_ids,
    })
}

fn get_registration_draft_in_conn(conn: &Connection, draft_id: &str) -> RepoResult<RegistrationDraft> {
    conn.query_row(
        "SELECT id, title, target_platform_name, platform_entity_id, status, checklist_json, form_mode, \
         fields_json, password_policy_json, temp_assets_json, receipt_json, promoted_entity_id, risk_tier, \
         created_at, updated_at FROM registration_drafts WHERE id = ?1;",
        params![draft_id],
        map_draft,
    )
    .optional()
    .map_err(|err| DbError::Query(err.to_string()))?
    .ok_or_else(|| RepoError::NotFound(format!("注册草稿不存在: {draft_id}")))
}

// ---------------------------------------------------------------------------
// 取用事件
// ---------------------------------------------------------------------------

pub fn record_usage_event(
    db: &SqlCipherDb,
    request: &RecordUsageEventRequest,
) -> RepoResult<UsageEvent> {
    if request.action.is_none() && request.kind.is_none() {
        return Err(RepoError::InvalidArgument(
            "action 与 kind 至少提供一个".to_string(),
        ));
    }
    validate_entity_id(&request.target_entity_id)?;
    let kind = request.kind.unwrap_or_else(|| {
        UsageKind::from_action(request.action.unwrap_or(UsageAction::PrivateCopy))
    });
    let action = request.action.unwrap_or_else(|| kind.compat_action());
    let occurred_at = request.occurred_at.unwrap_or_else(now_millis);
    if occurred_at < 0 {
        return Err(RepoError::InvalidArgument(
            "occurred_at 必须为非负 Unix 毫秒".to_string(),
        ));
    }
    let tx = begin(db)?;
    ensure_entity_exists(&tx, &request.target_entity_id)?;
    if let Some(platform_id) = &request.platform_id {
        ensure_entity_exists(&tx, platform_id)?;
    }
    if let Some(group_id) = &request.group_id {
        validate_group_id(group_id)?;
    }
    let event = UsageEvent {
        id: new_id("usage")?,
        action,
        kind,
        target_entity_id: request.target_entity_id.clone(),
        target_field: request.target_field.clone(),
        platform_id: request.platform_id.clone(),
        group_id: request.group_id.clone(),
        context: request.context.clone(),
        occurred_at,
        session_id: request.session_id.clone(),
        detail: request.detail.clone(),
    };
    tx.execute(
        "INSERT INTO usage_events (id, action, kind, target_entity_id, target_field, platform_id, \
         group_id, context, occurred_at, session_id, detail) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11);",
        params![
            event.id,
            enum_key(&event.action)?,
            enum_key(&event.kind)?,
            event.target_entity_id,
            event.target_field,
            event.platform_id,
            event.group_id,
            enum_key(&event.context)?,
            event.occurred_at,
            event.session_id,
            event.detail,
        ],
    )
    .map_err(|err| DbError::Exec(err.to_string()))?;
    commit(tx)?;
    Ok(event)
}

#[cfg(test)]
#[path = "repo_tests.rs"]
mod tests;
