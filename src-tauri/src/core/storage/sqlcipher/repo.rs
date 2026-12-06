//! CH-02 SQLCipher 单真源仓储层。
//!
//! 约束：
//! * 所有用户输入一律经 `rusqlite::params!` / `params_from_iter` 绑定，禁止字符串拼接；
//! * 所有多步写入使用显式事务，异常整体回滚；
//! * 敏感原文只进入 `ColdStore`，关系表与 `field_history` 只保留掩码与冷块指针；
//! * `Locked` 态由 `VaultRuntime::with_session` 在进入本层前拦截，绝不触达 SQL。

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::types::Type;
use rusqlite::types::Value as SqlValue;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension, Row};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::core::crypto::{self, hmac_sha256_hex};

pub use crate::core::crypto::PwdHmacKey;
use crate::password_pattern::{BACKFILL_META_KEY, HMAC_VERSION};
use crate::core::entities::{
    Actor, AppealLog, AppealLogType, AppealStatus, CardAttributes, CardBrand, ChangeSource,
    ColdBlobRef, CookieTtlSummary as EntityCookieTtlSummary, DraftStatus, Edge, EdgeMetadata,
    EdgeRelation, EmailAttributes, Entity, EntityAttributes, EntityType, FieldHistoryEntry,
    FormMode, Group, IdentityAttributes,
    IpSnapshot, IpSource, MailAttachment, MailChannel, MailChannelProtocol, MailChannelRecord,
    MailChannelSyncStatus, MailChannelTlsMode, MailEventClass, MailFrom, MailLinkStatus,
    MailMessage, MailOnlineStatus, MailProtocol, NetworkType, ProxyProtocol,
    RegistrationDraft, RiskPropagation, RiskStatus, RiskTier, ScanWhitelistRoot, SecretKind,
    SecretRef, ShredReceipt, ShredReceiptStatus, SubjectType, TempAsset, UsageAction, UsageContext,
    UsageEvent, UsageKind,
};
use crate::core::fingerprint;
use crate::core::risk;
use crate::core::storage::cold::ColdStore;
use crate::core::storage::sqlcipher::{DbError, SqlCipherDb};
use crate::ipc::{
    BackfillPasswordHmacResponse, CommitRegistrationRequest, CommitRegistrationResponse,
    CookieTtlAlertItem, DeleteEdgeRequest, DeleteEdgeResponse,
    DeleteEntityRequest, DeleteEntityResponse, DeleteMailChannelRequest, DeleteMailChannelResponse,
    EdgeNeighborhood, EdgeQuery, EntityDetail, EntityQuery, EntitySummary, FieldHistoryQuery,
    IpSnapshotQuery, IpcError, MailChannelView, MailHubSnapshot, MailMessageListItem,
    MailMessageQuery, MailSearchQuery, MarkMailReadRequest, OverviewSnapshot, Page, PageRequest,
    PreflightScoreRequest, RebindEdgeRequest, RebindEdgeResponse, RecordUsageEventRequest,
    RegistrationDraftQuery, RestoreEntityRequest, RevealSecretRequest, RevealSecretResponse,
    RiskBuckets, RiskSummary, RollbackFieldRequest, RollbackFieldResponse,
    SaveRegistrationDraftRequest, SealSecretRequest, SoftDeleteMailRequest, SoftDeleteMailResponse,
    UpsertEdgeRequest, UpsertEntityRequest, UpsertGroupRequest, UpsertMailChannelRequest,
    UsageEventQuery,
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
    Forbidden(String),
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
            RepoError::Forbidden(message) => {
                IpcError::new(crate::ipc::IpcErrorCode::Forbidden, message)
            }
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

/// 全局单调变更版本号：从 `_meta.mutation_revision` 原子自增，首次从 1 开始。
pub fn next_mutation_revision(db: &SqlCipherDb) -> RepoResult<u64> {
    next_mutation_revision_in_conn(db.conn())
}

/// 事务内版本号入口：与业务写入共用同一 `Connection`，回滚时一并回滚。
pub fn next_mutation_revision_in_conn(conn: &Connection) -> RepoResult<u64> {
    let revision: i64 = conn
        .query_row(
            "INSERT INTO _meta (key, value) VALUES ('mutation_revision', '1') \
             ON CONFLICT(key) DO UPDATE SET value = CAST(CAST(_meta.value AS INTEGER) + 1 AS TEXT) \
             RETURNING CAST(value AS INTEGER);",
            [],
            |row| row.get(0),
        )
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    Ok(revision.max(1) as u64)
}

fn validate_prefixed_id(value: &str, label: &str, max_len: usize) -> RepoResult<()> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > max_len {
        return Err(RepoError::InvalidArgument(format!(
            "{label} 长度必须在 1..={max_len} 之间"
        )));
    }
    let first_ok = bytes[0].is_ascii_alphanumeric();
    let rest_ok = bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'.' | b':' | b'-'));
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
        .query_row(count_sql, params_from_iter(filters.iter()), |row| {
            row.get(0)
        })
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

const ENTITY_COLUMNS: &str =
    "id, entity_type, display_name, region_code, status, risk_json, tags_json, \
     attributes_json, created_at, updated_at, archived_at";

/// 将 `mail_channels` 单一真源只读投影到 `EmailAttributes.mail_channel`。
/// 绝不回写 `entities.attributes_json`，也不修改 `entities.updated_at`。
fn project_mail_channel(
    conn: &Connection,
    entity_id: &str,
    attributes: &mut EntityAttributes,
) -> rusqlite::Result<()> {
    let EntityAttributes::Email(email) = attributes else {
        return Ok(());
    };
    let row = conn
        .query_row(
            "SELECT protocol, tls_mode, credential_ref_json, proxy_node_id, last_sync_at, sync_status \
             FROM mail_channels WHERE mailbox_entity_id = ?1;",
            params![entity_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                    row.get::<_, String>(5)?,
                ))
            },
        )
        .optional()?;
    let Some((protocol, _tls_mode, credential_json, proxy_node_id, last_sync_at, sync_status)) =
        row
    else {
        return Ok(());
    };
    let protocol: MailChannelProtocol = serde_json::from_value(Value::String(protocol))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(0, Type::Text, Box::new(err)))?;
    let sync_status: MailChannelSyncStatus = serde_json::from_value(Value::String(sync_status))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(0, Type::Text, Box::new(err)))?;
    let credential_ref: Option<SecretRef> = parse_json_text(credential_json)?;
    let online_status = match sync_status {
        MailChannelSyncStatus::Ok => MailOnlineStatus::Online,
        MailChannelSyncStatus::Error => MailOnlineStatus::Offline,
        MailChannelSyncStatus::Disabled => MailOnlineStatus::Disabled,
        MailChannelSyncStatus::Idle | MailChannelSyncStatus::Syncing => MailOnlineStatus::Unknown,
    };
    email.mail_channel = Some(MailChannel {
        protocol: match protocol {
            MailChannelProtocol::EmlImport => MailProtocol::None,
            MailChannelProtocol::ImapReadonly | MailChannelProtocol::ProtonBridge => {
                MailProtocol::Imap
            }
            MailChannelProtocol::GmailOauth2 => MailProtocol::GoogleGmail,
            MailChannelProtocol::OutlookOauth2 => MailProtocol::MicrosoftGraph,
            MailChannelProtocol::CloudflareWorker => MailProtocol::CloudflareWorker,
        },
        proxy_node_id,
        credential_ref,
        last_sync_at,
        online_status: Some(online_status),
    });
    Ok(())
}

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
    let mut attributes: EntityAttributes = parse_json_required(attributes_json)?;
    project_mail_channel(conn, &id, &mut attributes)?;
    Ok(Entity {
        id: id.clone(),
        entity_type,
        display_name: row.get(2)?,
        region_code: row.get(3)?,
        group_ids: group_ids_for(conn, &id)?,
        status,
        risk_propagation: parse_json_required(risk_json)?,
        tags: parse_json_required(tags_json)?,
        attributes,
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
        metadata: parse_json_text::<EdgeMetadata>(Some(metadata_json))?.filter(|meta| {
            meta.registration_at.is_some()
                || meta.note.is_some()
                || meta.weight.is_some()
                || meta.source.is_some()
        }),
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
    map_mail_at(row, 0)
}

fn map_mail_at(row: &Row<'_>, base: usize) -> rusqlite::Result<MailMessage> {
    let from_address: Option<String> = row.get(base + 4)?;
    let from_name: Option<String> = row.get(base + 5)?;
    let from = match from_address {
        None => None,
        Some(address) => Some(MailFrom {
            address,
            name: from_name,
        }),
    };
    let event_class: MailEventClass = serde_json::from_value(Value::String(row.get(base + 8)?))
        .map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(base + 8, Type::Text, Box::new(err))
        })?;
    let link_status: MailLinkStatus = serde_json::from_value(Value::String(row.get(base + 16)?))
        .map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(base + 16, Type::Text, Box::new(err))
        })?;
    Ok(MailMessage {
        id: row.get(base)?,
        mailbox_entity_id: row.get(base + 1)?,
        remote_uid: row.get(base + 2)?,
        folder: row.get(base + 3)?,
        from,
        to_addresses: parse_json_required(row.get::<_, String>(base + 6)?)?,
        subject: row.get(base + 7)?,
        received_at: row.get(base + 9)?,
        event_class,
        extracted_summary: parse_json_text(row.get(base + 10)?)?,
        verification_code_ref: parse_json_text(row.get(base + 11)?)?,
        verification_expires_at: row.get(base + 12)?,
        raw_eml_ref: parse_json_text(row.get(base + 13)?)?,
        body_text_ref: parse_json_text(row.get(base + 14)?)?,
        attachments: parse_json_required::<Vec<MailAttachment>>(row.get(base + 15)?)?,
        linked_platform_ids: parse_json_required(row.get(base + 17)?)?,
        link_status,
        risk_flags: parse_json_required(row.get(base + 18)?)?,
        is_read: row.get::<_, i64>(base + 19)? != 0,
        labels: parse_json_required(row.get(base + 20)?)?,
        created_at: row.get(base + 21)?,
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
        sort_order: row
            .get::<_, Option<i64>>(3)?
            .map(|value| value.max(0) as u64),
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
    input
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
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
    edges.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| a.id.cmp(&b.id))
    });

    let limit = page_limit(&query.page);
    let offset = page_offset(&query.page)?;
    let edges = edges
        .into_iter()
        .skip(offset)
        .take(limit)
        .collect::<Vec<_>>();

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
    fetch_page(
        &db.conn(),
        &count_sql,
        &list_sql,
        &filters,
        &query.page,
        map_mail,
    )
}

pub fn list_ip_snapshots(
    db: &SqlCipherDb,
    query: &IpSnapshotQuery,
) -> RepoResult<Page<IpSnapshot>> {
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
    fetch_page(
        &db.conn(),
        &count_sql,
        &list_sql,
        &filters,
        &query.page,
        map_ip,
    )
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
    fetch_page(
        &db.conn(),
        &count_sql,
        &list_sql,
        &filters,
        &query.page,
        map_usage,
    )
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
            return Err(RepoError::InvalidArgument(
                "field_path 不得为空白".to_string(),
            ));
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
    fetch_page(
        &db.conn(),
        &count_sql,
        &list_sql,
        &filters,
        &query.page,
        map_history,
    )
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
    fetch_page(
        &db.conn(),
        &count_sql,
        &list_sql,
        &filters,
        &query.page,
        map_appeal,
    )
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
    fetch_page(
        &db.conn(),
        &count_sql,
        &list_sql,
        &filters,
        &query.page,
        map_draft,
    )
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

/// 仅解析 `attributes_json.cookie_ttl_summary` 生成 Cookie 过期告警。
///
/// 零冷块解密：不读取 Cookie 名/值/域名原文，也不触碰 `ColdStore`。
/// 纯会话 Cookie（`earliest_expires_at = None` 且无过期/临期计数）严禁告警。
pub fn collect_cookie_ttl_alerts(
    conn: &Connection,
    now_ms: i64,
) -> RepoResult<Vec<CookieTtlAlertItem>> {
    let mut stmt = conn
        .prepare(
            "SELECT id, entity_type, display_name, attributes_json FROM entities \
             WHERE status <> 'archived' \
               AND entity_type IN ('browser_container', 'platform_account') \
             ORDER BY id;",
        )
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;

    let window = 7 * DAY_MS;
    let mut alerts = Vec::new();
    for row in rows {
        let (entity_id, entity_type_raw, display_name, attributes_json) =
            row.map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
        let Ok(value) = serde_json::from_str::<Value>(&attributes_json) else {
            continue;
        };
        let Some(summary_value) = value.get("cookie_ttl_summary") else {
            continue;
        };
        if summary_value.is_null() {
            continue;
        }
        let Ok(summary) =
            serde_json::from_value::<EntityCookieTtlSummary>(summary_value.clone())
        else {
            continue;
        };

        let mut expired_count = summary.expired_count;
        let mut expiring_soon_count = summary.expiring_soon_count;
        if let Some(earliest) = summary.earliest_expires_at {
            if earliest <= now_ms {
                expired_count = expired_count.max(1);
            } else if earliest <= now_ms.saturating_add(window) {
                expiring_soon_count = expiring_soon_count.max(1);
            }
        }
        // 纯会话 Cookie 或全量有效长期 Cookie：不产生任何告警。
        if expired_count == 0 && expiring_soon_count == 0 {
            continue;
        }
        let entity_type: EntityType = serde_json::from_value(Value::String(entity_type_raw))
            .map_err(|err| RepoError::Storage(format!("实体类型解析失败: {err}")))?;
        alerts.push(CookieTtlAlertItem {
            entity_id,
            entity_type,
            display_name,
            expired_count,
            expiring_soon_count,
            session_only_count: summary.session_only_count,
            earliest_expires_at: summary.earliest_expires_at,
        });
    }

    // 最紧急优先：已过期 > 最早到期；同刻按实体 ID 稳定排序。
    alerts.sort_by(|left, right| {
        let left_expired = left.expired_count > 0;
        let right_expired = right.expired_count > 0;
        right_expired
            .cmp(&left_expired)
            .then_with(|| match (left.earliest_expires_at, right.earliest_expires_at) {
                (Some(left_at), Some(right_at)) => left_at.cmp(&right_at),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            })
            .then_with(|| left.entity_id.cmp(&right.entity_id))
    });
    Ok(alerts)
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

    // 冲突源与 Cookie TTL 告警统一复用风险世界快照；不再只统计显式跨组边。
    let conflict_items = risk::collect_overview_conflicts(conn)
        .map_err(|err| RepoError::Storage(err.message))?;
    let cross_group_conflicts = conflict_items.len() as u64;
    let cookie_ttl_alerts = collect_cookie_ttl_alerts(conn, now_millis())?;

    Ok(OverviewSnapshot {
        entity_counts,
        risk_buckets,
        usage_pulse_60d: pulse,
        recent_usage,
        cross_group_conflicts,
        conflict_items,
        cookie_ttl_alerts,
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
    if request.kind == SecretKind::VerificationCode {
        return Err(RepoError::Forbidden(
            "VerificationCode 禁止经通用封存入口写入；只能由邮件入库专用加盐通道创建".to_string(),
        ));
    }
    let blob = cold
        .put(
            request.plaintext.as_bytes(),
            Some("application/octet-stream"),
        )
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
    if cold_blob_is_mail_otp(db, &request.cold_blob_id)? {
        return Err(RepoError::Forbidden(
            "验证码冷块禁止通过 vault_reveal_secret 明文读取，请使用 OTP 复制通道".to_string(),
        ));
    }
    authorize_generic_mail_blob(
        db,
        &request.cold_blob_id,
        request.target_entity_id.as_deref(),
        crate::mail::parser::now_millis(),
    )?;
    let bytes = Zeroizing::new(
        cold.get(&request.cold_blob_id)
            .map_err(RepoError::Storage)?,
    );
    if cold
        .open_salted_otp_value(&request.cold_blob_id)
        .map_err(RepoError::Storage)?
        .is_some()
    {
        return Err(RepoError::Forbidden(
            "检测到加盐验证码结构：禁止明文 reveal".to_string(),
        ));
    }
    let plaintext = std::str::from_utf8(bytes.as_slice())
        .map(str::to_owned)
        .map_err(|_| RepoError::ValidationFailed("冷块明文不是合法 UTF-8 文本".to_string()))?;
    Ok(RevealSecretResponse {
        cold_blob_id: request.cold_blob_id.clone(),
        plaintext,
    })
}

/// 判断冷块是否被 `mail_messages.verification_code_ref_json` 引用。
pub fn cold_blob_is_mail_otp(db: &SqlCipherDb, cold_blob_id: &str) -> RepoResult<bool> {
    let exists: i64 = db
        .conn()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM mail_messages \
             WHERE json_extract(verification_code_ref_json, '$.cold_blob_id') = ?1);",
            params![cold_blob_id],
            |row| row.get(0),
        )
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    Ok(exists != 0)
}

/// 邮件冷块用途：通用入口只允许与邮件无关的 SecretKind 冷块通过。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailBlobKind {
    VerificationCode,
    RawEml,
    BodyText,
    SanitizedHtml,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailBlobGuard {
    pub message_id: String,
    pub mailbox_entity_id: String,
    pub channel_id: Option<String>,
    pub channel_version: Option<u64>,
    pub kind: MailBlobKind,
    pub expires_at: Option<i64>,
    pub deleted: bool,
}

/// 查询冷块是否被邮件真相表引用，并返回用途/归属/通道版本/TTL 供通用入口鉴权。
pub fn mail_blob_guard(
    db: &SqlCipherDb,
    cold_blob_id: &str,
) -> RepoResult<Option<MailBlobGuard>> {
    let row = db
        .conn()
        .query_row(
            "SELECT m.id, m.mailbox_entity_id, m.channel_id, m.deleted_at, \
                    m.verification_expires_at, \
                    CASE \
                      WHEN json_extract(m.verification_code_ref_json, '$.cold_blob_id') = ?1 \
                        THEN 'verification_code' \
                      WHEN json_extract(m.raw_eml_ref_json, '$.blob_id') = ?1 \
                        OR json_extract(m.raw_eml_ref_json, '$.cold_blob_id') = ?1 \
                        THEN 'raw_eml' \
                      WHEN json_extract(m.body_text_ref_json, '$.blob_id') = ?1 \
                        OR json_extract(m.body_text_ref_json, '$.cold_blob_id') = ?1 \
                        THEN 'body_text' \
                      WHEN json_extract(m.sanitized_html_ref_json, '$.blob_id') = ?1 \
                        OR json_extract(m.sanitized_html_ref_json, '$.cold_blob_id') = ?1 \
                        THEN 'sanitized_html' \
                      ELSE NULL END, \
                    c.channel_version \
             FROM mail_messages m \
             LEFT JOIN mail_channels c ON c.id = m.channel_id \
             WHERE json_extract(m.verification_code_ref_json, '$.cold_blob_id') = ?1 \
                OR json_extract(m.raw_eml_ref_json, '$.blob_id') = ?1 \
                OR json_extract(m.raw_eml_ref_json, '$.cold_blob_id') = ?1 \
                OR json_extract(m.body_text_ref_json, '$.blob_id') = ?1 \
                OR json_extract(m.body_text_ref_json, '$.cold_blob_id') = ?1 \
                OR json_extract(m.sanitized_html_ref_json, '$.blob_id') = ?1 \
                OR json_extract(m.sanitized_html_ref_json, '$.cold_blob_id') = ?1 \
             ORDER BY m.received_at DESC LIMIT 1;",
            params![cold_blob_id],
            |row| {
                let kind: Option<String> = row.get(5)?;
                let kind = match kind.as_deref() {
                    Some("verification_code") => Some(MailBlobKind::VerificationCode),
                    Some("raw_eml") => Some(MailBlobKind::RawEml),
                    Some("body_text") => Some(MailBlobKind::BodyText),
                    Some("sanitized_html") => Some(MailBlobKind::SanitizedHtml),
                    _ => None,
                };
                Ok(kind.map(|kind| MailBlobGuard {
                    message_id: row.get::<_, String>(0).unwrap_or_default(),
                    mailbox_entity_id: row.get::<_, String>(1).unwrap_or_default(),
                    channel_id: row.get::<_, Option<String>>(2).unwrap_or(None),
                    channel_version: row
                        .get::<_, Option<i64>>(6)
                        .unwrap_or(None)
                        .map(|value| value.max(1) as u64),
                    kind,
                    expires_at: row.get::<_, Option<i64>>(4).unwrap_or(None),
                    deleted: row
                        .get::<_, Option<i64>>(3)
                        .unwrap_or(None)
                        .is_some(),
                }))
            },
        )
        .optional()
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    Ok(row.flatten())
}

/// 通用 `vault_reveal_secret` / `vault_private_copy` 的邮件冷块鉴权。
///
/// 硬拒 OTP、原始 EML、正文冷块、净化阅读副本与密码公式模板；若请求声明了归属实体，
/// 则必须与邮件邮箱一致；通道已被删除或消息已软删时同样拒绝。任何不确定状态都 fail closed。
pub fn authorize_generic_mail_blob(
    db: &SqlCipherDb,
    cold_blob_id: &str,
    target_entity_id: Option<&str>,
    now: i64,
) -> RepoResult<()> {
    let is_pattern_blob: i64 = db
        .conn()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM password_patterns \
             WHERE json_extract(template_ref_json, '$.cold_blob_id') = ?1);",
            params![cold_blob_id],
            |row| row.get(0),
        )
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    if is_pattern_blob != 0 {
        return Err(RepoError::Forbidden(
            "密码习惯公式模板冷块禁止经通用入口明揭或私拷".to_string(),
        ));
    }
    let Some(guard) = mail_blob_guard(db, cold_blob_id)? else {
        return Ok(());
    };
    if guard.kind == MailBlobKind::VerificationCode {
        return Err(RepoError::Forbidden(
            "验证码冷块禁止通过通用入口明揭或私拷，请使用 OTP 专用通道".to_string(),
        ));
    }
    if matches!(
        guard.kind,
        MailBlobKind::RawEml | MailBlobKind::BodyText | MailBlobKind::SanitizedHtml
    ) {
        return Err(RepoError::Forbidden(
            "原始 EML / 正文 / 邮件阅读副本冷块禁止通过通用入口读取；请使用受控阅读通道".to_string(),
        ));
    }
    if guard.deleted {
        return Err(RepoError::Forbidden("邮件已删除，冷块禁止读取".to_string()));
    }
    if let Some(expires_at) = guard.expires_at {
        if expires_at <= now {
            return Err(RepoError::Forbidden(
                "OTP 冷块已过期，禁止通过通用入口读取".to_string(),
            ));
        }
    }
    if let Some(target) = target_entity_id {
        if target != guard.mailbox_entity_id {
            return Err(RepoError::Forbidden(
                "冷块归属邮箱与请求实体不一致，禁止读取".to_string(),
            ));
        }
    }
    if guard.channel_id.is_some() && guard.channel_version.is_none() {
        return Err(RepoError::Forbidden(
            "邮件通道已删除或版本不可用，冷块禁止读取".to_string(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// password-hmac/v1 指纹与防撞库
// ---------------------------------------------------------------------------

/// 事务提交流程需要复核的「当前密码」指针：平台账号密码 / 云账号根凭据。
fn entity_current_password_refs(entity: &Entity) -> Vec<&SecretRef> {
    match &entity.attributes {
        EntityAttributes::PlatformAccount(platform) => platform
            .password_ref
            .iter()
            .filter(|reference| reference.kind == SecretKind::Password)
            .collect(),
        EntityAttributes::CloudAccount(cloud) => cloud
            .root_credential_ref
            .iter()
            .filter(|reference| reference.kind == SecretKind::Password)
            .collect(),
        _ => Vec::new(),
    }
}

/// 解锁回填需要覆盖的全部密码指针（含云账号 IAM 凭据数组）。
fn entity_all_password_refs(entity: &Entity) -> Vec<&SecretRef> {
    let mut refs = entity_current_password_refs(entity);
    if let EntityAttributes::CloudAccount(cloud) = &entity.attributes {
        refs.extend(
            cloud
                .iam_credential_refs
                .iter()
                .filter(|reference| reference.kind == SecretKind::Password),
        );
    }
    refs
}

fn password_hmac_of_ref(
    cold: &ColdStore,
    reference: &SecretRef,
    pwd_key: &PwdHmacKey,
) -> RepoResult<String> {
    let bytes = Zeroizing::new(
        cold.get(&reference.cold_blob_id)
            .map_err(|err| RepoError::Storage(format!("密码冷块读取失败: {err}")))?,
    );
    Ok(hmac_sha256_hex(pwd_key.as_bytes(), bytes.as_slice()))
}

fn insert_password_fingerprint_ignore(
    conn: &Connection,
    entity_id: &str,
    source_kind: &str,
    cold_blob_id: &str,
    hmac_hex: &str,
) -> RepoResult<bool> {
    let id = new_id("pfp")?;
    let changed = conn
        .execute(
            "INSERT OR IGNORE INTO password_fingerprints \
             (id, entity_id, source_kind, cold_blob_id, hmac_hex, hmac_version, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7);",
            params![
                id,
                entity_id,
                source_kind,
                cold_blob_id,
                hmac_hex,
                HMAC_VERSION,
                now_millis(),
            ],
        )
        .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
    Ok(changed > 0)
}

fn upsert_password_fingerprint(
    conn: &Connection,
    entity_id: &str,
    source_kind: &str,
    cold_blob_id: &str,
    hmac_hex: &str,
) -> RepoResult<()> {
    let id = new_id("pfp")?;
    conn.execute(
        "INSERT INTO password_fingerprints \
         (id, entity_id, source_kind, cold_blob_id, hmac_hex, hmac_version, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
         ON CONFLICT(entity_id, source_kind, cold_blob_id, hmac_version) \
         DO UPDATE SET hmac_hex = excluded.hmac_hex, created_at = excluded.created_at;",
        params![
            id,
            entity_id,
            source_kind,
            cold_blob_id,
            hmac_hex,
            HMAC_VERSION,
            now_millis(),
        ],
    )
    .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
    Ok(())
}

/// 事务内复核：若其他实体已持有相同 `password-hmac/v1` 指纹则整体回滚。
fn check_and_record_password_fingerprint(
    conn: &Connection,
    cold: &ColdStore,
    entity: &Entity,
    pwd_key: &PwdHmacKey,
) -> RepoResult<()> {
    for reference in entity_current_password_refs(entity) {
        let hmac_hex = password_hmac_of_ref(cold, reference, pwd_key)?;
        let conflict: Option<String> = conn
            .query_row(
                "SELECT entity_id FROM password_fingerprints \
                 WHERE hmac_version = ?1 AND hmac_hex = ?2 AND entity_id <> ?3 LIMIT 1;",
                params![HMAC_VERSION, hmac_hex, entity.id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
        if let Some(other_id) = conflict {
            return Err(RepoError::Conflict(format!(
                "密码指纹碰撞：实体 {} 与既有实体 {} 使用相同密码，已拒绝写入",
                entity.id, other_id
            )));
        }
        upsert_password_fingerprint(
            conn,
            &entity.id,
            "entity_current",
            &reference.cold_blob_id,
            &hmac_hex,
        )?;
    }
    Ok(())
}

pub fn password_hmac_collision(
    db: &SqlCipherDb,
    hmac_hex: &str,
    exclude_entity_id: Option<&str>,
) -> RepoResult<Vec<String>> {
    let mut stmt = db
        .conn()
        .prepare(
            "SELECT DISTINCT entity_id FROM password_fingerprints \
             WHERE hmac_version = ?1 AND hmac_hex = ?2 \
               AND (?3 IS NULL OR entity_id <> ?3) ORDER BY entity_id;",
        )
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    let rows = stmt
        .query_map(params![HMAC_VERSION, hmac_hex, exclude_entity_id], |row| {
            row.get::<_, String>(0)
        })
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))
}

fn password_blob_from_ref_json(field_path: &str, raw: Option<&str>) -> Option<String> {
    let raw = raw?;
    let value: Value = serde_json::from_str(raw).ok()?;
    let blob_id = value
        .get("cold_blob_id")
        .or_else(|| value.get("blob_id"))?
        .as_str()?
        .to_string();
    if let Some(kind) = value.get("kind").and_then(Value::as_str) {
        let parsed: SecretKind = serde_json::from_value(Value::String(kind.to_string())).ok()?;
        if parsed == SecretKind::Password {
            return Some(blob_id);
        }
        return None;
    }
    if field_path.to_ascii_lowercase().contains("password") {
        Some(blob_id)
    } else {
        None
    }
}

/// 解锁时幂等回填历史密码指纹；跳过缺失/孤立冷块，绝不解密输出明文。
pub fn backfill_password_hmac(
    db: &SqlCipherDb,
    cold: &ColdStore,
    pwd_key: &PwdHmacKey,
) -> RepoResult<BackfillPasswordHmacResponse> {
    let tx = begin(db)?;
    let mut candidates: BTreeSet<(String, String, String)> = BTreeSet::new();

    {
        let mut stmt = tx
            .prepare("SELECT id, attributes_json FROM entities;")
            .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
        for row in rows {
            let (entity_id, attributes_json) =
                row.map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
            let attributes: EntityAttributes = serde_json::from_str(&attributes_json)
                .map_err(|err| RepoError::ValidationFailed(format!("实体属性 JSON 非法: {err}")))?;
            let entity = Entity {
                id: entity_id.clone(),
                entity_type: attributes.entity_type(),
                display_name: String::new(),
                region_code: None,
                group_ids: Vec::new(),
                status: RiskStatus::Normal,
                risk_propagation: Vec::new(),
                tags: Vec::new(),
                attributes,
                created_at: 0,
                updated_at: 0,
                archived_at: None,
            };
            for reference in entity_all_password_refs(&entity) {
                candidates.insert((
                    entity_id.clone(),
                    "entity_current".to_string(),
                    reference.cold_blob_id.clone(),
                ));
            }
        }
    }

    {
        let mut stmt = tx
            .prepare(
                "SELECT entity_id, field_path, old_value_ref_json, new_value_ref_json \
                 FROM field_history;",
            )
            .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                ))
            })
            .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
        for row in rows {
            let (entity_id, field_path, old_ref, new_ref) =
                row.map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
            for raw in [old_ref.as_deref(), new_ref.as_deref()] {
                if let Some(blob_id) = password_blob_from_ref_json(&field_path, raw) {
                    candidates.insert((
                        entity_id.clone(),
                        "field_history".to_string(),
                        blob_id,
                    ));
                }
            }
        }
    }

    {
        let mut stmt = tx
            .prepare(
                "SELECT platform_entity_id, fields_json FROM registration_drafts \
                 WHERE platform_entity_id IS NOT NULL;",
            )
            .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                ))
            })
            .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
        for row in rows {
            let (entity_id, fields_json) =
                row.map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
            let fields: Vec<crate::core::entities::DraftField> =
                serde_json::from_str(&fields_json).map_err(|err| {
                    RepoError::ValidationFailed(format!("注册草稿字段 JSON 非法: {err}"))
                })?;
            for reference in fields
                .iter()
                .filter_map(|field| field.value_ref.as_ref())
                .filter(|reference| reference.kind == SecretKind::Password)
            {
                candidates.insert((
                    entity_id.clone(),
                    "registration_draft".to_string(),
                    reference.cold_blob_id.clone(),
                ));
            }
        }
    }

    let mut scanned_blobs = 0u64;
    let mut inserted_fingerprints = 0u64;
    let mut failed_active_blobs = 0u64;
    for (entity_id, source_kind, cold_blob_id) in candidates {
        let bytes = match cold.get(&cold_blob_id) {
            Ok(bytes) => bytes,
            // 活动口令冷块不可读/不可解密时绝不写完成标记，下一次解锁必须重试。
            // 历史/草稿中的孤立冷块允许跳过，避免永久坏链拖死启动。
            Err(_) if source_kind == "entity_current" => {
                failed_active_blobs = failed_active_blobs.saturating_add(1);
                continue;
            }
            Err(_) => continue,
        };
        let bytes = Zeroizing::new(bytes);
        scanned_blobs += 1;
        let hmac_hex = hmac_sha256_hex(pwd_key.as_bytes(), bytes.as_slice());
        if insert_password_fingerprint_ignore(
            &tx,
            &entity_id,
            &source_kind,
            &cold_blob_id,
            &hmac_hex,
        )? {
            inserted_fingerprints += 1;
        }
    }

    let backfill_completed = failed_active_blobs == 0;
    if backfill_completed {
        tx.execute(
            "INSERT INTO _meta (key, value) VALUES (?1, '1') \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
            params![BACKFILL_META_KEY],
        )
        .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
        tx.execute(
            "UPDATE password_patterns SET backfill_completed = 1 WHERE backfill_completed = 0;",
            [],
        )
        .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
    } else {
        tx.execute(
            "DELETE FROM _meta WHERE key = ?1;",
            params![BACKFILL_META_KEY],
        )
        .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
        tx.execute(
            "UPDATE password_patterns SET backfill_completed = 0 WHERE backfill_completed != 0;",
            [],
        )
        .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
    }
    commit(tx)?;

    Ok(BackfillPasswordHmacResponse {
        scanned_blobs,
        inserted_fingerprints,
        backfill_completed,
        hmac_version: HMAC_VERSION.to_string(),
        receipt: None,
    })
}

pub fn backfill_if_needed(
    db: &SqlCipherDb,
    cold: &ColdStore,
    pwd_key: &PwdHmacKey,
) -> RepoResult<()> {
    let completed: Option<String> = db
        .conn()
        .query_row(
            "SELECT value FROM _meta WHERE key = ?1;",
            params![BACKFILL_META_KEY],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    if completed.as_deref() == Some("1") {
        return Ok(());
    }
    backfill_password_hmac(db, cold, pwd_key).map(|_| ())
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
            matches!(
                key.as_str(),
                "cold_blob_id" | "blob_id" | "answer_ref" | "scan_ref"
            ) || value_has_secret_pointer(child)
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
    cold.stat(blob_id)
        .map(|_| ())
        .map_err(|_| RepoError::NotFound(format!("{label} 指向的冷块不存在或校验失败: {blob_id}")))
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

fn replace_entity_groups(
    conn: &Connection,
    entity_id: &str,
    group_ids: &[String],
) -> RepoResult<()> {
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
            edge.metadata
                .as_ref()
                .map(to_json)
                .transpose()?
                .unwrap_or_else(|| "{}".to_string()),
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

    let old_attrs =
        serde_json::to_value(&old.attributes).map_err(|err| RepoError::Storage(err.to_string()))?;
    let new_attrs =
        serde_json::to_value(&new.attributes).map_err(|err| RepoError::Storage(err.to_string()))?;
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

#[allow(dead_code)] // 保留既有测试与兼容调用签名；命令层统一走 `_with_pwd_hmac`。
pub fn upsert_entity(
    db: &SqlCipherDb,
    cold: &ColdStore,
    request: &UpsertEntityRequest,
) -> RepoResult<Entity> {
    upsert_entity_inner(db, cold, request, None)
}

/// 带 `password-hmac/v1` 事务内防撞库复核的实体写入入口。
pub fn upsert_entity_with_pwd_hmac(
    db: &SqlCipherDb,
    cold: &ColdStore,
    request: &UpsertEntityRequest,
    pwd_key: &PwdHmacKey,
) -> RepoResult<Entity> {
    upsert_entity_inner(db, cold, request, Some(pwd_key))
}

fn upsert_entity_inner(
    db: &SqlCipherDb,
    cold: &ColdStore,
    request: &UpsertEntityRequest,
    pwd_key: Option<&PwdHmacKey>,
) -> RepoResult<Entity> {
    let display_name = request.display_name.trim();
    if display_name.is_empty() {
        return Err(RepoError::InvalidArgument(
            "display_name 不得为空".to_string(),
        ));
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
    tags.retain(|tag| {
        !tag.is_empty() && tag.chars().count() <= 64 && seen_tags.insert(tag.clone())
    });
    let now = now_millis();
    let id = match &request.id {
        Some(id) => {
            validate_entity_id(id)?;
            id.clone()
        }
        None => new_id("ent")?,
    };
    let mut attributes = request.attributes.clone();
    if matches!(
        &attributes,
        EntityAttributes::Email(EmailAttributes {
            mail_channel: Some(_),
            ..
        })
    ) {
        return Err(RepoError::ValidationFailed(
            "邮箱通道配置禁止通过实体改写，请使用邮箱通道接口".to_string(),
        ));
    }
    fill_address_fingerprint(&mut attributes);
    validate_entity_attributes(cold, &attributes)?;
    let entity_type = attributes.entity_type();
    let mut group_ids = request.group_ids.clone();
    let change_source = request
        .change_source
        .clone()
        .unwrap_or(ChangeSource::ManualEdit);
    let note = request.note.clone();

    let tx = begin(db)?;
    normalize_group_ids(&tx, &mut group_ids, now)?;
    validate_card_billing(&tx, &attributes)?;

    let old = load_entity_by_id(&tx, &id)?;
    let old = old.map(|mut entity| {
        // `mail_channels` 是只读投影，不得进入实体历史的差异比较。
        if let EntityAttributes::Email(email) = &mut entity.attributes {
            email.mail_channel = None;
        }
        entity
    });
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
        old.as_ref()
            .and_then(|entity| entity.archived_at)
            .or(Some(now))
    } else {
        None
    };
    let entity = Entity {
        id: id.clone(),
        entity_type,
        display_name: display_name.to_string(),
        region_code: request
            .region_code
            .clone()
            .map(|value| value.to_uppercase()),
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
        for entry in history_for_entity_update(old_entity, &entity, cold, change_source, note, now)?
        {
            insert_history_row(&tx, &entry)?;
        }
    }
    if let Some(key) = pwd_key {
        check_and_record_password_fingerprint(&tx, cold, &entity, key)?;
    }
    commit(tx)?;

    load_entity_by_id(db.conn(), &id)?
        .ok_or_else(|| RepoError::Storage("实体写入后回读失败".to_string()))
}

pub fn delete_entity(
    db: &SqlCipherDb,
    request: &DeleteEntityRequest,
) -> RepoResult<DeleteEntityResponse> {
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
            receipt: None,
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
        receipt: None,
    })
}

pub fn restore_entity(db: &SqlCipherDb, request: &RestoreEntityRequest) -> RepoResult<Entity> {
    validate_entity_id(&request.entity_id)?;
    let now = now_millis();
    let tx = begin(db)?;
    let entity = load_entity_by_id(&tx, &request.entity_id)?
        .ok_or_else(|| RepoError::NotFound(format!("实体不存在: {}", request.entity_id)))?;
    if entity.status != RiskStatus::Archived {
        return Err(RepoError::Conflict(
            "仅回收站中的归档实体可还原".to_string(),
        ));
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

pub fn delete_edge(
    db: &SqlCipherDb,
    request: &DeleteEdgeRequest,
) -> RepoResult<DeleteEdgeResponse> {
    validate_entity_id(&request.edge_id)?;
    let tx = begin(db)?;
    let changed = tx
        .execute("DELETE FROM edges WHERE id = ?1;", params![request.edge_id])
        .map_err(|err| DbError::Exec(err.to_string()))?;
    if changed == 0 {
        return Err(RepoError::NotFound(format!(
            "边不存在: {}",
            request.edge_id
        )));
    }
    commit(tx)?;
    Ok(DeleteEdgeResponse {
        edge_id: request.edge_id.clone(),
        deleted: true,
        receipt: None,
    })
}

pub fn rebind_edge(
    db: &SqlCipherDb,
    request: &RebindEdgeRequest,
) -> RepoResult<RebindEdgeResponse> {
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
        receipt: None,
    })
}

// ---------------------------------------------------------------------------
// 字段回滚
// ---------------------------------------------------------------------------

pub fn rollback_field(
    db: &SqlCipherDb,
    request: &RollbackFieldRequest,
) -> RepoResult<RollbackFieldResponse> {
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
        receipt: None,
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
                    hint: entry
                        .old_value_masked
                        .clone()
                        .filter(|v| v != SENSITIVE_MASK),
                };
                let value = serde_json::to_value(&secret_ref)
                    .map_err(|err| RepoError::Storage(err.to_string()))?;
                if key.ends_with("_refs") {
                    map.insert(key.to_string(), Value::Array(vec![value]));
                } else {
                    map.insert(key.to_string(), value);
                }
            } else if let Some(masked) = &entry.old_value_masked {
                let value =
                    serde_json::from_str::<Value>(masked).unwrap_or(Value::String(masked.clone()));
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
                session_state_ref: None,
                cookie_ttl_summary: None,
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
            cidr: request
                .ip_snapshot
                .as_ref()
                .map(|snapshot| snapshot.cidr.clone()),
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

#[allow(dead_code)] // 保留既有测试与兼容调用签名；命令层统一走 `_with_pwd_hmac`。
pub fn commit_registration(
    db: &SqlCipherDb,
    cold: &ColdStore,
    request: &CommitRegistrationRequest,
) -> RepoResult<CommitRegistrationResponse> {
    commit_registration_inner(db, cold, request, None)
}

/// 带 `password-hmac/v1` 事务内防撞库复核的注册提交入口。
pub fn commit_registration_with_pwd_hmac(
    db: &SqlCipherDb,
    cold: &ColdStore,
    request: &CommitRegistrationRequest,
    pwd_key: &PwdHmacKey,
) -> RepoResult<CommitRegistrationResponse> {
    commit_registration_inner(db, cold, request, Some(pwd_key))
}

fn commit_registration_inner(
    db: &SqlCipherDb,
    cold: &ColdStore,
    request: &CommitRegistrationRequest,
    pwd_key: Option<&PwdHmacKey>,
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
        .or_else(|| {
            password_ref
                .as_ref()
                .and_then(|reference| reference.hint.clone())
        });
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
            let registration_postal_code =
                snapshot_data.as_ref().map(|data| data.postal_code.clone());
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
                registration_address_snapshot: snapshot_data.map(|data| {
                    crate::core::entities::AddressSnapshot {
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
                    }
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
                session_state_ref: None,
                cookie_ttl_summary: None,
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
            snapshot.bound_registration_draft_ids.push(draft.id.clone());
        }
        insert_ip_snapshot_row(&tx, &snapshot)?;
    }

    if let Some(key) = pwd_key {
        check_and_record_password_fingerprint(&tx, cold, &platform_entity, key)?;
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
        receipt: None,
    })
}

fn get_registration_draft_in_conn(
    conn: &Connection,
    draft_id: &str,
) -> RepoResult<RegistrationDraft> {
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

// ---------------------------------------------------------------------------
// Phase 2A：邮箱通道单一真源 + 邮件检索 / OTP / 发现
// ---------------------------------------------------------------------------

const MAIL_CHANNEL_COLUMNS: &str = "id, mailbox_entity_id, protocol, host, port, tls_mode, \
     username, credential_ref_json, proxy_node_id, folder, uidvalidity, last_uid, sync_status, \
     last_sync_at, last_error, cache_days, channel_version, cred_format_version, cred_version, \
     reauth_required, oauth_client_id, oauth_redirect_uri, worker_endpoint_url, created_at, updated_at";

const MAIL_MESSAGE_COLUMNS: &str = "id, mailbox_entity_id, remote_uid, folder, from_address, \
     from_name, to_addresses_json, subject, event_class, received_at, extracted_summary_json, \
     verification_code_ref_json, verification_expires_at, raw_eml_ref_json, body_text_ref_json, \
     attachments_json, link_status, linked_platform_ids_json, risk_flags_json, is_read, \
     labels_json, created_at";

fn map_mail_channel(row: &Row<'_>) -> rusqlite::Result<MailChannelRecord> {
    let protocol: MailChannelProtocol = serde_json::from_value(Value::String(row.get(2)?))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(2, Type::Text, Box::new(err)))?;
    let tls_mode: MailChannelTlsMode = serde_json::from_value(Value::String(row.get(5)?))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(5, Type::Text, Box::new(err)))?;
    let sync_status: MailChannelSyncStatus = serde_json::from_value(Value::String(row.get(12)?))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(12, Type::Text, Box::new(err)))?;
    Ok(MailChannelRecord {
        id: row.get(0)?,
        mailbox_entity_id: row.get(1)?,
        protocol,
        host: row.get(3)?,
        port: row.get(4)?,
        tls_mode,
        username: row.get(6)?,
        credential_ref: parse_json_text(row.get(7)?)?,
        proxy_node_id: row.get(8)?,
        folder: row.get(9)?,
        uidvalidity: row
            .get::<_, Option<i64>>(10)?
            .map(|value| value.max(0) as u64),
        last_uid: row.get::<_, i64>(11)?.max(0) as u64,
        sync_status,
        last_sync_at: row.get(13)?,
        last_error: row.get(14)?,
        cache_days: row.get::<_, i64>(15)?.clamp(0, u16::MAX as i64) as u16,
        channel_version: row.get::<_, i64>(16)?.max(1) as u64,
        cred_format_version: row.get::<_, i64>(17)?.max(0) as u32,
        cred_version: row.get::<_, i64>(18)?.max(1) as u64,
        reauth_required: row.get::<_, i64>(19)? != 0,
        oauth_client_id: row.get(20)?,
        oauth_redirect_uri: row.get(21)?,
        worker_endpoint_url: row.get(22)?,
        created_at: row.get(23)?,
        updated_at: row.get(24)?,
    })
}

fn email_attributes_for(conn: &Connection, entity_id: &str) -> RepoResult<EmailAttributes> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT attributes_json FROM entities WHERE id = ?1 AND entity_type = 'email';",
            params![entity_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    let raw = raw.ok_or_else(|| RepoError::NotFound(format!("邮箱实体不存在: {entity_id}")))?;
    let attributes: EntityAttributes = serde_json::from_str(&raw)
        .map_err(|err| RepoError::Storage(format!("邮箱实体属性损坏: {err}")))?;
    match attributes {
        EntityAttributes::Email(email) => Ok(email),
        _ => Err(RepoError::NotFound(format!("邮箱实体不存在: {entity_id}"))),
    }
}

fn proxy_node_info(conn: &Connection, proxy_id: &str) -> RepoResult<Option<(String, bool)>> {
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT display_name, attributes_json FROM entities \
             WHERE id = ?1 AND entity_type = 'proxy_node' AND archived_at IS NULL;",
            params![proxy_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    let Some((name, attrs_json)) = row else {
        return Ok(None);
    };
    let egress_blocked = match serde_json::from_str::<EntityAttributes>(&attrs_json) {
        Ok(EntityAttributes::ProxyNode(proxy)) => proxy.egress_private_ip_blocked,
        _ => false,
    };
    Ok(Some((name, egress_blocked)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailProxyPolicy {
    pub name: String,
    pub egress_private_ip_blocked: bool,
}

fn egress_policy_check(egress_private_ip_blocked: bool, required: bool) -> Result<(), String> {
    if required && !egress_private_ip_blocked {
        return Err(
            "代理节点必须启用 egress_private_ip_blocked 才能用于 Worker / 远程图片".to_string(),
        );
    }
    Ok(())
}

/// Validate a mail proxy node: must exist, not be archived, be SOCKS5, and
/// (for Worker / remote-image paths) prove private-egress blocking.
pub fn validate_mail_proxy(
    db: &SqlCipherDb,
    proxy_id: &str,
    require_egress_blocked: bool,
) -> RepoResult<MailProxyPolicy> {
    let raw: Option<(String, String)> = db
        .conn()
        .query_row(
            "SELECT display_name, attributes_json FROM entities \
             WHERE id = ?1 AND entity_type = 'proxy_node' AND archived_at IS NULL;",
            params![proxy_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    let Some((name, attrs_json)) = raw else {
        return Err(RepoError::ValidationFailed(format!(
            "代理节点不存在或已归档: {proxy_id}"
        )));
    };
    let proxy = match serde_json::from_str::<EntityAttributes>(&attrs_json) {
        Ok(EntityAttributes::ProxyNode(proxy)) => proxy,
        _ => {
            return Err(RepoError::ValidationFailed(
                "代理节点属性损坏".to_string(),
            ))
        }
    };
    if proxy.protocol != ProxyProtocol::Socks5 {
        return Err(RepoError::ValidationFailed(
            "邮箱通道仅支持 SOCKS5 代理节点".to_string(),
        ));
    }
    if proxy
        .host
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .is_none()
        || proxy.port.unwrap_or(0) == 0
    {
        return Err(RepoError::ValidationFailed(
            "代理节点缺少 host/port".to_string(),
        ));
    }
    egress_policy_check(proxy.egress_private_ip_blocked, require_egress_blocked)
        .map_err(RepoError::ValidationFailed)?;
    Ok(MailProxyPolicy {
        name,
        egress_private_ip_blocked: proxy.egress_private_ip_blocked,
    })
}

pub fn validate_mail_oauth_redirect_uri(value: &str) -> Result<(), RepoError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err(RepoError::ValidationFailed(
            "oauth_redirect_uri 非法".to_string(),
        ));
    }
    if trimmed
        .bytes()
        .any(|byte| byte.is_ascii_control() || byte == b' ' || byte == b'\t')
    {
        return Err(RepoError::ValidationFailed(
            "oauth_redirect_uri 含非法字符".to_string(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    let allowed = if lower.starts_with("https://") {
        true
    } else if let Some(rest) = lower.strip_prefix("http://") {
        match rest.strip_prefix("127.0.0.1") {
            Some(tail) => tail.is_empty() || tail.starts_with(':') || tail.starts_with('/'),
            None => false,
        }
    } else {
        false
    };
    if !allowed {
        return Err(RepoError::ValidationFailed(
            "oauth_redirect_uri 仅允许 https:// 或 127.0.0.1 回环".to_string(),
        ));
    }
    Ok(())
}

/// Strict public HTTPS URL gate for Cloudflare Worker endpoints.
pub fn validate_worker_endpoint_url(value: &str) -> Result<String, RepoError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return Err(RepoError::ValidationFailed(
            "worker_endpoint_url 非法".to_string(),
        ));
    }
    if trimmed
        .bytes()
        .any(|byte| byte.is_ascii_control() || byte == b' ' || byte == b'\t')
        || trimmed.contains('#')
        || trimmed.contains('@')
    {
        return Err(RepoError::ValidationFailed(
            "worker_endpoint_url 含非法字符".to_string(),
        ));
    }
    let scheme_ok = trimmed
        .get(..8)
        .map(|prefix| prefix.eq_ignore_ascii_case("https://"))
        .unwrap_or(false);
    if !scheme_ok {
        return Err(RepoError::ValidationFailed(
            "worker_endpoint_url 必须为 https://".to_string(),
        ));
    }
    let rest = &trimmed[8..];
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if authority.is_empty() || authority.starts_with('[') {
        return Err(RepoError::ValidationFailed(
            "worker_endpoint_url 缺少合法 host".to_string(),
        ));
    }
    let (host_raw, port) = match authority.rsplit_once(':') {
        Some((host, port)) => {
            if !port.bytes().all(|byte| byte.is_ascii_digit()) || port.is_empty() {
                return Err(RepoError::ValidationFailed(
                    "worker_endpoint_url 端口非法".to_string(),
                ));
            }
            let port: u16 = port.parse().map_err(|_| {
                RepoError::ValidationFailed("worker_endpoint_url 端口非法".to_string())
            })?;
            (host, port)
        }
        None => (authority, 443),
    };
    if port != 443 {
        return Err(RepoError::ValidationFailed(
            "worker_endpoint_url 仅允许 443 端口".to_string(),
        ));
    }
    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
        || host
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
        || host.starts_with("0x")
        || host.eq_ignore_ascii_case("localhost")
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
    {
        return Err(RepoError::ValidationFailed(
            "worker_endpoint_url 必须是公网 HTTPS 域名".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn bound_account_count(conn: &Connection, mailbox_entity_id: &str) -> RepoResult<u64> {
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(DISTINCT x.id) FROM edges e \
             JOIN entities x ON x.id = CASE WHEN e.from_entity_id = ?1 THEN e.to_entity_id ELSE e.from_entity_id END \
             WHERE (e.from_entity_id = ?1 OR e.to_entity_id = ?1) \
               AND x.entity_type IN ('platform_account', 'cloud_account');",
            params![mailbox_entity_id],
            |row| row.get(0),
        )
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    Ok(count.max(0) as u64)
}

fn build_mail_channel_view(
    conn: &Connection,
    record: MailChannelRecord,
) -> RepoResult<MailChannelView> {
    let mailbox = email_attributes_for(conn, &record.mailbox_entity_id)?;
    let (proxy_name, proxy_egress_private_ip_blocked) = match record.proxy_node_id.as_deref() {
        Some(proxy_id) => match proxy_node_info(conn, proxy_id)? {
            Some((name, egress)) => (Some(name), egress),
            None => (None, false),
        },
        None => (None, false),
    };
    let proxy_missing_warning = matches!(
        record.protocol,
        MailChannelProtocol::ImapReadonly
            | MailChannelProtocol::GmailOauth2
            | MailChannelProtocol::OutlookOauth2
            | MailChannelProtocol::CloudflareWorker
    ) && (record.proxy_node_id.is_none() || proxy_name.is_none());
    Ok(MailChannelView {
        mailbox_group_ids: group_ids_for(conn, &record.mailbox_entity_id)
            .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?,
        mailbox_address: mailbox.address,
        proxy_name,
        proxy_missing_warning,
        proxy_egress_private_ip_blocked,
        bound_account_count: bound_account_count(conn, &record.mailbox_entity_id)?,
        channel: record,
    })
}

fn load_mail_channel_by_id(
    conn: &Connection,
    channel_id: &str,
) -> RepoResult<Option<MailChannelRecord>> {
    conn.query_row(
        &format!("SELECT {MAIL_CHANNEL_COLUMNS} FROM mail_channels WHERE id = ?1;"),
        params![channel_id],
        map_mail_channel,
    )
    .optional()
    .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))
}

pub fn list_mail_channels(db: &SqlCipherDb) -> RepoResult<Vec<MailChannelView>> {
    let conn = db.conn();
    let mut stmt = conn
        .prepare(&format!(
            "SELECT {MAIL_CHANNEL_COLUMNS} FROM mail_channels ORDER BY updated_at DESC, id ASC;"
        ))
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    let records = stmt
        .query_map([], map_mail_channel)
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    let mut views = Vec::new();
    for record in records {
        views.push(build_mail_channel_view(
            conn,
            record.map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?,
        )?);
    }
    Ok(views)
}

pub fn get_mail_channel(db: &SqlCipherDb, channel_id: &str) -> RepoResult<MailChannelView> {
    validate_prefixed_id(channel_id, "channel_id", 128)?;
    let conn = db.conn();
    let record = load_mail_channel_by_id(conn, channel_id)?
        .ok_or_else(|| RepoError::NotFound(format!("邮箱通道不存在: {channel_id}")))?;
    build_mail_channel_view(conn, record)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailCredentialPatch {
    pub reference: SecretRef,
    pub format_version: u32,
    /// Optional explicit `reauth_required` override (OAuth bundles without a
    /// token must remain fail-closed until the user completes authorization).
    pub reauth_required: Option<bool>,
}

pub fn upsert_mail_channel(
    db: &SqlCipherDb,
    cold: &ColdStore,
    request: &UpsertMailChannelRequest,
) -> RepoResult<MailChannelView> {
    upsert_mail_channel_inner(db, cold, request, None)
}

/// Batch-1 command path: credentials are sealed with the vault mail key before
/// this call and persisted as a v1 AEAD cold blob + format marker.
pub fn upsert_mail_channel_with_credential(
    db: &SqlCipherDb,
    cold: &ColdStore,
    request: &UpsertMailChannelRequest,
    patch: MailCredentialPatch,
) -> RepoResult<MailChannelView> {
    upsert_mail_channel_inner(db, cold, request, Some(patch))
}

fn worker_endpoint_host(endpoint: &str) -> Option<String> {
    let trimmed = endpoint.trim();
    if !trimmed
        .get(..8)
        .map(|prefix| prefix.eq_ignore_ascii_case("https://"))
        .unwrap_or(false)
    {
        return None;
    }
    let rest = &trimmed[8..];
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    Some(
        authority
            .rsplit_once(':')
            .map(|(host, _)| host)
            .unwrap_or(authority)
            .to_ascii_lowercase(),
    )
}

fn upsert_mail_channel_inner(
    db: &SqlCipherDb,
    cold: &ColdStore,
    request: &UpsertMailChannelRequest,
    credential_patch: Option<MailCredentialPatch>,
) -> RepoResult<MailChannelView> {
    if request.mailbox_entity_id.trim().is_empty() {
        return Err(RepoError::InvalidArgument(
            "mailbox_entity_id 不得为空".to_string(),
        ));
    }
    let mailbox = email_attributes_for(db.conn(), &request.mailbox_entity_id)?;
    let existing = match &request.id {
        Some(id) => {
            validate_prefixed_id(id, "mail_channels.id", 128)?;
            load_mail_channel_by_id(db.conn(), id)?
        }
        None => None,
    };
    if let (Some(expected), Some(existing)) = (request.expected_channel_version, &existing) {
        if expected != existing.channel_version {
            return Err(RepoError::Conflict(format!(
                "邮箱通道版本已变化（期望 {}，实际 {}），请刷新后重试",
                expected, existing.channel_version
            )));
        }
    }

    let protocol = request.protocol;
    let mut host = request
        .host
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let mut port = request.port.unwrap_or(match protocol {
        MailChannelProtocol::ImapReadonly => 993,
        MailChannelProtocol::ProtonBridge => 1143,
        MailChannelProtocol::EmlImport => 0,
        MailChannelProtocol::GmailOauth2
        | MailChannelProtocol::OutlookOauth2
        | MailChannelProtocol::CloudflareWorker => 443,
    });
    let mut tls_mode = request.tls_mode;
    let mut proxy_node_id = request.proxy_node_id.clone();
    let mut username = request
        .username
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let mut oauth_client_id = request
        .oauth_client_id
        .clone()
        .or_else(|| existing.as_ref().and_then(|record| record.oauth_client_id.clone()));
    let mut oauth_redirect_uri = request
        .oauth_redirect_uri
        .clone()
        .or_else(|| existing.as_ref().and_then(|record| record.oauth_redirect_uri.clone()));
    let mut worker_endpoint_url = request
        .worker_endpoint_url
        .clone()
        .or_else(|| existing.as_ref().and_then(|record| record.worker_endpoint_url.clone()));

    // Never let an update silently strip an existing proxy binding.
    if let Some(existing) = &existing {
        if protocol != MailChannelProtocol::EmlImport {
            if existing.proxy_node_id.is_some() && proxy_node_id.is_none() {
                return Err(RepoError::ValidationFailed(
                    "已绑定代理的邮箱通道禁止清除 proxy_node_id（防止绕过代理隔离）"
                        .to_string(),
                ));
            }
        }
    }

    match protocol {
        MailChannelProtocol::ImapReadonly => {
            if host.is_none() {
                return Err(RepoError::ValidationFailed(
                    "imap_readonly 通道必须配置 host".to_string(),
                ));
            }
            if port == 0 {
                port = 993;
            }
            if matches!(tls_mode, MailChannelTlsMode::None) {
                return Err(RepoError::ValidationFailed(
                    "imap_readonly 禁止 tls_mode=none".to_string(),
                ));
            }
            let proxy_id = proxy_node_id.as_deref().ok_or_else(|| {
                RepoError::ValidationFailed(
                    "imap_readonly 必须绑定代理节点 proxy_node_id".to_string(),
                )
            })?;
            validate_mail_proxy(db, proxy_id, false)?;
            if username.is_none() {
                return Err(RepoError::ValidationFailed(
                    "imap_readonly 必须配置 username".to_string(),
                ));
            }
            oauth_client_id = None;
            oauth_redirect_uri = None;
            worker_endpoint_url = None;
        }
        MailChannelProtocol::ProtonBridge => {
            let raw_host = host.clone().unwrap_or_default();
            let normalized = if raw_host.eq_ignore_ascii_case("localhost") {
                "127.0.0.1".to_string()
            } else {
                raw_host
            };
            if normalized != "127.0.0.1" {
                return Err(RepoError::ValidationFailed(
                    "proton_bridge 仅允许连接 127.0.0.1（localhost 会归一化）".to_string(),
                ));
            }
            host = Some(normalized);
            if port == 0 {
                port = 1143;
            }
            if username.is_none() {
                return Err(RepoError::ValidationFailed(
                    "proton_bridge 必须配置 username".to_string(),
                ));
            }
            if let Some(proxy_id) = proxy_node_id.as_deref() {
                validate_mail_proxy(db, proxy_id, false)?;
            }
            oauth_client_id = None;
            oauth_redirect_uri = None;
            worker_endpoint_url = None;
        }
        MailChannelProtocol::GmailOauth2 | MailChannelProtocol::OutlookOauth2 => {
            let proxy_id = proxy_node_id.as_deref().ok_or_else(|| {
                RepoError::ValidationFailed(
                    "OAuth2 邮箱通道必须绑定非归档 SOCKS5 代理节点".to_string(),
                )
            })?;
            validate_mail_proxy(db, proxy_id, false)?;
            if host.is_none() {
                host = Some(match protocol {
                    MailChannelProtocol::GmailOauth2 => "imap.gmail.com".to_string(),
                    _ => "outlook.office365.com".to_string(),
                });
            }
            port = 993;
            tls_mode = MailChannelTlsMode::ImplicitTls;
            if username.is_none() {
                username = Some(mailbox.address.clone());
            }
            let client_id = oauth_client_id
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    RepoError::ValidationFailed(
                        "OAuth2 通道必须配置 oauth_client_id".to_string(),
                    )
                })?
                .to_string();
            oauth_client_id = Some(client_id);
            if let Some(redirect) = oauth_redirect_uri.as_deref() {
                validate_mail_oauth_redirect_uri(redirect)?;
            }
            worker_endpoint_url = None;
        }
        MailChannelProtocol::CloudflareWorker => {
            let endpoint = worker_endpoint_url
                .as_deref()
                .ok_or_else(|| {
                    RepoError::ValidationFailed(
                        "cloudflare_worker 必须配置 worker_endpoint_url".to_string(),
                    )
                })?
                .to_string();
            let endpoint = validate_worker_endpoint_url(&endpoint)?;
            let proxy_id = proxy_node_id.as_deref().ok_or_else(|| {
                RepoError::ValidationFailed(
                    "cloudflare_worker 必须绑定非归档 SOCKS5 代理节点".to_string(),
                )
            })?;
            validate_mail_proxy(db, proxy_id, true)?;
            host = worker_endpoint_host(&endpoint);
            port = 443;
            tls_mode = MailChannelTlsMode::ImplicitTls;
            username = None;
            oauth_client_id = None;
            oauth_redirect_uri = None;
            worker_endpoint_url = Some(endpoint);
        }
        MailChannelProtocol::EmlImport => {
            host = None;
            port = 0;
            tls_mode = MailChannelTlsMode::None;
            proxy_node_id = None;
            username = None;
            oauth_client_id = None;
            oauth_redirect_uri = None;
            worker_endpoint_url = None;
        }
    }
    if port == 0 && protocol != MailChannelProtocol::EmlImport {
        return Err(RepoError::InvalidArgument("端口不得为 0".to_string()));
    }
    let folder = request
        .folder
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("INBOX")
        .to_string();
    if folder.chars().count() > 256 {
        return Err(RepoError::InvalidArgument("folder 过长".to_string()));
    }
    let cache_days = request.cache_days.unwrap_or(30);
    if !matches!(cache_days, 0 | 30 | 90) {
        return Err(RepoError::InvalidArgument(
            "cache_days 仅允许 0 / 30 / 90".to_string(),
        ));
    }

    let mut credential_ref = match &request.credential_ref {
        Some(reference) => Some(reference.clone()),
        None => existing
            .as_ref()
            .and_then(|record| record.credential_ref.clone()),
    };
    let mut cred_format_version = existing
        .as_ref()
        .map(|record| record.cred_format_version)
        .unwrap_or(0);
    let mut cred_version = existing
        .as_ref()
        .map(|record| record.cred_version)
        .unwrap_or(1);
    let mut credential_changed = false;
    let patch_reauth_required = credential_patch
        .as_ref()
        .and_then(|patch| patch.reauth_required);
    if request.secret_plaintext.is_some() && credential_patch.is_some() {
        return Err(RepoError::InvalidArgument(
            "不得同时提供 secret_plaintext 与已封装凭据".to_string(),
        ));
    }
    if let Some(patch) = credential_patch {
        credential_ref = Some(patch.reference);
        cred_format_version = patch.format_version;
        credential_changed = true;
    } else if let Some(secret) = request.secret_plaintext.as_deref() {
        if secret.trim().is_empty() {
            return Err(RepoError::ValidationFailed(
                "secret_plaintext 不得为空白".to_string(),
            ));
        }
        let blob = cold
            .put(secret.as_bytes(), Some("application/octet-stream"))
            .map_err(RepoError::Storage)?;
        credential_ref = Some(SecretRef {
            kind: SecretKind::Password,
            cold_blob_id: blob.blob_id,
            hint: Some("邮箱凭据".to_string()),
        });
        cred_format_version = 0;
        credential_changed = true;
    }
    if credential_changed {
        cred_version = if existing.is_some() {
            cred_version.saturating_add(1)
        } else {
            1
        };
    }
    if let Some(reference) = credential_ref.as_ref() {
        if cold.stat(&reference.cold_blob_id).is_err() {
            return Err(RepoError::NotFound(format!(
                "凭据冷块不存在: {}",
                reference.cold_blob_id
            )));
        }
    }
    let requires_credential = matches!(
        protocol,
        MailChannelProtocol::ImapReadonly
            | MailChannelProtocol::ProtonBridge
            | MailChannelProtocol::CloudflareWorker
    );
    if requires_credential && credential_ref.is_none() {
        return Err(RepoError::ValidationFailed(
            "在线邮箱通道必须提供凭据".to_string(),
        ));
    }
    let oauth_protocol = matches!(
        protocol,
        MailChannelProtocol::GmailOauth2 | MailChannelProtocol::OutlookOauth2
    );
    let mut reauth_required = if oauth_protocol {
        credential_ref.is_none()
    } else {
        false
    };
    if credential_changed && credential_ref.is_some() {
        reauth_required = false;
    } else if let Some(existing) = &existing {
        if oauth_protocol {
            reauth_required = existing.reauth_required;
        }
    }
    if let Some(flag) = patch_reauth_required {
        reauth_required = flag;
    }

    let now = now_millis();
    let id = request
        .id
        .clone()
        .unwrap_or_else(|| new_id("mch").unwrap_or_default());
    if id.is_empty() {
        return Err(RepoError::Storage("生成通道 ID 失败".to_string()));
    }
    let port_value = if protocol == MailChannelProtocol::EmlImport {
        None
    } else {
        Some(port)
    };
    let credential_json = match &credential_ref {
        Some(reference) => Some(
            serde_json::to_string(reference)
                .map_err(|err| RepoError::Storage(err.to_string()))?,
        ),
        None => None,
    };
    let channel_version = existing
        .as_ref()
        .map(|record| record.channel_version.saturating_add(1))
        .unwrap_or(1);
    let (uidvalidity, last_uid, sync_status, last_sync_at, _last_error) = match &existing {
        Some(record) => (
            record.uidvalidity,
            record.last_uid,
            record.sync_status,
            record.last_sync_at,
            record.last_error.clone(),
        ),
        None => (None, 0, MailChannelSyncStatus::Idle, None, None),
    };
    let reauth_i64 = i64::from(reauth_required);

    let tx = begin(db)?;
    match &existing {
        Some(_) => {
            tx.execute(
                "UPDATE mail_channels SET protocol = ?1, host = ?2, port = ?3, tls_mode = ?4, \
                 username = ?5, credential_ref_json = ?6, proxy_node_id = ?7, folder = ?8, \
                 cache_days = ?9, channel_version = ?10, sync_status = ?11, last_error = NULL, \
                 updated_at = ?12, cred_format_version = ?13, cred_version = ?14, \
                 reauth_required = ?15, oauth_client_id = ?16, oauth_redirect_uri = ?17, \
                 worker_endpoint_url = ?18 WHERE id = ?19;",
                params![
                    enum_key(&protocol)?,
                    host,
                    port_value,
                    enum_key(&tls_mode)?,
                    username,
                    credential_json,
                    proxy_node_id,
                    folder,
                    cache_days,
                    channel_version as i64,
                    enum_key(&sync_status)?,
                    now,
                    cred_format_version as i64,
                    cred_version as i64,
                    reauth_i64,
                    oauth_client_id,
                    oauth_redirect_uri,
                    worker_endpoint_url,
                    id,
                ],
            )
            .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
        }
        None => {
            tx.execute(
                "INSERT INTO mail_channels (id, mailbox_entity_id, protocol, host, port, tls_mode, \
                 username, credential_ref_json, proxy_node_id, folder, uidvalidity, last_uid, \
                 sync_status, last_sync_at, last_error, cache_days, channel_version, \
                 cred_format_version, cred_version, reauth_required, oauth_client_id, \
                 oauth_redirect_uri, worker_endpoint_url, created_at, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25);",
                params![
                    id,
                    request.mailbox_entity_id,
                    enum_key(&protocol)?,
                    host,
                    port_value,
                    enum_key(&tls_mode)?,
                    username,
                    credential_json,
                    proxy_node_id,
                    folder,
                    uidvalidity.map(|value| value as i64),
                    last_uid as i64,
                    enum_key(&sync_status)?,
                    last_sync_at,
                    Option::<String>::None,
                    cache_days,
                    channel_version as i64,
                    cred_format_version as i64,
                    cred_version as i64,
                    reauth_i64,
                    oauth_client_id,
                    oauth_redirect_uri,
                    worker_endpoint_url,
                    now,
                    now,
                ],
            )
            .map_err(|err| {
                let message = err.to_string();
                if message.contains("UNIQUE") {
                    RepoError::Conflict("该邮箱已绑定其他通道".to_string())
                } else {
                    RepoError::Db(DbError::Exec(message))
                }
            })?;
        }
    }
    commit(tx)?;
    let record = load_mail_channel_by_id(db.conn(), &id)?
        .ok_or_else(|| RepoError::Storage("通道写入后回读失败".to_string()))?;
    let _ = mailbox;
    build_mail_channel_view(db.conn(), record)
}

/// CAS credential commit used after an OAuth exchange/refresh has already
/// rotated the remote token. This never touches `channel_version`; it only
/// advances `cred_version` exactly once and updates audit metadata.
pub fn commit_mail_oauth_credential(
    db: &SqlCipherDb,
    cold: &ColdStore,
    channel_id: &str,
    expected_cred_version: u64,
    patch: MailCredentialPatch,
    oauth_client_id: Option<&str>,
    oauth_redirect_uri: Option<&str>,
) -> RepoResult<MailChannelRecord> {
    validate_prefixed_id(channel_id, "channel_id", 128)?;
    if patch.format_version != crate::core::crypto::MAIL_CRED_FORMAT_V1_AEAD {
        return Err(RepoError::InvalidArgument(
            "OAuth 凭据必须使用 v1 AEAD 封装".to_string(),
        ));
    }
    if cold.stat(&patch.reference.cold_blob_id).is_err() {
        return Err(RepoError::NotFound("OAuth 凭据冷块不存在".to_string()));
    }
    let credential_json = serde_json::to_string(&patch.reference)
        .map_err(|err| RepoError::Storage(err.to_string()))?;
    let now = now_millis();
    let changes = db
        .conn()
        .execute(
            "UPDATE mail_channels SET credential_ref_json = ?1, cred_format_version = ?2, \
             cred_version = cred_version + 1, reauth_required = 0, \
             oauth_client_id = COALESCE(?3, oauth_client_id), \
             oauth_redirect_uri = COALESCE(?4, oauth_redirect_uri), \
             updated_at = ?5 WHERE id = ?6 AND cred_version = ?7;",
            params![
                credential_json,
                patch.format_version as i64,
                oauth_client_id,
                oauth_redirect_uri,
                now,
                channel_id,
                expected_cred_version as i64,
            ],
        )
        .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
    if changes == 0 {
        return Err(RepoError::Conflict(
            "OAuth 凭据版本已变化，CAS 提交被拒绝".to_string(),
        ));
    }
    load_mail_channel_by_id(db.conn(), channel_id)?
        .ok_or_else(|| RepoError::NotFound(format!("邮箱通道不存在: {channel_id}")))
}

pub fn mark_mail_channel_reauth_required(
    db: &SqlCipherDb,
    channel_id: &str,
) -> RepoResult<()> {
    validate_prefixed_id(channel_id, "channel_id", 128)?;
    db.conn()
        .execute(
            "UPDATE mail_channels SET reauth_required = 1, updated_at = ?1 WHERE id = ?2;",
            params![now_millis(), channel_id],
        )
        .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
    Ok(())
}

/// 仅在 `cred_version` 仍等于失败尝试所用版本时标记 `reauth_required`；
/// 并发轮换后的新凭据绝不会被陈旧失败覆盖。
pub fn mark_mail_channel_reauth_required_cas(
    db: &SqlCipherDb,
    channel_id: &str,
    expected_cred_version: u64,
) -> RepoResult<usize> {
    validate_prefixed_id(channel_id, "channel_id", 128)?;
    db.conn()
        .execute(
            "UPDATE mail_channels SET reauth_required = 1, updated_at = ?1 \
             WHERE id = ?2 AND cred_version = ?3;",
            params![now_millis(), channel_id, expected_cred_version as i64],
        )
        .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))
}

pub fn get_mail_channel_record(
    db: &SqlCipherDb,
    channel_id: &str,
) -> RepoResult<MailChannelRecord> {
    validate_prefixed_id(channel_id, "channel_id", 128)?;
    load_mail_channel_by_id(db.conn(), channel_id)?
        .ok_or_else(|| RepoError::NotFound(format!("邮箱通道不存在: {channel_id}")))
}

pub fn delete_mail_channel(
    db: &SqlCipherDb,
    request: &DeleteMailChannelRequest,
) -> RepoResult<DeleteMailChannelResponse> {
    validate_prefixed_id(&request.channel_id, "channel_id", 128)?;
    let record = load_mail_channel_by_id(db.conn(), &request.channel_id)?
        .ok_or_else(|| RepoError::NotFound(format!("邮箱通道不存在: {}", request.channel_id)))?;
    if let Some(expected) = request.expected_channel_version {
        if expected != record.channel_version {
            return Err(RepoError::Conflict(
                "邮箱通道版本已变化，请刷新后重试".to_string(),
            ));
        }
    }
    let changes = db
        .conn()
        .execute(
            "DELETE FROM mail_channels WHERE id = ?1;",
            params![request.channel_id],
        )
        .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
    Ok(DeleteMailChannelResponse {
        deleted: changes > 0,
        channel_id: request.channel_id.clone(),
        receipt: None,
    })
}

fn mail_message_columns_with_prefix(prefix: &str) -> String {
    MAIL_MESSAGE_COLUMNS
        .split(',')
        .map(|column| format!("{prefix}{}", column.trim()))
        .collect::<Vec<_>>()
        .join(", ")
}

fn load_mail_message_row(
    conn: &Connection,
    message_id: &str,
) -> RepoResult<
    Option<(
        MailMessage,
        Option<String>,
        u32,
        Option<i64>,
        Option<ColdBlobRef>,
    )>,
> {
    conn.query_row(
        &format!(
            "SELECT {}, channel_id, blocked_resource_count, deleted_at, sanitized_html_ref_json \
             FROM mail_messages WHERE id = ?1;",
            mail_message_columns_with_prefix("")
        ),
        params![message_id],
        |row| {
            let message = map_mail_at(row, 0)?;
            Ok((
                message,
                row.get(22)?,
                row.get::<_, i64>(23)?.max(0) as u32,
                row.get(24)?,
                parse_json_text(row.get(25)?)?,
            ))
        },
    )
    .optional()
    .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))
}

pub fn get_mail_message(db: &SqlCipherDb, message_id: &str) -> RepoResult<MailMessage> {
    validate_prefixed_id(message_id, "message_id", 128)?;
    load_mail_message_row(db.conn(), message_id)?
        .map(|(message, _, _, _, _)| message)
        .ok_or_else(|| RepoError::NotFound(format!("邮件不存在: {message_id}")))
}

pub struct StoredMailMessage {
    pub message: MailMessage,
    pub channel_id: Option<String>,
    pub blocked_resource_count: u32,
    pub deleted_at: Option<i64>,
    pub sanitized_html_ref: Option<ColdBlobRef>,
}

pub fn get_mail_message_stored(
    db: &SqlCipherDb,
    message_id: &str,
) -> RepoResult<StoredMailMessage> {
    validate_prefixed_id(message_id, "message_id", 128)?;
    let (message, channel_id, blocked_resource_count, deleted_at, sanitized_html_ref) =
        load_mail_message_row(db.conn(), message_id)?
            .ok_or_else(|| RepoError::NotFound(format!("邮件不存在: {message_id}")))?;
    Ok(StoredMailMessage {
        message,
        channel_id,
        blocked_resource_count,
        deleted_at,
        sanitized_html_ref,
    })
}

pub fn mark_mail_read(db: &SqlCipherDb, request: &MarkMailReadRequest) -> RepoResult<MailMessage> {
    validate_prefixed_id(&request.message_id, "message_id", 128)?;
    let changes = db
        .conn()
        .execute(
            "UPDATE mail_messages SET is_read = ?1 WHERE id = ?2 AND deleted_at IS NULL;",
            params![if request.is_read { 1 } else { 0 }, request.message_id],
        )
        .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
    if changes == 0 {
        return Err(RepoError::NotFound(format!(
            "邮件不存在或已删除: {}",
            request.message_id
        )));
    }
    get_mail_message(db, &request.message_id)
}

pub fn soft_delete_mail(
    db: &SqlCipherDb,
    request: &SoftDeleteMailRequest,
) -> RepoResult<SoftDeleteMailResponse> {
    validate_prefixed_id(&request.message_id, "message_id", 128)?;
    let deleted_at = if request.deleted {
        Some(now_millis())
    } else {
        None
    };
    let changes = db
        .conn()
        .execute(
            "UPDATE mail_messages SET deleted_at = ?1 WHERE id = ?2;",
            params![deleted_at, request.message_id],
        )
        .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
    if changes == 0 {
        return Err(RepoError::NotFound(format!(
            "邮件不存在: {}",
            request.message_id
        )));
    }
    Ok(SoftDeleteMailResponse {
        message_id: request.message_id.clone(),
        deleted_at,
        receipt: None,
    })
}

fn map_mail_list_item(row: &Row<'_>, now: i64) -> rusqlite::Result<MailMessageListItem> {
    let message = map_mail_at(row, 0)?;
    let otp_active = message.verification_code_ref.is_some()
        && message
            .verification_expires_at
            .map(|expires| expires > now)
            .unwrap_or(false);
    Ok(MailMessageListItem {
        channel_id: row.get(22)?,
        blocked_resource_count: row.get::<_, i64>(23)?.max(0) as u32,
        deleted_at: row.get(24)?,
        otp_active,
        otp_masked_hint: otp_active.then(|| SENSITIVE_MASK.to_string()),
        message,
    })
}

pub fn search_mail_messages(
    db: &SqlCipherDb,
    query: &MailSearchQuery,
    now: i64,
) -> RepoResult<Page<MailMessageListItem>> {
    let mut where_parts: Vec<String> = Vec::new();
    let mut filters: Vec<SqlValue> = Vec::new();
    if query.include_deleted != Some(true) {
        where_parts.push("m.deleted_at IS NULL".to_string());
    }
    if let Some(mailbox) = &query.mailbox_entity_id {
        validate_entity_id(mailbox)?;
        where_parts.push("m.mailbox_entity_id = ?".to_string());
        filters.push(SqlValue::Text(mailbox.clone()));
    }
    if let Some(channel_id) = &query.channel_id {
        validate_prefixed_id(channel_id, "channel_id", 128)?;
        where_parts.push("m.channel_id = ?".to_string());
        filters.push(SqlValue::Text(channel_id.clone()));
    }
    if let Some(link_status) = &query.link_status {
        where_parts.push("m.link_status = ?".to_string());
        filters.push(SqlValue::Text(enum_key(link_status)?));
    }
    if let Some(event_class) = &query.event_class {
        where_parts.push("m.event_class = ?".to_string());
        filters.push(SqlValue::Text(enum_key(event_class)?));
    } else if query.include_marketing != Some(true) {
        where_parts.push("m.event_class <> 'marketing'".to_string());
    }
    if let Some(search_text) = query.search_text.as_deref() {
        let trimmed = search_text.trim();
        if !trimmed.is_empty() {
            let escaped = format!("\"{}\"", trimmed.replace('"', "\"\""));
            where_parts.push(
                "m.rowid IN (SELECT rowid FROM mail_messages_fts WHERE mail_messages_fts MATCH ?)"
                    .to_string(),
            );
            filters.push(SqlValue::Text(escaped));
        }
    }
    if let Some(hours) = query.otp_within_hours {
        let threshold = now.saturating_sub((hours as i64).saturating_mul(3_600_000));
        where_parts.push(
            "m.verification_code_ref_json IS NOT NULL AND m.verification_expires_at > ? \
             AND m.received_at >= ?"
                .to_string(),
        );
        filters.push(SqlValue::Integer(now));
        filters.push(SqlValue::Integer(threshold));
    }
    if where_parts.is_empty() {
        where_parts.push("1 = 1".to_string());
    }
    let where_sql = where_parts.join(" AND ");
    let count_sql = format!("SELECT COUNT(*) FROM mail_messages m WHERE {where_sql};");
    let list_sql = format!(
        "SELECT {}, m.channel_id, m.blocked_resource_count, m.deleted_at \
         FROM mail_messages m WHERE {where_sql} ORDER BY m.received_at DESC, m.id ASC LIMIT ? OFFSET ?;",
        mail_message_columns_with_prefix("m.")
    );
    fetch_page(
        &db.conn(),
        &count_sql,
        &list_sql,
        &filters,
        &query.page,
        |row| map_mail_list_item(row, now),
    )
}

pub struct ActiveMailOtpRow {
    pub message_id: String,
    pub mailbox_entity_id: String,
    pub mailbox_address: String,
    pub from_address: Option<String>,
    pub from_name: Option<String>,
    pub cold_blob_id: String,
    pub received_at: i64,
    pub expires_at: i64,
}

pub fn get_active_mail_otp(
    db: &SqlCipherDb,
    mailbox_entity_id: Option<&str>,
    now: i64,
) -> RepoResult<Option<ActiveMailOtpRow>> {
    let conn = db.conn();
    let mut sql = String::from(
        "SELECT m.id, m.mailbox_entity_id, e.attributes_json, m.from_address, m.from_name, \
         json_extract(m.verification_code_ref_json, '$.cold_blob_id'), m.received_at, \
         m.verification_expires_at \
         FROM mail_messages m JOIN entities e ON e.id = m.mailbox_entity_id \
         WHERE m.deleted_at IS NULL AND m.verification_code_ref_json IS NOT NULL \
           AND m.verification_expires_at IS NOT NULL AND m.verification_expires_at > ?1",
    );
    if mailbox_entity_id.is_some() {
        sql.push_str(" AND m.mailbox_entity_id = ?2");
    }
    sql.push_str(" ORDER BY m.received_at DESC, m.id DESC LIMIT 1;");
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    let mapper = |row: &Row<'_>| -> rusqlite::Result<ActiveMailOtpRow> {
        let attributes_json: String = row.get(2)?;
        let attributes: EntityAttributes =
            serde_json::from_str(&attributes_json).map_err(|err| {
                rusqlite::Error::FromSqlConversionFailure(2, Type::Text, Box::new(err))
            })?;
        let address = match attributes {
            EntityAttributes::Email(email) => email.address,
            _ => String::new(),
        };
        let cold_blob_id: Option<String> = row.get(5)?;
        Ok(ActiveMailOtpRow {
            message_id: row.get(0)?,
            mailbox_entity_id: row.get(1)?,
            mailbox_address: address,
            from_address: row.get(3)?,
            from_name: row.get(4)?,
            cold_blob_id: cold_blob_id.unwrap_or_default(),
            received_at: row.get(6)?,
            expires_at: row.get(7)?,
        })
    };
    let row = if let Some(mailbox) = mailbox_entity_id {
        validate_entity_id(mailbox)?;
        stmt.query_row(params![now, mailbox], mapper).optional()
    } else {
        stmt.query_row(params![now], mapper).optional()
    }
    .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    Ok(row.filter(|row| !row.cold_blob_id.is_empty()))
}

fn blob_id_of(raw: Option<String>) -> Option<String> {
    let value: Value = serde_json::from_str(raw.as_deref()?).ok()?;
    value
        .get("blob_id")
        .or_else(|| value.get("cold_blob_id"))
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// 擦除已过期 OTP 的明文冷块（OTP / 原始 EML / 正文），保留并再次脱敏阅读副本。
///
/// 回收前先从 OTP 冷块取出验证码，对 `sanitized_html_ref` 做一次幂等全量擦除；
/// 即使历史上只擦除了首个候选码，过期回收后阅读副本也不会残留 OTP 明文。
pub fn purge_expired_otp(
    db: &SqlCipherDb,
    cold: &ColdStore,
    mailbox_entity_id: Option<&str>,
    now: i64,
) -> RepoResult<u32> {
    let conn = db.conn();
    let mut sql = String::from(
        "SELECT id, verification_code_ref_json, raw_eml_ref_json, body_text_ref_json, \
                sanitized_html_ref_json \
         FROM mail_messages WHERE verification_code_ref_json IS NOT NULL \
           AND verification_expires_at IS NOT NULL AND verification_expires_at <= ?1",
    );
    if mailbox_entity_id.is_some() {
        sql.push_str(" AND mailbox_entity_id = ?2");
    }
    sql.push(';');
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    let rows: Vec<(
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    )> = if let Some(mailbox) = mailbox_entity_id {
        validate_entity_id(mailbox)?;
        stmt.query_map(params![now, mailbox], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?
        .collect::<rusqlite::Result<Vec<_>>>()
    } else {
        stmt.query_map(params![now], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?
        .collect::<rusqlite::Result<Vec<_>>>()
    }
    .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    let mut purged = 0u32;
    for (message_id, otp_ref, raw_ref, body_ref, sanitized_ref) in rows {
        let otp_code = otp_ref
            .as_deref()
            .and_then(|raw| blob_id_of(Some(raw.to_string())))
            .and_then(|blob_id| {
                cold.open_salted_otp(&blob_id, &message_id)
                    .ok()
                    .flatten()
            });

        let mut replaced_sanitized: Option<(String, String)> = None;
        if let Some(raw) = sanitized_ref.as_deref() {
            if let Ok(reference) = serde_json::from_str::<ColdBlobRef>(raw) {
                if let Ok(bytes) = cold.get(&reference.blob_id) {
                    if let Ok(text) = String::from_utf8(bytes) {
                        let mut candidates =
                            crate::mail::extract::extract_otp_candidates("", &text);
                        if let Some(code) = otp_code.as_ref() {
                            let code_str = code.as_str().to_string();
                            if !candidates.contains(&code_str) {
                                candidates.push(code_str);
                            }
                        }
                        let redacted = crate::mail::extract::redact_otp_digits_many(
                            &text,
                            &candidates,
                        );
                        if redacted != text {
                            let new_ref = cold
                                .put(redacted.as_bytes(), Some("text/html; charset=utf-8"))
                                .map_err(RepoError::Storage)?;
                            let json = serde_json::to_string(&new_ref)
                                .map_err(|err| RepoError::Storage(err.to_string()))?;
                            replaced_sanitized =
                                Some((json, reference.blob_id.clone()));
                        }
                    }
                }
            }
        }

        for raw in [otp_ref, raw_ref, body_ref].into_iter().flatten() {
            if let Some(blob_id) = blob_id_of(Some(raw)) {
                cold.delete_blob(&blob_id).map_err(RepoError::Storage)?;
            }
        }
        conn.execute(
            "UPDATE mail_messages SET verification_code_ref_json = NULL, \
             verification_expires_at = NULL, raw_eml_ref_json = NULL, body_text_ref_json = NULL, \
             sanitized_html_ref_json = COALESCE(?2, sanitized_html_ref_json) \
             WHERE id = ?1;",
            params![
                message_id,
                replaced_sanitized.as_ref().map(|(json, _)| json.as_str())
            ],
        )
        .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
        if let Some((_, old_blob_id)) = replaced_sanitized {
            cold.delete_blob(&old_blob_id).map_err(RepoError::Storage)?;
        }
        purged = purged.saturating_add(1);
    }
    Ok(purged)
}

fn map_account_summary(
    conn: &Connection,
    row: &Row<'_>,
    relation_kind: &str,
) -> rusqlite::Result<crate::ipc::MailboxBoundAccountSummary> {
    let id: String = row.get(0)?;
    let entity_type: EntityType = serde_json::from_value(Value::String(row.get(2)?))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(2, Type::Text, Box::new(err)))?;
    let status: RiskStatus = serde_json::from_value(Value::String(row.get(3)?))
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(3, Type::Text, Box::new(err)))?;
    let risk_json: String = row.get(4)?;
    let propagation: Vec<RiskPropagation> = parse_json_required(risk_json)?;
    Ok(crate::ipc::MailboxBoundAccountSummary {
        group_ids: group_ids_for(conn, &id)?,
        entity_id: id,
        display_name: row.get(1)?,
        entity_type,
        status,
        risk_weight_max: max_risk(&propagation),
        updated_at: row.get(5)?,
        relation_kind: relation_kind.to_string(),
    })
}

fn collect_bound_accounts(
    conn: &Connection,
    mailbox_entity_id: &str,
) -> RepoResult<Vec<crate::ipc::MailboxBoundAccountSummary>> {
    let mut summaries = BTreeMap::new();
    let mailbox = email_attributes_for(conn, mailbox_entity_id)?;

    let mut stmt = conn
        .prepare(
            "SELECT x.id, x.display_name, x.entity_type, x.status, x.risk_json, x.updated_at, e.relation \
             FROM edges e JOIN entities x ON x.id = CASE WHEN e.from_entity_id = ?1 THEN e.to_entity_id ELSE e.from_entity_id END \
             WHERE (e.from_entity_id = ?1 OR e.to_entity_id = ?1) \
               AND x.entity_type IN ('platform_account', 'cloud_account') \
             ORDER BY x.updated_at DESC;",
        )
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    let rows = stmt
        .query_map(params![mailbox_entity_id], |row| {
            let relation: String = row.get(6)?;
            map_account_summary(conn, row, &format!("edge:{relation}"))
        })
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    for row in rows {
        let summary = row.map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
        summaries
            .entry(summary.entity_id.clone())
            .or_insert(summary);
    }

    let mut stmt = conn
        .prepare(
            "SELECT id, display_name, entity_type, status, risk_json, updated_at FROM entities \
             WHERE entity_type IN ('platform_account', 'cloud_account') \
               AND json_extract(attributes_json, '$.primary_email_id') = ?1;",
        )
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    let rows = stmt
        .query_map(params![mailbox_entity_id], |row| {
            map_account_summary(conn, row, "primary_email")
        })
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    for row in rows {
        let summary = row.map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
        summaries
            .entry(summary.entity_id.clone())
            .or_insert(summary);
    }

    if !mailbox.address.trim().is_empty() {
        let mut stmt = conn
            .prepare(
                "SELECT a.id FROM entities a WHERE a.entity_type = 'email' \
                 AND a.id <> ?1 AND json_extract(a.attributes_json, '$.recovery_email') = ?2;",
            )
            .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
        let recovery_ids: Vec<String> = stmt
            .query_map(params![mailbox_entity_id, mailbox.address], |row| {
                row.get(0)
            })
            .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
        for recovery_id in recovery_ids {
            let mut stmt = conn
                .prepare(
                    "SELECT id, display_name, entity_type, status, risk_json, updated_at FROM entities \
                     WHERE entity_type IN ('platform_account', 'cloud_account') \
                       AND json_extract(attributes_json, '$.primary_email_id') = ?1;",
                )
                .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
            let rows = stmt
                .query_map(params![recovery_id], |row| {
                    map_account_summary(conn, row, "recovery_email")
                })
                .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
            for row in rows {
                let summary = row.map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
                summaries
                    .entry(summary.entity_id.clone())
                    .or_insert(summary);
            }
        }
    }
    Ok(summaries.into_values().collect())
}

pub fn list_mailbox_accounts(
    db: &SqlCipherDb,
    mailbox_entity_id: Option<&str>,
) -> RepoResult<Vec<crate::ipc::MailboxBoundAccountSummary>> {
    let conn = db.conn();
    let mailbox_ids: Vec<String> = if let Some(id) = mailbox_entity_id {
        validate_entity_id(id)?;
        let _ = email_attributes_for(conn, id)?;
        vec![id.to_string()]
    } else {
        let mut stmt = conn
            .prepare(
                "SELECT mailbox_entity_id FROM mail_channels \
                 UNION SELECT mailbox_entity_id FROM mail_messages \
                 ORDER BY mailbox_entity_id;",
            )
            .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
        let ids = stmt
            .query_map([], |row| row.get(0))
            .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
        ids
    };
    let mut combined: BTreeMap<String, crate::ipc::MailboxBoundAccountSummary> = BTreeMap::new();
    for id in mailbox_ids {
        for summary in collect_bound_accounts(conn, &id)? {
            combined.entry(summary.entity_id.clone()).or_insert(summary);
        }
    }
    Ok(combined.into_values().collect())
}

pub fn create_appeal_from_mail(
    db: &SqlCipherDb,
    request: &crate::ipc::CreateAppealFromMailRequest,
) -> RepoResult<AppealLog> {
    validate_prefixed_id(&request.message_id, "message_id", 128)?;
    let (message, _, _, deleted_at, _) = load_mail_message_row(db.conn(), &request.message_id)?
        .ok_or_else(|| RepoError::NotFound(format!("邮件不存在: {}", request.message_id)))?;
    if deleted_at.is_some() {
        return Err(RepoError::NotFound("邮件已删除，无法创建申诉".to_string()));
    }
    let platform_entity_id = request
        .platform_entity_id
        .clone()
        .or_else(|| message.linked_platform_ids.first().cloned());
    if let Some(platform_id) = &platform_entity_id {
        ensure_entity_exists(db.conn(), platform_id)?;
    }
    let now = now_millis();
    let ticket_no = request.ticket_no.clone();
    let error_code = request.error_code.clone();
    let summary = request.summary.clone().or_else(|| {
        message
            .extracted_summary
            .as_ref()
            .and_then(|summary| summary.summary_text.clone())
            .or_else(|| Some(message.subject.clone()))
    });
    let appeal = AppealLog {
        id: new_id("apl")?,
        log_type: AppealLogType::Appeal,
        platform_entity_id,
        error_code,
        ticket_no,
        status: AppealStatus::Open,
        opened_at: now,
        closed_at: None,
        timeline: Vec::new(),
        template: None,
        sensitive_audit: false,
        related_usage_event_ids: Vec::new(),
        summary,
        notes: Some(format!("由邮件中枢创建：{}", request.message_id)),
        created_at: now,
    };
    let timeline_json = serde_json::to_string(&appeal.timeline)
        .map_err(|err| RepoError::Storage(err.to_string()))?;
    let template_json = match &appeal.template {
        Some(template) => Some(
            serde_json::to_string(template).map_err(|err| RepoError::Storage(err.to_string()))?,
        ),
        None => None,
    };
    let related_json = serde_json::to_string(&appeal.related_usage_event_ids)
        .map_err(|err| RepoError::Storage(err.to_string()))?;
    db.conn()
        .execute(
            "INSERT INTO appeal_logs (id, log_type, platform_entity_id, error_code, ticket_no, status, \
             opened_at, closed_at, timeline_json, template_json, sensitive_audit, \
             related_usage_event_ids_json, summary, notes, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0, ?11, ?12, ?13, ?14);",
            params![
                appeal.id,
                enum_key(&appeal.log_type)?,
                appeal.platform_entity_id,
                appeal.error_code,
                appeal.ticket_no,
                enum_key(&appeal.status)?,
                appeal.opened_at,
                appeal.closed_at,
                timeline_json,
                template_json,
                related_json,
                appeal.summary,
                appeal.notes,
                appeal.created_at,
            ],
        )
        .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
    Ok(appeal)
}

// ---------------------------------------------------------------------------
// Phase 2B · 白名单根 / 粉碎回执 / 粘贴暂存辅助
// ---------------------------------------------------------------------------

const SCAN_ROOT_COLUMNS: &str =
    "id, canonical_path, label, enabled, last_scanned_at, created_at, updated_at";
const SHRED_RECEIPT_COLUMNS: &str = "id, whitelist_root_id, canonical_path, volume_serial, \
    file_index_hi, file_index_lo, file_sha256, entity_id, cold_blob_id, status, created_at, \
    updated_at, shredded_at, error_message";

fn map_scan_root(row: &Row<'_>) -> rusqlite::Result<ScanWhitelistRoot> {
    Ok(ScanWhitelistRoot {
        id: row.get(0)?,
        canonical_path: row.get(1)?,
        label: row.get(2)?,
        enabled: row.get::<_, i64>(3)? != 0,
        last_scanned_at: row.get(4)?,
        created_at: row.get(5)?,
        updated_at: row.get(6)?,
    })
}

fn map_shred_receipt(row: &Row<'_>) -> rusqlite::Result<ShredReceipt> {
    Ok(ShredReceipt {
        id: row.get(0)?,
        whitelist_root_id: row.get(1)?,
        canonical_path: row.get(2)?,
        volume_serial: row.get::<_, i64>(3)?.max(0) as u64,
        file_index_hi: row.get::<_, i64>(4)?.max(0) as u64,
        file_index_lo: row.get::<_, i64>(5)?.max(0) as u64,
        file_sha256: row.get(6)?,
        entity_id: row.get(7)?,
        cold_blob_id: row.get(8)?,
        status: {
            let raw: String = row.get(9)?;
            serde_json::from_value(Value::String(raw)).map_err(|err| {
                rusqlite::Error::FromSqlConversionFailure(9, Type::Text, Box::new(err))
            })?
        },
        created_at: row.get(10)?,
        updated_at: row.get(11)?,
        shredded_at: row.get(12)?,
        error_message: row.get(13)?,
        recoverable_valid: true,
        invalid_reason: None,
    })
}

pub fn list_scan_whitelist_roots(db: &SqlCipherDb) -> RepoResult<Vec<ScanWhitelistRoot>> {
    let sql = format!("SELECT {SCAN_ROOT_COLUMNS} FROM scan_whitelist_roots ORDER BY created_at, id;");
    let mut stmt = db
        .conn()
        .prepare(&sql)
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    let rows = stmt
        .query_map([], map_scan_root)
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    let mut roots = Vec::new();
    for row in rows {
        roots.push(row.map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?);
    }
    Ok(roots)
}

pub fn get_scan_whitelist_root(
    db: &SqlCipherDb,
    root_id: &str,
) -> RepoResult<Option<ScanWhitelistRoot>> {
    validate_entity_id(root_id)?;
    let sql = format!("SELECT {SCAN_ROOT_COLUMNS} FROM scan_whitelist_roots WHERE id = ?1;");
    db.conn()
        .query_row(&sql, params![root_id], map_scan_root)
        .optional()
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))
}

pub fn add_scan_whitelist_root(
    db: &SqlCipherDb,
    canonical_path: &str,
    label: Option<&str>,
    now: i64,
) -> RepoResult<ScanWhitelistRoot> {
    let canonical_path = canonical_path.trim();
    if canonical_path.is_empty() || canonical_path.chars().count() > 4096 {
        return Err(RepoError::InvalidArgument(
            "白名单目录规范路径长度必须在 1..=4096 之间".to_string(),
        ));
    }
    if let Some(label) = label {
        if label.trim().is_empty() || label.chars().count() > 128 {
            return Err(RepoError::InvalidArgument(
                "白名单标签长度必须在 1..=128 之间".to_string(),
            ));
        }
    }
    let existing: Option<String> = db
        .conn()
        .query_row(
            "SELECT id FROM scan_whitelist_roots WHERE canonical_path = ?1;",
            params![canonical_path],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    if existing.is_some() {
        return Err(RepoError::Conflict(
            "该目录已在白名单中，禁止重复添加".to_string(),
        ));
    }
    let id = new_id("scanroot")?;
    db.conn()
        .execute(
            "INSERT INTO scan_whitelist_roots (id, canonical_path, label, enabled, last_scanned_at, \
             created_at, updated_at) VALUES (?1, ?2, ?3, 1, NULL, ?4, ?4);",
            params![id, canonical_path, label.map(str::trim), now],
        )
        .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
    get_scan_whitelist_root(db, &id)?.ok_or_else(|| {
        RepoError::Storage("白名单目录写入后回读失败".to_string())
    })
}

pub fn remove_scan_whitelist_root(db: &SqlCipherDb, root_id: &str) -> RepoResult<bool> {
    validate_entity_id(root_id)?;
    let references: i64 = db
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM shred_receipts WHERE whitelist_root_id = ?1;",
            params![root_id],
            |row| row.get(0),
        )
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    if references > 0 {
        return Err(RepoError::Conflict(format!(
            "白名单根仍被 {references} 条粉碎回执引用，禁止删除"
        )));
    }
    let affected = db
        .conn()
        .execute(
            "DELETE FROM scan_whitelist_roots WHERE id = ?1;",
            params![root_id],
        )
        .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
    Ok(affected > 0)
}

pub fn mark_scan_whitelist_roots_scanned(
    db: &SqlCipherDb,
    root_ids: &[String],
    now: i64,
) -> RepoResult<()> {
    for root_id in root_ids {
        validate_entity_id(root_id)?;
        db.conn()
            .execute(
                "UPDATE scan_whitelist_roots SET last_scanned_at = ?1, updated_at = ?1 \
                 WHERE id = ?2;",
                params![now, root_id],
            )
            .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
    }
    Ok(())
}

/// 仅对 `ready` 回执校验当前实体是否仍持有该冷块指针；不修改数据库。
pub fn enrich_shred_receipt_validity(
    db: &SqlCipherDb,
    receipt: &mut ShredReceipt,
) -> RepoResult<()> {
    if receipt.status != ShredReceiptStatus::Ready {
        return Ok(());
    }
    match entity_has_active_secret_blob(db, &receipt.entity_id, &receipt.cold_blob_id) {
        Ok(true) => {
            receipt.recoverable_valid = true;
            receipt.invalid_reason = None;
        }
        Ok(false) => {
            receipt.recoverable_valid = false;
            receipt.invalid_reason =
                Some("关联资产已更换或解绑冷块指针，禁止继续粉碎".to_string());
        }
        Err(RepoError::NotFound(_)) => {
            receipt.recoverable_valid = false;
            receipt.invalid_reason =
                Some("关联实体已不存在，无法确认冷块备份可恢复性".to_string());
        }
        Err(err) => return Err(err),
    }
    Ok(())
}

pub fn enrich_shred_receipts_validity(
    db: &SqlCipherDb,
    receipts: &mut [ShredReceipt],
) -> RepoResult<()> {
    for receipt in receipts {
        enrich_shred_receipt_validity(db, receipt)?;
    }
    Ok(())
}

pub fn list_shred_receipts(
    db: &SqlCipherDb,
    status: Option<ShredReceiptStatus>,
) -> RepoResult<Vec<ShredReceipt>> {
    let mut sql = format!("SELECT {SHRED_RECEIPT_COLUMNS} FROM shred_receipts");
    let mut filters: Vec<SqlValue> = Vec::new();
    if let Some(status) = status {
        sql.push_str(" WHERE status = ?1");
        filters.push(SqlValue::Text(enum_key(&status)?));
    }
    sql.push_str(" ORDER BY created_at DESC, id;");
    let mut stmt = db
        .conn()
        .prepare(&sql)
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    let rows = stmt
        .query_map(params_from_iter(filters.iter()), map_shred_receipt)
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    let mut receipts = Vec::new();
    for row in rows {
        receipts.push(row.map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?);
    }
    enrich_shred_receipts_validity(db, &mut receipts)?;
    Ok(receipts)
}

pub fn get_shred_receipt(
    db: &SqlCipherDb,
    receipt_id: &str,
) -> RepoResult<Option<ShredReceipt>> {
    validate_entity_id(receipt_id)?;
    let sql = format!("SELECT {SHRED_RECEIPT_COLUMNS} FROM shred_receipts WHERE id = ?1;");
    db.conn()
        .query_row(&sql, params![receipt_id], map_shred_receipt)
        .optional()
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))
}

/// 原子单次领取：只有 `ready` 且 SHA-256 匹配的回执才能进入 `shredding`。
pub fn claim_shred_receipt(
    db: &SqlCipherDb,
    receipt_id: &str,
    file_sha256: &str,
    now: i64,
) -> RepoResult<usize> {
    validate_entity_id(receipt_id)?;
    if file_sha256.len() != 64 || !file_sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(RepoError::InvalidArgument(
            "file_sha256 必须是 64 位十六进制".to_string(),
        ));
    }
    db.conn()
        .execute(
            "UPDATE shred_receipts SET status = 'shredding', updated_at = ?1 \
             WHERE id = ?2 AND status = 'ready' AND file_sha256 = ?3;",
            params![now, receipt_id, file_sha256],
        )
        .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))
}

pub fn finish_shred_receipt(
    db: &SqlCipherDb,
    receipt_id: &str,
    status: ShredReceiptStatus,
    error_message: Option<&str>,
    now: i64,
) -> RepoResult<ShredReceipt> {
    validate_entity_id(receipt_id)?;
    if !matches!(
        status,
        ShredReceiptStatus::Shredded | ShredReceiptStatus::ShredFailed
    ) {
        return Err(RepoError::InvalidArgument(
            "粉碎结束状态只允许 shredded / shred_failed".to_string(),
        ));
    }
    let shredded_at = matches!(status, ShredReceiptStatus::Shredded).then_some(now);
    let changes = db
        .conn()
        .execute(
            "UPDATE shred_receipts SET status = ?1, updated_at = ?2, shredded_at = ?3, \
             error_message = ?4 WHERE id = ?5 AND status = 'shredding';",
            params![
                enum_key(&status)?,
                now,
                shredded_at,
                error_message.map(|value| value.chars().take(512).collect::<String>()),
                receipt_id
            ],
        )
        .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
    if changes == 0 {
        return Err(RepoError::Conflict(
            "粉碎回执已不再处于 shredding，拒绝陈旧线程覆盖终态".to_string(),
        ));
    }
    get_shred_receipt(db, receipt_id)?.ok_or_else(|| {
        RepoError::Storage("粉碎回执更新后回读失败".to_string())
    })
}

/// 会话重开时将上次进程/锁屏中断遗留的 `shredding` 统一落为 `shred_failed`。
/// 绝不自动重试：磁盘是否已部分覆写不可证明，必须由用户重新扫描并确认。
pub fn fail_orphaned_shredding_receipts(
    db: &SqlCipherDb,
    reason: &str,
    now: i64,
) -> RepoResult<usize> {
    let reason: String = reason.chars().take(512).collect();
    db.conn()
        .execute(
            "UPDATE shred_receipts SET status = 'shred_failed', error_message = ?1, \
             updated_at = ?2 WHERE status = 'shredding';",
            params![reason, now],
        )
        .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))
}

pub fn entity_exists_for_shred(db: &SqlCipherDb, entity_id: &str) -> RepoResult<bool> {
    validate_entity_id(entity_id)?;
    let exists: i64 = db
        .conn()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM entities WHERE id = ?1);",
            params![entity_id],
            |row| row.get(0),
        )
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    Ok(exists != 0)
}

fn collect_active_secret_ref_blob_ids(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            if map.contains_key("kind") {
                if let Some(Value::String(blob_id)) = map.get("cold_blob_id") {
                    out.push(blob_id.clone());
                }
            }
            for child in map.values() {
                collect_active_secret_ref_blob_ids(child, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_active_secret_ref_blob_ids(item, out);
            }
        }
        _ => {}
    }
}

/// 仅从实体当前 `attributes_json` 中提取活跃 `SecretRef.cold_blob_id`，
/// 明确忽略 `field_history` 中的历史引用。
pub fn entity_active_secret_blob_ids(
    db: &SqlCipherDb,
    entity_id: &str,
) -> RepoResult<Vec<String>> {
    validate_entity_id(entity_id)?;
    let attributes_json: String = db
        .conn()
        .query_row(
            "SELECT attributes_json FROM entities WHERE id = ?1;",
            params![entity_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?
        .ok_or_else(|| RepoError::NotFound(format!("实体不存在: {entity_id}")))?;
    let attributes: EntityAttributes = serde_json::from_str(&attributes_json)
        .map_err(|err| RepoError::Storage(format!("实体 attributes_json 解析失败: {err}")))?;
    let value = serde_json::to_value(&attributes)
        .map_err(|err| RepoError::Storage(format!("实体属性序列化失败: {err}")))?;
    let mut ids = Vec::new();
    collect_active_secret_ref_blob_ids(&value, &mut ids);
    Ok(ids)
}

pub fn entity_has_active_secret_blob(
    db: &SqlCipherDb,
    entity_id: &str,
    cold_blob_id: &str,
) -> RepoResult<bool> {
    Ok(entity_active_secret_blob_ids(db, entity_id)?
        .iter()
        .any(|blob_id| blob_id == cold_blob_id))
}

/// 判断文件是否已在待审绑定或粉碎回执中出现（path + sha256 双匹配）。
pub fn is_file_already_staged(
    db: &SqlCipherDb,
    canonical_path: &str,
    file_sha256: &str,
) -> RepoResult<bool> {
    let in_receipts: i64 = db
        .conn()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM shred_receipts WHERE canonical_path = ?1 \
             AND file_sha256 = ?2);",
            params![canonical_path, file_sha256],
            |row| row.get(0),
        )
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    if in_receipts != 0 {
        return Ok(true);
    }
    let mut stmt = db
        .conn()
        .prepare("SELECT value FROM _meta WHERE key LIKE 'shred_pending:%';")
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
    for row in rows {
        let raw = row.map_err(|err| RepoError::Db(DbError::Query(err.to_string())))?;
        let Ok(value) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let path_matches = value
            .get("canonical_path")
            .and_then(Value::as_str)
            .is_some_and(|path| path == canonical_path);
        let sha_matches = value
            .get("file_sha256")
            .and_then(Value::as_str)
            .is_some_and(|sha| sha == file_sha256);
        if path_matches && sha_matches {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
#[path = "repo_tests.rs"]
mod tests;

#[cfg(test)]
mod batch1_policy_tests {
    use super::*;

    #[test]
    fn worker_endpoint_requires_public_https_443() {
        assert!(validate_worker_endpoint_url("https://mail-worker.example.com/feed").is_ok());
        for bad in [
            "http://mail-worker.example.com/feed",
            "https://mail-worker.example.com:8443/feed",
            "https://127.0.0.1/feed",
            "https://169.254.169.254/latest",
            "https://localhost/feed",
            "https://worker.local/feed",
            "https://worker.internal/feed",
            "https://user@mail-worker.example.com/feed",
            "https://mail-worker.example.com/feed#frag",
        ] {
            assert!(
                validate_worker_endpoint_url(bad).is_err(),
                "should reject {bad}"
            );
        }
    }

    #[test]
    fn egress_private_ip_block_is_mandatory_for_worker_and_images() {
        assert!(egress_policy_check(true, true).is_ok());
        assert!(egress_policy_check(false, true).is_err());
        assert!(egress_policy_check(false, false).is_ok());
    }

    #[test]
    fn oauth_redirect_allows_https_or_ipv4_loopback_only() {
        assert!(validate_mail_oauth_redirect_uri("https://app.example.com/cb").is_ok());
        assert!(validate_mail_oauth_redirect_uri("http://127.0.0.1:43821/cb").is_ok());
        for bad in [
            "http://evil.example.com/cb",
            "http://127.0.0.1.evil.com/cb",
            "file:///tmp/cb",
            "javascript:alert(1)",
            "https://app.example.com/cb\r\nX: y",
        ] {
            assert!(
                validate_mail_oauth_redirect_uri(bad).is_err(),
                "should reject {bad}"
            );
        }
    }
}

#[cfg(test)]
mod p2b_storage_tests {
    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    struct Harness {
        dir: std::path::PathBuf,
        db: SqlCipherDb,
    }

    impl Harness {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "anchor-vault-p2b-repo-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let mut db = SqlCipherDb::open(&dir.join("vault.db"), &[4u8; 32]).unwrap();
            db.initialize().unwrap();
            Self { dir, db }
        }

        fn insert_entity(&self) {
            self.db
                .conn()
                .execute(
                    "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, \
                     created_at, updated_at) VALUES ('ent_shred', 'email', 'shred@example.com', \
                     'normal', '{\"kind\":\"email\",\"address\":\"shred@example.com\"}', 1, 1);",
                    [],
                )
                .unwrap();
        }

        fn set_entity_attributes(&self, entity_id: &str, attributes: &Value) {
            self.db
                .conn()
                .execute(
                    "UPDATE entities SET attributes_json = ?1 WHERE id = ?2;",
                    params![attributes.to_string(), entity_id],
                )
                .unwrap();
        }

        fn insert_history_blob_ref(&self, entity_id: &str, blob_id: &str) {
            self.db
                .conn()
                .execute(
                    "INSERT INTO field_history (id, entity_id, field_path, old_value_ref_json, \
                     change_source, actor, changed_at) \
                     VALUES ('hist_fix', ?1, 'attributes.totp_secret_ref', ?2, 'manual_edit', 'human', 1);",
                    params![
                        entity_id,
                        serde_json::json!({"kind": "totp_secret", "cold_blob_id": blob_id})
                            .to_string()
                    ],
                )
                .unwrap();
        }

        fn insert_mail_channel(&self, channel_id: &str, cred_version: u64) {
            self.db
                .conn()
                .execute(
                    "INSERT INTO mail_channels (id, mailbox_entity_id, protocol, tls_mode, folder, \
                     last_uid, sync_status, cache_days, channel_version, cred_format_version, \
                     cred_version, reauth_required, oauth_client_id, oauth_redirect_uri, \
                     created_at, updated_at) \
                     VALUES (?1, 'ent_shred', 'gmail_oauth2', 'implicit_tls', 'INBOX', 0, 'idle', \
                     30, 1, 1, ?2, 0, 'client', 'http://127.0.0.1:43821/cb', 1, 1);",
                    params![channel_id, cred_version as i64],
                )
                .unwrap();
        }

        fn insert_receipt(&self, root_id: &str) -> String {
            let receipt_id = "shred_test".to_string();
            self.db
                .conn()
                .execute(
                    "INSERT INTO shred_receipts (id, whitelist_root_id, canonical_path, \
                     volume_serial, file_index_hi, file_index_lo, file_sha256, entity_id, \
                     cold_blob_id, status, created_at, updated_at, shredded_at, error_message) \
                     VALUES (?1, ?2, 'C:\\whitelist\\secret.env', 10, 20, 30, ?3, 'ent_shred', \
                     ?3, 'ready', 1, 1, NULL, NULL);",
                    params![receipt_id, root_id, SHA],
                )
                .unwrap();
            receipt_id
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn shred_receipt_claim_is_single_use_and_finish_is_honest() {
        let harness = Harness::new("claim");
        let root = add_scan_whitelist_root(&harness.db, r"C:\whitelist", None, 1).unwrap();
        harness.insert_entity();
        let receipt_id = harness.insert_receipt(&root.id);

        assert_eq!(
            claim_shred_receipt(&harness.db, &receipt_id, SHA, 10).unwrap(),
            1
        );
        assert_eq!(
            claim_shred_receipt(&harness.db, &receipt_id, SHA, 11).unwrap(),
            0,
            "第二次领取必须被原子单次约束拒绝"
        );
        assert_eq!(
            get_shred_receipt(&harness.db, &receipt_id)
                .unwrap()
                .unwrap()
                .status,
            ShredReceiptStatus::Shredding
        );
        let finished = finish_shred_receipt(
            &harness.db,
            &receipt_id,
            ShredReceiptStatus::Shredded,
            None,
            12,
        )
        .unwrap();
        assert_eq!(finished.status, ShredReceiptStatus::Shredded);
        assert_eq!(finished.shredded_at, Some(12));
        assert!(finished.error_message.is_none());
    }

    #[test]
    fn root_with_receipts_cannot_be_removed_until_receipts_are_cleared() {
        let harness = Harness::new("remove");
        let root = add_scan_whitelist_root(&harness.db, r"C:\whitelist", None, 1).unwrap();
        harness.insert_entity();
        let receipt_id = harness.insert_receipt(&root.id);
        let err = remove_scan_whitelist_root(&harness.db, &root.id).unwrap_err();
        assert!(matches!(err, RepoError::Conflict(_)));
        harness
            .db
            .conn()
            .execute("DELETE FROM shred_receipts WHERE id = ?1;", params![receipt_id])
            .unwrap();
        assert!(remove_scan_whitelist_root(&harness.db, &root.id).unwrap());
        assert!(get_scan_whitelist_root(&harness.db, &root.id)
            .unwrap()
            .is_none());
    }

    #[test]
    fn already_staged_matches_receipt_and_pending_binding() {
        let harness = Harness::new("staged");
        let root = add_scan_whitelist_root(&harness.db, r"C:\whitelist", None, 1).unwrap();
        harness.insert_entity();
        harness.insert_receipt(&root.id);
        assert!(is_file_already_staged(
            &harness.db,
            r"C:\whitelist\secret.env",
            SHA
        )
        .unwrap());
        assert!(!is_file_already_staged(
            &harness.db,
            r"C:\whitelist\other.env",
            SHA
        )
        .unwrap());

        let pending = serde_json::json!({
            "whitelist_root_id": root.id,
            "canonical_path": r"C:\whitelist\pending.env",
            "volume_serial": 1,
            "file_index_hi": 2,
            "file_index_lo": 3,
            "file_sha256": SHA,
            "cold_blob_id": SHA,
        });
        harness
            .db
            .conn()
            .execute(
                "INSERT INTO _meta (key, value) VALUES ('shred_pending:stage_x:item_y', ?1);",
                params![pending.to_string()],
            )
            .unwrap();
        assert!(is_file_already_staged(
            &harness.db,
            r"C:\whitelist\pending.env",
            SHA
        )
        .unwrap());
    }

    #[test]
    fn reauth_mark_cas_is_strictly_version_scoped() {
        let harness = Harness::new("reauth-cas");
        harness.insert_entity();
        harness.insert_mail_channel("mch_fix", 2);

        assert_eq!(
            mark_mail_channel_reauth_required_cas(&harness.db, "mch_fix", 2).unwrap(),
            1
        );
        assert!(
            get_mail_channel_record(&harness.db, "mch_fix")
                .unwrap()
                .reauth_required
        );

        harness
            .db
            .conn()
            .execute(
                "UPDATE mail_channels SET reauth_required = 0, updated_at = 1 WHERE id = 'mch_fix';",
                [],
            )
            .unwrap();
        assert_eq!(
            mark_mail_channel_reauth_required_cas(&harness.db, "mch_fix", 1).unwrap(),
            0
        );
        assert!(
            !get_mail_channel_record(&harness.db, "mch_fix")
                .unwrap()
                .reauth_required,
            "陈旧 cred_version 绝不允许误标新凭据"
        );
    }

    #[test]
    fn orphaned_shredding_receipts_fail_closed_and_never_retry() {
        let harness = Harness::new("orphan");
        let root = add_scan_whitelist_root(&harness.db, r"C:\whitelist", None, 1).unwrap();
        harness.insert_entity();
        let receipt_id = harness.insert_receipt(&root.id);
        assert_eq!(
            claim_shred_receipt(&harness.db, &receipt_id, SHA, 10).unwrap(),
            1
        );
        assert_eq!(
            fail_orphaned_shredding_receipts(
                &harness.db,
                "SHRED_INTERRUPTED_BY_LOCK_OR_CRASH",
                20,
            )
            .unwrap(),
            1
        );
        let receipt = get_shred_receipt(&harness.db, &receipt_id)
            .unwrap()
            .unwrap();
        assert_eq!(receipt.status, ShredReceiptStatus::ShredFailed);
        assert_eq!(
            receipt.error_message.as_deref(),
            Some("SHRED_INTERRUPTED_BY_LOCK_OR_CRASH")
        );
        assert_eq!(
            fail_orphaned_shredding_receipts(
                &harness.db,
                "SHRED_INTERRUPTED_BY_LOCK_OR_CRASH",
                21,
            )
            .unwrap(),
            0,
            "只允许收口一次"
        );
        assert_eq!(
            claim_shred_receipt(&harness.db, &receipt_id, SHA, 30).unwrap(),
            0,
            "shred_failed 回执绝不允许再次领取自动重试"
        );
    }

    #[test]
    fn finish_shred_receipt_rejects_stale_overwrite_after_terminal_state() {
        let harness = Harness::new("finish-stale");
        let root = add_scan_whitelist_root(&harness.db, r"C:\whitelist", None, 1).unwrap();
        harness.insert_entity();
        let receipt_id = harness.insert_receipt(&root.id);
        assert_eq!(
            claim_shred_receipt(&harness.db, &receipt_id, SHA, 10).unwrap(),
            1
        );
        let finished = finish_shred_receipt(
            &harness.db,
            &receipt_id,
            ShredReceiptStatus::Shredded,
            None,
            11,
        )
        .unwrap();
        assert_eq!(finished.status, ShredReceiptStatus::Shredded);
        let err = finish_shred_receipt(
            &harness.db,
            &receipt_id,
            ShredReceiptStatus::ShredFailed,
            Some("late"),
            12,
        )
        .unwrap_err();
        assert!(matches!(err, RepoError::Conflict(_)));
        assert_eq!(
            get_shred_receipt(&harness.db, &receipt_id)
                .unwrap()
                .unwrap()
                .status,
            ShredReceiptStatus::Shredded
        );
    }

    #[test]
    fn active_secret_blob_lookup_ignores_field_history() {
        let harness = Harness::new("active-secret");
        harness.insert_entity();
        harness.set_entity_attributes(
            "ent_shred",
            &serde_json::json!({
                "kind": "email",
                "address": "shred@example.com",
                "totp_secret_ref": {
                    "kind": "totp_secret",
                    "cold_blob_id": "new_blob"
                }
            }),
        );
        harness.insert_history_blob_ref("ent_shred", "old_blob");
        assert_eq!(
            entity_active_secret_blob_ids(&harness.db, "ent_shred").unwrap(),
            vec!["new_blob".to_string()]
        );
        assert!(entity_has_active_secret_blob(&harness.db, "ent_shred", "new_blob").unwrap());
        assert!(
            !entity_has_active_secret_blob(&harness.db, "ent_shred", "old_blob").unwrap(),
            "field_history 中的旧冷块不得视为活跃凭据"
        );
    }
}
