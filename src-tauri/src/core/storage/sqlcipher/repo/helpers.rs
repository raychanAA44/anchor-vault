use super::*;

// ---------------------------------------------------------------------------
// 通用辅助
// ---------------------------------------------------------------------------

pub(super) fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub(super) fn new_id(prefix: &str) -> RepoResult<String> {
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

pub(super) fn validate_prefixed_id(value: &str, label: &str, max_len: usize) -> RepoResult<()> {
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

pub(super) fn validate_entity_id(value: &str) -> RepoResult<()> {
    validate_prefixed_id(value, "entity_id", 128)
}

pub(super) fn validate_group_id(value: &str) -> RepoResult<()> {
    validate_prefixed_id(value, "group_id", 64)
}

pub(super) fn validate_region_code(value: &str) -> RepoResult<()> {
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

pub(super) fn enum_key<T: Serialize>(value: &T) -> RepoResult<String> {
    match serde_json::to_value(value).map_err(|err| RepoError::Storage(err.to_string()))? {
        Value::String(text) => Ok(text),
        other => Err(RepoError::Storage(format!("枚举序列化异常: {other}"))),
    }
}

pub(super) fn page_limit(page: &PageRequest) -> usize {
    (page.limit as usize).clamp(1, PAGE_MAX)
}

pub(super) fn page_offset(page: &PageRequest) -> RepoResult<usize> {
    match page.cursor.as_deref() {
        None => Ok(0),
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| RepoError::InvalidArgument("分页游标必须是十进制偏移量".to_string())),
    }
}

pub(super) fn fetch_page<T>(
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

pub(super) fn parse_json_text<T: DeserializeOwned>(raw: Option<String>) -> rusqlite::Result<Option<T>> {
    match raw {
        None => Ok(None),
        Some(text) => serde_json::from_str(&text)
            .map(Some)
            .map_err(|err| rusqlite::Error::FromSqlConversionFailure(0, Type::Text, Box::new(err))),
    }
}

pub(super) fn parse_json_required<T: DeserializeOwned>(raw: String) -> rusqlite::Result<T> {
    serde_json::from_str(&raw)
        .map_err(|err| rusqlite::Error::FromSqlConversionFailure(0, Type::Text, Box::new(err)))
}

pub(super) fn to_json<T: Serialize>(value: &T) -> RepoResult<String> {
    serde_json::to_string(value).map_err(|err| RepoError::Storage(err.to_string()))
}

pub(super) fn max_risk(propagation: &[RiskPropagation]) -> f64 {
    propagation
        .iter()
        .fold(0.0_f64, |acc, item| acc.max(item.weight))
}

pub(super) fn group_ids_for(conn: &Connection, entity_id: &str) -> rusqlite::Result<Vec<String>> {
    let mut stmt = conn
        .prepare("SELECT group_id FROM entity_groups WHERE entity_id = ?1 ORDER BY group_id;")
        .map_err(|err| rusqlite::Error::ToSqlConversionFailure(Box::new(err)))?;
    let rows = stmt
        .query_map(params![entity_id], |row| row.get::<_, String>(0))
        .map_err(|err| rusqlite::Error::ToSqlConversionFailure(Box::new(err)))?;
    rows.collect()
}

pub(super) fn ensure_entity_exists(conn: &Connection, entity_id: &str) -> RepoResult<()> {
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

pub(super) fn ensure_group_row(conn: &Connection, group_id: &str, now: i64) -> RepoResult<()> {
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

pub(super) const ENTITY_COLUMNS: &str =
    "id, entity_type, display_name, region_code, status, risk_json, tags_json, \
     attributes_json, created_at, updated_at, archived_at";

/// 将 `mail_channels` 单一真源只读投影到 `EmailAttributes.mail_channel`。
/// 绝不回写 `entities.attributes_json`，也不修改 `entities.updated_at`。
pub(super) fn project_mail_channel(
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

pub(super) fn map_entity(conn: &Connection, row: &Row<'_>) -> rusqlite::Result<Entity> {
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

pub(super) fn load_entity_by_id(conn: &Connection, entity_id: &str) -> RepoResult<Option<Entity>> {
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

pub(super) const EDGE_COLUMNS: &str =
    "id, from_entity_id, to_entity_id, relation, group_id, first_seen_at, last_seen_at, metadata_json, risk_json, created_at";

pub(super) fn map_edge(row: &Row<'_>) -> rusqlite::Result<Edge> {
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

pub(super) fn load_edge_by_id(conn: &Connection, edge_id: &str) -> RepoResult<Option<Edge>> {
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

pub(super) fn map_entity_summary(conn: &Connection, row: &Row<'_>) -> rusqlite::Result<EntitySummary> {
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
        has_totp: false,
        primary_ref: None,
    })
}

pub(super) fn map_mail(row: &Row<'_>) -> rusqlite::Result<MailMessage> {
    map_mail_at(row, 0)
}

pub(super) fn map_mail_at(row: &Row<'_>, base: usize) -> rusqlite::Result<MailMessage> {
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

pub(super) fn map_ip(row: &Row<'_>) -> rusqlite::Result<IpSnapshot> {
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

pub(super) fn map_usage(row: &Row<'_>) -> rusqlite::Result<UsageEvent> {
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

pub(super) fn map_history(row: &Row<'_>) -> rusqlite::Result<FieldHistoryEntry> {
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

pub(super) fn map_appeal(row: &Row<'_>) -> rusqlite::Result<AppealLog> {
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

pub(super) fn map_draft(row: &Row<'_>) -> rusqlite::Result<RegistrationDraft> {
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

pub(super) fn map_group(row: &Row<'_>) -> rusqlite::Result<Group> {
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
// 写事务基础设施
// ---------------------------------------------------------------------------

pub(super) fn begin(db: &SqlCipherDb) -> RepoResult<rusqlite::Transaction<'_>> {
    db.conn()
        .unchecked_transaction()
        .map_err(|err| RepoError::Db(DbError::Exec(format!("开启写事务失败: {err}"))))
}

pub(super) fn commit(tx: rusqlite::Transaction<'_>) -> RepoResult<()> {
    tx.commit()
        .map_err(|err| RepoError::Db(DbError::Exec(format!("提交写事务失败: {err}"))))
}

pub(super) fn mask_text(value: &str) -> String {
    value.chars().take(256).collect()
}

pub(super) fn mask_json(value: &Value) -> String {
    mask_text(&value.to_string())
}

pub(super) fn is_sensitive_attribute(key: &str) -> bool {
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

pub(super) fn value_has_secret_pointer(value: &Value) -> bool {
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

pub(super) fn collect_blob_ids(value: &Value, out: &mut Vec<String>) {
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

pub(super) fn cold_refs_for(cold: &ColdStore, value: &Value) -> (Option<ColdBlobRef>, Option<ColdBlobRef>) {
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

pub(super) fn kind_for_field(field_path: &str) -> SecretKind {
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

pub(super) fn insert_history_row(conn: &Connection, entry: &FieldHistoryEntry) -> RepoResult<()> {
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

pub(super) fn upsert_entity_row(conn: &Connection, entity: &Entity) -> RepoResult<()> {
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

pub(super) fn replace_entity_groups(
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

pub(super) fn insert_edge_row(conn: &Connection, edge: &Edge) -> RepoResult<()> {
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

pub(super) fn normalize_group_ids(conn: &Connection, group_ids: &mut Vec<String>, now: i64) -> RepoResult<()> {
    let mut seen = BTreeSet::new();
    group_ids.retain(|id| seen.insert(id.clone()));
    for group_id in group_ids.iter() {
        ensure_group_row(conn, group_id, now)?;
    }
    Ok(())
}

pub(super) fn validate_card_billing(conn: &Connection, attributes: &EntityAttributes) -> RepoResult<()> {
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

pub(super) fn fill_address_fingerprint(attributes: &mut EntityAttributes) {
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

pub(super) fn history_for_entity_update(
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
