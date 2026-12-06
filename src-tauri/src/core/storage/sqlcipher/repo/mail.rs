use super::*;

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
// Phase 2A：邮箱通道单一真源 + 邮件检索 / OTP / 发现
// ---------------------------------------------------------------------------

pub(super) const MAIL_CHANNEL_COLUMNS: &str = "id, mailbox_entity_id, protocol, host, port, tls_mode, \
     username, credential_ref_json, proxy_node_id, folder, uidvalidity, last_uid, sync_status, \
     last_sync_at, last_error, cache_days, channel_version, cred_format_version, cred_version, \
     reauth_required, oauth_client_id, oauth_redirect_uri, worker_endpoint_url, created_at, updated_at";

pub(super) const MAIL_MESSAGE_COLUMNS: &str = "id, mailbox_entity_id, remote_uid, folder, from_address, \
     from_name, to_addresses_json, subject, event_class, received_at, extracted_summary_json, \
     verification_code_ref_json, verification_expires_at, raw_eml_ref_json, body_text_ref_json, \
     attachments_json, link_status, linked_platform_ids_json, risk_flags_json, is_read, \
     labels_json, created_at";

pub(super) fn map_mail_channel(row: &Row<'_>) -> rusqlite::Result<MailChannelRecord> {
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

pub(super) fn email_attributes_for(conn: &Connection, entity_id: &str) -> RepoResult<EmailAttributes> {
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

pub(super) fn proxy_node_info(conn: &Connection, proxy_id: &str) -> RepoResult<Option<(String, bool)>> {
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

pub(super) fn egress_policy_check(egress_private_ip_blocked: bool, required: bool) -> Result<(), String> {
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

pub(super) fn bound_account_count(conn: &Connection, mailbox_entity_id: &str) -> RepoResult<u64> {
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

pub(super) fn build_mail_channel_view(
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

pub(super) fn load_mail_channel_by_id(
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

pub(super) fn worker_endpoint_host(endpoint: &str) -> Option<String> {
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

pub(super) fn upsert_mail_channel_inner(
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

pub(super) fn mail_message_columns_with_prefix(prefix: &str) -> String {
    MAIL_MESSAGE_COLUMNS
        .split(',')
        .map(|column| format!("{prefix}{}", column.trim()))
        .collect::<Vec<_>>()
        .join(", ")
}

pub(super) fn load_mail_message_row(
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

pub(super) fn map_mail_list_item(row: &Row<'_>, now: i64) -> rusqlite::Result<MailMessageListItem> {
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

pub(super) fn blob_id_of(raw: Option<String>) -> Option<String> {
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

pub(super) fn map_account_summary(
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

pub(super) fn collect_bound_accounts(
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
