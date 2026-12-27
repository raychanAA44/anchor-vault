use super::*;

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
        "SELECT id, entity_type, display_name, region_code, status, risk_json, updated_at, attributes_json \
         FROM entities WHERE {where_sql} ORDER BY updated_at DESC, id ASC LIMIT ? OFFSET ?;"
    );
    let conn = db.conn();
    fetch_page(&conn, &count_sql, &list_sql, &filters, &query.page, |row| {
        let mut summary = map_entity_summary(&conn, row)?;
        let attributes_json: String = row.get(7)?;
        let (has_totp, primary_ref) = summary_meta_from_attributes_json(&attributes_json);
        summary.has_totp = has_totp;
        summary.primary_ref = primary_ref;
        Ok(summary)
    })
}

fn trimmed_non_empty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

fn secret_ref_present(reference: Option<&SecretRef>) -> bool {
    reference.is_some_and(|item| !item.cold_blob_id.trim().is_empty())
}

fn last4_digits(raw: &str) -> Option<String> {
    let digits: Vec<char> = raw.chars().filter(|ch| ch.is_ascii_digit()).collect();
    if digits.len() < 4 {
        return None;
    }
    let tail: String = digits[digits.len() - 4..].iter().collect();
    Some(format!("•••• {tail}"))
}

/// 仅抽取非敏摘要：TOTP 存在位 + 登录标识 / 网址域 / 末 4 位摘要，绝不返回冷块指针或密料。
fn entity_summary_meta(attributes: &EntityAttributes) -> (bool, Option<String>) {
    match attributes {
        EntityAttributes::PlatformAccount(account) => (
            secret_ref_present(account.totp_secret_ref.as_ref()),
            trimmed_non_empty(account.handle.as_deref()).or_else(|| {
                account
                    .login_url
                    .as_deref()
                    .and_then(crate::core::native_messaging::normalize_domain)
            }),
        ),
        EntityAttributes::Email(mailbox) => (
            secret_ref_present(mailbox.totp_secret_ref.as_ref()),
            trimmed_non_empty(Some(mailbox.address.as_str())),
        ),
        EntityAttributes::CloudAccount(account) => (
            false,
            trimmed_non_empty(account.account_id.as_deref()).or_else(|| {
                crate::core::native_messaging::normalize_domain(&account.console_url)
            }),
        ),
        EntityAttributes::Card(card) => (
            false,
            trimmed_non_empty(Some(card.last4.as_str())).map(|last4| format!("•••• {last4}")),
        ),
        EntityAttributes::Phone(phone) => (false, last4_digits(&phone.number_digits)),
        EntityAttributes::ProxyNode(node) => (
            false,
            match (trimmed_non_empty(node.host.as_deref()), node.port) {
                (Some(host), Some(port)) => Some(format!("{host}:{port}")),
                (Some(host), None) => Some(host),
                (None, _) => None,
            },
        ),
        EntityAttributes::SshKey(key) => (
            false,
            trimmed_non_empty(Some(key.fingerprint.as_str()))
                .or_else(|| trimmed_non_empty(key.comment.as_deref())),
        ),
        EntityAttributes::BrowserContainer(container) => (
            false,
            trimmed_non_empty(container.profile_hint.as_deref())
                .or_else(|| trimmed_non_empty(Some(container.label.as_str()))),
        ),
        EntityAttributes::Identity(_) | EntityAttributes::Address(_) => (false, None),
    }
}

fn summary_meta_from_attributes_json(raw: &str) -> (bool, Option<String>) {
    match serde_json::from_str::<EntityAttributes>(raw) {
        Ok(attributes) => entity_summary_meta(&attributes),
        Err(_) => (false, None),
    }
}

pub(super) fn escape_like(input: &str) -> String {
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
pub(super) fn entity_current_password_refs(entity: &Entity) -> Vec<&SecretRef> {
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
pub(super) fn entity_all_password_refs(entity: &Entity) -> Vec<&SecretRef> {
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

pub(super) fn password_hmac_of_ref(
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

pub(super) fn insert_password_fingerprint_ignore(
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

pub(super) fn upsert_password_fingerprint(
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
pub(super) fn check_and_record_password_fingerprint(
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

/// 冲突裁决/状态迁移后同步刷新单个实体的 `entity_current` 密码指纹；
/// 允许用户显式保留冲突或手动填入的密码，不因跨实体同密码而阻断裁决。
pub(crate) fn refresh_entity_current_password_fingerprints(
    conn: &Connection,
    cold: &ColdStore,
    entity: &Entity,
    pwd_key: &PwdHmacKey,
) -> RepoResult<()> {
    conn.execute(
        "DELETE FROM password_fingerprints WHERE entity_id = ?1 AND source_kind = 'entity_current';",
        params![entity.id],
    )
    .map_err(|err| RepoError::Db(DbError::Exec(err.to_string())))?;
    for reference in entity_current_password_refs(entity) {
        let hmac_hex = password_hmac_of_ref(cold, reference, pwd_key)?;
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

pub(super) fn password_blob_from_ref_json(field_path: &str, raw: Option<&str>) -> Option<String> {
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

pub(super) fn upsert_entity_inner(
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

pub(super) fn apply_rollback(entity: &mut Entity, entry: &FieldHistoryEntry) -> RepoResult<()> {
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

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::core::storage::sqlcipher::SqlCipherDb;
    use crate::ipc::{EntityQuery, EntitySummary, PageRequest};

    struct TempDb {
        dir: PathBuf,
        db: SqlCipherDb,
    }

    impl TempDb {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "anchor-vault-entities-meta-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let mut db = SqlCipherDb::open(&dir.join("vault.db"), &[9u8; 32]).unwrap();
            db.initialize().unwrap();
            Self { dir, db }
        }

        fn insert(&self, id: &str, entity_type: &str, name: &str, attrs_json: &str) {
            self.db
                .conn()
                .execute(
                    "INSERT INTO entities (id, entity_type, display_name, region_code, status, \
                     attributes_json, risk_json, tags_json, created_at, updated_at) \
                     VALUES (?1, ?2, ?3, 'US', 'normal', ?4, '[]', '[]', 1760000000000, 1760000000000);",
                    rusqlite::params![id, entity_type, name, attrs_json],
                )
                .unwrap();
        }
    }

    impl Drop for TempDb {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn list_all(db: &SqlCipherDb) -> Page<EntitySummary> {
        list_entities(
            db,
            &EntityQuery {
                entity_type: None,
                group_id: None,
                region_code: None,
                status: None,
                text: None,
                include_archived: None,
                only_archived: None,
                page: PageRequest {
                    limit: 50,
                    cursor: None,
                },
            },
        )
        .unwrap()
    }

    #[test]
    fn list_entities_populates_non_sensitive_summary_meta() {
        let temp = TempDb::new("meta");
        temp.insert(
            "ent_platform",
            "platform_account",
            "Example Platform",
            r#"{"kind":"platform_account","platform_name":"Example Platform","service_type":"social_custom","handle":"alice@example.com","login_url":"https://accounts.example.com/login","totp_secret_ref":{"kind":"totp_secret","cold_blob_id":"blob_totp_secret_123"}}"#,
        );
        temp.insert(
            "ent_platform_domain",
            "platform_account",
            "Domain Platform",
            r#"{"kind":"platform_account","platform_name":"Domain Platform","service_type":"cloud_servers","login_url":"https://cloud.example.net/login"}"#,
        );
        temp.insert(
            "ent_email",
            "email",
            "Mailbox",
            r#"{"kind":"email","address":"mailbox@example.com"}"#,
        );
        temp.insert(
            "ent_card",
            "card",
            "Visa",
            r#"{"kind":"card","brand":"visa","last4":"4242","billing_address_id":"ent_addr"}"#,
        );
        temp.insert(
            "ent_phone",
            "phone",
            "Phone",
            r#"{"kind":"phone","country_code":"+1","number_digits":"4155551234"}"#,
        );

        let page = list_all(&temp.db);
        let by_id = |id: &str| page.items.iter().find(|item| item.id == id).unwrap();

        let platform = by_id("ent_platform");
        assert!(platform.has_totp);
        assert_eq!(platform.primary_ref.as_deref(), Some("alice@example.com"));

        let domain = by_id("ent_platform_domain");
        assert!(!domain.has_totp);
        assert_eq!(domain.primary_ref.as_deref(), Some("cloud.example.net"));

        let email = by_id("ent_email");
        assert!(!email.has_totp);
        assert_eq!(email.primary_ref.as_deref(), Some("mailbox@example.com"));

        let card = by_id("ent_card");
        assert!(!card.has_totp);
        assert_eq!(card.primary_ref.as_deref(), Some("•••• 4242"));

        let phone = by_id("ent_phone");
        assert!(!phone.has_totp);
        assert_eq!(phone.primary_ref.as_deref(), Some("•••• 1234"));

        let serialized = serde_json::to_string(&page).unwrap();
        for forbidden in [
            "blob_totp_secret_123",
            "cold_blob_id",
            "totp_secret_ref",
            "password",
            "4242 4242",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "EntitySummary 响应不得泄漏敏感密料/指针: {forbidden}"
            );
        }
        assert!(serialized.contains("\"has_totp\":true"));
    }

    #[test]
    fn entity_summary_legacy_json_defaults_new_meta_fields() {
        let legacy = r#"{"id":"ent_legacy","entity_type":"platform_account","display_name":"Legacy","region_code":"US","status":"normal","group_ids":["grp_1"],"risk_weight_max":0.0,"updated_at":1760000000000}"#;
        let parsed: EntitySummary = serde_json::from_str(legacy).unwrap();
        assert!(!parsed.has_totp);
        assert_eq!(parsed.primary_ref, None);

        let serialized = serde_json::to_string(&parsed).unwrap();
        assert!(serialized.contains("\"has_totp\":false"));
        assert!(!serialized.contains("primary_ref"));
    }

    #[test]
    fn summary_meta_ignores_invalid_or_empty_totp_refs() {
        let invalid = summary_meta_from_attributes_json("not-json");
        assert_eq!(invalid, (false, None));

        let empty_ref = r#"{"kind":"email","address":"empty@example.com","totp_secret_ref":{"kind":"totp_secret","cold_blob_id":"   "}}"#;
        assert_eq!(summary_meta_from_attributes_json(empty_ref), (false, Some("empty@example.com".to_string())));
    }
}
