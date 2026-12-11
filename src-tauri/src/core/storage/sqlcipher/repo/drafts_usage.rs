use super::*;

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

// ---------------------------------------------------------------------------
// 注册草稿与提交
// ---------------------------------------------------------------------------

pub(super) const DRAFT_MASK_PLACEHOLDERS: &[&str] = &["••••••", "***", "[REDACTED]"];

/// 草稿敏感键名闸口：密码/卡号/PIN/TOTP/恢复码等只允许冷块指针 + 固定遮码。
pub(super) fn is_sensitive_draft_key(key: &str) -> bool {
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

pub(super) fn validate_registration_draft_fields(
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

pub(super) fn draft_from_request(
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

pub(super) fn upsert_draft_row(conn: &Connection, draft: &RegistrationDraft) -> RepoResult<()> {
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

pub(super) fn address_snapshot_from_entity(entity: &Entity, now: i64) -> Option<RegistrationAddressData> {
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

pub(super) struct RegistrationAddressData {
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

pub(super) fn temp_asset_entity(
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

pub(super) fn edge_relation_for_asset(asset_type: &crate::core::entities::AssetType) -> EdgeRelation {
    use crate::core::entities::AssetType;
    match asset_type {
        AssetType::Email | AssetType::Phone | AssetType::Identity => EdgeRelation::RegisteredWith,
        AssetType::Card | AssetType::BillingAddress => EdgeRelation::BilledTo,
        AssetType::IpContainer => EdgeRelation::BoundTo,
    }
}

pub(super) fn insert_ip_snapshot_row(conn: &Connection, snapshot: &IpSnapshot) -> RepoResult<()> {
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

pub(crate) const REGISTRATION_WAIVER_HOLD_MS: u64 = 650;

pub(crate) fn validate_waiver_tokens(
    tokens: &[crate::ipc::RegistrationWaiverToken],
) -> RepoResult<()> {
    for token in tokens {
        let kind = token.kind.trim();
        if kind.is_empty() {
            return Err(RepoError::Forbidden(
                "高危豁免凭证 kind 不能为空".to_string(),
            ));
        }
        if token.hold_ms < REGISTRATION_WAIVER_HOLD_MS {
            return Err(RepoError::Forbidden(format!(
                "高危豁免长按时长不足：{}ms < {}ms（kind={kind}）",
                token.hold_ms, REGISTRATION_WAIVER_HOLD_MS
            )));
        }
    }
    Ok(())
}

fn has_valid_waiver(
    tokens: &[crate::ipc::RegistrationWaiverToken],
    accepted_kinds: &[&str],
) -> bool {
    tokens.iter().any(|token| {
        token.hold_ms >= REGISTRATION_WAIVER_HOLD_MS
            && accepted_kinds
                .iter()
                .any(|expected| token.kind.trim().eq_ignore_ascii_case(expected))
    })
}

fn civil_year_month_from_unix_ms(unix_ms: i64) -> (u16, u8) {
    let days = unix_ms.div_euclid(86_400_000);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = (y + if m <= 2 { 1 } else { 0 }).clamp(1970, u16::MAX as i64) as u16;
    (year, m as u8)
}

fn is_card_expired(card: &crate::core::entities::CardAttributes, now_ms: i64) -> bool {
    if matches!(
        card.status,
        Some(crate::core::entities::CardStatus::Cancelled)
    ) {
        return true;
    }
    let (cur_year, cur_month) = civil_year_month_from_unix_ms(now_ms);
    match (card.expiry_year, card.expiry_month) {
        (Some(year), Some(month)) => (year, month) < (cur_year, cur_month),
        (Some(year), None) => year < cur_year,
        _ => false,
    }
}

fn registration_block_error(ipc_forbidden_on_block: bool, message: String) -> RepoError {
    if ipc_forbidden_on_block {
        RepoError::Forbidden(message)
    } else {
        RepoError::Conflict(message)
    }
}

pub(super) fn enforce_registration_risk(
    conn: &Connection,
    draft: &RegistrationDraft,
    request: &CommitRegistrationRequest,
    now: i64,
    ipc_forbidden_on_block: bool,
) -> RepoResult<()> {
    validate_waiver_tokens(&request.waiver_tokens)?;

    let duplicate_waived = has_valid_waiver(
        &request.waiver_tokens,
        &["same_platform_duplicate", "duplicate_platform", "same_platform"],
    );
    let expired_card_waived = has_valid_waiver(
        &request.waiver_tokens,
        &["expired_card", "card_expired"],
    );
    let cross_group_waived = has_valid_waiver(
        &request.waiver_tokens,
        &["cross_group", "cross_profile", "cross_group_conflict"],
    );
    let voip_waived = has_valid_waiver(
        &request.waiver_tokens,
        &["voip_phone_blocked", "voip_hard_block", "voip_phone", "voip"],
    );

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
            if !duplicate_waived {
                return Err(registration_block_error(
                    ipc_forbidden_on_block,
                    format!(
                        "同平台重复：已存在平台账号 {existing_id}（{}），需 hold_ms >= {}ms 豁免",
                        draft.target_platform_name, REGISTRATION_WAIVER_HOLD_MS
                    ),
                ));
            }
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
        if let EntityAttributes::Card(card) = &entity.attributes {
            if is_card_expired(card, now) && !expired_card_waived {
                return Err(registration_block_error(
                    ipc_forbidden_on_block,
                    format!(
                        "过期卡阻断：支付卡 {asset_id} 已过期或已作废，需 hold_ms >= {}ms 豁免",
                        REGISTRATION_WAIVER_HOLD_MS
                    ),
                ));
            }
        }
        if let EntityAttributes::Phone(phone) = &entity.attributes {
            if phone.line_type == Some(crate::core::entities::LineType::Voip) && !voip_waived {
                return Err(registration_block_error(
                    ipc_forbidden_on_block,
                    format!(
                        "VoIP 号码硬阻断：手机号 {asset_id} 为 VoIP 线路，需 hold_ms >= {}ms 豁免",
                        REGISTRATION_WAIVER_HOLD_MS
                    ),
                ));
            }
        }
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
        let mut hard_reasons = Vec::new();
        let mut waivable_block_reasons = Vec::new();

        for candidate in &preflight.candidates {
            if candidate.tier != crate::ipc::RiskSeverityTier::Err {
                continue;
            }
            let is_tainted = candidate
                .reasons
                .iter()
                .any(|reason| reason.contains("自身封禁") || reason.contains("传导污染"));
            let has_duplicate = candidate
                .reasons
                .iter()
                .any(|reason| reason.starts_with("已注册/绑定目标平台 "));
            let has_cross = candidate.cross_group_conflict;

            if is_tainted {
                hard_reasons.extend(candidate.reasons.clone());
                continue;
            }
            let mut unresolved = false;
            if has_cross && !cross_group_waived {
                waivable_block_reasons.push(format!(
                    "跨组冲突：候选实体 {} 与目标分组存在隔离分组冲突，需 hold_ms >= {}ms 豁免",
                    candidate.entity_id, REGISTRATION_WAIVER_HOLD_MS
                ));
                unresolved = true;
            }
            if has_duplicate && !duplicate_waived {
                waivable_block_reasons.push(format!(
                    "同平台撞车：候选实体 {} 已绑定目标平台 {}，需 hold_ms >= {}ms 豁免",
                    candidate.entity_id, draft.target_platform_name, REGISTRATION_WAIVER_HOLD_MS
                ));
                unresolved = true;
            }
            if !unresolved && !has_cross && !has_duplicate {
                hard_reasons.extend(candidate.reasons.clone());
            }
        }

        for reason in &preflight.blocked_reasons {
            if reason.ends_with("存在跨隔离组硬冲突") {
                if !cross_group_waived {
                    waivable_block_reasons.push(reason.clone());
                }
            } else {
                hard_reasons.push(reason.clone());
            }
        }

        hard_reasons.sort();
        hard_reasons.dedup();
        if !hard_reasons.is_empty() {
            return Err(RepoError::Conflict(format!(
                "注册预检硬阻断: {}",
                hard_reasons.join("；")
            )));
        }

        waivable_block_reasons.sort();
        waivable_block_reasons.dedup();
        if !waivable_block_reasons.is_empty() {
            return Err(registration_block_error(
                ipc_forbidden_on_block,
                format!("注册预检硬阻断: {}", waivable_block_reasons.join("；")),
            ));
        }
    }
    Ok(())
}

pub(super) fn draft_secret_ref(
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

#[allow(dead_code)] // 保留既有测试与兼容调用签名；命令层统一走 `commit_registration_for_ipc`。
pub fn commit_registration(
    db: &SqlCipherDb,
    cold: &ColdStore,
    request: &CommitRegistrationRequest,
) -> RepoResult<CommitRegistrationResponse> {
    commit_registration_inner(db, cold, request, None, false)
}

/// 带 `password-hmac/v1` 事务内防撞库复核的注册提交入口（内部调用与兼容测试保持 `Conflict` 语义）。
#[allow(dead_code)]
pub fn commit_registration_with_pwd_hmac(
    db: &SqlCipherDb,
    cold: &ColdStore,
    request: &CommitRegistrationRequest,
    pwd_key: &PwdHmacKey,
) -> RepoResult<CommitRegistrationResponse> {
    commit_registration_inner(db, cold, request, Some(pwd_key), false)
}

/// `vault_commit_registration` IPC 入口：阻断级冲突缺少有效豁免或 `hold_ms < 650` 一律返回 `Forbidden`。
pub fn commit_registration_for_ipc(
    db: &SqlCipherDb,
    cold: &ColdStore,
    request: &CommitRegistrationRequest,
    pwd_key: &PwdHmacKey,
) -> RepoResult<CommitRegistrationResponse> {
    commit_registration_inner(db, cold, request, Some(pwd_key), true)
}

pub(super) fn commit_registration_inner(
    db: &SqlCipherDb,
    cold: &ColdStore,
    request: &CommitRegistrationRequest,
    pwd_key: Option<&PwdHmacKey>,
    ipc_forbidden_on_block: bool,
) -> RepoResult<CommitRegistrationResponse> {
    validate_entity_id(&request.draft_id)?;
    validate_waiver_tokens(&request.waiver_tokens)?;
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
    enforce_registration_risk(&tx, &draft, request, now, ipc_forbidden_on_block)?;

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

pub(super) fn get_registration_draft_in_conn(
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
