//! DB-24 / ADV-16 · Agentic Spend Guard 轨 B（纯本地事前护栏 + 幂等防重放 + 审计联动）。
//!
//! 冻结边界：
//! * 砍除自建 Stripe SPT 发卡端（`execution_mode = virtual_card` 一律拒绝），仅实现轨 B
//!   `browser_autofill` 非敏授权回执 + 可选待核销账单草稿；
//! * 锁屏 / 全防窥态（`PRIVACY_MASK_BLOCKED`）、重复 `idempotency_key`、非法公网 `https://`
//!   商户来源、命中黑名单 / 未命中白名单、超单笔或当日累计限额一律 Fail-Closed 硬拒；
//! * 审批放行同步写入 `audit_chain_events`，表结构与审计摘要均零明文 PAN / CVV 字段。

use rusqlite::{params, Connection, ErrorCode, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::core::audit_chain::append_audit_event;
use crate::core::crypto;
use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::{IpcError, IpcErrorCode};

pub const SPEND_IDEMPOTENCY_REPLAY: &str = "SPEND_IDEMPOTENCY_REPLAY";
pub const SPEND_MERCHANT_NOT_ALLOWED: &str = "SPEND_MERCHANT_NOT_ALLOWED";
pub const SPEND_LIMIT_EXCEEDED: &str = "SPEND_LIMIT_EXCEEDED";
pub const SPEND_PRIVACY_MASK_BLOCKED: &str = "PRIVACY_MASK_BLOCKED";
pub const SPEND_LIMITS_NOT_CONFIGURED: &str = "SPEND_LIMITS_NOT_CONFIGURED";
pub const SPEND_TRACK_B_ONLY: &str = "SPEND_TRACK_B_ONLY";
pub const SPEND_REQUEST_EXPIRED: &str = "SPEND_REQUEST_EXPIRED";
pub const SPEND_REQUEST_ALREADY_RESOLVED: &str = "SPEND_REQUEST_ALREADY_RESOLVED";
pub const SPEND_CURRENCY_MISMATCH: &str = "SPEND_CURRENCY_MISMATCH";
pub const SPEND_LIMITS_ID: &str = "global";
pub const DEFAULT_SPEND_REQUEST_TTL_MS: i64 = 15 * 60 * 1000;
pub const DAY_MS: i64 = 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpendExecutionMode {
    BrowserAutofill,
    VirtualCard,
}

impl SpendExecutionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            SpendExecutionMode::BrowserAutofill => "browser_autofill",
            SpendExecutionMode::VirtualCard => "virtual_card",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpendResolveDecision {
    Approve,
    Reject,
}

/// 运行态门禁快照：锁屏或全防窥态任一命中即 Fail-Closed。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendGateContext {
    pub vault_locked: bool,
    pub privacy_mask_full: bool,
}

impl SpendGateContext {
    pub fn unlocked() -> Self {
        Self {
            vault_locked: false,
            privacy_mask_full: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendGuardLimits {
    pub single_tx_limit_minor: i64,
    pub daily_limit_minor: i64,
    pub currency: String,
    pub allowed_merchant_origins: Vec<String>,
    pub blocked_merchant_origins: Vec<String>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendGuardLimitsInput {
    pub single_tx_limit_minor: i64,
    pub daily_limit_minor: i64,
    pub currency: String,
    pub allowed_merchant_origins: Vec<String>,
    pub blocked_merchant_origins: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendRequestInput {
    pub idempotency_key: String,
    pub actor_id: String,
    pub payment_entity_id: Option<String>,
    pub merchant_name: String,
    pub merchant_origin: String,
    pub amount_minor: i64,
    pub currency: String,
    pub recurring_interval: Option<String>,
    pub execution_mode: SpendExecutionMode,
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendRequestRecord {
    pub id: String,
    pub idempotency_key: String,
    pub actor_id: String,
    pub payment_entity_id: Option<String>,
    pub merchant_name: String,
    pub merchant_origin: String,
    pub amount_minor: i64,
    pub currency: String,
    pub recurring_interval: Option<String>,
    pub execution_mode: String,
    pub status: String,
    pub expires_at: Option<i64>,
    pub created_at: i64,
    pub resolved_at: Option<i64>,
}

/// 轨 B（`browser_autofill`）非敏授权回执：绝不含 PAN / CVV / 完整卡号。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendAuthorizationReceipt {
    pub receipt_id: String,
    pub request_id: String,
    pub execution_mode: String,
    pub merchant_name: String,
    pub merchant_origin: String,
    pub amount_minor: i64,
    pub currency: String,
    pub approved_by: String,
    pub approved_at: i64,
    pub payment_entity_id: Option<String>,
    pub contains_card_data: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendReconciliationBill {
    pub bill_id: String,
    pub spend_request_id: String,
    pub merchant_name: String,
    pub merchant_origin: String,
    pub amount_minor: i64,
    pub currency: String,
    pub status: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendResolveOutcome {
    pub request: SpendRequestRecord,
    pub receipt: Option<SpendAuthorizationReceipt>,
    pub reconciliation_bill: Option<SpendReconciliationBill>,
    pub audit_seq: u64,
    pub audit_entry_hash: String,
}

fn validation_error(message: impl Into<String>, detail: impl Into<String>) -> IpcError {
    IpcError {
        code: IpcErrorCode::ValidationFailed,
        message: message.into(),
        detail: Some(detail.into()),
    }
}

fn forbidden_error(message: impl Into<String>, detail: impl Into<String>) -> IpcError {
    IpcError {
        code: IpcErrorCode::Forbidden,
        message: message.into(),
        detail: Some(detail.into()),
    }
}

fn storage_error(context: &str, err: impl std::fmt::Display) -> IpcError {
    IpcError::storage(format!("{context}: {err}"))
}

fn merchant_not_allowed(reason: &str) -> IpcError {
    forbidden_error(
        format!("商户来源被 Spend Guard 拒绝: {reason}"),
        format!("{SPEND_MERCHANT_NOT_ALLOWED}; reason={reason}"),
    )
}

fn limit_exceeded(reason: &str) -> IpcError {
    forbidden_error(
        format!("超过 Spend Guard 本地限额: {reason}"),
        format!("{SPEND_LIMIT_EXCEEDED}; reason={reason}"),
    )
}

/// 事前门禁：锁屏 → `CryptoLocked`；全防窥态 → `ValidationFailed` + `PRIVACY_MASK_BLOCKED`。
pub fn enforce_spend_gate(gate: &SpendGateContext) -> Result<(), IpcError> {
    if gate.vault_locked {
        return Err(IpcError::crypto_locked(
            "金库已锁定，Spend Guard 一律 Fail-Closed 拒绝",
        ));
    }
    if gate.privacy_mask_full {
        return Err(validation_error(
            "全防窥态下禁止提交或放行 Spend Guard 请求",
            format!(
                "{SPEND_PRIVACY_MASK_BLOCKED}; sensitive_action=spend_guard; masking_mode=full"
            ),
        ));
    }
    Ok(())
}

fn parse_public_https_origin(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("origin_empty");
    }
    if trimmed.len() > 255 {
        return Err("origin_too_long");
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("origin_contains_whitespace");
    }
    let Some(scheme_end) = trimmed.find("://") else {
        return Err("origin_missing_scheme");
    };
    if !trimmed[..scheme_end].eq_ignore_ascii_case("https") {
        return Err("scheme_not_https");
    }
    let rest = &trimmed[scheme_end + 3..];
    if rest.is_empty() {
        return Err("origin_missing_host");
    }
    if rest
        .chars()
        .any(|c| matches!(c, '/' | '?' | '#' | '@' | '\\'))
    {
        return Err("origin_must_be_bare_origin");
    }
    let (host_raw, port_raw) = if rest.starts_with('[') {
        return Err("ip_literal_not_allowed");
    } else if let Some(idx) = rest.rfind(':') {
        if rest[..idx].contains(':') {
            return Err("origin_malformed_host");
        }
        (&rest[..idx], Some(&rest[idx + 1..]))
    } else {
        (rest, None)
    };
    if host_raw.is_empty() || host_raw.len() > 253 {
        return Err("host_length_invalid");
    }
    let host = host_raw.to_ascii_lowercase();
    if host.ends_with('.') {
        return Err("host_trailing_dot");
    }
    let reject_hosts = ["localhost", "local", "internal", "home", "lan", "arpa"];
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".home")
        || host.ends_with(".lan")
        || host.ends_with(".localdomain")
        || reject_hosts.contains(&host.as_str())
    {
        return Err("host_not_public");
    }
    if !host.contains('.') {
        return Err("host_not_public_fqdn");
    }
    // 拒绝 IPv4 字面量（全数字标签或含 IPv4 形状）。
    if host.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return Err("ip_literal_not_allowed");
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return Err("host_not_public_fqdn");
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err("host_label_invalid");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("host_label_invalid");
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("host_label_invalid");
        }
    }
    let tld = labels[labels.len() - 1];
    if tld.len() < 2 || !(tld.bytes().all(|b| b.is_ascii_alphabetic()) || tld.starts_with("xn--")) {
        return Err("host_tld_invalid");
    }
    let mut normalized = format!("https://{host}");
    if let Some(port_text) = port_raw {
        if port_text.is_empty() || port_text.len() > 5 || !port_text.bytes().all(|b| b.is_ascii_digit()) {
            return Err("port_invalid");
        }
        let port: u32 = port_text.parse().map_err(|_| "port_invalid")?;
        if port == 0 || port > 65535 {
            return Err("port_invalid");
        }
        if port != 443 {
            normalized.push_str(&format!(":{port}"));
        }
    }
    Ok(normalized)
}

/// 归一化并校验公网 `https://` 商户 Origin（拒绝私有域 / IP / 路径 / 查询串 / 用户信息）。
pub fn normalize_public_https_origin(raw: &str) -> Result<String, IpcError> {
    parse_public_https_origin(raw).map_err(merchant_not_allowed)
}

fn normalize_currency(raw: &str) -> Result<String, IpcError> {
    let upper = raw.trim().to_ascii_uppercase();
    if upper.len() != 3 || !upper.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(validation_error(
            "currency 需为 ISO-4217 三位字母代码",
            "SPEND_CURRENCY_INVALID",
        ));
    }
    Ok(upper)
}

fn normalize_origin_list_for_config(raw: &[String]) -> Result<Vec<String>, IpcError> {
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        let normalized = parse_public_https_origin(entry).map_err(|reason| {
            validation_error(
                format!("商户 Origin 配置非法 ({reason})"),
                format!("SPEND_MERCHANT_ORIGIN_INVALID; reason={reason}"),
            )
        })?;
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    Ok(out)
}

fn map_limits_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<(i64, i64, String, String, String, i64)> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
    ))
}

fn get_limits_conn(conn: &Connection) -> Result<Option<SpendGuardLimits>, IpcError> {
    let raw = conn
        .query_row(
            "SELECT single_tx_limit_minor, daily_limit_minor, currency, \
             allowed_merchant_origins_json, blocked_merchant_origins_json, updated_at \
             FROM spend_guard_limits WHERE id = ?1;",
            params![SPEND_LIMITS_ID],
            map_limits_row,
        )
        .optional()
        .map_err(|err| storage_error("读取 Spend Guard 限额配置失败", err))?;
    let Some((single, daily, currency, allowed_json, blocked_json, updated_at)) = raw else {
        return Ok(None);
    };
    let allowed: Vec<String> = serde_json::from_str(&allowed_json)
        .map_err(|err| storage_error("解析允许商户白名单失败", err))?;
    let blocked: Vec<String> = serde_json::from_str(&blocked_json)
        .map_err(|err| storage_error("解析禁止商户黑名单失败", err))?;
    Ok(Some(SpendGuardLimits {
        single_tx_limit_minor: single,
        daily_limit_minor: daily,
        currency,
        allowed_merchant_origins: allowed,
        blocked_merchant_origins: blocked,
        updated_at,
    }))
}

/// 读取当前 Spend Guard 限额配置（未配置返回 `None`，由提交入口 Fail-Closed 拒单）。
pub fn get_spend_limits(db: &SqlCipherDb) -> Result<Option<SpendGuardLimits>, IpcError> {
    get_limits_conn(db.conn())
}

/// 写入/更新 Spend Guard 限额与商户白黑名单（全部 Origin 归一化为裸 `https://host[:port]`）。
pub fn set_spend_guard_limits(
    db: &SqlCipherDb,
    input: &SpendGuardLimitsInput,
    now_ms: i64,
) -> Result<SpendGuardLimits, IpcError> {
    if input.single_tx_limit_minor < 0 || input.daily_limit_minor < 0 {
        return Err(validation_error(
            "限额不得为负数",
            "SPEND_LIMIT_NEGATIVE",
        ));
    }
    let currency = normalize_currency(&input.currency)?;
    let allowed = normalize_origin_list_for_config(&input.allowed_merchant_origins)?;
    let blocked = normalize_origin_list_for_config(&input.blocked_merchant_origins)?;
    let allowed_json = serde_json::to_string(&allowed)
        .map_err(|err| storage_error("序列化允许商户白名单失败", err))?;
    let blocked_json = serde_json::to_string(&blocked)
        .map_err(|err| storage_error("序列化禁止商户黑名单失败", err))?;
    db.conn()
        .execute(
            "INSERT INTO spend_guard_limits (id, single_tx_limit_minor, daily_limit_minor, \
             currency, allowed_merchant_origins_json, blocked_merchant_origins_json, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
             ON CONFLICT(id) DO UPDATE SET \
             single_tx_limit_minor = excluded.single_tx_limit_minor, \
             daily_limit_minor = excluded.daily_limit_minor, \
             currency = excluded.currency, \
             allowed_merchant_origins_json = excluded.allowed_merchant_origins_json, \
             blocked_merchant_origins_json = excluded.blocked_merchant_origins_json, \
             updated_at = excluded.updated_at;",
            params![
                SPEND_LIMITS_ID,
                input.single_tx_limit_minor,
                input.daily_limit_minor,
                currency,
                allowed_json,
                blocked_json,
                now_ms
            ],
        )
        .map_err(|err| storage_error("写入 Spend Guard 限额配置失败", err))?;
    Ok(SpendGuardLimits {
        single_tx_limit_minor: input.single_tx_limit_minor,
        daily_limit_minor: input.daily_limit_minor,
        currency,
        allowed_merchant_origins: allowed,
        blocked_merchant_origins: blocked,
        updated_at: now_ms,
    })
}

fn random_id(prefix: &str) -> Result<String, IpcError> {
    let bytes = crypto::random_bytes::<16>()
        .map_err(|err| IpcError::storage(format!("安全随机数不可用: {err}")))?;
    Ok(format!("{prefix}_{}", crypto::hex_encode(&bytes)))
}

const REQUEST_COLUMNS: &str = "id, idempotency_key, actor_id, payment_entity_id, merchant_name, \
merchant_origin, amount_minor, currency, recurring_interval, execution_mode, status, \
expires_at, created_at, resolved_at";

fn map_request_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SpendRequestRecord> {
    Ok(SpendRequestRecord {
        id: row.get(0)?,
        idempotency_key: row.get(1)?,
        actor_id: row.get(2)?,
        payment_entity_id: row.get(3)?,
        merchant_name: row.get(4)?,
        merchant_origin: row.get(5)?,
        amount_minor: row.get(6)?,
        currency: row.get(7)?,
        recurring_interval: row.get(8)?,
        execution_mode: row.get(9)?,
        status: row.get(10)?,
        expires_at: row.get(11)?,
        created_at: row.get(12)?,
        resolved_at: row.get(13)?,
    })
}

fn load_request(conn: &Connection, request_id: &str) -> Result<Option<SpendRequestRecord>, IpcError> {
    conn.query_row(
        &format!("SELECT {REQUEST_COLUMNS} FROM spend_requests WHERE id = ?1;"),
        params![request_id],
        map_request_row,
    )
    .optional()
    .map_err(|err| storage_error("读取 Spend 请求失败", err))
}

fn daily_used_minor(
    conn: &Connection,
    currency: &str,
    now_ms: i64,
    exclude_request_id: Option<&str>,
) -> Result<i64, IpcError> {
    let day_start = now_ms.div_euclid(DAY_MS) * DAY_MS;
    let day_end = day_start + DAY_MS;
    conn.query_row(
        "SELECT COALESCE(SUM(amount_minor), 0) FROM spend_requests \
         WHERE status IN ('approved', 'consumed') AND currency = ?1 \
           AND created_at >= ?2 AND created_at < ?3 \
           AND (?4 IS NULL OR id <> ?4);",
        params![currency, day_start, day_end, exclude_request_id],
        |row| row.get::<_, i64>(0),
    )
    .map_err(|err| storage_error("统计 Spend 当日累计失败", err))
}

fn check_limits_for_amount(
    limits: &SpendGuardLimits,
    currency: &str,
    amount_minor: i64,
    daily_used: i64,
) -> Result<(), IpcError> {
    if currency != limits.currency {
        return Err(forbidden_error(
            format!(
                "请求币种 {currency} 与 Spend Guard 限额币种 {} 不一致",
                limits.currency
            ),
            format!("{SPEND_CURRENCY_MISMATCH}; limit_currency={}", limits.currency),
        ));
    }
    if amount_minor > limits.single_tx_limit_minor {
        return Err(limit_exceeded("single_tx_limit"));
    }
    let projected = daily_used.saturating_add(amount_minor);
    if projected > limits.daily_limit_minor {
        return Err(limit_exceeded("daily_limit"));
    }
    Ok(())
}

/// 提交 Spend 请求：幂等防重放 → 商户域 → 限额 → 落库 pending（全部本地、零外网）。
pub fn submit_spend_request(
    db: &SqlCipherDb,
    input: &SpendRequestInput,
    gate: &SpendGateContext,
    now_ms: i64,
) -> Result<SpendRequestRecord, IpcError> {
    enforce_spend_gate(gate)?;
    let conn = db.conn();

    let idempotency_key = input.idempotency_key.trim();
    if idempotency_key.is_empty() || idempotency_key.len() > 128 {
        return Err(validation_error(
            "idempotency_key 不得为空且长度不得超过 128",
            "SPEND_IDEMPOTENCY_KEY_INVALID",
        ));
    }
    // 幂等防重放：重复 key 直接硬拒 Conflict，不落新行。
    let replay: Option<String> = conn
        .query_row(
            "SELECT id FROM spend_requests WHERE idempotency_key = ?1;",
            params![idempotency_key],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| storage_error("幂等键查询失败", err))?;
    if replay.is_some() {
        return Err(IpcError {
            code: IpcErrorCode::Conflict,
            message: format!("重复的 idempotency_key 已被拒绝: {SPEND_IDEMPOTENCY_REPLAY}"),
            detail: Some(SPEND_IDEMPOTENCY_REPLAY.to_string()),
        });
    }

    let actor_id = input.actor_id.trim();
    if actor_id.is_empty() {
        return Err(validation_error("actor_id 不得为空", "SPEND_ACTOR_INVALID"));
    }
    let merchant_name = input.merchant_name.trim();
    if merchant_name.is_empty() || merchant_name.len() > 200 {
        return Err(validation_error(
            "merchant_name 不得为空且长度不得超过 200",
            "SPEND_MERCHANT_NAME_INVALID",
        ));
    }
    if input.amount_minor <= 0 {
        return Err(validation_error(
            "amount_minor 必须为正整数（最小货币单位）",
            "SPEND_INVALID_AMOUNT",
        ));
    }
    let currency = normalize_currency(&input.currency)?;
    if input.execution_mode != SpendExecutionMode::BrowserAutofill {
        return Err(forbidden_error(
            "Spend Guard 已裁除虚拟卡/SPT 发卡端，仅允许轨 B browser_autofill",
            format!("{SPEND_TRACK_B_ONLY}; execution_mode={}", input.execution_mode.as_str()),
        ));
    }
    let recurring_interval = match input.recurring_interval.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let value = raw.trim().to_ascii_lowercase();
            if !matches!(
                value.as_str(),
                "one_time" | "daily" | "weekly" | "monthly" | "quarterly" | "yearly"
            ) {
                return Err(validation_error(
                    "recurring_interval 非法",
                    "SPEND_RECURRING_INTERVAL_INVALID",
                ));
            }
            Some(value)
        }
        _ => None,
    };
    let payment_entity_id = match input.payment_entity_id.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim();
            let exists: i64 = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM entities WHERE id = ?1);",
                    params![trimmed],
                    |row| row.get(0),
                )
                .map_err(|err| storage_error("校验支付实体失败", err))?;
            if exists == 0 {
                return Err(validation_error(
                    "payment_entity_id 指向的实体不存在",
                    "SPEND_PAYMENT_ENTITY_NOT_FOUND",
                ));
            }
            Some(trimmed.to_string())
        }
        _ => None,
    };

    let merchant_origin = normalize_public_https_origin(&input.merchant_origin)?;
    let expires_at = input
        .expires_at
        .unwrap_or(now_ms.saturating_add(DEFAULT_SPEND_REQUEST_TTL_MS));
    if expires_at <= now_ms {
        return Err(validation_error(
            "Spend 请求已过期",
            SPEND_REQUEST_EXPIRED,
        ));
    }

    let limits = get_limits_conn(conn)?.ok_or_else(|| {
        forbidden_error(
            "Spend Guard 限额配置缺失，Fail-Closed 拒绝",
            SPEND_LIMITS_NOT_CONFIGURED,
        )
    })?;
    if limits
        .blocked_merchant_origins
        .iter()
        .any(|origin| origin == &merchant_origin)
    {
        return Err(merchant_not_allowed("origin_blocklisted"));
    }
    if limits.allowed_merchant_origins.is_empty()
        || !limits
            .allowed_merchant_origins
            .iter()
            .any(|origin| origin == &merchant_origin)
    {
        return Err(merchant_not_allowed("origin_not_allowlisted"));
    }
    let daily_used = daily_used_minor(conn, &currency, now_ms, None)?;
    check_limits_for_amount(&limits, &currency, input.amount_minor, daily_used)?;

    let id = random_id("spr")?;
    let insert_result = conn.execute(
        "INSERT INTO spend_requests (id, idempotency_key, actor_id, payment_entity_id, \
         merchant_name, merchant_origin, amount_minor, currency, recurring_interval, \
         execution_mode, status, expires_at, created_at, resolved_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'browser_autofill', 'pending', ?10, ?11, NULL);",
        params![
            id,
            idempotency_key,
            actor_id,
            payment_entity_id,
            merchant_name,
            merchant_origin,
            input.amount_minor,
            currency,
            recurring_interval,
            expires_at,
            now_ms
        ],
    );
    if let Err(err) = insert_result {
        if matches!(err.sqlite_error_code(), Some(ErrorCode::ConstraintViolation)) {
            return Err(IpcError {
                code: IpcErrorCode::Conflict,
                message: format!("重复的 idempotency_key 已被拒绝: {SPEND_IDEMPOTENCY_REPLAY}"),
                detail: Some(SPEND_IDEMPOTENCY_REPLAY.to_string()),
            });
        }
        return Err(storage_error("写入 Spend 请求失败", err));
    }
    load_request(conn, &id)?
        .ok_or_else(|| IpcError::storage("Spend 请求写入后回读失败"))
}

enum ResolveInternal {
    Done(SpendResolveOutcome),
    Expired,
}

/// 人工裁决 Spend 请求：批准仅生成轨 B 非敏授权回执，同步写审计链并可选生成待核销账单草稿。
pub fn resolve_spend_request(
    db: &SqlCipherDb,
    request_id: &str,
    decision: SpendResolveDecision,
    actor: &str,
    create_reconciliation_bill: bool,
    gate: &SpendGateContext,
    now_ms: i64,
) -> Result<SpendResolveOutcome, IpcError> {
    enforce_spend_gate(gate)?;
    let request_id = request_id.trim();
    if request_id.is_empty() {
        return Err(validation_error(
            "request_id 不得为空",
            "SPEND_REQUEST_ID_INVALID",
        ));
    }
    let actor = actor.trim();
    if actor.is_empty() {
        return Err(validation_error("actor 不得为空", "SPEND_ACTOR_INVALID"));
    }
    let conn = db.conn();
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|err| storage_error("开启 Spend 裁决事务失败", err))?;

    let outcome = (|| -> Result<ResolveInternal, IpcError> {
        let request = load_request(conn, request_id)?
            .ok_or_else(|| IpcError::not_found(format!("Spend 请求不存在: {request_id}")))?;
        if request.status != "pending" {
            return Err(IpcError {
                code: IpcErrorCode::Conflict,
                message: format!(
                    "Spend 请求已裁决或已过期: {}; {SPEND_REQUEST_ALREADY_RESOLVED}",
                    request.status
                ),
                detail: Some(SPEND_REQUEST_ALREADY_RESOLVED.to_string()),
            });
        }
        if let Some(expires_at) = request.expires_at {
            if expires_at <= now_ms {
                conn.execute(
                    "UPDATE spend_requests SET status = 'expired', resolved_at = ?2 \
                     WHERE id = ?1 AND status = 'pending';",
                    params![request_id, now_ms],
                )
                .map_err(|err| storage_error("标记 Spend 请求过期失败", err))?;
                return Ok(ResolveInternal::Expired);
            }
        }

        let (receipt, reconciliation_bill, action_kind, summary) = match decision {
            SpendResolveDecision::Reject => {
                conn.execute(
                    "UPDATE spend_requests SET status = 'rejected', resolved_at = ?2 \
                     WHERE id = ?1 AND status = 'pending';",
                    params![request_id, now_ms],
                )
                .map_err(|err| storage_error("更新 Spend 请求为 rejected 失败", err))?;
                let summary = serde_json::json!({
                    "request_id": request.id,
                    "merchant_name": request.merchant_name,
                    "merchant_origin": request.merchant_origin,
                    "amount_minor": request.amount_minor,
                    "currency": request.currency,
                    "execution_mode": request.execution_mode,
                    "decision": "rejected",
                    "contains_card_data": false,
                });
                (None, None, "spend_guard_rejected", summary)
            }
            SpendResolveDecision::Approve => {
                if request.execution_mode != SpendExecutionMode::BrowserAutofill.as_str() {
                    return Err(forbidden_error(
                        "仅允许轨 B browser_autofill 审批放行",
                        format!("{SPEND_TRACK_B_ONLY}; execution_mode={}", request.execution_mode),
                    ));
                }
                let limits = get_limits_conn(conn)?.ok_or_else(|| {
                    forbidden_error(
                        "Spend Guard 限额配置缺失，Fail-Closed 拒绝放行",
                        SPEND_LIMITS_NOT_CONFIGURED,
                    )
                })?;
                let daily_used = daily_used_minor(conn, &request.currency, now_ms, Some(&request.id))?;
                check_limits_for_amount(
                    &limits,
                    &request.currency,
                    request.amount_minor,
                    daily_used,
                )?;

                conn.execute(
                    "UPDATE spend_requests SET status = 'approved', resolved_at = ?2 \
                     WHERE id = ?1 AND status = 'pending';",
                    params![request_id, now_ms],
                )
                .map_err(|err| storage_error("更新 Spend 请求为 approved 失败", err))?;

                let bill = if create_reconciliation_bill {
                    let bill_id = random_id("sbill")?;
                    conn.execute(
                        "INSERT INTO spend_reconciliation_bills (id, spend_request_id, \
                         merchant_name, merchant_origin, amount_minor, currency, status, \
                         created_at, reconciled_at) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending_reconciliation', ?7, NULL);",
                        params![
                            bill_id,
                            request.id,
                            request.merchant_name,
                            request.merchant_origin,
                            request.amount_minor,
                            request.currency,
                            now_ms
                        ],
                    )
                    .map_err(|err| storage_error("写入待核销账单草稿失败", err))?;
                    Some(SpendReconciliationBill {
                        bill_id,
                        spend_request_id: request.id.clone(),
                        merchant_name: request.merchant_name.clone(),
                        merchant_origin: request.merchant_origin.clone(),
                        amount_minor: request.amount_minor,
                        currency: request.currency.clone(),
                        status: "pending_reconciliation".to_string(),
                        created_at: now_ms,
                    })
                } else {
                    None
                };

                let receipt_id = random_id("spr_rcpt")?;
                let receipt = SpendAuthorizationReceipt {
                    receipt_id: receipt_id.clone(),
                    request_id: request.id.clone(),
                    execution_mode: SpendExecutionMode::BrowserAutofill.as_str().to_string(),
                    merchant_name: request.merchant_name.clone(),
                    merchant_origin: request.merchant_origin.clone(),
                    amount_minor: request.amount_minor,
                    currency: request.currency.clone(),
                    approved_by: actor.to_string(),
                    approved_at: now_ms,
                    payment_entity_id: request.payment_entity_id.clone(),
                    contains_card_data: false,
                };
                let summary = serde_json::json!({
                    "request_id": request.id,
                    "receipt_id": receipt_id,
                    "merchant_name": request.merchant_name,
                    "merchant_origin": request.merchant_origin,
                    "amount_minor": request.amount_minor,
                    "currency": request.currency,
                    "execution_mode": "browser_autofill",
                    "decision": "approved",
                    "reconciliation_bill_id": bill.as_ref().map(|b| b.bill_id.clone()),
                    "contains_card_data": false,
                });
                (Some(receipt), bill, "spend_guard_approved", summary)
            }
        };

        let receipt_entry = append_audit_event(
            conn,
            action_kind,
            actor,
            Some(request_id),
            &summary,
            now_ms,
        )?;
        let updated = load_request(conn, request_id)?
            .ok_or_else(|| IpcError::storage("Spend 请求裁决后回读失败"))?;
        Ok(ResolveInternal::Done(SpendResolveOutcome {
            request: updated,
            receipt,
            reconciliation_bill,
            audit_seq: receipt_entry.seq,
            audit_entry_hash: receipt_entry.entry_hash,
        }))
    })();

    match outcome {
        Ok(ResolveInternal::Done(value)) => {
            if let Err(err) = conn.execute_batch("COMMIT;") {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(storage_error("提交 Spend 裁决事务失败", err));
            }
            Ok(value)
        }
        Ok(ResolveInternal::Expired) => {
            if let Err(err) = conn.execute_batch("COMMIT;") {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(storage_error("提交 Spend 过期事务失败", err));
            }
            Err(validation_error(
                "Spend 请求已过期，拒绝裁决",
                SPEND_REQUEST_EXPIRED,
            ))
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merchant_origin_strict_public_https_normalization() {
        assert_eq!(
            normalize_public_https_origin("  HTTPS://Shop.Example.COM:443  ").unwrap(),
            "https://shop.example.com"
        );
        assert_eq!(
            normalize_public_https_origin("https://Pay.Example.COM:8443").unwrap(),
            "https://pay.example.com:8443"
        );
        for bad in [
            "",
            "http://shop.example.com",
            "javascript:alert(1)",
            "https://localhost",
            "https://127.0.0.1",
            "https://[::1]",
            "https://intranet",
            "https://shop.local",
            "https://shop.example.com/path",
            "https://shop.example.com?q=1",
            "https://user@shop.example.com",
            "https://shop.example.com:0",
            "https://shop.example.com:70000",
            "https://-bad.example.com",
            "https://shop..example.com",
        ] {
            let err = normalize_public_https_origin(bad).unwrap_err();
            assert_eq!(err.code, IpcErrorCode::Forbidden, "case={bad}");
            assert!(err
                .detail
                .unwrap_or_default()
                .starts_with(SPEND_MERCHANT_NOT_ALLOWED));
        }
    }

    #[test]
    fn gate_blocks_locked_and_full_privacy_mask() {
        let muted = SpendGateContext::unlocked();
        assert!(enforce_spend_gate(&muted).is_ok());
        let locked = SpendGateContext {
            vault_locked: true,
            privacy_mask_full: false,
        };
        assert_eq!(
            enforce_spend_gate(&locked).unwrap_err().code,
            IpcErrorCode::CryptoLocked
        );
        let masked = SpendGateContext {
            vault_locked: false,
            privacy_mask_full: true,
        };
        let err = enforce_spend_gate(&masked).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::ValidationFailed);
        assert!(err
            .detail
            .unwrap_or_default()
            .contains(SPEND_PRIVACY_MASK_BLOCKED));
    }
}
