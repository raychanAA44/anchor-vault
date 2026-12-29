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
use serde_json::{json, Value};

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
pub const AMOUNT_UNIT_MISMATCH: &str = "AMOUNT_UNIT_MISMATCH";
pub const AMOUNT_PRECISION_INVALID: &str = "AMOUNT_PRECISION_INVALID";
pub const AMOUNT_MAJOR_INVALID: &str = "AMOUNT_MAJOR_INVALID";
pub const AMOUNT_REQUIRED: &str = "AMOUNT_REQUIRED";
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

const RECONCILE_AUDIT_ACTOR: &str = "ipc_spend_reconcile";
const BILL_ALREADY_FINALIZED: &str = "BILL_ALREADY_FINALIZED";
const RECONCILE_SUBSCRIPTION_CURRENCIES: &[&str] = &[
    "CNY", "USD", "JPY", "EUR", "HKD", "GBP", "SGD", "AUD", "CAD", "CHF", "KRW", "TWD",
];
const RECONCILE_CYCLES: &[&str] = &["monthly", "quarterly", "yearly", "one_time"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconcileBillAction {
    Reconcile {
        account_id: Option<String>,
        cycle: Option<String>,
        payment_method_id: Option<String>,
        create_subscription: bool,
    },
    Void {
        reason: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendReconciliationListOutcome {
    pub bills: Vec<SpendReconciliationBill>,
    pub pending_count: usize,
    pub reconciled_count: usize,
    pub void_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendReconcileBillOutcome {
    pub bill: SpendReconciliationBill,
    pub created_subscription_id: Option<String>,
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

fn amount_validation_error(message: impl Into<String>, detail: &str) -> IpcError {
    IpcError {
        code: crate::ipc::IpcErrorCode::ValidationFailed,
        message: message.into(),
        detail: Some(detail.to_string()),
    }
}

/// ISO-4217 最小货币单位小数位（纯整数表驱动，零浮点）：
/// `JPY/KRW/VND` 0 位，`KWD/BHD/OMR` 3 位，其余常见币种（USD/CNY/EUR/HKD/GBP 等）2 位。
pub fn currency_minor_unit_digits(currency: &str) -> Result<u8, IpcError> {
    let code = normalize_currency(currency)?;
    Ok(match code.as_str() {
        "JPY" | "KRW" | "VND" | "CLP" | "ISK" => 0,
        "KWD" | "BHD" | "OMR" | "JOD" | "TND" | "IQD" | "LYD" => 3,
        _ => 2,
    })
}

fn pow10_u64(exp: u8) -> Result<u64, IpcError> {
    let mut out: u64 = 1;
    for _ in 0..exp {
        out = out
            .checked_mul(10)
            .ok_or_else(|| amount_validation_error("金额换算溢出", AMOUNT_MAJOR_INVALID))?;
    }
    Ok(out)
}

/// LLM 边界面主单位十进制字符串 → 最小货币单位整数（纯整数定点，严禁 `f64` 乘除）。
/// * 拒绝空串、负号、科学计数法、下划线、千分位逗号与多小数点；
/// * 小数位超过币种最小单位位数（如 `JPY` 传 `"100.5"`）100% 硬拒 `AMOUNT_PRECISION_INVALID`；
/// * 结果必须为正整数（`> 0`）。
pub fn parse_amount_major_to_minor(currency: &str, major: &str) -> Result<i64, IpcError> {
    let digits = currency_minor_unit_digits(currency)?;
    let trimmed = major.trim();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return Err(amount_validation_error(
            "amount_major 不能为空且长度不得超过 32",
            AMOUNT_MAJOR_INVALID,
        ));
    }
    if trimmed.starts_with('-') || trimmed.starts_with('+') {
        return Err(amount_validation_error(
            "amount_major 必须为非负十进制数（不接受符号前缀）",
            AMOUNT_MAJOR_INVALID,
        ));
    }
    if trimmed
        .bytes()
        .any(|b| !(b.is_ascii_digit() || b == b'.'))
    {
        return Err(amount_validation_error(
            "amount_major 仅允许 ASCII 数字与单个小数点（禁用科学计数法/千分位）",
            AMOUNT_MAJOR_INVALID,
        ));
    }
    let mut parts = trimmed.split('.');
    let int_part = parts.next().unwrap_or("");
    let frac_part = parts.next();
    if parts.next().is_some() {
        return Err(amount_validation_error(
            "amount_major 含多个小数点",
            AMOUNT_MAJOR_INVALID,
        ));
    }
    if int_part.is_empty() || !int_part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(amount_validation_error(
            "amount_major 整数部分必须为纯 ASCII 数字",
            AMOUNT_MAJOR_INVALID,
        ));
    }
    if let Some(frac) = frac_part {
        if !frac.bytes().all(|b| b.is_ascii_digit()) {
            return Err(amount_validation_error(
                "amount_major 小数部分必须为纯 ASCII 数字",
                AMOUNT_MAJOR_INVALID,
            ));
        }
        if frac.len() > digits as usize {
            return Err(amount_validation_error(
                format!(
                    "币种 {} 最小单位仅 {digits} 位小数，拒绝 amount_major={trimmed}（禁止截断/四舍五入）",
                    currency.trim().to_ascii_uppercase()
                ),
                AMOUNT_PRECISION_INVALID,
            ));
        }
    }
    let scale = pow10_u64(digits)?;
    let int_val: u64 = int_part
        .parse()
        .map_err(|_| amount_validation_error("amount_major 整数部分溢出", AMOUNT_MAJOR_INVALID))?;
    let frac_str = frac_part.unwrap_or("");
    let mut padded = String::with_capacity(digits as usize);
    padded.push_str(frac_str);
    while padded.len() < digits as usize {
        padded.push('0');
    }
    let frac_val: u64 = if digits == 0 {
        0
    } else {
        padded
            .parse()
            .map_err(|_| amount_validation_error("amount_major 小数部分非法", AMOUNT_MAJOR_INVALID))?
    };
    let minor_u64 = int_val
        .checked_mul(scale)
        .and_then(|v| v.checked_add(frac_val))
        .ok_or_else(|| amount_validation_error("amount_major 换算溢出", AMOUNT_MAJOR_INVALID))?;
    if minor_u64 == 0 || minor_u64 > i64::MAX as u64 {
        return Err(amount_validation_error(
            "amount_major 必须为正数且不超过 i64 上限",
            AMOUNT_MAJOR_INVALID,
        ));
    }
    Ok(minor_u64 as i64)
}

/// 最小货币单位整数 → 主单位十进制字符串（纯整数除法/取模，严禁 `f64`）。
pub fn format_amount_minor_to_major(currency: &str, minor: i64) -> Result<String, IpcError> {
    let digits = currency_minor_unit_digits(currency)?;
    let sign = if minor < 0 { "-" } else { "" };
    let abs = minor.unsigned_abs();
    if digits == 0 {
        return Ok(format!("{sign}{abs}"));
    }
    let scale = pow10_u64(digits)?;
    let major = abs / scale;
    let frac = abs % scale;
    Ok(format!(
        "{sign}{major}.{frac:0width$}",
        width = digits as usize
    ))
}

/// LLM 双栏校核：`amount_major` 与 `amount_minor` 同时存在时精确相等，否则 `AMOUNT_UNIT_MISMATCH`。
pub fn reconcile_amount_unit(
    currency: &str,
    amount_major: Option<&str>,
    amount_minor: Option<i64>,
) -> Result<i64, IpcError> {
    match (amount_major, amount_minor) {
        (None, None) => Err(amount_validation_error(
            "必须提供 amount_major 或 amount_minor 之一",
            AMOUNT_REQUIRED,
        )),
        (Some(major), None) => parse_amount_major_to_minor(currency, major),
        (None, Some(minor)) => {
            if minor <= 0 {
                return Err(amount_validation_error(
                    "amount_minor 必须为正整数（最小货币单位）",
                    "SPEND_INVALID_AMOUNT",
                ));
            }
            Ok(minor)
        }
        (Some(major), Some(minor)) => {
            let parsed = parse_amount_major_to_minor(currency, major)?;
            if parsed != minor {
                return Err(amount_validation_error(
                    format!(
                        "amount_major={major} 按 {} 定点换算为 {parsed} minor，与 amount_minor={minor} 不一致",
                        currency.trim().to_ascii_uppercase()
                    ),
                    AMOUNT_UNIT_MISMATCH,
                ));
            }
            Ok(minor)
        }
    }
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

fn amount_major_arg_text(args: &Value) -> Result<Option<String>, IpcError> {
    match args.get("amount_major") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(Value::Number(n)) => Ok(Some(n.to_string())),
        Some(_) => Err(amount_validation_error(
            "amount_major 必须为十进制字符串（或 JSON 数字）",
            AMOUNT_MAJOR_INVALID,
        )),
    }
}

fn amount_minor_arg(args: &Value) -> Result<Option<i64>, IpcError> {
    match args.get("amount_minor") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_i64().map(Some).ok_or_else(|| {
            amount_validation_error(
                "amount_minor 必须为整数（最小货币单位）",
                "SPEND_INVALID_AMOUNT",
            )
        }),
    }
}

/// WO-P0-03 · MCP `payment.spend_request` 边界面：双栏定点校核 + `each` 档位永久锁死 + 非敏审计链。
pub fn handle_mcp_spend_request(
    db: &SqlCipherDb,
    client_id: &str,
    args: &Value,
    gate: &SpendGateContext,
    now_ms: i64,
) -> Result<Value, IpcError> {
    use crate::core::mcp_server::http_proxy::{assert_tool_approval_tier, ApprovalTier};
    if let Some(raw_tier) = args
        .get("approval_tier")
        .or_else(|| args.get("approval_mode"))
        .and_then(Value::as_str)
    {
        let tier = ApprovalTier::parse(raw_tier).ok_or_else(|| {
            amount_validation_error("approval_tier 非法", "APPROVAL_TIER_INVALID")
        })?;
        assert_tool_approval_tier("payment.spend_request", tier, args)?;
    }

    let currency = args
        .get("currency")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let amount_major_text = amount_major_arg_text(args)?;
    let amount_minor_input = amount_minor_arg(args)?;
    let amount_minor = reconcile_amount_unit(
        currency,
        amount_major_text.as_deref(),
        amount_minor_input,
    )?;

    let idempotency_key = args
        .get("idempotency_key")
        .or_else(|| args.get("request_key"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let merchant_name = args
        .get("merchant_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    let merchant_origin = args
        .get("merchant_origin")
        .and_then(Value::as_str)
        .unwrap_or("");
    let actor_id = args
        .get("actor_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let cid = client_id.trim();
            if cid.is_empty() {
                "mcp_client"
            } else {
                cid
            }
        });
    let payment_entity_id = args
        .get("payment_entity_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let recurring_interval = args
        .get("recurring_interval")
        .and_then(Value::as_str)
        .map(str::to_string);
    let execution_mode = match args
        .get("execution_mode")
        .and_then(Value::as_str)
        .unwrap_or("browser_autofill")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "browser_autofill" => SpendExecutionMode::BrowserAutofill,
        "virtual_card" => SpendExecutionMode::VirtualCard,
        other => {
            return Err(amount_validation_error(
                format!("不支持的 execution_mode: {other}"),
                "SPEND_TRACK_B_ONLY",
            ))
        }
    };
    let expires_at = match args.get("expires_at") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.as_i64().ok_or_else(|| {
            amount_validation_error("expires_at 必须为整数毫秒时间戳", "SPEND_INVALID_AMOUNT")
        })?),
    };

    let input = SpendRequestInput {
        idempotency_key: idempotency_key.to_string(),
        actor_id: actor_id.to_string(),
        payment_entity_id,
        merchant_name: merchant_name.to_string(),
        merchant_origin: merchant_origin.to_string(),
        amount_minor,
        currency: currency.to_string(),
        recurring_interval,
        execution_mode,
        expires_at,
    };
    let record = submit_spend_request(db, &input, gate, now_ms)?;
    let amount_major_out = format_amount_minor_to_major(&record.currency, record.amount_minor)?;
    let _ = append_audit_event(
        db.conn(),
        "mcp_payment_spend_request",
        &format!("mcp:{}", client_id.trim()),
        Some(&record.id),
        &json!({
            "request_id": record.id,
            "idempotency_key": record.idempotency_key,
            "status": record.status,
            "currency": record.currency,
            "amount_minor": record.amount_minor,
            "amount_major": amount_major_out,
            "merchant_origin": record.merchant_origin,
            "execution_mode": record.execution_mode,
            "approval_tier": "each",
            "non_sensitive": true,
        }),
        now_ms,
    );
    Ok(json!({
        "request_id": record.id,
        "idempotency_key": record.idempotency_key,
        "status": record.status,
        "amount_minor": record.amount_minor,
        "amount_major": amount_major_out,
        "currency": record.currency,
        "merchant_name": record.merchant_name,
        "merchant_origin": record.merchant_origin,
        "execution_mode": record.execution_mode,
        "approval_tier": "each",
        "expires_at": record.expires_at,
        "created_at": record.created_at,
    }))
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

fn load_bill_conn(
    conn: &Connection,
    bill_id: &str,
) -> Result<Option<SpendReconciliationBill>, IpcError> {
    conn.query_row(
        "SELECT id, spend_request_id, merchant_name, merchant_origin, amount_minor, \
         currency, status, created_at FROM spend_reconciliation_bills WHERE id = ?1;",
        params![bill_id],
        |row| {
            Ok(SpendReconciliationBill {
                bill_id: row.get(0)?,
                spend_request_id: row.get(1)?,
                merchant_name: row.get(2)?,
                merchant_origin: row.get(3)?,
                amount_minor: row.get(4)?,
                currency: row.get(5)?,
                status: row.get(6)?,
                created_at: row.get(7)?,
            })
        },
    )
    .optional()
    .map_err(|err| storage_error("读取待核销账单失败", err))
}

fn map_bill_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SpendReconciliationBill> {
    Ok(SpendReconciliationBill {
        bill_id: row.get(0)?,
        spend_request_id: row.get(1)?,
        merchant_name: row.get(2)?,
        merchant_origin: row.get(3)?,
        amount_minor: row.get(4)?,
        currency: row.get(5)?,
        status: row.get(6)?,
        created_at: row.get(7)?,
    })
}

/// 列出待核销账单草稿（锁屏 / 全防窥硬拒），并按状态返回全量计数。
pub fn list_reconciliation_bills(
    db: &SqlCipherDb,
    gate: &SpendGateContext,
    status_filter: Option<&str>,
    limit: usize,
) -> Result<SpendReconciliationListOutcome, IpcError> {
    enforce_spend_gate(gate)?;
    let filter = status_filter.map(str::trim).filter(|value| !value.is_empty());
    match filter {
        None | Some("all") | Some("pending_reconciliation") | Some("reconciled") | Some("void") => {}
        Some(_) => {
            return Err(validation_error(
                "账单状态筛选非法",
                "SPEND_BILL_STATUS_FILTER_INVALID",
            ));
        }
    }
    let effective_limit = if limit == 0 {
        50i64
    } else {
        limit.clamp(1, 200) as i64
    };
    let conn = db.conn();
    let bills: Vec<SpendReconciliationBill> = match filter {
        None | Some("all") => {
            let mut stmt = conn
                .prepare(
                    "SELECT id, spend_request_id, merchant_name, merchant_origin, amount_minor, \
                     currency, status, created_at FROM spend_reconciliation_bills \
                     ORDER BY CASE status WHEN 'pending_reconciliation' THEN 0 ELSE 1 END, \
                     created_at DESC LIMIT ?1;",
                )
                .map_err(|err| storage_error("准备待核销账单查询失败", err))?;
            let rows = stmt
                .query_map(params![effective_limit], map_bill_row)
                .map_err(|err| storage_error("查询待核销账单失败", err))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|err| storage_error("读取待核销账单行失败", err))?);
            }
            out
        }
        Some(status) => {
            let mut stmt = conn
                .prepare(
                    "SELECT id, spend_request_id, merchant_name, merchant_origin, amount_minor, \
                     currency, status, created_at FROM spend_reconciliation_bills \
                     WHERE status = ?1 \
                     ORDER BY CASE status WHEN 'pending_reconciliation' THEN 0 ELSE 1 END, \
                     created_at DESC LIMIT ?2;",
                )
                .map_err(|err| storage_error("准备待核销账单查询失败", err))?;
            let rows = stmt
                .query_map(params![status, effective_limit], map_bill_row)
                .map_err(|err| storage_error("查询待核销账单失败", err))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|err| storage_error("读取待核销账单行失败", err))?);
            }
            out
        }
    };
    let mut pending_count = 0usize;
    let mut reconciled_count = 0usize;
    let mut void_count = 0usize;
    {
        let mut stmt = conn
            .prepare("SELECT status, COUNT(*) FROM spend_reconciliation_bills GROUP BY status;")
            .map_err(|err| storage_error("准备待核销账单计数失败", err))?;
        let mut rows = stmt
            .query([])
            .map_err(|err| storage_error("查询待核销账单计数失败", err))?;
        while let Some(row) = rows
            .next()
            .map_err(|err| storage_error("读取待核销账单计数行失败", err))?
        {
            let status: String = row
                .get(0)
                .map_err(|err| storage_error("读取账单状态失败", err))?;
            let count: i64 = row
                .get(1)
                .map_err(|err| storage_error("读取账单计数失败", err))?;
            let count = count.max(0) as usize;
            match status.as_str() {
                "pending_reconciliation" => pending_count = count,
                "reconciled" => reconciled_count = count,
                "void" => void_count = count,
                _ => {}
            }
        }
    }
    Ok(SpendReconciliationListOutcome {
        bills,
        pending_count,
        reconciled_count,
        void_count,
    })
}

/// 核销 / 作废单条待核销账单：单写事务内原子更新、可选写入订阅账本并追加审计链。
pub fn reconcile_bill(
    db: &SqlCipherDb,
    gate: &SpendGateContext,
    bill_id: &str,
    action: ReconcileBillAction,
    now_ms: i64,
) -> Result<SpendReconcileBillOutcome, IpcError> {
    enforce_spend_gate(gate)?;
    let bill_id = bill_id.trim();
    if bill_id.is_empty() {
        return Err(validation_error(
            "bill_id 不得为空",
            "SPEND_BILL_ID_INVALID",
        ));
    }
    let conn = db.conn();
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|err| storage_error("开启账单核销事务失败", err))?;

    let outcome = (|| -> Result<SpendReconcileBillOutcome, IpcError> {
        let existing = load_bill_conn(conn, bill_id)?
            .ok_or_else(|| IpcError::not_found(format!("待核销账单不存在: {bill_id}")))?;
        if existing.status != "pending_reconciliation" {
            return Err(validation_error(
                format!("待核销账单已终结: {}", existing.status),
                BILL_ALREADY_FINALIZED,
            ));
        }
        let mut created_subscription_id: Option<String> = None;
        let mut void_reason: Option<String> = None;
        let (next_status, action_kind) = match action {
            ReconcileBillAction::Reconcile {
                account_id,
                cycle,
                payment_method_id,
                create_subscription,
            } => {
                if create_subscription {
                    let account_id = account_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        .ok_or_else(|| {
                            validation_error(
                                "核销写入订阅必须选择已纳管账号",
                                "SPEND_RECONCILE_ACCOUNT_INVALID",
                            )
                        })?
                        .to_string();
                    let account_exists: i64 = conn
                        .query_row(
                            "SELECT COUNT(1) FROM entities WHERE id = ?1;",
                            params![account_id],
                            |row| row.get(0),
                        )
                        .map_err(|err| storage_error("校验纳管账号存在性失败", err))?;
                    if account_exists == 0 {
                        return Err(validation_error(
                            format!("纳管账号不存在: {account_id}"),
                            "SPEND_RECONCILE_ACCOUNT_INVALID",
                        ));
                    }
                    let cycle = cycle
                        .as_deref()
                        .map(str::trim)
                        .filter(|value| RECONCILE_CYCLES.contains(value))
                        .ok_or_else(|| {
                            validation_error("计费周期非法", "SPEND_RECONCILE_CYCLE_INVALID")
                        })?
                        .to_string();
                    let sub_currency = existing.currency.trim().to_ascii_uppercase();
                    if !RECONCILE_SUBSCRIPTION_CURRENCIES.contains(&sub_currency.as_str()) {
                        return Err(validation_error(
                            format!("订阅账本暂不支持币种: {sub_currency}"),
                            "SPEND_RECONCILE_CURRENCY_UNSUPPORTED",
                        ));
                    }
                    let payment_method_id = match payment_method_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                    {
                        Some(pm) => {
                            let pm_exists: i64 = conn
                                .query_row(
                                    "SELECT COUNT(1) FROM entities WHERE id = ?1;",
                                    params![pm],
                                    |row| row.get(0),
                                )
                                .map_err(|err| storage_error("校验支付方式存在性失败", err))?;
                            if pm_exists == 0 {
                                return Err(validation_error(
                                    format!("支付方式不存在: {pm}"),
                                    "SPEND_RECONCILE_PAYMENT_METHOD_INVALID",
                                ));
                            }
                            Some(pm.to_string())
                        }
                        None => None,
                    };
                    let sub_id = format!("sub_reconcile_{bill_id}");
                    conn.execute(
                        "INSERT INTO subscriptions (id, account_id, payment_method_id, cycle, \
                         amount_minor, currency, next_renewal_at, auto_renew, status, source_mail_id) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, 1, 'active', NULL);",
                        params![
                            sub_id,
                            account_id,
                            payment_method_id,
                            cycle,
                            existing.amount_minor,
                            sub_currency,
                        ],
                    )
                    .map_err(|err| storage_error("核销写入订阅账本失败", err))?;
                    created_subscription_id = Some(sub_id);
                }
                conn.execute(
                    "UPDATE spend_reconciliation_bills SET status = 'reconciled', \
                     reconciled_at = ?1 WHERE id = ?2 AND status = 'pending_reconciliation';",
                    params![now_ms, bill_id],
                )
                .map_err(|err| storage_error("更新账单为已核销失败", err))?;
                ("reconciled", "spend_bill_reconciled")
            }
            ReconcileBillAction::Void { reason } => {
                conn.execute(
                    "UPDATE spend_reconciliation_bills SET status = 'void', \
                     reconciled_at = ?1 WHERE id = ?2 AND status = 'pending_reconciliation';",
                    params![now_ms, bill_id],
                )
                .map_err(|err| storage_error("更新账单为已作废失败", err))?;
                let reason = reason.unwrap_or_default();
                let trimmed: String = reason.trim().chars().take(200).collect();
                if !trimmed.is_empty() {
                    void_reason = Some(trimmed);
                }
                ("void", "spend_bill_voided")
            }
        };
        let summary = json!({
            "bill_id": bill_id,
            "spend_request_id": existing.spend_request_id,
            "merchant_name": existing.merchant_name,
            "merchant_origin": existing.merchant_origin,
            "amount_minor": existing.amount_minor,
            "currency": existing.currency,
            "status": next_status,
            "reason": void_reason,
            "created_subscription_id": created_subscription_id.as_deref(),
            "contains_card_data": false,
        });
        let audit_entry = append_audit_event(
            conn,
            action_kind,
            RECONCILE_AUDIT_ACTOR,
            Some(bill_id),
            &summary,
            now_ms,
        )?;
        let updated = load_bill_conn(conn, bill_id)?
            .ok_or_else(|| IpcError::storage("账单核销后回读失败"))?;
        Ok(SpendReconcileBillOutcome {
            bill: updated,
            created_subscription_id,
            audit_seq: audit_entry.seq,
            audit_entry_hash: audit_entry.entry_hash,
        })
    })();

    match outcome {
        Ok(value) => {
            if let Err(err) = conn.execute_batch("COMMIT;") {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(storage_error("提交账单核销事务失败", err));
            }
            Ok(value)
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

    #[test]
    fn fixed_point_amount_major_minor_conversion_has_zero_float_drift() {
        // 验收场景 3：USD 12.34 -> 1234 精确入账
        assert_eq!(parse_amount_major_to_minor("USD", "12.34").unwrap(), 1234);
        assert_eq!(parse_amount_major_to_minor("usd", " 0.01 ").unwrap(), 1);
        assert_eq!(parse_amount_major_to_minor("CNY", "100").unwrap(), 10000);
        assert_eq!(parse_amount_major_to_minor("EUR", "12.3").unwrap(), 1230);
        assert_eq!(parse_amount_major_to_minor("HKD", "0.10").unwrap(), 10);
        // 0 位小数币种（JPY/KRW/VND）整数值合法，传小数 100% 硬拒
        assert_eq!(parse_amount_major_to_minor("JPY", "100").unwrap(), 100);
        assert_eq!(parse_amount_major_to_minor("KRW", "1500").unwrap(), 1500);
        for zero_decimal in ["JPY", "KRW", "VND"] {
            let err = parse_amount_major_to_minor(zero_decimal, "100.5").unwrap_err();
            assert_eq!(err.code, IpcErrorCode::ValidationFailed, "{zero_decimal}");
            assert_eq!(err.detail.as_deref(), Some(AMOUNT_PRECISION_INVALID));
        }
        // 3 位小数币种（KWD/BHD/OMR）
        assert_eq!(parse_amount_major_to_minor("KWD", "12.345").unwrap(), 12345);
        let err = parse_amount_major_to_minor("KWD", "12.3456").unwrap_err();
        assert_eq!(err.detail.as_deref(), Some(AMOUNT_PRECISION_INVALID));
        // 非法格式硬拒（禁用符号 / 科学计数法 / 千分位 / 多小数点）
        for bad in ["", "-1", "+1", "1e3", "1,000", "1.2.3", ".5", "abc", " "] {
            let err = parse_amount_major_to_minor("USD", bad).unwrap_err();
            assert_eq!(
                err.code,
                IpcErrorCode::ValidationFailed,
                "bad major={bad}"
            );
        }
        // 双栏校核：一致通过
        assert_eq!(
            reconcile_amount_unit("USD", Some("12.34"), Some(1234)).unwrap(),
            1234
        );
        // 双栏不一致（100x 单位混淆）100% 返回 AMOUNT_UNIT_MISMATCH
        let err = reconcile_amount_unit("USD", Some("12.34"), Some(123400)).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::ValidationFailed);
        assert_eq!(err.detail.as_deref(), Some(AMOUNT_UNIT_MISMATCH));
        let err = reconcile_amount_unit("JPY", Some("100.5"), None).unwrap_err();
        assert_eq!(err.detail.as_deref(), Some(AMOUNT_PRECISION_INVALID));
        let err = reconcile_amount_unit("USD", None, None).unwrap_err();
        assert_eq!(err.detail.as_deref(), Some(AMOUNT_REQUIRED));

        // 主单位格式化：纯整数除法，超出 f64 精度亦不丢位
        assert_eq!(format_amount_minor_to_major("USD", 1234).unwrap(), "12.34");
        assert_eq!(format_amount_minor_to_major("USD", 1).unwrap(), "0.01");
        assert_eq!(format_amount_minor_to_major("JPY", 100).unwrap(), "100");
        assert_eq!(
            format_amount_minor_to_major("KWD", 12345).unwrap(),
            "12.345"
        );
        let beyond_f64 = 9_007_199_254_740_993i64; // 2^53 + 1
        let formatted = format_amount_minor_to_major("USD", beyond_f64).unwrap();
        assert_eq!(formatted, "90071992547409.93");
        assert_eq!(parse_amount_major_to_minor("USD", &formatted).unwrap(), beyond_f64);
    }

    fn temp_spend_db(tag: &str) -> (std::path::PathBuf, SqlCipherDb) {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-spend-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut db = SqlCipherDb::open(&dir.join("vault.db"), &[0x51u8; 32]).unwrap();
        db.initialize().unwrap();
        (dir, db)
    }

    fn seed_account_entity(db: &SqlCipherDb, id: &str) {
        db.conn()
            .execute(
                "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, \
                 created_at, updated_at) VALUES (?1, 'platform_account', ?2, 'normal', \
                 '{\"kind\":\"platform_account\"}', 1, 1);",
                params![id, id],
            )
            .unwrap();
    }

    fn seed_pending_bill(
        db: &SqlCipherDb,
        bill_id: &str,
        request_id: &str,
        amount_minor: i64,
        currency: &str,
    ) {
        db.conn()
            .execute(
                "INSERT INTO spend_requests (id, idempotency_key, actor_id, payment_entity_id, \
                 merchant_name, merchant_origin, amount_minor, currency, recurring_interval, \
                 execution_mode, status, expires_at, created_at, resolved_at) \
                 VALUES (?1, ?2, 'tester', NULL, 'Shop', 'https://shop.example.com', ?3, ?4, \
                 NULL, 'browser_autofill', 'approved', NULL, 1000, 2000);",
                params![request_id, format!("idem-{request_id}"), amount_minor, currency],
            )
            .unwrap();
        db.conn()
            .execute(
                "INSERT INTO spend_reconciliation_bills (id, spend_request_id, merchant_name, \
                 merchant_origin, amount_minor, currency, status, created_at, reconciled_at) \
                 VALUES (?1, ?2, 'Shop', 'https://shop.example.com', ?3, ?4, \
                 'pending_reconciliation', 3000, NULL);",
                params![bill_id, request_id, amount_minor, currency],
            )
            .unwrap();
    }

    #[test]
    fn reconcile_bill_writes_subscription_and_blocks_replay() {
        let (dir, db) = temp_spend_db("reconcile");
        seed_account_entity(&db, "acc_reconcile_1");
        seed_pending_bill(&db, "sbill_1", "sreq_1", 1280, "JPY");

        let outcome = reconcile_bill(
            &db,
            &SpendGateContext::unlocked(),
            "sbill_1",
            ReconcileBillAction::Reconcile {
                account_id: Some("acc_reconcile_1".to_string()),
                cycle: Some("monthly".to_string()),
                payment_method_id: None,
                create_subscription: true,
            },
            5_000,
        )
        .unwrap();
        assert_eq!(outcome.bill.status, "reconciled");
        assert_eq!(
            outcome.created_subscription_id.as_deref(),
            Some("sub_reconcile_sbill_1")
        );
        assert_eq!(
            db.query_i64(
                "SELECT COUNT(*) FROM subscriptions WHERE id = 'sub_reconcile_sbill_1' \
                 AND account_id = 'acc_reconcile_1' AND amount_minor = 1280 \
                 AND currency = 'JPY' AND cycle = 'monthly' AND status = 'active';"
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.query_i64(
                "SELECT reconciled_at FROM spend_reconciliation_bills WHERE id = 'sbill_1';"
            )
            .unwrap(),
            5000
        );
        assert_eq!(
            db.query_i64(
                "SELECT COUNT(*) FROM audit_chain_events \
                 WHERE action_kind = 'spend_bill_reconciled' AND target_id = 'sbill_1';"
            )
            .unwrap(),
            1
        );

        // 防重复核销 / 重复建订阅
        let replay = reconcile_bill(
            &db,
            &SpendGateContext::unlocked(),
            "sbill_1",
            ReconcileBillAction::Reconcile {
                account_id: Some("acc_reconcile_1".to_string()),
                cycle: Some("monthly".to_string()),
                payment_method_id: None,
                create_subscription: true,
            },
            6_000,
        )
        .unwrap_err();
        assert_eq!(replay.code, IpcErrorCode::ValidationFailed);
        assert_eq!(replay.detail.as_deref(), Some(BILL_ALREADY_FINALIZED));
        assert_eq!(
            db.query_i64("SELECT COUNT(*) FROM subscriptions;").unwrap(),
            1
        );

        let listed = list_reconciliation_bills(
            &db,
            &SpendGateContext::unlocked(),
            Some("reconciled"),
            50,
        )
        .unwrap();
        assert_eq!(listed.bills.len(), 1);
        assert_eq!(listed.pending_count, 0);
        assert_eq!(listed.reconciled_count, 1);
        assert_eq!(listed.void_count, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_bill_supports_twelve_currencies_and_rejects_unknown() {
        let currencies = [
            "CNY", "USD", "JPY", "EUR", "HKD", "GBP", "SGD", "AUD", "CAD", "CHF", "KRW", "TWD",
        ];
        for (idx, currency) in currencies.iter().enumerate() {
            let (dir, db) = temp_spend_db(&format!("reconcile_cur_{idx}"));
            let acc = format!("acc_cur_{idx}");
            let bill = format!("sbill_cur_{idx}");
            let req = format!("sreq_cur_{idx}");
            seed_account_entity(&db, &acc);
            seed_pending_bill(&db, &bill, &req, 1200, currency);
            let outcome = reconcile_bill(
                &db,
                &SpendGateContext::unlocked(),
                &bill,
                ReconcileBillAction::Reconcile {
                    account_id: Some(acc.clone()),
                    cycle: Some("monthly".to_string()),
                    payment_method_id: None,
                    create_subscription: true,
                },
                5_000,
            )
            .unwrap_or_else(|err| panic!("currency={currency} err={err:?}"));
            assert_eq!(outcome.bill.status, "reconciled", "currency={currency}");
            let sub_id = format!("sub_reconcile_{bill}");
            assert_eq!(outcome.created_subscription_id.as_deref(), Some(sub_id.as_str()));
            let sql = format!(
                "SELECT COUNT(*) FROM subscriptions WHERE id = '{sub_id}' \
                 AND account_id = '{acc}' AND currency = '{currency}' AND status = 'active';"
            );
            assert_eq!(db.query_i64(&sql).unwrap(), 1, "currency={currency}");
            let _ = std::fs::remove_dir_all(&dir);
        }

        let (dir, db) = temp_spend_db("reconcile_cur_bad");
        seed_account_entity(&db, "acc_bad");
        seed_pending_bill(&db, "sbill_bad", "sreq_bad", 1200, "XXX");
        let err = reconcile_bill(
            &db,
            &SpendGateContext::unlocked(),
            "sbill_bad",
            ReconcileBillAction::Reconcile {
                account_id: Some("acc_bad".to_string()),
                cycle: Some("monthly".to_string()),
                payment_method_id: None,
                create_subscription: true,
            },
            5_000,
        )
        .unwrap_err();
        assert_eq!(err.detail.as_deref(), Some("SPEND_RECONCILE_CURRENCY_UNSUPPORTED"));
        assert_eq!(db.query_i64("SELECT COUNT(*) FROM subscriptions;").unwrap(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_bill_void_counts_and_gates() {
        let (dir, db) = temp_spend_db("void");
        seed_pending_bill(&db, "sbill_pending", "sreq_p2", 1999, "USD");
        seed_pending_bill(&db, "sbill_void", "sreq_p1", 250, "USD");

        let voided = reconcile_bill(
            &db,
            &SpendGateContext::unlocked(),
            "sbill_void",
            ReconcileBillAction::Void {
                reason: Some("duplicate charge".to_string()),
            },
            7_000,
        )
        .unwrap();
        assert_eq!(voided.bill.status, "void");
        assert_eq!(voided.created_subscription_id, None);
        assert_eq!(
            db.query_i64(
                "SELECT COUNT(*) FROM audit_chain_events \
                 WHERE action_kind = 'spend_bill_voided' AND target_id = 'sbill_void';"
            )
            .unwrap(),
            1
        );

        let all = list_reconciliation_bills(&db, &SpendGateContext::unlocked(), None, 0).unwrap();
        assert_eq!(all.bills.len(), 2);
        assert_eq!(all.bills[0].bill_id, "sbill_pending");
        assert_eq!(all.pending_count, 1);
        assert_eq!(all.void_count, 1);

        let bad_filter = list_reconciliation_bills(
            &db,
            &SpendGateContext::unlocked(),
            Some("bogus"),
            50,
        )
        .unwrap_err();
        assert_eq!(bad_filter.code, IpcErrorCode::ValidationFailed);

        let locked = SpendGateContext {
            vault_locked: true,
            privacy_mask_full: false,
        };
        assert_eq!(
            list_reconciliation_bills(&db, &locked, None, 50)
                .unwrap_err()
                .code,
            IpcErrorCode::CryptoLocked
        );
        let masked = SpendGateContext {
            vault_locked: false,
            privacy_mask_full: true,
        };
        let masked_err = reconcile_bill(
            &db,
            &masked,
            "sbill_pending",
            ReconcileBillAction::Void { reason: None },
            8_000,
        )
        .unwrap_err();
        assert_eq!(masked_err.code, IpcErrorCode::ValidationFailed);
        assert!(masked_err
            .detail
            .as_deref()
            .unwrap_or("")
            .contains(SPEND_PRIVACY_MASK_BLOCKED));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
