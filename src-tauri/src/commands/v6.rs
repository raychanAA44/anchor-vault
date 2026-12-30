//! V6 全栈合并命令切片（26 条）。
//!
//! 硬契约：每条命令 `#[tauri::command(rename_all = "snake_case")]`，
//! 返回 Tauri 原生 `Result<T, IpcError>`（禁 `{ok,data}` 包装），错误只用既有
//! 10 个 `IpcErrorCode` 变体，细分原因一律写进 `IpcError::detail`。
//! 响应体禁含 password/cvv/totp_secret/backup_codes 明文，只回 ref / 掩码 / 末四位。
//! 仅确无宿主能力（biometric）保留 `not_implemented` + 具体缺口；其余一律真实 SQL。

#[cfg(not(test))]
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};
use zeroize::ZeroizeOnDrop;

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;

use crate::core::clipboard;
use crate::core::crypto::{self, hex_encode, random_bytes};
use crate::core::entities::{
    ChangeSource, EntityAttributes, PlatformAccountAttributes, PlatformLoginMethod, RiskStatus,
    SecretKind, SecretRef, ServiceType,
};
use crate::core::risk;
use crate::password_pattern;
use crate::core::storage::sqlcipher::repo;
use crate::ipc::{
    BiometricStatus, CheckPasswordCollisionRequest, CheckPasswordCollisionResponse, IpcError,
    IpcErrorCode, RiskPropagationReport, SealSecretRequest, UpsertEntityRequest, VaultSecurityStatus,
};
use crate::runtime::{VaultRuntime, VaultSession};

// ---------------------------------------------------------------------------
// 权威硬阻断：full 掩码模式下所有明文分支 forbidden。
// 接线点由主台接入 security.rs::vault_private_copy / vault.rs::vault_reveal_secret。
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum V6MaskingMode {
    Full,
    Balanced,
    Off,
}

const META_V6_MASKING_MODE: &str = "v6_masking_mode";

impl V6MaskingMode {
    pub(crate) fn as_meta_str(self) -> &'static str {
        match self {
            V6MaskingMode::Full => "full",
            V6MaskingMode::Balanced => "balanced",
            V6MaskingMode::Off => "off",
        }
    }

    pub(crate) fn from_meta_str(raw: &str) -> Option<Self> {
        match raw.trim() {
            "full" => Some(V6MaskingMode::Full),
            "balanced" => Some(V6MaskingMode::Balanced),
            "off" => Some(V6MaskingMode::Off),
            _ => None,
        }
    }
}

#[cfg(not(test))]
static MASKING_MODE: OnceLock<Mutex<V6MaskingMode>> = OnceLock::new();

#[cfg(not(test))]
fn masking_slot() -> &'static Mutex<V6MaskingMode> {
    MASKING_MODE.get_or_init(|| Mutex::new(V6MaskingMode::Balanced))
}

// RD-R5.5-04-CLOSEOUT：测试构建下 masking 改为线程局部，消除并行单测
// 全局 setter 竞态；生产构建（#[cfg(not(test))]）仍走进程全局互斥锁，零行为变更。
#[cfg(test)]
thread_local! {
    static TEST_MASKING_MODE: std::cell::Cell<V6MaskingMode> =
        const { std::cell::Cell::new(V6MaskingMode::Balanced) };
}

/// 读取当前 V6 防窥掩码模式（只读，供内部模块如 Native Messaging 门控复用）。
#[cfg(test)]
pub(crate) fn current_masking_mode() -> V6MaskingMode {
    TEST_MASKING_MODE.with(|cell| cell.get())
}

#[cfg(not(test))]
pub(crate) fn current_masking_mode() -> V6MaskingMode {
    masking_slot()
        .lock()
        .map(|guard| *guard)
        .unwrap_or(V6MaskingMode::Full)
}

#[cfg(test)]
pub(crate) fn set_masking_mode_for_test(mode: V6MaskingMode) {
    TEST_MASKING_MODE.with(|cell| cell.set(mode));
}

#[cfg(all(not(test), debug_assertions))]
pub(crate) fn set_masking_mode_for_test(mode: V6MaskingMode) {
    if let Ok(mut guard) = masking_slot().lock() {
        *guard = mode;
    }
}

/// Rust 权威硬阻断。full 掩码模式下敏感明文动作返回 `ValidationFailed` + `PRIVACY_MASK_BLOCKED`。
/// `kind` 取 "private_copy" / "reveal_secret" / 其他敏感动作标识。
pub(crate) fn assert_sensitive_action_allowed(
    _state: &VaultRuntime,
    kind: &str,
) -> Result<(), IpcError> {
    #[cfg(test)]
    let mode = current_masking_mode();
    #[cfg(not(test))]
    let mode = {
        let guard = masking_slot()
            .lock()
            .map_err(|_| IpcError::storage("V6 掩码模式锁已中毒"))?;
        *guard
    };
    if mode == V6MaskingMode::Full {
        return Err(IpcError {
            code: IpcErrorCode::ValidationFailed,
            message: format!("full 掩码模式下禁止明文操作: {kind}"),
            detail: Some(format!(
                "PRIVACY_MASK_BLOCKED; sensitive_action={kind}; masking_mode=full"
            )),
        });
    }
    Ok(())
}

/// 统一 `not_implemented` 构造器：code 只用既有变体，缺口写 detail。
/// 保留给确无宿主能力的分支（当前 biometric 走显式错误构造）。
#[allow(dead_code)]
fn ni(capability: &str, gap: &str) -> IpcError {
    IpcError {
        code: IpcErrorCode::NotImplemented,
        message: format!("{capability} 未实现"),
        detail: Some(format!("gap: {gap}")),
    }
}

// ---------------------------------------------------------------------------
// v6 真实 SQL 写域共用小工具（无新依赖；全部参数化，敏感值不进日志/历史）。
// ---------------------------------------------------------------------------

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn new_id(prefix: &str) -> Result<String, IpcError> {
    let bytes = random_bytes::<16>()
        .map_err(|e| IpcError::storage(format!("安全随机数不可用: {e}")))?;
    Ok(format!("{prefix}_{}", hex_encode(&bytes)))
}

fn active_profile_id(conn: &Connection) -> Result<Option<String>, IpcError> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT active_profile_id FROM vault_settings WHERE id=1;",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| IpcError::storage(format!("读取活动档案失败: {e}")))?;
    Ok(raw.filter(|v| !v.is_empty() && v != "all"))
}

fn first_profile_id(conn: &Connection) -> Result<Option<String>, IpcError> {
    conn.query_row(
        "SELECT id FROM profiles WHERE deleted_at IS NULL \
         ORDER BY is_default DESC, created_at LIMIT 1;",
        [],
        |row| row.get(0),
    )
    .optional()
    .map_err(|e| IpcError::storage(format!("读取默认档案失败: {e}")))
}

/// 保证存在一个可引用的档案，并把 `vault_settings.active_profile_id` 指向它。
fn ensure_profile(conn: &Connection, name: &str) -> Result<String, IpcError> {
    if let Some(id) = active_profile_id(conn)? {
        let exists: i64 = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM profiles WHERE id=?1 AND deleted_at IS NULL);",
                params![id],
                |row| row.get(0),
            )
            .map_err(|e| IpcError::storage(format!("校验活动档案失败: {e}")))?;
        if exists != 0 {
            return Ok(id);
        }
    }
    if let Some(id) = first_profile_id(conn)? {
        conn.execute(
            "UPDATE vault_settings SET active_profile_id=?1 WHERE id=1;",
            params![id],
        )
        .map_err(|e| IpcError::storage(format!("切换活动档案失败: {e}")))?;
        return Ok(id);
    }
    let id = new_id("prf")?;
    let ts = now_ms().to_string();
    conn.execute(
        "INSERT INTO profiles (id, name, is_default, default_currency, ext_fields_json, \
         created_at, updated_at) VALUES (?1, ?2, 1, 'CNY', '{}', ?3, ?3);",
        params![id, name, ts],
    )
    .map_err(|e| IpcError::storage(format!("创建默认档案失败: {e}")))?;
    conn.execute(
        "UPDATE vault_settings SET active_profile_id=?1 WHERE id=1;",
        params![id],
    )
    .map_err(|e| IpcError::storage(format!("写入活动档案失败: {e}")))?;
    Ok(id)
}

/// PRD-V1-DAY1-BE 支撑 1：冷启建库与列表读取时，保证系统内始终存在唯一且有效的默认主档案
/// （`is_default = 1` 且 `vault_settings.active_profile_id` 指向有效档案），零额外用户初始化动作。
pub(crate) fn ensure_default_primary_profile(conn: &Connection) -> Result<String, IpcError> {
    let default_id: Option<String> = conn
        .query_row(
            "SELECT id FROM profiles WHERE deleted_at IS NULL AND is_default = 1 \
             ORDER BY created_at LIMIT 1;",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| IpcError::storage(format!("查询默认主档案失败: {e}")))?;

    let primary_id = match default_id {
        Some(id) => {
            // 保证 is_default = 1 的唯一性
            conn.execute(
                "UPDATE profiles SET is_default = 0 WHERE deleted_at IS NULL AND is_default = 1 AND id != ?1;",
                params![id],
            )
            .map_err(|e| IpcError::storage(format!("收敛默认主档案唯一性失败: {e}")))?;
            id
        }
        None => {
            if let Some(existing_id) = first_profile_id(conn)? {
                conn.execute(
                    "UPDATE profiles SET is_default = 1 WHERE id = ?1;",
                    params![existing_id],
                )
                .map_err(|e| IpcError::storage(format!("提升默认主档案失败: {e}")))?;
                existing_id
            } else {
                ensure_profile(conn, "主档案")?
            }
        }
    };

    // 若 active_profile_id 为空或指向已删除/不存在的档案，自动回落到默认主档案
    let active_valid = match active_profile_id(conn)? {
        Some(active_id) => {
            let exists: i64 = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM profiles WHERE id=?1 AND deleted_at IS NULL);",
                    params![active_id],
                    |row| row.get(0),
                )
                .map_err(|e| IpcError::storage(format!("校验活动档案失败: {e}")))?;
            exists != 0
        }
        None => false,
    };
    if !active_valid {
        conn.execute(
            "UPDATE vault_settings SET active_profile_id=?1 WHERE id=1;",
            params![primary_id],
        )
        .map_err(|e| IpcError::storage(format!("绑定默认主档案失败: {e}")))?;
    }
    Ok(primary_id)
}

/// 把 ref/元数据写入 `entities.ext_fields_json`（不进 FTS5，不写明文）。
fn set_entity_ext(
    conn: &Connection,
    entity_id: &str,
    key: &str,
    value: serde_json::Value,
) -> Result<(), IpcError> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT ext_fields_json FROM entities WHERE id=?1;",
            params![entity_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| IpcError::storage(format!("读取实体扩展字段失败: {e}")))?;
    let raw = raw.ok_or_else(|| IpcError::not_found(format!("实体不存在: {entity_id}")))?;
    let mut obj: serde_json::Value =
        serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({}));
    if !obj.is_object() {
        obj = serde_json::json!({});
    }
    obj[key] = value;
    let json = serde_json::to_string(&obj)
        .map_err(|e| IpcError::storage(format!("序列化实体扩展字段失败: {e}")))?;
    conn.execute(
        "UPDATE entities SET ext_fields_json=?2 WHERE id=?1;",
        params![entity_id, json],
    )
    .map_err(|e| IpcError::storage(format!("写入实体扩展字段失败: {e}")))?;
    Ok(())
}

/// 通用「建壳」：无凭据实体，供 quick_add / subscription / mail 记账复用。
fn create_shell_entity(session: &VaultSession, display_name: &str) -> Result<String, IpcError> {
    let request = UpsertEntityRequest {
        id: None,
        display_name: display_name.to_string(),
        region_code: None,
        group_ids: Vec::new(),
        status: None,
        tags: Vec::new(),
        attributes: EntityAttributes::PlatformAccount(PlatformAccountAttributes {
            platform_name: display_name.to_string(),
            service_type: ServiceType::SocialCustom,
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
            status: None,
            subscription: None,
            session_state_ref: None,
            cookie_ttl_summary: None,
            notes: None,
        }),
        change_source: Some(ChangeSource::ManualEdit),
        note: None,
    };
    let entity = repo::upsert_entity(&session.db, &session.cold, &request)?;
    Ok(entity.id)
}

// ---------------------------------------------------------------------------
// WO-GA-S0-01 · S1 冷热分离落盘与 V6 实体列/投影路由辅助（严禁明文密料入热表/FTS5）
// ---------------------------------------------------------------------------

const ESSENTIAL_AEAD_PREFIX: &str = "avess1:";
const ESSENTIAL_COLD_PREFIX: &str = "cold:";

fn essential_cold_blob_id_from_enc(encoded: &str) -> Option<&str> {
    let blob_id = encoded.strip_prefix(ESSENTIAL_COLD_PREFIX)?;
    if crate::core::sync::is_lower_hex_64(blob_id) {
        Some(blob_id)
    } else {
        None
    }
}

fn seal_v6_secret(
    session: &VaultSession,
    kind: SecretKind,
    plaintext: &str,
    hint: Option<String>,
) -> Result<SecretRef, IpcError> {
    let trimmed = plaintext.trim();
    if trimmed.is_empty() {
        return Err(IpcError::validation_failed("待封存密料不得为空"));
    }
    repo::seal_secret(
        &session.cold,
        &SealSecretRequest {
            kind,
            plaintext: trimmed.to_string(),
            hint,
        },
    )
    .map_err(IpcError::from)
}

#[allow(dead_code)]
fn encrypt_essential_secret(
    session: &VaultSession,
    essential_id: &str,
    plaintext: &str,
) -> Result<String, IpcError> {
    let aad = format!("av.v6.essential.v1|{essential_id}");
    let sealed = crypto::seal(
        session.mail_key.as_bytes(),
        aad.as_bytes(),
        plaintext.as_bytes(),
    )
    .map_err(|e| IpcError::storage(format!("加密日用凭据失败: {e}")))?;
    Ok(format!("{ESSENTIAL_AEAD_PREFIX}{}", BASE64_STD.encode(sealed)))
}

#[allow(dead_code)]
pub(crate) fn decrypt_essential_secret(
    session: &VaultSession,
    essential_id: &str,
    encoded: &str,
) -> Result<zeroize::Zeroizing<String>, IpcError> {
    let payload = encoded
        .strip_prefix(ESSENTIAL_AEAD_PREFIX)
        .ok_or_else(|| IpcError::storage("日用凭据密文格式非法"))?;
    let raw = BASE64_STD
        .decode(payload.as_bytes())
        .map_err(|_| IpcError::storage("日用凭据密文 Base64 损坏"))?;
    let aad = format!("av.v6.essential.v1|{essential_id}");
    let plain = crypto::open(session.mail_key.as_bytes(), aad.as_bytes(), &raw)
        .map_err(|e| IpcError::storage(format!("解密日用凭据失败: {e}")))?;
    let text = String::from_utf8(plain)
        .map_err(|_| IpcError::storage("日用凭据明文 UTF-8 损坏"))?;
    Ok(zeroize::Zeroizing::new(text))
}

fn map_service_domain_to_type(service_domain: Option<&str>) -> ServiceType {
    match service_domain.unwrap_or("").trim() {
        "infrastructure" => ServiceType::CloudServers,
        "workspace" => ServiceType::AiCompute,
        "finance" => ServiceType::FinancePayments,
        "media" => ServiceType::Subscriptions,
        "commerce" => ServiceType::Subscriptions,
        _ => ServiceType::SocialCustom,
    }
}

fn map_auth_method_to_login_method(auth_method: Option<&str>) -> Option<PlatformLoginMethod> {
    match auth_method.map(str::trim).unwrap_or("") {
        "password" => Some(PlatformLoginMethod::Password),
        "passkey" => Some(PlatformLoginMethod::Passkey),
        "sso" => Some(PlatformLoginMethod::Sso),
        "phone_otp" | "email_otp" => Some(PlatformLoginMethod::Unknown),
        "" => None,
        _ => Some(PlatformLoginMethod::Unknown),
    }
}

fn normalize_region_code_iso2(input: Option<&str>) -> Option<String> {
    let trimmed = input?.trim();
    if trimmed.len() == 2 && trimmed.chars().all(|c| c.is_ascii_alphabetic()) {
        Some(trimmed.to_uppercase())
    } else {
        None
    }
}

fn upsert_v6_tag(tags: &mut Vec<String>, prefix: &str, value: Option<&str>) {
    tags.retain(|t| !t.starts_with(prefix));
    if let Some(raw) = value.map(str::trim).filter(|v| !v.is_empty()) {
        let max_val_chars = 64usize.saturating_sub(prefix.chars().count());
        if max_val_chars > 0 {
            let truncated: String = raw.chars().take(max_val_chars).collect();
            tags.push(format!("{prefix}{truncated}"));
        }
    }
}

#[derive(Default)]
struct EntityV6ColumnPatch<'a> {
    profile_id: Option<&'a str>,
    service_domain: Option<&'a str>,
    service_subcategory: Option<&'a str>,
    auth_method: Option<&'a str>,
    auth_provider_account_id: Option<&'a str>,
    original_login_id: Option<&'a str>,
    account_region: Option<&'a str>,
    kyc_identity_id: Option<&'a str>,
    platform_uid: Option<&'a str>,
    org_workspace_id: Option<&'a str>,
    passkey_device: Option<&'a str>,
    needs_credentials: Option<bool>,
    lifecycle_status: Option<&'a str>,
    platform_id: Option<&'a str>,
    payment_method_id: Option<&'a str>,
}

fn apply_entity_v6_columns(
    conn: &Connection,
    entity_id: &str,
    patch: &EntityV6ColumnPatch<'_>,
) -> Result<(), IpcError> {
    conn.execute(
        "UPDATE entities SET             profile_id = COALESCE(?2, profile_id),             service_domain = COALESCE(?3, service_domain),             service_subcategory = COALESCE(?4, service_subcategory),             auth_method = COALESCE(?5, auth_method),             auth_provider_account_id = COALESCE(?6, auth_provider_account_id),             original_login_id = COALESCE(?7, original_login_id),             account_region = COALESCE(?8, account_region),             kyc_identity_id = COALESCE(?9, kyc_identity_id),             platform_uid = COALESCE(?10, platform_uid),             org_workspace_id = COALESCE(?11, org_workspace_id),             passkey_device = COALESCE(?12, passkey_device),             needs_credentials = COALESCE(?13, needs_credentials),             lifecycle_status = COALESCE(?14, lifecycle_status)          WHERE id = ?1;",
        params![
            entity_id,
            patch.profile_id,
            patch.service_domain,
            patch.service_subcategory,
            patch.auth_method,
            patch.auth_provider_account_id,
            patch.original_login_id,
            patch.account_region,
            patch.kyc_identity_id,
            patch.platform_uid,
            patch.org_workspace_id,
            patch.passkey_device,
            patch.needs_credentials.map(i64::from),
            patch.lifecycle_status,
        ],
    )
    .map_err(|e| IpcError::storage(format!("写入实体 V6 扩展列失败: {e}")))?;
    if let Some(pid) = patch.platform_id.filter(|v| !v.trim().is_empty()) {
        set_entity_ext(conn, entity_id, "platform_id", serde_json::json!(pid.trim()))?;
    }
    if let Some(pm) = patch.payment_method_id.filter(|v| !v.trim().is_empty()) {
        set_entity_ext(
            conn,
            entity_id,
            "payment_method_id",
            serde_json::json!(pm.trim()),
        )?;
    }
    Ok(())
}

const PROFILE_ANCHOR_CURRENCIES: &[&str] = &["CNY", "USD", "JPY", "EUR", "HKD"];
const SUBSCRIPTION_CURRENCIES: &[&str] = &[
    "CNY", "USD", "JPY", "EUR", "HKD", "GBP", "SGD", "AUD", "CAD", "CHF", "KRW", "TWD",
];

/// 档案默认币种严格匹配 `0007_v6_schema.sql` `profiles.default_currency` CHECK 5 锚定币种。
fn validate_profile_currency(raw: &str) -> Result<String, IpcError> {
    let upper = raw.trim().to_uppercase();
    if PROFILE_ANCHOR_CURRENCIES.contains(&upper.as_str()) {
        Ok(upper)
    } else {
        Err(IpcError::validation_failed(format!(
            "不支持的档案默认币种: {raw}（仅允许 CNY/USD/JPY/EUR/HKD）"
        )))
    }
}

/// 订阅 / 账本 / 对账单统一支持 12 个 ISO-4217 币种（JPY/KRW 0 位小数，其余 2 位）。
fn validate_subscription_currency(raw: &str) -> Result<String, IpcError> {
    let upper = raw.trim().to_uppercase();
    if SUBSCRIPTION_CURRENCIES.contains(&upper.as_str()) {
        Ok(upper)
    } else {
        Err(IpcError::validation_failed(format!(
            "不支持的订阅币种: {raw}（仅允许 CNY/USD/JPY/EUR/HKD/GBP/SGD/AUD/CAD/CHF/KRW/TWD）"
        )))
    }
}

fn validate_essential_kind(raw: &str) -> Result<String, IpcError> {
    let lower = raw.trim().to_lowercase();
    match lower.as_str() {
        "wifi" | "device" | "pin" | "router" => Ok(lower),
        _ => Err(IpcError::validation_failed(format!(
            "不支持的 essential kind: {raw}"
        ))),
    }
}

fn validate_subscription_cycle(raw: &str) -> Result<String, IpcError> {
    let lower = raw.trim().to_lowercase();
    match lower.as_str() {
        "monthly" | "quarterly" | "yearly" | "one_time" => Ok(lower),
        _ => Err(IpcError::validation_failed(format!(
            "不支持的订阅周期: {raw}"
        ))),
    }
}

fn validate_subscription_status(raw: &str) -> Result<String, IpcError> {
    let lower = raw.trim().to_lowercase();
    match lower.as_str() {
        "active" | "trial" | "paused" | "canceled" => Ok(lower),
        _ => Err(IpcError::validation_failed(format!(
            "不支持的订阅状态: {raw}"
        ))),
    }
}

/// 通用未实现能力的成功侧占位契约（实际路径一律 Err(not_implemented)）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V6CapabilityAck {
    pub capability: String,
    pub implemented: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V6MutationAck {
    pub entity_id: String,
    pub history_written: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cold_blob_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V6ListRequest {
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
}

// 真实列表响应：只含 id/ref/掩码与元数据，绝不含 password/cvv/totp_secret/backup_codes 明文。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V6ProfileItem {
    pub id: String,
    pub name: String,
    pub is_default: bool,
    pub default_currency: String,
    pub accent_color: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V6ProfileListResponse {
    pub profiles: Vec<V6ProfileItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V6EssentialItem {
    pub id: String,
    pub profile_id: String,
    pub kind: String,
    pub label: String,
    pub pinned_home: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi_security: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi_hidden: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_secret: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_cold_blob_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V6EssentialListResponse {
    pub essentials: Vec<V6EssentialItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V6SubscriptionItem {
    pub id: String,
    pub account_id: String,
    pub payment_method_id: Option<String>,
    pub cycle: String,
    pub amount_minor: i64,
    pub currency: String,
    pub next_renewal_at: Option<String>,
    pub auto_renew: bool,
    pub status: String,
    pub source_mail_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V6SubscriptionListResponse {
    pub subscriptions: Vec<V6SubscriptionItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V6TemplateItem {
    pub id: String,
    pub name: String,
    pub profile_id: Option<String>,
    pub enabled_fields_json: String,
    pub preset_bindings_json: String,
    pub source_account_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V6TemplateListResponse {
    pub templates: Vec<V6TemplateItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V6DeleteByIdRequest {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

// ---------------------------------------------------------------------------
// 1-7 profile / essentials / quick setup：repo 层无对应表与 DTO。
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V6UpsertProfileRequest {
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_currency: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accent_color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_default: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived: Option<bool>,
}

#[derive(Clone, Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct V6UpsertEssentialRequest {
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_home: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi_security: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi_hidden: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_value: Option<String>,
}

impl std::fmt::Debug for V6UpsertEssentialRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("V6UpsertEssentialRequest")
            .field("id", &self.id)
            .field("display_name", &self.display_name)
            .field("kind", &self.kind)
            .field("ssid", &self.ssid)
            .field("secret_value", &self.secret_value.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct V6QuickSetupRequest {
    pub display_name: String,
    /// 仅接受 cold blob ref；禁传明文口令。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_currency: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_contact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masking_mode: Option<String>,
}

#[derive(Clone, Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct V6QuickAddAccountRequest {
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_subcategory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_provider_account_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_login_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_value: Option<String>,
    /// 经由 ColdStore 封存为 `.avcb` 冷块；严禁明文入热表或返回 DTO。
    #[serde(default, alias = "totp_secret", skip_serializing_if = "Option::is_none")]
    pub totp_seed_input: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_codes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_key_single: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment_method_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kyc_identity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_workspace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey_device: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub needs_credentials: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl std::fmt::Debug for V6QuickAddAccountRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("V6QuickAddAccountRequest")
            .field("id", &self.id)
            .field("display_name", &self.display_name)
            .field("platform_id", &self.platform_id)
            .field("domain", &self.domain)
            .field("password_value", &self.password_value.as_ref().map(|_| "<redacted>"))
            .field("totp_seed_input", &self.totp_seed_input.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

pub(crate) fn list_profiles_inner(
    state: &VaultRuntime,
    request: V6ListRequest,
) -> Result<V6ProfileListResponse, IpcError> {
    let limit = request.limit.unwrap_or(200).min(1000) as i64;
    state.with_session(|session| {
        let conn = session.db.conn();
        ensure_default_primary_profile(conn)?;
        let mut stmt = conn
            .prepare(
                "SELECT id, name, is_default, default_currency, accent_color, updated_at \
                 FROM profiles WHERE deleted_at IS NULL ORDER BY is_default DESC, created_at LIMIT ?1;",
            )
            .map_err(|e| IpcError::storage(format!("查询档案失败: {e}")))?;
        let rows = stmt
            .query_map(params![limit], |row| {
                Ok(V6ProfileItem {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    is_default: row.get::<_, i64>(2)? != 0,
                    default_currency: row.get(3)?,
                    accent_color: row.get(4)?,
                    updated_at: row.get(5)?,
                })
            })
            .map_err(|e| IpcError::storage(format!("读取档案行失败: {e}")))?;
        let mut profiles = Vec::new();
        for row in rows {
            profiles.push(row.map_err(|e| IpcError::storage(format!("解析档案行失败: {e}")))?);
        }
        Ok(V6ProfileListResponse { profiles })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_profiles(
    state: State<'_, VaultRuntime>,
    request: V6ListRequest,
) -> Result<V6ProfileListResponse, IpcError> {
    list_profiles_inner(state.inner(), request)
}

pub(crate) fn upsert_profile_inner(
    state: &VaultRuntime,
    request: V6UpsertProfileRequest,
) -> Result<V6MutationAck, IpcError> {
    let name = request.display_name.trim();
    if request.archived != Some(true) && (name.is_empty() || name.chars().count() > 128) {
        return Err(IpcError::validation_failed(
            "display_name 不得为空且不得超过 128 字符",
        ));
    }
    let currency = match request.default_currency.as_deref() {
        Some(raw) if !raw.trim().is_empty() => validate_profile_currency(raw)?,
        _ => "CNY".to_string(),
    };
    state.with_session(|session| {
        let conn = session.db.conn();
        ensure_default_primary_profile(conn)?;
        let ts = now_ms().to_string();

        if request.archived == Some(true) {
            let target_id = if let Some(req_id) = request.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                req_id.to_string()
            } else {
                conn.query_row(
                    "SELECT id FROM profiles WHERE name=?1 AND deleted_at IS NULL ORDER BY created_at LIMIT 1;",
                    params![name],
                    |row| row.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| IpcError::storage(format!("查询待归档档案失败: {e}")))?
                .ok_or_else(|| IpcError::not_found(format!("档案不存在: {name}")))?
            };
            let active_count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM profiles WHERE deleted_at IS NULL;",
                    [],
                    |row| row.get(0),
                )
                .map_err(|e| IpcError::storage(format!("统计活跃档案数失败: {e}")))?;
            if active_count <= 1 {
                return Err(IpcError::validation_failed("至少保留 1 个活跃默认档案，禁止归档最后一个档案"));
            }
            let changed = conn
                .execute(
                    "UPDATE profiles SET deleted_at=?2, is_default=0, updated_at=?2 WHERE id=?1 AND deleted_at IS NULL;",
                    params![target_id, ts],
                )
                .map_err(|e| IpcError::storage(format!("归档档案失败: {e}")))?;
            if changed == 0 {
                return Err(IpcError::not_found(format!("档案不存在或已归档: {target_id}")));
            }
            ensure_default_primary_profile(conn)?;
            return Ok(V6MutationAck {
                entity_id: target_id,
                history_written: false,
                cold_blob_id: None,
            });
        }

        let id = if let Some(req_id) = request.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            req_id.to_string()
        } else {
            let existing: Option<String> = conn
                .query_row(
                    "SELECT id FROM profiles WHERE name=?1 AND deleted_at IS NULL \
                     ORDER BY created_at LIMIT 1;",
                    params![name],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| IpcError::storage(format!("查询档案幂等键失败: {e}")))?;
            match existing {
                Some(id) => id,
                None => new_id("prf")?,
            }
        };
        let ext = match request.note.as_deref() {
            Some(note) => serde_json::json!({ "note": note }).to_string(),
            None => "{}".to_string(),
        };
        let accent = request
            .accent_color
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let is_default_int = i64::from(request.is_default.unwrap_or(false));
        if request.is_default == Some(true) {
            conn.execute("UPDATE profiles SET is_default=0 WHERE deleted_at IS NULL;", [])
                .map_err(|e| IpcError::storage(format!("重置默认档案位失败: {e}")))?;
        }
        conn.execute(
            "INSERT INTO profiles (id, name, is_default, default_currency, accent_color, ext_fields_json, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7) \
             ON CONFLICT(id) DO UPDATE SET name=excluded.name, \
             is_default=CASE WHEN ?8 THEN excluded.is_default ELSE profiles.is_default END, \
             default_currency=excluded.default_currency, \
             accent_color=COALESCE(excluded.accent_color, profiles.accent_color), \
             ext_fields_json=excluded.ext_fields_json, updated_at=excluded.updated_at, deleted_at=NULL;",
            params![id, name, is_default_int, currency, accent, ext, ts, request.is_default.is_some()],
        )
        .map_err(|e| IpcError::storage(format!("写入档案失败: {e}")))?;
        if request.is_default == Some(true) {
            conn.execute(
                "UPDATE vault_settings SET active_profile_id=?1 WHERE id=1;",
                params![id],
            )
            .map_err(|e| IpcError::storage(format!("更新活动档案失败: {e}")))?;
        }
        Ok(V6MutationAck {
            entity_id: id,
            history_written: false,
            cold_blob_id: None,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_upsert_profile(
    state: State<'_, VaultRuntime>,
    request: V6UpsertProfileRequest,
) -> Result<V6MutationAck, IpcError> {
    upsert_profile_inner(state.inner(), request)
}

pub(crate) fn list_essentials_inner(
    state: &VaultRuntime,
    request: V6ListRequest,
) -> Result<V6EssentialListResponse, IpcError> {
    let limit = request.limit.unwrap_or(200).min(1000) as i64;
    let scope_profile = request
        .profile_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "all")
        .map(str::to_string);
    state.with_session(|session| {
        let conn = session.db.conn();
        let mut stmt = conn
            .prepare(
                "SELECT id, profile_id, kind, label, pinned_home, ssid, wifi_security, wifi_hidden, secret_value_enc \
                 FROM essentials \
                 WHERE (?1 IS NULL OR profile_id=?1) \
                 ORDER BY pinned_home DESC, label LIMIT ?2;",
            )
            .map_err(|e| IpcError::storage(format!("查询 essentials 失败: {e}")))?;
        let rows = stmt
            .query_map(params![scope_profile, limit], |row| {
                let enc: Option<String> = row.get(8)?;
                let secret_cold_blob_id = enc
                    .as_deref()
                    .and_then(essential_cold_blob_id_from_enc)
                    .map(str::to_string);
                Ok(V6EssentialItem {
                    id: row.get(0)?,
                    profile_id: row.get(1)?,
                    kind: row.get(2)?,
                    label: row.get(3)?,
                    pinned_home: row.get::<_, i64>(4)? != 0,
                    ssid: row.get(5)?,
                    wifi_security: row.get(6)?,
                    wifi_hidden: Some(row.get::<_, i64>(7)? != 0),
                    has_secret: Some(enc.as_deref().is_some_and(|v| !v.is_empty())),
                    secret_cold_blob_id,
                })
            })
            .map_err(|e| IpcError::storage(format!("读取 essentials 行失败: {e}")))?;
        let mut essentials = Vec::new();
        for row in rows {
            essentials.push(
                row.map_err(|e| IpcError::storage(format!("解析 essentials 行失败: {e}")))?,
            );
        }
        Ok(V6EssentialListResponse { essentials })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_essentials(
    state: State<'_, VaultRuntime>,
    request: V6ListRequest,
) -> Result<V6EssentialListResponse, IpcError> {
    list_essentials_inner(state.inner(), request)
}

pub(crate) fn upsert_essential_inner(
    state: &VaultRuntime,
    request: V6UpsertEssentialRequest,
) -> Result<V6MutationAck, IpcError> {
    let label = request.display_name.trim();
    if label.is_empty() || label.chars().count() > 128 {
        return Err(IpcError::validation_failed(
            "display_name 不得为空且不得超过 128 字符",
        ));
    }
    let kind = match request.kind.as_deref() {
        Some(raw) if !raw.trim().is_empty() => validate_essential_kind(raw)?,
        _ => "device".to_string(),
    };
    let pinned_home = i64::from(request.pinned_home.unwrap_or(false));
    let wifi_hidden = i64::from(request.wifi_hidden.unwrap_or(false));
    let ssid = request
        .ssid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let wifi_security = request
        .wifi_security
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    state.with_session(|session| {
        let conn = session.db.conn();
        let requested_profile = request
            .profile_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "all");
        let profile_id = if let Some(pid) = requested_profile {
            let exists: i64 = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM profiles WHERE id=?1 AND deleted_at IS NULL);",
                    params![pid],
                    |row| row.get(0),
                )
                .map_err(|e| IpcError::storage(format!("校验 essential 档案失败: {e}")))?;
            if exists != 0 {
                pid.to_string()
            } else {
                ensure_profile(conn, "默认档案")?
            }
        } else {
            ensure_profile(conn, "默认档案")?
        };

        let id = if let Some(req_id) = request.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            req_id.to_string()
        } else {
            let existing: Option<String> = conn
                .query_row(
                    "SELECT id FROM essentials WHERE profile_id=?1 AND label=?2 \
                     ORDER BY rowid LIMIT 1;",
                    params![profile_id, label],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| IpcError::storage(format!("查询 essential 幂等键失败: {e}")))?;
            match existing {
                Some(id) => id,
                None => new_id("ess")?,
            }
        };

        let (secret_enc, mut cold_blob_id) =
            match request.secret_value.as_deref().filter(|s| !s.is_empty()) {
                Some(plain) => {
                    let blob = session
                        .cold
                        .put(plain.as_bytes(), Some("text/plain"))
                        .map_err(|e| IpcError::storage(format!("封存日用凭据冷块失败: {e}")))?;
                    (
                        Some(format!("{ESSENTIAL_COLD_PREFIX}{}", blob.blob_id)),
                        Some(blob.blob_id),
                    )
                }
                None => (None, None),
            };

        conn.execute(
            "INSERT INTO essentials (id, profile_id, kind, label, secret_value_enc, pinned_home, ssid, wifi_security, wifi_hidden) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
             ON CONFLICT(id) DO UPDATE SET \
                profile_id=excluded.profile_id, \
                kind=excluded.kind, \
                label=excluded.label, \
                secret_value_enc=COALESCE(excluded.secret_value_enc, essentials.secret_value_enc), \
                pinned_home=excluded.pinned_home, \
                ssid=COALESCE(excluded.ssid, essentials.ssid), \
                wifi_security=COALESCE(excluded.wifi_security, essentials.wifi_security), \
                wifi_hidden=excluded.wifi_hidden;",
            params![
                id,
                profile_id,
                kind,
                label,
                secret_enc,
                pinned_home,
                ssid,
                wifi_security,
                wifi_hidden,
            ],
        )
        .map_err(|e| IpcError::storage(format!("写入 essential 失败: {e}")))?;
        if cold_blob_id.is_none() {
            let existing_enc = conn
                .query_row(
                    "SELECT secret_value_enc FROM essentials WHERE id=?1;",
                    params![id],
                    |row| row.get::<_, Option<String>>(0),
                )
                .optional()
                .map_err(|e| IpcError::storage(format!("读取 essential 冷块指针失败: {e}")))?
                .flatten();
            cold_blob_id = existing_enc
                .as_deref()
                .and_then(essential_cold_blob_id_from_enc)
                .map(str::to_string);
        }
        Ok(V6MutationAck {
            entity_id: id,
            history_written: false,
            cold_blob_id,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_upsert_essential(
    state: State<'_, VaultRuntime>,
    request: V6UpsertEssentialRequest,
) -> Result<V6MutationAck, IpcError> {
    upsert_essential_inner(state.inner(), request)
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_delete_essential(
    _state: State<'_, VaultRuntime>,
    _request: V6DeleteByIdRequest,
) -> Result<V6CapabilityAck, IpcError> {
    _state.with_session(|session| {
        let changed = session
            .db
            .conn()
            .execute("DELETE FROM essentials WHERE id=?1;", params![_request.id])
            .map_err(|e| IpcError::storage(format!("删除 essential 失败: {e}")))?;
        if changed == 0 {
            return Err(IpcError::not_found(format!(
                "essential 不存在: {}",
                _request.id
            )));
        }
        Ok(V6CapabilityAck {
            capability: "vault_delete_essential".to_string(),
            implemented: true,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_complete_quick_setup(
    _state: State<'_, VaultRuntime>,
    _request: V6QuickSetupRequest,
) -> Result<V6CapabilityAck, IpcError> {
    let name = _request.display_name.trim();
    if name.is_empty() || name.chars().count() > 128 {
        return Err(IpcError::validation_failed(
            "display_name 不得为空且不得超过 128 字符",
        ));
    }
    let cur = match _request.default_currency.as_deref().map(str::trim) {
        Some("USD") => "USD",
        Some("EUR") => "EUR",
        Some("HKD") => "HKD",
        Some("JPY") => "JPY",
        Some("CNY") | None | Some("") => "CNY",
        Some(_) => {
            return Err(IpcError::validation_failed(
                "default_currency 必须是 CNY/USD/EUR/HKD/JPY",
            ));
        }
    };
    _state.with_session(|session| {
        let conn = session.db.conn();
        let id = match _request.profile_id.as_deref().map(str::trim) {
            Some(pid) if !pid.is_empty() && pid.len() <= 64 => pid.to_string(),
            _ => new_id("prf")?,
        };
        let ts = now_ms().to_string();
        let mut ext_obj = serde_json::Map::new();
        if let Some(reference) = _request.secret_ref.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            ext_obj.insert("secret_ref".to_string(), serde_json::Value::String(reference.to_string()));
        }
        if let Some(contact) = _request.primary_contact.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            ext_obj.insert("primary_contact".to_string(), serde_json::Value::String(contact.to_string()));
        }
        let ext = serde_json::Value::Object(ext_obj).to_string();
        let tx = conn
            .unchecked_transaction()
            .map_err(|e| IpcError::storage(format!("quick_setup 事务开启失败: {e}")))?;
        tx.execute("UPDATE profiles SET is_default = 0 WHERE is_default != 0;", [])
            .map_err(|e| IpcError::storage(format!("重置旧默认档案标记失败: {e}")))?;
        tx.execute(
            "INSERT INTO profiles (id, name, is_default, default_currency, ext_fields_json, \
             created_at, updated_at) VALUES (?1, ?2, 1, ?3, ?4, ?5, ?5) \
             ON CONFLICT(id) DO UPDATE SET name=excluded.name, is_default=1, \
             default_currency=excluded.default_currency, ext_fields_json=excluded.ext_fields_json, \
             updated_at=excluded.updated_at;",
            params![id, name, cur, ext, ts],
        )
        .map_err(|e| IpcError::storage(format!("写入默认档案失败: {e}")))?;
        tx.execute(
            "UPDATE vault_settings SET active_profile_id=?1 WHERE id=1;",
            params![id],
        )
        .map_err(|e| IpcError::storage(format!("切换活动档案失败: {e}")))?;
        if let Some(mm) = _request.masking_mode.as_deref().map(str::trim) {
            if matches!(mm, "off" | "balanced" | "full") {
                tx.execute(
                    "INSERT INTO _meta(key, value) VALUES('v6_masking_mode', ?1) \
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
                    params![mm],
                )
                .map_err(|e| IpcError::storage(format!("写入防窥模式失败: {e}")))?;
            }
        }
        tx.commit()
            .map_err(|e| IpcError::storage(format!("quick_setup 事务提交失败: {e}")))?;
        Ok(V6CapabilityAck {
            capability: id,
            implemented: true,
        })
    })
}

pub(crate) fn quick_add_account_inner(
    state: &VaultRuntime,
    request: V6QuickAddAccountRequest,
) -> Result<V6MutationAck, IpcError> {
    let display_name = request.display_name.trim();
    if display_name.is_empty() || display_name.chars().count() > 256 {
        return Err(IpcError::validation_failed(
            "display_name 不得为空且不得超过 256 字符",
        ));
    }
    state.with_session(|session| {
        let conn = session.db.conn();
        let profile_id = if let Some(pid) = request
            .profile_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "all")
        {
            pid.to_string()
        } else {
            ensure_default_primary_profile(conn)?
        };

        // S1 硬红线：所有高敏密料强制经 ColdStore 落 `.avcb` 冷块，热表 `attributes_json` 仅存 SecretRef
        let password_ref = match request.password_value.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(pwd) => Some(seal_v6_secret(session, SecretKind::Password, pwd, None)?),
            None => None,
        };
        let totp_secret_ref = match request.totp_seed_input.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(seed) => Some(seal_v6_secret(session, SecretKind::TotpSecret, seed, None)?),
            None => None,
        };
        let cleaned_backup_codes: Vec<String> = request
            .backup_codes
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty())
            .collect();
        let backup_codes_ref = if cleaned_backup_codes.is_empty() {
            None
        } else {
            let codes_json = serde_json::to_string(&cleaned_backup_codes)
                .map_err(|e| IpcError::storage(format!("序列化备用码失败: {e}")))?;
            Some(seal_v6_secret(
                session,
                SecretKind::BackupCodes,
                &codes_json,
                Some(format!("{} codes", cleaned_backup_codes.len())),
            )?)
        };

        let mut tags: Vec<String> = request
            .tags
            .clone()
            .unwrap_or_default()
            .into_iter()
            .filter(|t| !t.trim().is_empty() && !t.starts_with("_v6:"))
            .collect();
        upsert_v6_tag(&mut tags, "_v6:p=", Some(&profile_id));
        upsert_v6_tag(&mut tags, "_v6:pl=", request.platform_id.as_deref());
        upsert_v6_tag(&mut tags, "_v6:sd=", request.service_domain.as_deref());
        upsert_v6_tag(&mut tags, "_v6:ss=", request.service_subcategory.as_deref());
        upsert_v6_tag(&mut tags, "_v6:am=", request.auth_method.as_deref());
        upsert_v6_tag(&mut tags, "_v6:pm=", request.payment_method_id.as_deref());
        upsert_v6_tag(&mut tags, "_v6:lc=", Some("active"));
        upsert_v6_tag(&mut tags, "_v6:ar=", request.account_region.as_deref());
        upsert_v6_tag(&mut tags, "_v6:kyc=", request.kyc_identity_id.as_deref());
        upsert_v6_tag(&mut tags, "_v6:uid=", request.platform_uid.as_deref());
        upsert_v6_tag(&mut tags, "_v6:org=", request.org_workspace_id.as_deref());
        upsert_v6_tag(&mut tags, "_v6:pkd=", request.passkey_device.as_deref());
        upsert_v6_tag(&mut tags, "_v6:sso=", request.auth_provider_account_id.as_deref());
        upsert_v6_tag(&mut tags, "_v6:ol=", request.original_login_id.as_deref());
        if !cleaned_backup_codes.is_empty() {
            let cnt = cleaned_backup_codes.len().to_string();
            upsert_v6_tag(&mut tags, "_v6:bc=", Some(&cnt));
        }

        let region_code = normalize_region_code_iso2(
            request
                .region_code
                .as_deref()
                .or(request.account_region.as_deref()),
        );
        let req_id = request
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let upsert = UpsertEntityRequest {
            id: req_id,
            display_name: display_name.to_string(),
            region_code,
            group_ids: Vec::new(),
            status: Some(RiskStatus::Normal),
            tags,
            attributes: EntityAttributes::PlatformAccount(PlatformAccountAttributes {
                platform_name: request
                    .platform_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(display_name)
                    .to_string(),
                service_type: map_service_domain_to_type(request.service_domain.as_deref()),
                login_url: request
                    .domain
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                login_method: map_auth_method_to_login_method(request.auth_method.as_deref()),
                primary_email_id: None,
                handle: request
                    .login_identifier
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                password_ref,
                password_hint: None,
                totp_secret_ref,
                backup_codes_ref,
                security_questions: Vec::new(),
                registration_identity_id: None,
                registration_address_snapshot: None,
                registration_postal_code: None,
                registration_ip_snapshot_id: None,
                registered_at: None,
                container_id: None,
                status: None,
                subscription: None,
                session_state_ref: None,
                cookie_ttl_summary: None,
                notes: request
                    .note
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
            }),
            change_source: Some(ChangeSource::ManualEdit),
            note: request.note.clone(),
        };

        let created = repo::upsert_entity_with_pwd_hmac(
            &session.db,
            &session.cold,
            &upsert,
            &session.pwd_hmac,
        )?;
        let id = created.id;

        apply_entity_v6_columns(
            session.db.conn(),
            &id,
            &EntityV6ColumnPatch {
                profile_id: Some(&profile_id),
                service_domain: request.service_domain.as_deref(),
                service_subcategory: request.service_subcategory.as_deref(),
                auth_method: request.auth_method.as_deref(),
                auth_provider_account_id: request.auth_provider_account_id.as_deref(),
                original_login_id: request.original_login_id.as_deref(),
                account_region: request.account_region.as_deref(),
                kyc_identity_id: request.kyc_identity_id.as_deref(),
                platform_uid: request.platform_uid.as_deref(),
                org_workspace_id: request.org_workspace_id.as_deref(),
                passkey_device: request.passkey_device.as_deref(),
                needs_credentials: request.needs_credentials,
                lifecycle_status: Some("active"),
                platform_id: request.platform_id.as_deref(),
                payment_method_id: request.payment_method_id.as_deref(),
            },
        )?;

        if let Some(reference) = request.secret_ref.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            set_entity_ext(
                session.db.conn(),
                &id,
                "quick_add_secret_ref",
                serde_json::json!(reference),
            )?;
        }
        if let Some(rk) = request
            .recovery_key_single
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let rk_ref = seal_v6_secret(session, SecretKind::PrivateKey, rk, None)?;
            let rk_val = serde_json::to_value(&rk_ref)
                .map_err(|e| IpcError::storage(format!("序列化恢复密钥 ref 失败: {e}")))?;
            set_entity_ext(session.db.conn(), &id, "recovery_key_ref", rk_val)?;
        }

        super::refresh_index(session)?;
        Ok(V6MutationAck {
            entity_id: id,
            history_written: false,
            cold_blob_id: None,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_quick_add_account(
    state: State<'_, VaultRuntime>,
    request: V6QuickAddAccountRequest,
) -> Result<V6MutationAck, IpcError> {
    quick_add_account_inner(state.inner(), request)
}

// ---------------------------------------------------------------------------
// 8 / 10 / 11 字段更新：唯一公开的 field_history 压栈入口是
// repo::upsert_entity_with_pwd_hmac（高敏字段先经 ColdStore 封存为冷块再更新 ref）。
// ---------------------------------------------------------------------------

#[derive(Clone, Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct V6UpdateEntityFieldRequest {
    pub entity_id: String,
    pub field_path: String,
    pub new_value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl std::fmt::Debug for V6UpdateEntityFieldRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("V6UpdateEntityFieldRequest")
            .field("entity_id", &self.entity_id)
            .field("field_path", &self.field_path)
            .field("new_value", &"<redacted>")
            .field("note", &self.note)
            .finish()
    }
}

pub(crate) fn update_entity_field_inner(
    state: &VaultRuntime,
    request: V6UpdateEntityFieldRequest,
) -> Result<V6MutationAck, IpcError> {
    state.with_session(|session| {
        let mut entity = repo::get_entity(&session.db, &request.entity_id)?.entity;
        let trimmed = request.new_value.trim();
        let mut v6_patch = EntityV6ColumnPatch::default();
        let mut need_explicit_history = false;
        let mut sync_sub_payment: Option<String> = None;

        match request.field_path.as_str() {
            "display_name" => {
                if trimmed.is_empty() || trimmed.chars().count() > 256 {
                    return Err(IpcError::validation_failed(
                        "display_name 不得为空且不得超过 256 字符",
                    ));
                }
                entity.display_name = trimmed.to_string();
            }
            "region_code" | "account_region" => {
                if let Some(iso) = normalize_region_code_iso2(Some(trimmed)) {
                    entity.region_code = Some(iso);
                } else if request.field_path == "region_code" && !trimmed.is_empty() {
                    return Err(IpcError::validation_failed("region_code 必须为 2 位国家/地区码"));
                }
                v6_patch.account_region = Some(trimmed);
                upsert_v6_tag(&mut entity.tags, "_v6:ar=", Some(trimmed));
                need_explicit_history = true;
            }
            "login_identifier" => {
                if let EntityAttributes::PlatformAccount(ref mut acct) = entity.attributes {
                    acct.handle = if trimmed.is_empty() { None } else { Some(trimmed.to_string()) };
                } else {
                    return Err(IpcError::validation_failed("该实体类型不支持 login_identifier"));
                }
            }
            "password_value" => {
                // S1：明文主密码强制经 ColdStore 落 `.avcb` 冷块，attributes_json 仅存 SecretRef
                let new_ref = if trimmed.is_empty() {
                    None
                } else {
                    Some(seal_v6_secret(session, SecretKind::Password, trimmed, None)?)
                };
                if let EntityAttributes::PlatformAccount(ref mut acct) = entity.attributes {
                    acct.password_ref = new_ref;
                } else {
                    return Err(IpcError::validation_failed("该实体类型不支持 password_value"));
                }
            }
            "totp_secret" | "totp_seed_input" => {
                let new_ref = if trimmed.is_empty() {
                    None
                } else {
                    Some(seal_v6_secret(session, SecretKind::TotpSecret, trimmed, None)?)
                };
                if let EntityAttributes::PlatformAccount(ref mut acct) = entity.attributes {
                    acct.totp_secret_ref = new_ref;
                } else {
                    return Err(IpcError::validation_failed("该实体类型不支持 TOTP 密钥"));
                }
            }
            "backup_codes" => {
                let codes: Vec<String> = if trimmed.starts_with('[') {
                    serde_json::from_str::<Vec<String>>(trimmed).unwrap_or_default()
                } else {
                    trimmed
                        .split(|c| c == '\n' || c == '\r' || c == ',' || c == ';')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect()
                };
                let new_ref = if codes.is_empty() {
                    None
                } else {
                    let json = serde_json::to_string(&codes)
                        .map_err(|e| IpcError::storage(format!("序列化备用码失败: {e}")))?;
                    Some(seal_v6_secret(
                        session,
                        SecretKind::BackupCodes,
                        &json,
                        Some(format!("{} codes", codes.len())),
                    )?)
                };
                if let EntityAttributes::PlatformAccount(ref mut acct) = entity.attributes {
                    acct.backup_codes_ref = new_ref;
                    let cnt = codes.len().to_string();
                    upsert_v6_tag(
                        &mut entity.tags,
                        "_v6:bc=",
                        if codes.is_empty() { None } else { Some(&cnt) },
                    );
                } else {
                    return Err(IpcError::validation_failed("该实体类型不支持 backup_codes"));
                }
            }
            "domain" => {
                if let EntityAttributes::PlatformAccount(ref mut acct) = entity.attributes {
                    acct.login_url = if trimmed.is_empty() { None } else { Some(trimmed.to_string()) };
                } else {
                    return Err(IpcError::validation_failed("该实体类型不支持 domain"));
                }
            }
            "platform_id" => {
                v6_patch.platform_id = Some(trimmed);
                upsert_v6_tag(&mut entity.tags, "_v6:pl=", Some(trimmed));
                if let EntityAttributes::PlatformAccount(ref mut acct) = entity.attributes {
                    if !trimmed.is_empty() {
                        acct.platform_name = trimmed.to_string();
                    }
                }
                need_explicit_history = true;
            }
            "auth_method" => {
                v6_patch.auth_method = Some(trimmed);
                upsert_v6_tag(&mut entity.tags, "_v6:am=", Some(trimmed));
                if let EntityAttributes::PlatformAccount(ref mut acct) = entity.attributes {
                    acct.login_method = map_auth_method_to_login_method(Some(trimmed));
                }
                need_explicit_history = true;
            }
            "profile_id" => {
                if trimmed.is_empty() {
                    return Err(IpcError::validation_failed("profile_id 不得为空"));
                }
                v6_patch.profile_id = Some(trimmed);
                upsert_v6_tag(&mut entity.tags, "_v6:p=", Some(trimmed));
                need_explicit_history = true;
            }
            "payment_method_id" => {
                v6_patch.payment_method_id = Some(trimmed);
                upsert_v6_tag(&mut entity.tags, "_v6:pm=", Some(trimmed));
                sync_sub_payment = Some(trimmed.to_string());
                need_explicit_history = true;
            }
            "original_login_id" => {
                v6_patch.original_login_id = Some(trimmed);
                upsert_v6_tag(&mut entity.tags, "_v6:ol=", Some(trimmed));
                need_explicit_history = true;
            }
            "kyc_identity_id" => {
                v6_patch.kyc_identity_id = Some(trimmed);
                upsert_v6_tag(&mut entity.tags, "_v6:kyc=", Some(trimmed));
                need_explicit_history = true;
            }
            "platform_uid" => {
                v6_patch.platform_uid = Some(trimmed);
                upsert_v6_tag(&mut entity.tags, "_v6:uid=", Some(trimmed));
                need_explicit_history = true;
            }
            "org_workspace_id" => {
                v6_patch.org_workspace_id = Some(trimmed);
                upsert_v6_tag(&mut entity.tags, "_v6:org=", Some(trimmed));
                need_explicit_history = true;
            }
            "passkey_device" => {
                v6_patch.passkey_device = Some(trimmed);
                upsert_v6_tag(&mut entity.tags, "_v6:pkd=", Some(trimmed));
                need_explicit_history = true;
            }
            "note" => {
                if let EntityAttributes::PlatformAccount(ref mut acct) = entity.attributes {
                    acct.notes = if trimmed.is_empty() { None } else { Some(trimmed.to_string()) };
                } else {
                    need_explicit_history = true;
                }
            }
            "status" => {
                let parsed_status = match trimmed {
                    "normal" | "active" => RiskStatus::Normal,
                    "expiring" | "cooldown" => RiskStatus::Expiring,
                    "appealing" => RiskStatus::Appealing,
                    "banned" => RiskStatus::Banned,
                    "risk_hold" => RiskStatus::RiskHold,
                    "archived" | "deleted_upstream" | "migrated" => RiskStatus::Archived,
                    _ => {
                        return Err(IpcError::validation_failed(format!(
                            "非法 status 值: {trimmed}"
                        )));
                    }
                };
                entity.status = parsed_status;
                let lc = match trimmed {
                    "normal" | "active" => "active",
                    "expiring" | "cooldown" | "risk_hold" => "cooldown",
                    "appealing" => "appealing",
                    "banned" => "banned",
                    "migrated" => "migrated",
                    "deleted_upstream" => "deleted_upstream",
                    _ => "archived",
                };
                v6_patch.lifecycle_status = Some(lc);
                upsert_v6_tag(&mut entity.tags, "_v6:lc=", Some(lc));
            }
            other => {
                return Err(IpcError::validation_failed(format!(
                    "field_path={other} 不在受控白名单内"
                )));
            }
        }

        let before_hist_count: i64 = session
            .db
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM field_history WHERE entity_id = ?1;",
                params![entity.id],
                |r| r.get(0),
            )
            .unwrap_or(0);

        let upsert = UpsertEntityRequest {
            id: Some(entity.id.clone()),
            display_name: entity.display_name.clone(),
            region_code: entity.region_code.clone(),
            group_ids: entity.group_ids.clone(),
            status: Some(entity.status.clone()),
            tags: entity.tags.clone(),
            attributes: entity.attributes.clone(),
            change_source: Some(ChangeSource::ManualEdit),
            note: request.note.clone(),
        };
        let updated = repo::upsert_entity_with_pwd_hmac(
            &session.db,
            &session.cold,
            &upsert,
            &session.pwd_hmac,
        )?;
        apply_entity_v6_columns(session.db.conn(), &updated.id, &v6_patch)?;
        if let Some(pm_id) = sync_sub_payment {
            let pm_opt = if pm_id.is_empty() { None } else { Some(pm_id) };
            let _ = session.db.conn().execute(
                "UPDATE subscriptions SET payment_method_id = ?2 WHERE account_id = ?1;",
                params![updated.id, pm_opt],
            );
        }

        let after_hist_count: i64 = session
            .db
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM field_history WHERE entity_id = ?1;",
                params![updated.id],
                |r| r.get(0),
            )
            .unwrap_or(0);

        let mut history_written = after_hist_count > before_hist_count;
        if !history_written && need_explicit_history {
            let history_id = new_id("fh")?;
            let safe_masked = Some(if trimmed.is_empty() {
                "(empty)".to_string()
            } else {
                trimmed.chars().take(64).collect::<String>()
            });
            session
                .db
                .conn()
                .execute(
                    "INSERT INTO field_history (id, entity_id, field_path, old_value_masked, \
                     new_value_masked, old_value_ref_json, new_value_ref_json, change_source, actor, \
                     changed_at, note) VALUES (?1, ?2, ?3, NULL, ?4, NULL, NULL, 'manual_edit', 'human', ?5, ?6);",
                    params![
                        history_id,
                        updated.id,
                        request.field_path,
                        safe_masked,
                        now_ms(),
                        request.note,
                    ],
                )
                .map_err(|e| IpcError::storage(format!("写入 V6 字段历史失败: {e}")))?;
            history_written = true;
        }

        super::refresh_index(session)?;
        Ok(V6MutationAck {
            entity_id: updated.id,
            history_written,
            cold_blob_id: None,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_update_entity_field(
    state: State<'_, VaultRuntime>,
    request: V6UpdateEntityFieldRequest,
) -> Result<V6MutationAck, IpcError> {
    update_entity_field_inner(state.inner(), request)
}

#[derive(Clone, Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct V6UpdateRecoveryKeyRequest {
    pub entity_id: String,
    /// 新恢复密钥明文，仅内存驻留；响应不回传。
    pub recovery_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl std::fmt::Debug for V6UpdateRecoveryKeyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("V6UpdateRecoveryKeyRequest")
            .field("entity_id", &self.entity_id)
            .field("recovery_key", &"<redacted>")
            .field("note", &self.note)
            .finish()
    }
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_update_recovery_key_single(
    _state: State<'_, VaultRuntime>,
    _request: V6UpdateRecoveryKeyRequest,
) -> Result<V6MutationAck, IpcError> {
    _state.with_session(|session| {
        repo::get_entity(&session.db, &_request.entity_id)?;
        if _request.recovery_key.trim().is_empty() {
            return Err(IpcError::validation_failed("recovery_key 不得为空"));
        }
        // 明文只在内存中封存到冷块；DB 与 history 只留 ref，无明文。
        let secret_ref = repo::seal_secret(
            &session.cold,
            &SealSecretRequest {
                kind: SecretKind::PrivateKey,
                plaintext: _request.recovery_key.clone(),
                hint: None,
            },
        )?;
        let ref_value = serde_json::to_value(&secret_ref)
            .map_err(|e| IpcError::storage(format!("序列化恢复密钥 ref 失败: {e}")))?;
        let new_ref_json = ref_value.to_string();

        let conn = session.db.conn();
        let raw: Option<String> = conn
            .query_row(
                "SELECT ext_fields_json FROM entities WHERE id=?1;",
                params![_request.entity_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| IpcError::storage(format!("读取实体扩展字段失败: {e}")))?;
        let raw = raw.ok_or_else(|| {
            IpcError::not_found(format!("实体不存在: {}", _request.entity_id))
        })?;
        let mut obj: serde_json::Value =
            serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({}));
        if !obj.is_object() {
            obj = serde_json::json!({});
        }
        let old_ref_json = obj
            .get("recovery_key_ref")
            .filter(|v| !v.is_null())
            .map(|v| v.to_string());
        obj["recovery_key_ref"] = ref_value;
        let ext_json = serde_json::to_string(&obj)
            .map_err(|e| IpcError::storage(format!("序列化实体扩展字段失败: {e}")))?;

        let history_id = new_id("fh")?;
        let tx = conn
            .unchecked_transaction()
            .map_err(|e| IpcError::storage(format!("恢复密钥事务开启失败: {e}")))?;
        tx.execute(
            "UPDATE entities SET ext_fields_json=?2 WHERE id=?1;",
            params![_request.entity_id, ext_json],
        )
        .map_err(|e| IpcError::storage(format!("写入恢复密钥 ref 失败: {e}")))?;
        tx.execute(
            "INSERT INTO field_history (id, entity_id, field_path, old_value_masked, \
             new_value_masked, old_value_ref_json, new_value_ref_json, change_source, actor, \
             changed_at, note) VALUES (?1, ?2, 'recovery_key_single', NULL, NULL, ?3, ?4, \
             'manual_edit', 'human', ?5, ?6);",
            params![
                history_id,
                _request.entity_id,
                old_ref_json,
                new_ref_json,
                now_ms(),
                _request.note
            ],
        )
        .map_err(|e| IpcError::storage(format!("写入 field_history 失败: {e}")))?;
        tx.commit()
            .map_err(|e| IpcError::storage(format!("恢复密钥事务提交失败: {e}")))?;

        Ok(V6MutationAck {
            entity_id: _request.entity_id.clone(),
            history_written: true,
            cold_blob_id: None,
        })
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V6SetLifecycleStatusRequest {
    pub entity_id: String,
    pub status: RiskStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_set_lifecycle_status(
    state: State<'_, VaultRuntime>,
    request: V6SetLifecycleStatusRequest,
) -> Result<V6MutationAck, IpcError> {
    state.with_session(|session| {
        let entity = repo::get_entity(&session.db, &request.entity_id)?.entity;
        let upsert = UpsertEntityRequest {
            id: Some(entity.id.clone()),
            display_name: entity.display_name.clone(),
            region_code: entity.region_code.clone(),
            group_ids: entity.group_ids.clone(),
            status: Some(request.status),
            tags: entity.tags.clone(),
            attributes: entity.attributes.clone(),
            change_source: Some(ChangeSource::ManualEdit),
            note: request.note.clone(),
        };
        let updated = repo::upsert_entity_with_pwd_hmac(
            &session.db,
            &session.cold,
            &upsert,
            &session.pwd_hmac,
        )?;
        super::refresh_index(session)?;
        Ok(V6MutationAck {
            entity_id: updated.id,
            history_written: true,
            cold_blob_id: None,
        })
    })
}

// ---------------------------------------------------------------------------
// 9 / 12-19 / 23 直写 0007 新表：参数化 SQL + 空表返回空 Vec。
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V6ToggleBackupCodeRequest {
    pub backup_code_ref: String,
    pub used: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct V6UpsertSubscriptionRequest {
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment_method_id: Option<String>,
    #[serde(default, alias = "billing_cycle", skip_serializing_if = "Option::is_none")]
    pub cycle: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_minor: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
    #[serde(default, alias = "next_billing_at", skip_serializing_if = "Option::is_none")]
    pub next_renewal_at: Option<String>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_renew: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_mail_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V6SyncMailBillingRequest {
    pub mail_message_id: String,
    #[serde(default)]
    pub account_name: Option<String>,
    #[serde(default)]
    pub platform_id: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub service_domain: Option<String>,
    #[serde(default)]
    pub service_subcategory: Option<String>,
    #[serde(default)]
    pub cycle: Option<String>,
    #[serde(default)]
    pub amount_minor: Option<i64>,
    #[serde(default)]
    pub currency: Option<String>,
    #[serde(default)]
    pub next_renewal_at: Option<String>,
    #[serde(default)]
    pub payment_method_id: Option<String>,
    #[serde(default)]
    pub auto_renew: Option<bool>,
    #[serde(default)]
    pub profile_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V6SyncMailBillingResponse {
    pub undo_handle: String,
    pub created_entity_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V6SetFxRatesRequest {
    /// ISO-4217 代码 -> 对 CNY 汇率；数值字符串避免 f64 精度漂移。
    pub rates: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct V6SaveTemplateRequest {
    pub template_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_ref: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct V6UpsertRegistryItemRequest {
    pub registry_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_ref: Option<String>,
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_toggle_backup_code_used(
    _state: State<'_, VaultRuntime>,
    _request: V6ToggleBackupCodeRequest,
) -> Result<V6CapabilityAck, IpcError> {
    let reference = _request.backup_code_ref.trim();
    if reference.is_empty() || reference.len() > 512 {
        return Err(IpcError::validation_failed(
            "backup_code_ref 不得为空且不得超过 512 字节",
        ));
    }
    let key = format!("v6_backup_code_used:{reference}");
    let value = if _request.used { "1" } else { "0" };
    _state.with_session(|session| {
        session
            .db
            .conn()
            .execute(
                "INSERT INTO _meta (key, value) VALUES (?1, ?2) \
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value;",
                params![key, value],
            )
            .map_err(|e| IpcError::storage(format!("写入备用码 used 位失败: {e}")))?;
        Ok(V6CapabilityAck {
            capability: "vault_toggle_backup_code_used".to_string(),
            implemented: true,
        })
    })
}

pub(crate) fn list_subscriptions_inner(
    state: &VaultRuntime,
    request: V6ListRequest,
) -> Result<V6SubscriptionListResponse, IpcError> {
    let limit = request.limit.unwrap_or(200).min(1000) as i64;
    let scope_profile = request
        .profile_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "all")
        .map(str::to_string);
    state.with_session(|session| {
        let conn = session.db.conn();
        let mut stmt = conn
            .prepare(
                "SELECT s.id, s.account_id, s.payment_method_id, s.cycle, s.amount_minor, \
                 s.currency, s.next_renewal_at, s.auto_renew, s.status, s.source_mail_id \
                 FROM subscriptions s WHERE (?1 IS NULL OR EXISTS \
                 (SELECT 1 FROM entities e WHERE e.id=s.account_id AND e.profile_id=?1)) \
                 ORDER BY s.next_renewal_at LIMIT ?2;",
            )
            .map_err(|e| IpcError::storage(format!("查询订阅失败: {e}")))?;
        let rows = stmt
            .query_map(params![scope_profile, limit], |row| {
                Ok(V6SubscriptionItem {
                    id: row.get(0)?,
                    account_id: row.get(1)?,
                    payment_method_id: row.get(2)?,
                    cycle: row.get(3)?,
                    amount_minor: row.get(4)?,
                    currency: row.get(5)?,
                    next_renewal_at: row.get(6)?,
                    auto_renew: row.get::<_, i64>(7)? != 0,
                    status: row.get(8)?,
                    source_mail_id: row.get(9)?,
                })
            })
            .map_err(|e| IpcError::storage(format!("读取订阅行失败: {e}")))?;
        let mut subscriptions = Vec::new();
        for row in rows {
            subscriptions.push(
                row.map_err(|e| IpcError::storage(format!("解析订阅行失败: {e}")))?,
            );
        }
        Ok(V6SubscriptionListResponse { subscriptions })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_subscriptions(
    state: State<'_, VaultRuntime>,
    request: V6ListRequest,
) -> Result<V6SubscriptionListResponse, IpcError> {
    list_subscriptions_inner(state.inner(), request)
}

pub(crate) fn upsert_subscription_inner(
    state: &VaultRuntime,
    request: V6UpsertSubscriptionRequest,
) -> Result<V6MutationAck, IpcError> {
    let display_name = request.display_name.trim();
    if display_name.is_empty() || display_name.chars().count() > 256 {
        return Err(IpcError::validation_failed(
            "display_name 不得为空且不得超过 256 字符",
        ));
    }
    let cycle = match request.cycle.as_deref() {
        Some(raw) if !raw.trim().is_empty() => validate_subscription_cycle(raw)?,
        _ => "monthly".to_string(),
    };
    let amount_minor = request.amount_minor.unwrap_or(0);
    if amount_minor < 0 {
        return Err(IpcError::validation_failed("订阅金额 amount_minor 不得为负"));
    }
    let currency = match request.currency.as_deref() {
        Some(raw) if !raw.trim().is_empty() => validate_subscription_currency(raw)?,
        _ => "CNY".to_string(),
    };
    let status = match request.status.as_deref() {
        Some(raw) if !raw.trim().is_empty() => validate_subscription_status(raw)?,
        _ => "active".to_string(),
    };
    let auto_renew = i64::from(request.auto_renew.unwrap_or(true));
    let next_renewal_at = request
        .next_renewal_at
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let source_mail_id = request
        .source_mail_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    state.with_session(|session| {
        let conn = session.db.conn();
        let account_id = if let Some(req_acc) = request
            .account_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let exists: i64 = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM entities WHERE id=?1);",
                    params![req_acc],
                    |row| row.get(0),
                )
                .map_err(|e| IpcError::storage(format!("校验订阅账号失败: {e}")))?;
            if exists != 0 {
                req_acc.to_string()
            } else {
                create_shell_entity(session, display_name)?
            }
        } else {
            let existing_entity: Option<String> = conn
                .query_row(
                    "SELECT id FROM entities WHERE display_name=?1 ORDER BY created_at LIMIT 1;",
                    params![display_name],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| IpcError::storage(format!("查询订阅账号失败: {e}")))?;
            match existing_entity {
                Some(id) => id,
                None => create_shell_entity(session, display_name)?,
            }
        };

        let raw_pm = request
            .payment_method_id
            .as_deref()
            .or(request.card_ref.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        // payment_method_id 有 FK 指向 entities(id)；仅当目标实体存在时写入 FK 列，否则写入 ext_fields 兼容引用。
        let fk_payment_method_id: Option<String> = match raw_pm {
            Some(pm) => {
                let exists: i64 = conn
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM entities WHERE id=?1);",
                        params![pm],
                        |row| row.get(0),
                    )
                    .unwrap_or(0);
                if exists != 0 {
                    Some(pm.to_string())
                } else {
                    None
                }
            }
            None => None,
        };

        let id = if let Some(req_id) = request.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            req_id.to_string()
        } else {
            let existing: Option<String> = conn
                .query_row(
                    "SELECT id FROM subscriptions WHERE account_id=?1 ORDER BY rowid LIMIT 1;",
                    params![account_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| IpcError::storage(format!("查询订阅幂等键失败: {e}")))?;
            match existing {
                Some(id) => id,
                None => new_id("sub")?,
            }
        };

        conn.execute(
            "INSERT INTO subscriptions (id, account_id, payment_method_id, cycle, amount_minor, currency, \
             next_renewal_at, auto_renew, status, source_mail_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) \
             ON CONFLICT(id) DO UPDATE SET \
                account_id=excluded.account_id, \
                payment_method_id=COALESCE(excluded.payment_method_id, subscriptions.payment_method_id), \
                cycle=excluded.cycle, \
                amount_minor=excluded.amount_minor, \
                currency=excluded.currency, \
                next_renewal_at=COALESCE(excluded.next_renewal_at, subscriptions.next_renewal_at), \
                auto_renew=excluded.auto_renew, \
                status=excluded.status, \
                source_mail_id=COALESCE(excluded.source_mail_id, subscriptions.source_mail_id);",
            params![
                id,
                account_id,
                fk_payment_method_id,
                cycle,
                amount_minor,
                currency,
                next_renewal_at,
                auto_renew,
                status,
                source_mail_id,
            ],
        )
        .map_err(|e| IpcError::storage(format!("写入订阅失败: {e}")))?;
        if let Some(reference) = raw_pm {
            set_entity_ext(
                conn,
                &account_id,
                "subscription_card_ref",
                serde_json::json!(reference),
            )?;
        }
        if let Some(note) = request.note.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            set_entity_ext(conn, &account_id, "subscription_note", serde_json::json!(note))?;
        }
        Ok(V6MutationAck {
            entity_id: id,
            history_written: false,
            cold_blob_id: None,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_upsert_subscription(
    state: State<'_, VaultRuntime>,
    request: V6UpsertSubscriptionRequest,
) -> Result<V6MutationAck, IpcError> {
    upsert_subscription_inner(state.inner(), request)
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_delete_subscription(
    _state: State<'_, VaultRuntime>,
    _request: V6DeleteByIdRequest,
) -> Result<V6CapabilityAck, IpcError> {
    _state.with_session(|session| {
        let changed = session
            .db
            .conn()
            .execute("DELETE FROM subscriptions WHERE id=?1;", params![_request.id])
            .map_err(|e| IpcError::storage(format!("删除订阅失败: {e}")))?;
        if changed == 0 {
            return Err(IpcError::not_found(format!(
                "订阅不存在: {}",
                _request.id
            )));
        }
        Ok(V6CapabilityAck {
            capability: "vault_delete_subscription".to_string(),
            implemented: true,
        })
    })
}

pub(crate) fn sync_mail_billing_inner(
    state: &VaultRuntime,
    request: V6SyncMailBillingRequest,
) -> Result<V6SyncMailBillingResponse, IpcError> {
    let message_id = request.mail_message_id.trim();
    if message_id.is_empty() || message_id.chars().count() > 256 {
        return Err(IpcError::validation_failed(
            "mail_message_id 不得为空且不得超过 256 字符",
        ));
    }
    state.with_session(|session| {
        // R2-1：若本地 mail_messages 存在对应真实邮件行，优先结合确定性提取器补齐未显式传入的账单字段；
        // 保持对既有仅传字段调用与 DB-18/IPC-15 测试 100% 向后兼容。
        let mail_row: Option<(String, Option<String>, Option<String>, Option<String>)> = session
            .db
            .conn()
            .query_row(
                "SELECT subject, from_address, from_name, extracted_summary_json                  FROM mail_messages WHERE id = ?1 AND deleted_at IS NULL LIMIT 1;",
                params![message_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(|e| IpcError::storage(format!("查询 mail_messages 失败: {e}")))?;

        let mut derived_account_name: Option<String> = None;
        let mut derived_domain: Option<String> = None;
        let mut derived_platform_id: Option<String> = None;
        let mut derived_cycle: Option<String> = None;
        let mut derived_amount_minor: Option<i64> = None;
        let mut derived_currency: Option<String> = None;
        let mut derived_next_renewal_at: Option<String> = None;

        if let Some((subject, from_address, from_name, summary_json)) = mail_row {
            let summary_val: Option<serde_json::Value> = summary_json
                .as_deref()
                .and_then(|raw| serde_json::from_str(raw).ok());
            let summary_text = summary_val
                .as_ref()
                .and_then(|v| v.get("summary_text").and_then(|x| x.as_str()))
                .unwrap_or("");
            let summary_merchant = summary_val
                .as_ref()
                .and_then(|v| v.get("merchant").and_then(|x| x.as_str()))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let summary_amount = summary_val
                .as_ref()
                .and_then(|v| v.get("amount_minor").and_then(|x| x.as_u64()))
                .and_then(|v| i64::try_from(v).ok());
            let summary_currency = summary_val
                .as_ref()
                .and_then(|v| v.get("currency").and_then(|x| x.as_str()))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);

            let combined = format!("{subject}\n{summary_text}");
            let (parsed_amount, parsed_currency, parsed_merchant) =
                crate::mail::extract::extract_amount_and_currency(&combined);
            derived_domain = crate::mail::extract::extract_domain_from_address(from_address.as_deref());
            derived_platform_id = derived_domain
                .as_deref()
                .and_then(crate::mail::extract::infer_platform_from_domain);
            derived_cycle = crate::mail::extract::extract_billing_cycle(&combined);
            derived_next_renewal_at = crate::mail::extract::extract_next_renewal_at(&combined);
            derived_amount_minor = summary_amount
                .or_else(|| parsed_amount.and_then(|v| i64::try_from(v).ok()));
            derived_currency = summary_currency.or(parsed_currency);
            derived_account_name = summary_merchant
                .or(parsed_merchant)
                .or_else(|| {
                    from_name
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                })
                .or_else(|| derived_platform_id.clone());
        }

        let account_name = request
            .account_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(derived_account_name)
            .unwrap_or_else(|| format!("mail-billing-{message_id}"));
        let plan = repo::import_batches::MailBillingShellPlan {
            mail_message_id: message_id.to_string(),
            account_name,
            platform_id: request.platform_id.clone().or(derived_platform_id),
            domain: request.domain.clone().or(derived_domain),
            service_domain: request.service_domain.clone(),
            service_subcategory: request.service_subcategory.clone(),
            cycle: request
                .cycle
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or(derived_cycle)
                .unwrap_or_else(|| "monthly".to_string()),
            amount_minor: request
                .amount_minor
                .or(derived_amount_minor)
                .unwrap_or(0),
            currency: request
                .currency
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or(derived_currency)
                .unwrap_or_else(|| "CNY".to_string()),
            next_renewal_at: request.next_renewal_at.clone().or(derived_next_renewal_at),
            payment_method_id: request.payment_method_id.clone(),
            auto_renew: request.auto_renew.unwrap_or(true),
            profile_id: request.profile_id.clone(),
        };

        let outcome = repo::import_batches::commit_mail_billing_shell_tx(&session.db, &plan)?;
        super::refresh_index(session)?;
        Ok(V6SyncMailBillingResponse {
            undo_handle: outcome.undo_handle,
            created_entity_ids: vec![outcome.entity_id],
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_sync_mail_billing_and_create_account(
    _state: State<'_, VaultRuntime>,
    _request: V6SyncMailBillingRequest,
) -> Result<V6SyncMailBillingResponse, IpcError> {
    sync_mail_billing_inner(_state.inner(), _request)
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_set_custom_fx_rates(
    _state: State<'_, VaultRuntime>,
    _request: V6SetFxRatesRequest,
) -> Result<V6CapabilityAck, IpcError> {
    for (code, rate) in &_request.rates {
        if code.trim().is_empty() || code.chars().count() > 8 {
            return Err(IpcError::validation_failed(format!(
                "货币代码非法: {code}"
            )));
        }
        let parsed: f64 = rate
            .parse()
            .map_err(|_| IpcError::validation_failed(format!("{code} 汇率非法: {rate}")))?;
        if !parsed.is_finite() || parsed <= 0.0 {
            return Err(IpcError::validation_failed(format!(
                "{code} 汇率必须为正有限数"
            )));
        }
    }
    let json = serde_json::to_string(&_request.rates)
        .map_err(|e| IpcError::storage(format!("序列化汇率表失败: {e}")))?;
    _state.with_session(|session| {
        let changed = session
            .db
            .conn()
            .execute(
                "UPDATE vault_settings SET custom_fx_rates_json=?1 WHERE id=1;",
                params![json],
            )
            .map_err(|e| IpcError::storage(format!("写入汇率表失败: {e}")))?;
        if changed == 0 {
            return Err(IpcError::storage("vault_settings 单行(id=1)缺失"));
        }
        Ok(V6CapabilityAck {
            capability: "vault_set_custom_fx_rates".to_string(),
            implemented: true,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_registration_templates(
    _state: State<'_, VaultRuntime>,
    _request: V6ListRequest,
) -> Result<V6TemplateListResponse, IpcError> {
    let limit = _request.limit.unwrap_or(200).min(1000) as i64;
    _state.with_session(|session| {
        let conn = session.db.conn();
        let active = active_profile_id(conn)?;
        let mut stmt = conn
            .prepare(
                "SELECT id, name, profile_id, enabled_fields_json, preset_bindings_json, \
                 source_account_id FROM registration_templates \
                 WHERE (?1 IS NULL OR profile_id=?1) ORDER BY rowid LIMIT ?2;",
            )
            .map_err(|e| IpcError::storage(format!("查询注册模板失败: {e}")))?;
        let rows = stmt
            .query_map(params![active, limit], |row| {
                Ok(V6TemplateItem {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    profile_id: row.get(2)?,
                    enabled_fields_json: row.get(3)?,
                    preset_bindings_json: row.get(4)?,
                    source_account_id: row.get(5)?,
                })
            })
            .map_err(|e| IpcError::storage(format!("读取注册模板行失败: {e}")))?;
        let mut templates = Vec::new();
        for row in rows {
            templates.push(
                row.map_err(|e| IpcError::storage(format!("解析注册模板行失败: {e}")))?,
            );
        }
        Ok(V6TemplateListResponse { templates })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_save_registration_template(
    _state: State<'_, VaultRuntime>,
    _request: V6SaveTemplateRequest,
) -> Result<V6MutationAck, IpcError> {
    let name = _request.template_name.trim();
    if name.is_empty() || name.chars().count() > 128 {
        return Err(IpcError::validation_failed(
            "template_name 不得为空且不得超过 128 字符",
        ));
    }
    _state.with_session(|session| {
        let conn = session.db.conn();
        let existing: Option<String> = conn
            .query_row(
                "SELECT id FROM registration_templates WHERE name=?1 ORDER BY rowid LIMIT 1;",
                params![name],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| IpcError::storage(format!("查询注册模板幂等键失败: {e}")))?;
        let id = match existing {
            Some(id) => id,
            None => new_id("tpl")?,
        };
        let profile_id = active_profile_id(conn)?;
        let bindings = match _request.payload_ref.as_deref() {
            Some(reference) => serde_json::json!({ "payload_ref": reference }).to_string(),
            None => "{}".to_string(),
        };
        conn.execute(
            "INSERT INTO registration_templates (id, name, profile_id, \
             enabled_fields_json, preset_bindings_json) VALUES (?1, ?2, ?3, '[]', ?4) \
             ON CONFLICT(id) DO UPDATE SET name=excluded.name, \
             profile_id=excluded.profile_id, preset_bindings_json=excluded.preset_bindings_json;",
            params![id, name, profile_id, bindings],
        )
        .map_err(|e| IpcError::storage(format!("写入注册模板失败: {e}")))?;
        Ok(V6MutationAck {
            entity_id: id,
            history_written: false,
            cold_blob_id: None,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_delete_registration_template(
    _state: State<'_, VaultRuntime>,
    _request: V6DeleteByIdRequest,
) -> Result<V6CapabilityAck, IpcError> {
    _state.with_session(|session| {
        let changed = session
            .db
            .conn()
            .execute(
                "DELETE FROM registration_templates WHERE id=?1;",
                params![_request.id],
            )
            .map_err(|e| IpcError::storage(format!("删除注册模板失败: {e}")))?;
        if changed == 0 {
            return Err(IpcError::not_found(format!(
                "注册模板不存在: {}",
                _request.id
            )));
        }
        Ok(V6CapabilityAck {
            capability: "vault_delete_registration_template".to_string(),
            implemented: true,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_upsert_custom_registry_item(
    _state: State<'_, VaultRuntime>,
    _request: V6UpsertRegistryItemRequest,
) -> Result<V6MutationAck, IpcError> {
    let key = _request.registry_key.trim();
    if key.is_empty() || key.len() > 256 {
        return Err(IpcError::validation_failed(
            "registry_key 不得为空且不得超过 256 字节",
        ));
    }
    _state.with_session(|session| {
        let conn = session.db.conn();
        let existing: Option<String> = conn
            .query_row(
                "SELECT id FROM custom_registry_items \
                 WHERE item_kind='platform' AND parent_key=?1 ORDER BY rowid LIMIT 1;",
                params![key],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| IpcError::storage(format!("查询自定义注册表项失败: {e}")))?;
        let id = match existing {
            Some(id) => id,
            None => new_id("cri")?,
        };
        let spec = match _request.value_ref.as_deref() {
            Some(reference) => serde_json::json!({ "value_ref": reference }).to_string(),
            None => "{}".to_string(),
        };
        conn.execute(
            "INSERT INTO custom_registry_items (id, item_kind, parent_key, spec_json) \
             VALUES (?1, 'platform', ?2, ?3) \
             ON CONFLICT(id) DO UPDATE SET spec_json=excluded.spec_json;",
            params![id, key, spec],
        )
        .map_err(|e| IpcError::storage(format!("写入自定义注册表项失败: {e}")))?;
        Ok(V6MutationAck {
            entity_id: id,
            history_written: false,
            cold_blob_id: None,
        })
    })
}

// ---------------------------------------------------------------------------
// 20 注册碰撞：复用 p2b_tools.rs:72 的密码全生命查重与
// staging.rs:48 的风险/SSO 父子传导；VoIP 硬阻断，KYC 只提醒。
// ---------------------------------------------------------------------------

#[derive(Clone, Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct V6CheckRegistrationCollisionsRequest {
    pub entity_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_entity_id: Option<String>,
    #[serde(default)]
    pub voip_number: bool,
    #[serde(default)]
    pub kyc_pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sso_parent_id: Option<String>,
}

impl std::fmt::Debug for V6CheckRegistrationCollisionsRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("V6CheckRegistrationCollisionsRequest")
            .field("entity_id", &self.entity_id)
            .field("candidate_password", &"<redacted>")
            .field("exclude_entity_id", &self.exclude_entity_id)
            .field("voip_number", &self.voip_number)
            .field("kyc_pending", &self.kyc_pending)
            .field("sso_parent_id", &self.sso_parent_id)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V6CheckRegistrationCollisionsResponse {
    pub entity_id: String,
    pub password_collides: bool,
    pub matched_entity_ids: Vec<String>,
    pub kyc_reminders: Vec<String>,
    pub sso_propagated_ids: Vec<String>,
    pub hmac_version: Option<String>,
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_check_registration_collisions(
    state: State<'_, VaultRuntime>,
    request: V6CheckRegistrationCollisionsRequest,
) -> Result<V6CheckRegistrationCollisionsResponse, IpcError> {
    // VoIP 硬阻断：不开豁免口，不降级为提醒。
    if request.voip_number {
        return Err(IpcError {
            code: IpcErrorCode::Forbidden,
            message: "VoIP 号码注册被硬阻断".to_string(),
            detail: Some("capability=vault_check_registration_collisions; rule=voip_hard_block".to_string()),
        });
    }

    state.with_session(|session| {
        let check: Option<CheckPasswordCollisionResponse> = match request.candidate_password.as_deref() {
            Some(candidate) => {
                let check_request = CheckPasswordCollisionRequest {
                    candidate_password: candidate.to_string(),
                    exclude_entity_id: request.exclude_entity_id.clone(),
                };
                Some(
                    password_pattern::check_password_collision(
                        &session.db,
                        &session.cold,
                        &session.pwd_hmac,
                        &check_request,
                    )
                    .map_err(IpcError::from)?,
                )
            }
            None => None,
        };

        let propagation: RiskPropagationReport =
            risk::compute_risk_propagation(&session.db, &request.entity_id)?;

        let kyc_reminders = if request.kyc_pending {
            vec![
                "KYC 未完成：注册前需补齐身份核验".to_string(),
                "KYC 提醒仅警示，不阻断注册".to_string(),
            ]
        } else {
            Vec::new()
        };

        // SSO 父子传导：父实体存在时，传导风险传播命中的全部后代。
        let sso_propagated_ids = if request.sso_parent_id.is_some() {
            propagation.affected_entity_ids.clone()
        } else {
            Vec::new()
        };

        Ok(V6CheckRegistrationCollisionsResponse {
            entity_id: request.entity_id.clone(),
            password_collides: check.as_ref().is_some_and(|value| value.collides),
            matched_entity_ids: check
                .as_ref()
                .map(|value| value.matched_entity_ids.clone())
                .unwrap_or_default(),
            kyc_reminders,
            sso_propagated_ids,
            hmac_version: check.map(|value| value.hmac_version),
        })
    })
}

// ---------------------------------------------------------------------------
// 21 masking mode
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V6MaskingModeRequest {
    pub mode: V6MaskingMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V6MaskingModeResponse {
    pub mode: V6MaskingMode,
    pub private_copy_blocked: bool,
    pub reveal_blocked: bool,
}

#[cfg(test)]
pub(crate) fn set_masking_mode_inner(mode: V6MaskingMode) -> Result<V6MaskingModeResponse, IpcError> {
    TEST_MASKING_MODE.with(|cell| cell.set(mode));
    let blocked = mode == V6MaskingMode::Full;
    Ok(V6MaskingModeResponse {
        mode,
        private_copy_blocked: blocked,
        reveal_blocked: blocked,
    })
}

#[cfg(not(test))]
pub(crate) fn set_masking_mode_inner(mode: V6MaskingMode) -> Result<V6MaskingModeResponse, IpcError> {
    let mut guard = masking_slot()
        .lock()
        .map_err(|_| IpcError::storage("V6 掩码模式锁已中毒"))?;
    *guard = mode;
    let blocked = *guard == V6MaskingMode::Full;
    Ok(V6MaskingModeResponse {
        mode: *guard,
        private_copy_blocked: blocked,
        reveal_blocked: blocked,
    })
}

/// 受运行时门控的防窥掩码切换：锁屏态严禁放宽（仅允许收紧至 `Full`），解锁态同步持久化至 `_meta`。
pub(crate) fn set_masking_mode_guarded(
    state: &VaultRuntime,
    mode: V6MaskingMode,
) -> Result<V6MaskingModeResponse, IpcError> {
    if state.is_locked() && mode != V6MaskingMode::Full {
        return Err(IpcError::crypto_locked(
            "金库已锁定，禁止放宽防窥掩码模式",
        ));
    }
    let res = set_masking_mode_inner(mode)?;
    if !state.is_locked() {
        state.with_session(|session| {
            session
                .db
                .conn()
                .execute(
                    "INSERT INTO _meta (key, value) VALUES (?1, ?2) \
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
                    params![META_V6_MASKING_MODE, mode.as_meta_str()],
                )
                .map_err(|e| IpcError::storage(format!("持久化防窥掩码模式失败: {e}")))?;
            Ok(())
        })?;
    }
    Ok(res)
}

#[allow(dead_code)]
pub(crate) fn load_persisted_masking_mode(
    state: &VaultRuntime,
) -> Result<Option<V6MaskingMode>, IpcError> {
    state.with_session(|session| {
        let raw: Option<String> = session
            .db
            .conn()
            .query_row(
                "SELECT value FROM _meta WHERE key = ?1;",
                params![META_V6_MASKING_MODE],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| IpcError::storage(format!("读取防窥掩码模式失败: {e}")))?;
        Ok(raw.as_deref().and_then(V6MaskingMode::from_meta_str))
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_set_masking_mode(
    app: AppHandle,
    state: State<'_, VaultRuntime>,
    request: V6MaskingModeRequest,
) -> Result<V6MaskingModeResponse, IpcError> {
    let res = set_masking_mode_guarded(state.inner(), request.mode)?;
    if res.mode == V6MaskingMode::Full {
        crate::core::quick_access::on_vault_locked_or_full_mask();
        crate::core::agentic_autofill::on_vault_locked_or_full_mask();
        if let Some(qa_win) = tauri::Manager::get_webview_window(&app, crate::core::quick_access::QUICK_ACCESS_WINDOW_LABEL) {
            let _ = qa_win.hide();
        }
    }
    let _ = app.emit(
        "vault://privacy-mask-changed",
        serde_json::json!({
            "mode": res.mode,
            "masking_mode": res.mode,
            "enabled": res.mode == V6MaskingMode::Full,
        }),
    );
    Ok(res)
}

// ---------------------------------------------------------------------------
// 22 安全审计：复用 security.rs 的 security_status（只读信封，锁定态亦可用）。
// ---------------------------------------------------------------------------

#[tauri::command(rename_all = "snake_case")]
pub fn vault_run_security_audit(
    state: State<'_, VaultRuntime>,
) -> Result<VaultSecurityStatus, IpcError> {
    super::security::security_status(state.inner())
}

// ---------------------------------------------------------------------------
// 24 立即清剪贴板：走 clipboard 既有租约校验，不误删用户新内容。
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V6ClearClipboardResponse {
    pub cleared: bool,
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_clear_clipboard_now(
    app: AppHandle,
    _state: State<'_, VaultRuntime>,
) -> Result<V6ClearClipboardResponse, IpcError> {
    let cleared = clipboard::clear_if_owned();
    let _ = app.emit(
        "vault://clipboard-lease-changed",
        serde_json::json!({
            "active": false,
            "cleared": true,
            "ttl_secs": 0,
        }),
    );
    Ok(V6ClearClipboardResponse { cleared })
}

// ---------------------------------------------------------------------------
// 25 生物解锁与高敏二次核验：PC Windows Hello Passport KSP（零裸 DPAPI、零 tokio、零裸 TPM 静默解封）。
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V6BiometricResponse {
    pub biometric_status: BiometricStatus,
    pub unlocked: bool,
}

pub(super) fn extract_main_window_hwnd(app: &AppHandle) -> Option<isize> {
    #[cfg(windows)]
    {
        use tauri::Manager;
        app.get_webview_window("main")
            .and_then(|win| win.hwnd().ok())
            .map(|h| h.0 as isize)
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        None
    }
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_biometric_status(
    state: State<'_, VaultRuntime>,
) -> Result<crate::ipc::BiometricStatusDto, IpcError> {
    Ok(state.biometric_status())
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_enroll_biometric(
    app: AppHandle,
    state: State<'_, VaultRuntime>,
) -> Result<crate::ipc::BiometricStatusDto, IpcError> {
    let hwnd = extract_main_window_hwnd(&app);
    state.enroll_biometric(hwnd)
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_disable_biometric(
    state: State<'_, VaultRuntime>,
) -> Result<crate::ipc::BiometricStatusDto, IpcError> {
    Ok(state.disable_biometric())
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_unlock_with_biometric(
    app: AppHandle,
    state: State<'_, VaultRuntime>,
) -> Result<V6BiometricResponse, IpcError> {
    let epoch = state.session_epoch();
    let hwnd = extract_main_window_hwnd(&app);
    let prepared = state.prepare_unlock_with_biometric(hwnd)?;
    state.install_unlocked(epoch, prepared)?;
    super::security::emit_audit_integrity_if_broken(&app, state.inner());
    let status = state.biometric_status().status;
    let _ = app.emit("vault://unlocked", serde_json::json!({ "method": "biometric" }));
    Ok(V6BiometricResponse {
        biometric_status: status,
        unlocked: true,
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_verify_reauth(
    app: AppHandle,
    state: State<'_, VaultRuntime>,
    request: crate::ipc::VerifyReauthRequest,
) -> Result<crate::ipc::VerifyReauthResponse, IpcError> {
    let hwnd = extract_main_window_hwnd(&app);
    state.verify_reauth(&request, hwnd)
}

// ---------------------------------------------------------------------------
// 26 安全偏好：复用 runtime 既有校验+持久化，不另起平行实现。
// 注意：与 security.rs:580 同名；主台接线需消歧（见交接说明）。
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V6LifecyclePrefsRequest {
    pub close_action: String,
    pub background_blur_shield: bool,
    pub lock_on_minimize: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sound_enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V6LifecyclePrefsResponse {
    pub close_action: String,
    pub background_blur_shield: bool,
    pub lock_on_minimize: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sound_enabled: Option<bool>,
}

pub(crate) fn update_lifecycle_prefs_inner(
    state: &VaultRuntime,
    request: V6LifecyclePrefsRequest,
) -> Result<V6LifecyclePrefsResponse, IpcError> {
    if request.close_action != "tray" && request.close_action != "lock_quit" {
        return Err(IpcError::validation_failed("close_action 必须是 tray 或 lock_quit"));
    }
    state.with_session(|session| {
        session
            .db
            .conn()
            .execute(
                "UPDATE vault_settings SET close_action=?1, background_blur_shield=?2, lock_on_minimize=?3 WHERE id=1;",
                rusqlite::params![
                    request.close_action,
                    i64::from(request.background_blur_shield),
                    i64::from(request.lock_on_minimize),
                ],
            )
            .map_err(|e| IpcError::storage(format!("写入生命周期开关失败: {e}")))?;
        if let Some(sound) = request.sound_enabled {
            session
                .db
                .conn()
                .execute(
                    "INSERT INTO _meta(key, value) VALUES('ui_sound_enabled', ?1) \
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
                    rusqlite::params![if sound { "1" } else { "0" }],
                )
                .map_err(|e| IpcError::storage(format!("写入声学偏好失败: {e}")))?;
        }
        Ok(V6LifecyclePrefsResponse {
            close_action: request.close_action,
            background_blur_shield: request.background_blur_shield,
            lock_on_minimize: request.lock_on_minimize,
            sound_enabled: request.sound_enabled,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_update_lifecycle_prefs(
    state: State<'_, VaultRuntime>,
    request: V6LifecyclePrefsRequest,
) -> Result<V6LifecyclePrefsResponse, IpcError> {
    update_lifecycle_prefs_inner(state.inner(), request)
}

#[cfg(test)]
mod masking_guard_tests {
    use super::*;
    use crate::VaultKeys;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn masking_mode_blocks_relaxation_when_locked_and_persists_to_meta() {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_v6_mask_guard_{}_{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");

        // 1) 锁屏态禁止放宽至 Balanced / Off，但允许收紧至 Full
        let locked = VaultRuntime::new_locked(&dir, true);
        set_masking_mode_for_test(V6MaskingMode::Full);
        let err_off = set_masking_mode_guarded(&locked, V6MaskingMode::Off)
            .expect_err("locked vault must reject Off");
        assert_eq!(err_off.code, IpcErrorCode::CryptoLocked);
        let err_bal = set_masking_mode_guarded(&locked, V6MaskingMode::Balanced)
            .expect_err("locked vault must reject Balanced");
        assert_eq!(err_bal.code, IpcErrorCode::CryptoLocked);
        let ok_full = set_masking_mode_guarded(&locked, V6MaskingMode::Full)
            .expect("locked vault allows tightening to Full");
        assert_eq!(ok_full.mode, V6MaskingMode::Full);
        assert!(ok_full.private_copy_blocked);

        // 2) 解锁态可切换并持久化至 _meta（零 Schema 迁移）
        let unlocked =
            VaultRuntime::open_dev(&dir, VaultKeys::load_or_create_dev(&dir).expect("dev keys"))
                .expect("open_dev");
        let res = set_masking_mode_guarded(&unlocked, V6MaskingMode::Off).expect("set Off");
        assert_eq!(res.mode, V6MaskingMode::Off);
        assert_eq!(
            load_persisted_masking_mode(&unlocked).expect("load meta"),
            Some(V6MaskingMode::Off)
        );
        set_masking_mode_guarded(&unlocked, V6MaskingMode::Balanced).expect("restore Balanced");
        assert_eq!(
            load_persisted_masking_mode(&unlocked).expect("load meta"),
            Some(V6MaskingMode::Balanced)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ga_s0_01_v6_commands_full_roundtrip_coldstore_and_zero_fts_plaintext() {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_ga_s0_01_v6_rt_{}_{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");

        let pwd_plain = "S0_SuperSecret#2026!XyZ";
        let pwd_plain_v2 = "S0_RotatedSecret#2027!AbC";
        let totp_plain = "JBSWY3DPEHPK3PXP";
        let wifi_plain = "OfficeWifi#9981";

        let (account_id, essential_id, sub_id, profile2_id, ess_cold_blob_id) = {
            let rt = VaultRuntime::open_dev(&dir, VaultKeys::load_or_create_dev(&dir).expect("keys"))
                .expect("open_dev 1");

            let prof2 = upsert_profile_inner(
                &rt,
                V6UpsertProfileRequest {
                    display_name: "跨境业务".to_string(),
                    note: Some("US LLC".to_string()),
                    id: None,
                    default_currency: Some("USD".to_string()),
                    accent_color: Some("#4F8AC9".to_string()),
                    is_default: Some(false),
                    archived: None,
                },
            )
            .expect("upsert profile 2");

            let acc_ack = quick_add_account_inner(
                &rt,
                V6QuickAddAccountRequest {
                    display_name: "OpenAI Prod".to_string(),
                    secret_ref: None,
                    id: None,
                    profile_id: Some(prof2.entity_id.clone()),
                    platform_id: Some("openai".to_string()),
                    domain: Some("platform.openai.com".to_string()),
                    service_domain: Some("workspace".to_string()),
                    service_subcategory: Some("ai_models".to_string()),
                    auth_method: Some("password".to_string()),
                    auth_provider_account_id: None,
                    login_identifier: Some("ops@example.org".to_string()),
                    original_login_id: Some("founder@example.org".to_string()),
                    password_value: Some(pwd_plain.to_string()),
                    totp_seed_input: Some(totp_plain.to_string()),
                    backup_codes: Some(vec!["AAAA-1111".to_string(), "BBBB-2222".to_string()]),
                    recovery_key_single: None,
                    payment_method_id: None,
                    region_code: Some("US".to_string()),
                    account_region: Some("US".to_string()),
                    kyc_identity_id: Some("id_main".to_string()),
                    platform_uid: Some("org-991".to_string()),
                    org_workspace_id: Some("ws-prod".to_string()),
                    passkey_device: None,
                    needs_credentials: Some(false),
                    tags: Some(vec!["prod".to_string()]),
                    note: Some("Primary API billing".to_string()),
                },
            )
            .expect("quick_add_account");

            // 定向修改登录名与主密码，断言 history_written == true
            let upd_login = update_entity_field_inner(
                &rt,
                V6UpdateEntityFieldRequest {
                    entity_id: acc_ack.entity_id.clone(),
                    field_path: "login_identifier".to_string(),
                    new_value: "billing@example.org".to_string(),
                    note: Some("rotate login".to_string()),
                },
            )
            .expect("update login");
            assert!(upd_login.history_written);

            let upd_pwd = update_entity_field_inner(
                &rt,
                V6UpdateEntityFieldRequest {
                    entity_id: acc_ack.entity_id.clone(),
                    field_path: "password_value".to_string(),
                    new_value: pwd_plain_v2.to_string(),
                    note: Some("rotate pwd".to_string()),
                },
            )
            .expect("update password");
            assert!(upd_pwd.history_written);

            let ess_ack = upsert_essential_inner(
                &rt,
                V6UpsertEssentialRequest {
                    display_name: "Studio Wi-Fi".to_string(),
                    note: None,
                    id: None,
                    profile_id: Some(prof2.entity_id.clone()),
                    kind: Some("wifi".to_string()),
                    pinned_home: Some(true),
                    ssid: Some("AnchorStudio5G".to_string()),
                    wifi_security: Some("WPA".to_string()),
                    wifi_hidden: Some(true),
                    secret_value: Some(wifi_plain.to_string()),
                },
            )
            .expect("upsert essential");

            let sub_ack = upsert_subscription_inner(
                &rt,
                V6UpsertSubscriptionRequest {
                    display_name: "OpenAI Prod".to_string(),
                    card_ref: None,
                    id: None,
                    account_id: Some(acc_ack.entity_id.clone()),
                    payment_method_id: None,
                    cycle: Some("yearly".to_string()),
                    amount_minor: Some(24000),
                    currency: Some("USD".to_string()),
                    next_renewal_at: Some("2027-12-01T00:00:00Z".to_string()),
                    auto_renew: Some(true),
                    status: Some("active".to_string()),
                    source_mail_id: None,
                    note: Some("Annual seat".to_string()),
                },
            )
            .expect("upsert subscription");

            let ess_cold_blob_id = ess_ack
                .cold_blob_id
                .clone()
                .expect("upsert essential 必须回传 cold_blob_id");
            rt.lock();
            (
                acc_ack.entity_id,
                ess_ack.entity_id,
                sub_ack.entity_id,
                prof2.entity_id,
                ess_cold_blob_id,
            )
        };

        // 重新解锁回读：验证 100% 持久化 + S1 冷热分离 + FTS5 零明文
        let rt2 = VaultRuntime::open_dev(&dir, VaultKeys::load_or_create_dev(&dir).expect("keys2"))
            .expect("open_dev 2");

        rt2.with_session(|session| {
            let detail = repo::get_entity(&session.db, &account_id)?;
            assert_eq!(detail.entity.display_name, "OpenAI Prod");
            assert_eq!(detail.entity.region_code.as_deref(), Some("US"));
            match &detail.entity.attributes {
                EntityAttributes::PlatformAccount(acct) => {
                    assert_eq!(acct.handle.as_deref(), Some("billing@example.org"));
                    assert_eq!(acct.login_url.as_deref(), Some("platform.openai.com"));
                    assert_eq!(acct.notes.as_deref(), Some("Primary API billing"));
                    let pwd_ref = acct.password_ref.as_ref().expect("password cold ref");
                    let totp_ref = acct.totp_secret_ref.as_ref().expect("totp cold ref");
                    let bc_ref = acct.backup_codes_ref.as_ref().expect("backup_codes cold ref");
                    let pwd_bytes = session.cold.get(&pwd_ref.cold_blob_id).expect("read cold pwd");
                    assert_eq!(String::from_utf8(pwd_bytes).unwrap(), pwd_plain_v2);
                    let totp_bytes = session.cold.get(&totp_ref.cold_blob_id).expect("read cold totp");
                    assert_eq!(String::from_utf8(totp_bytes).unwrap(), totp_plain);
                    let bc_bytes = session.cold.get(&bc_ref.cold_blob_id).expect("read cold bc");
                    assert!(String::from_utf8(bc_bytes).unwrap().contains("AAAA-1111"));
                }
                other => panic!("expected PlatformAccount, got {other:?}"),
            }

            // 断言热表 attributes_json 与 FTS5 索引零密料明文
            let raw_attrs: String = session
                .db
                .conn()
                .query_row(
                    "SELECT attributes_json FROM entities WHERE id = ?1;",
                    params![account_id],
                    |r| r.get(0),
                )
                .expect("read attributes_json");
            for secret in [pwd_plain, pwd_plain_v2, totp_plain, "AAAA-1111", wifi_plain] {
                assert!(
                    !raw_attrs.contains(secret),
                    "attributes_json 严禁包含明文密料: {secret}"
                );
                let fts_hits: i64 = session
                    .db
                    .conn()
                    .query_row(
                        "SELECT COUNT(*) FROM entities_fts WHERE entities_fts MATCH ?1;",
                        params![format!("\"{secret}\"")],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);
                assert_eq!(fts_hits, 0, "entities_fts 严禁索引明文密料: {secret}");
            }

            // 验证 essentials 密料走 ColdStore 冷块（cold:<64-hex>），热表零明文
            let raw_ess_enc: String = session
                .db
                .conn()
                .query_row(
                    "SELECT secret_value_enc FROM essentials WHERE id = ?1;",
                    params![essential_id],
                    |r| r.get(0),
                )
                .expect("read secret_value_enc");
            assert_eq!(
                raw_ess_enc,
                format!("{ESSENTIAL_COLD_PREFIX}{ess_cold_blob_id}")
            );
            assert!(!raw_ess_enc.contains(wifi_plain));
            let ess_cold_bytes = session
                .cold
                .get(&ess_cold_blob_id)
                .expect("read essential cold blob");
            assert_eq!(String::from_utf8(ess_cold_bytes).unwrap(), wifi_plain);
            Ok(())
        })
        .expect("verify session");

        let ess_list = list_essentials_inner(&rt2, V6ListRequest::default()).expect("list ess");
        let ess = ess_list.essentials.iter().find(|e| e.id == essential_id).expect("ess persisted");
        assert_eq!(ess.kind, "wifi");
        assert_eq!(ess.ssid.as_deref(), Some("AnchorStudio5G"));
        assert_eq!(ess.wifi_security.as_deref(), Some("WPA"));
        assert_eq!(ess.wifi_hidden, Some(true));
        assert_eq!(ess.pinned_home, true);
        assert_eq!(ess.has_secret, Some(true));
        assert_eq!(
            ess.secret_cold_blob_id.as_deref(),
            Some(ess_cold_blob_id.as_str())
        );
        let ess_list_json = serde_json::to_string(&ess_list).expect("serialize essentials list");
        assert!(
            !ess_list_json.contains(wifi_plain),
            "essentials 列表响应严禁包含明文密料"
        );

        let sub_list = list_subscriptions_inner(&rt2, V6ListRequest::default()).expect("list sub");
        let sub = sub_list.subscriptions.iter().find(|s| s.id == sub_id).expect("sub persisted");
        assert_eq!(sub.cycle, "yearly");
        assert_eq!(sub.amount_minor, 24000);
        assert_eq!(sub.currency, "USD");
        assert_eq!(sub.status, "active");

        // 归档第 2 个档案真落盘，并确保至少保留 1 个默认档案
        upsert_profile_inner(
            &rt2,
            V6UpsertProfileRequest {
                display_name: "跨境业务".to_string(),
                note: None,
                id: Some(profile2_id.clone()),
                default_currency: None,
                accent_color: None,
                is_default: None,
                archived: Some(true),
            },
        )
        .expect("archive profile 2");
        let profs = list_profiles_inner(&rt2, V6ListRequest::default()).expect("list profiles");
        assert!(!profs.profiles.iter().any(|p| p.id == profile2_id));
        assert!(profs.profiles.iter().any(|p| p.is_default));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ga_s0_06_essentials_cold_blob_copy_reveal_and_mask_guard() {
        use crate::commands::{execute_private_copy, reveal_secret_command_inner};
        use crate::core::entities::{UsageAction, UsageContext, UsageKind};
        use crate::ipc::{PrivateCopyRequest, RevealSecretRequest};

        struct MaskGuard;
        impl Drop for MaskGuard {
            fn drop(&mut self) {
                set_masking_mode_for_test(V6MaskingMode::Balanced);
            }
        }
        let _guard = MaskGuard;
        set_masking_mode_for_test(V6MaskingMode::Balanced);

        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_ga_s0_06_ess_cold_{}_{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");

        let wifi_plain = "GaS006_Wifi#2026!Qq";
        let rt = VaultRuntime::open_dev(&dir, VaultKeys::load_or_create_dev(&dir).expect("keys"))
            .expect("open_dev");

        let ack = upsert_essential_inner(
            &rt,
            V6UpsertEssentialRequest {
                display_name: "GA S0-06 Wi-Fi".to_string(),
                note: None,
                id: None,
                profile_id: None,
                kind: Some("wifi".to_string()),
                pinned_home: Some(true),
                ssid: Some("AnchorGA06".to_string()),
                wifi_security: Some("WPA".to_string()),
                wifi_hidden: Some(false),
                secret_value: Some(wifi_plain.to_string()),
            },
        )
        .expect("upsert essential");
        let blob_id = ack
            .cold_blob_id
            .clone()
            .expect("upsert essential 必须回传 cold_blob_id");
        assert_eq!(blob_id.len(), 64);

        let list = list_essentials_inner(&rt, V6ListRequest::default()).expect("list essentials");
        let item = list
            .essentials
            .iter()
            .find(|e| e.id == ack.entity_id)
            .expect("essential listed");
        assert_eq!(item.has_secret, Some(true));
        assert_eq!(item.secret_cold_blob_id.as_deref(), Some(blob_id.as_str()));
        let list_json = serde_json::to_string(&list).expect("serialize list");
        assert!(!list_json.contains(wifi_plain), "列表响应严禁回传明文");

        rt.with_session(|session| {
            let raw: String = session
                .db
                .conn()
                .query_row(
                    "SELECT secret_value_enc FROM essentials WHERE id = ?1;",
                    params![ack.entity_id],
                    |r| r.get(0),
                )
                .expect("read secret_value_enc");
            assert_eq!(raw, format!("{ESSENTIAL_COLD_PREFIX}{blob_id}"));
            assert!(!raw.contains(wifi_plain));
            Ok(())
        })
        .expect("inspect essentials enc");

        let copy_req = |blob: &str| PrivateCopyRequest {
            text: None,
            cold_blob_id: Some(blob.to_string()),
            target_entity_id: None,
            target_field: Some("wifi".to_string()),
            action: Some(UsageAction::PrivateCopy),
            kind: Some(UsageKind::PrivateCopy),
            context: Some(UsageContext::Overview),
            ttl_secs: Some(30),
        };

        // 私拷通道：target_entity_id=None，避免 ess_* 触发 usage_events 外键失败
        let mut copied: Option<String> = None;
        let copy_res = execute_private_copy(&rt, copy_req(&blob_id), 59, |text, ttl| {
            assert_eq!(ttl, 30);
            copied = Some(text.to_string());
            Ok(crypto::sha256_hex(text.as_bytes()))
        })
        .expect("private copy from cold blob");
        assert!(copy_res.copied);
        assert!(copy_res.usage_event_id.is_none());
        assert_eq!(copied.as_deref(), Some(wifi_plain));

        // 明揭通道：target_entity_id=None
        let revealed = reveal_secret_command_inner(
            &rt,
            RevealSecretRequest {
                cold_blob_id: blob_id.clone(),
                target_entity_id: None,
                target_field: Some("wifi".to_string()),
            },
        )
        .expect("reveal from cold blob");
        assert_eq!(revealed.plaintext, wifi_plain);

        // 全防窥态双通道硬拒
        set_masking_mode_for_test(V6MaskingMode::Full);
        let copy_blocked = execute_private_copy(&rt, copy_req(&blob_id), 59, |_, _| {
            panic!("full mask must not touch clipboard")
        })
        .expect_err("full mask blocks private_copy");
        assert_eq!(copy_blocked.code, IpcErrorCode::ValidationFailed);
        assert!(copy_blocked
            .detail
            .as_deref()
            .unwrap_or_default()
            .contains("PRIVACY_MASK_BLOCKED"));

        let reveal_blocked = reveal_secret_command_inner(
            &rt,
            RevealSecretRequest {
                cold_blob_id: blob_id.clone(),
                target_entity_id: None,
                target_field: Some("wifi".to_string()),
            },
        )
        .expect_err("full mask blocks reveal_secret");
        assert_eq!(reveal_blocked.code, IpcErrorCode::ValidationFailed);
        assert!(reveal_blocked
            .detail
            .as_deref()
            .unwrap_or_default()
            .contains("PRIVACY_MASK_BLOCKED"));

        // 锁屏态双通道硬拒（先恢复掩码避免误判）
        set_masking_mode_for_test(V6MaskingMode::Balanced);
        rt.lock();
        let copy_locked = execute_private_copy(&rt, copy_req(&blob_id), 59, |_, _| {
            panic!("locked vault must not touch clipboard")
        })
        .expect_err("locked vault blocks private_copy");
        assert_eq!(copy_locked.code, IpcErrorCode::CryptoLocked);

        let reveal_locked = reveal_secret_command_inner(
            &rt,
            RevealSecretRequest {
                cold_blob_id: blob_id,
                target_entity_id: None,
                target_field: Some("wifi".to_string()),
            },
        )
        .expect_err("locked vault blocks reveal_secret");
        assert_eq!(reveal_locked.code, IpcErrorCode::CryptoLocked);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn profiles_keep_five_anchor_currencies_while_subscriptions_accept_twelve() {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_v6_currency_guard_{}_{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let rt = VaultRuntime::open_dev(&dir, VaultKeys::load_or_create_dev(&dir).expect("keys"))
            .expect("open_dev");
        set_masking_mode_for_test(V6MaskingMode::Balanced);

        // 1) profiles 默认币种严格守住 5 锚定币种（与 0007 CHECK 约束一致）
        let bad_profile = upsert_profile_inner(
            &rt,
            V6UpsertProfileRequest {
                display_name: "GBP Profile".to_string(),
                note: None,
                id: Some("prof_gbp".to_string()),
                default_currency: Some("GBP".to_string()),
                accent_color: None,
                is_default: None,
                archived: None,
            },
        )
        .expect_err("profiles.default_currency 必须拒绝 GBP");
        assert_eq!(bad_profile.code, IpcErrorCode::ValidationFailed);
        assert!(bad_profile.message.contains("CNY/USD/JPY/EUR/HKD"));

        // 直接落 SQL 亦被 0007 CHECK 约束兜底拦住
        let db_guard = rt
            .with_session(|session| {
                let outcome = session.db.conn().execute(
                    "INSERT INTO profiles (id, name, is_default, default_currency, ext_fields_json, created_at, updated_at) \
                     VALUES ('prof_sql_bad', 'Bad', 0, 'GBP', '{}', 1, 1);",
                    [],
                );
                Ok::<bool, IpcError>(outcome.is_err())
            })
            .expect("session");
        assert!(
            db_guard,
            "profiles.default_currency DB CHECK 必须拒绝 5 币种之外的值"
        );

        for code in PROFILE_ANCHOR_CURRENCIES {
            let ack = upsert_profile_inner(
                &rt,
                V6UpsertProfileRequest {
                    display_name: format!("Profile {code}"),
                    note: None,
                    id: Some(format!("prof_{code}")),
                    default_currency: Some((*code).to_string()),
                    accent_color: None,
                    is_default: None,
                    archived: None,
                },
            )
            .unwrap_or_else(|e| panic!("profile currency {code} should pass: {e}"));
            assert_eq!(ack.entity_id, format!("prof_{code}"));
        }

        // 2) subscriptions 接受 12 个币种并真实落库
        for code in SUBSCRIPTION_CURRENCIES {
            let ack = upsert_subscription_inner(
                &rt,
                V6UpsertSubscriptionRequest {
                    display_name: "Currency Matrix Co".to_string(),
                    card_ref: None,
                    id: Some(format!("sub_cur_{code}")),
                    account_id: None,
                    payment_method_id: None,
                    cycle: Some("monthly".to_string()),
                    amount_minor: Some(100),
                    currency: Some((*code).to_string()),
                    next_renewal_at: Some("2027-01-01T00:00:00.000Z".to_string()),
                    auto_renew: Some(true),
                    status: Some("active".to_string()),
                    source_mail_id: None,
                    note: None,
                },
            )
            .unwrap_or_else(|e| panic!("subscription currency {code} should pass: {e}"));
            assert_eq!(ack.entity_id, format!("sub_cur_{code}"));
        }
        let bad_sub = upsert_subscription_inner(
            &rt,
            V6UpsertSubscriptionRequest {
                display_name: "Currency Matrix Co".to_string(),
                card_ref: None,
                id: Some("sub_cur_nzd".to_string()),
                account_id: None,
                payment_method_id: None,
                cycle: Some("monthly".to_string()),
                amount_minor: Some(100),
                currency: Some("NZD".to_string()),
                next_renewal_at: None,
                auto_renew: Some(true),
                status: Some("active".to_string()),
                source_mail_id: None,
                note: None,
            },
        )
        .expect_err("未列入 12 币种的 NZD 必须拒收");
        assert_eq!(bad_sub.code, IpcErrorCode::ValidationFailed);

        let stored = rt
            .with_session(|session| {
                let count: i64 = session
                    .db
                    .conn()
                    .query_row(
                        "SELECT COUNT(*) FROM subscriptions WHERE id LIKE 'sub_cur_%' AND id != 'sub_cur_nzd';",
                        [],
                        |row| row.get(0),
                    )
                    .map_err(|e| IpcError::storage(format!("query count: {e}")))?;
                let krw: String = session
                    .db
                    .conn()
                    .query_row(
                        "SELECT currency FROM subscriptions WHERE id = 'sub_cur_KRW';",
                        [],
                        |row| row.get(0),
                    )
                    .map_err(|e| IpcError::storage(format!("query krw: {e}")))?;
                Ok::<(i64, String), IpcError>((count, krw))
            })
            .expect("query stored subscriptions");
        assert_eq!(stored.0, 12);
        assert_eq!(stored.1, "KRW");

        drop(rt);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
