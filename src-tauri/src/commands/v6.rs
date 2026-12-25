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

use crate::core::clipboard;
use crate::core::crypto::{hex_encode, random_bytes};
use crate::core::entities::{
    ChangeSource, EntityAttributes, PlatformAccountAttributes, RiskStatus, SecretKind, ServiceType,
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V6ListRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V6UpsertEssentialRequest {
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct V6QuickSetupRequest {
    pub display_name: String,
    /// 仅接受 cold blob ref；禁传明文口令。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct V6QuickAddAccountRequest {
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_profiles(
    _state: State<'_, VaultRuntime>,
    _request: V6ListRequest,
) -> Result<V6ProfileListResponse, IpcError> {
    let limit = _request.limit.unwrap_or(200).min(1000) as i64;
    _state.with_session(|session| {
        let conn = session.db.conn();
        ensure_default_primary_profile(conn)?;
        let mut stmt = conn
            .prepare(
                "SELECT id, name, is_default, default_currency, accent_color, updated_at \
                 FROM profiles WHERE deleted_at IS NULL ORDER BY created_at LIMIT ?1;",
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
pub fn vault_upsert_profile(
    _state: State<'_, VaultRuntime>,
    _request: V6UpsertProfileRequest,
) -> Result<V6MutationAck, IpcError> {
    let name = _request.display_name.trim();
    if name.is_empty() || name.chars().count() > 128 {
        return Err(IpcError::validation_failed(
            "display_name 不得为空且不得超过 128 字符",
        ));
    }
    _state.with_session(|session| {
        let conn = session.db.conn();
        let existing: Option<String> = conn
            .query_row(
                "SELECT id FROM profiles WHERE name=?1 AND deleted_at IS NULL \
                 ORDER BY created_at LIMIT 1;",
                params![name],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| IpcError::storage(format!("查询档案幂等键失败: {e}")))?;
        let id = match existing {
            Some(id) => id,
            None => new_id("prf")?,
        };
        let ext = match _request.note.as_deref() {
            Some(note) => serde_json::json!({ "note": note }).to_string(),
            None => "{}".to_string(),
        };
        let ts = now_ms().to_string();
        conn.execute(
            "INSERT INTO profiles (id, name, default_currency, ext_fields_json, created_at, updated_at) \
             VALUES (?1, ?2, 'CNY', ?3, ?4, ?4) \
             ON CONFLICT(id) DO UPDATE SET name=excluded.name, \
             ext_fields_json=excluded.ext_fields_json, updated_at=excluded.updated_at, deleted_at=NULL;",
            params![id, name, ext, ts],
        )
        .map_err(|e| IpcError::storage(format!("写入档案失败: {e}")))?;
        Ok(V6MutationAck {
            entity_id: id,
            history_written: false,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_essentials(
    _state: State<'_, VaultRuntime>,
    _request: V6ListRequest,
) -> Result<V6EssentialListResponse, IpcError> {
    let limit = _request.limit.unwrap_or(200).min(1000) as i64;
    _state.with_session(|session| {
        let conn = session.db.conn();
        let active = active_profile_id(conn)?;
        let mut stmt = conn
            .prepare(
                "SELECT id, profile_id, kind, label, pinned_home FROM essentials \
                 WHERE (?1 IS NULL OR profile_id=?1) \
                 ORDER BY pinned_home DESC, label LIMIT ?2;",
            )
            .map_err(|e| IpcError::storage(format!("查询 essentials 失败: {e}")))?;
        let rows = stmt
            .query_map(params![active, limit], |row| {
                Ok(V6EssentialItem {
                    id: row.get(0)?,
                    profile_id: row.get(1)?,
                    kind: row.get(2)?,
                    label: row.get(3)?,
                    pinned_home: row.get::<_, i64>(4)? != 0,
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
pub fn vault_upsert_essential(
    _state: State<'_, VaultRuntime>,
    _request: V6UpsertEssentialRequest,
) -> Result<V6MutationAck, IpcError> {
    let label = _request.display_name.trim();
    if label.is_empty() || label.chars().count() > 128 {
        return Err(IpcError::validation_failed(
            "display_name 不得为空且不得超过 128 字符",
        ));
    }
    _state.with_session(|session| {
        let conn = session.db.conn();
        let profile_id = ensure_profile(conn, "默认档案")?;
        let existing: Option<String> = conn
            .query_row(
                "SELECT id FROM essentials WHERE profile_id=?1 AND label=?2 \
                 ORDER BY rowid LIMIT 1;",
                params![profile_id, label],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| IpcError::storage(format!("查询 essential 幂等键失败: {e}")))?;
        let id = match existing {
            Some(id) => id,
            None => new_id("ess")?,
        };
        conn.execute(
            "INSERT INTO essentials (id, profile_id, kind, label, pinned_home, wifi_hidden) \
             VALUES (?1, ?2, 'device', ?3, 0, 0) \
             ON CONFLICT(id) DO UPDATE SET label=excluded.label;",
            params![id, profile_id, label],
        )
        .map_err(|e| IpcError::storage(format!("写入 essential 失败: {e}")))?;
        Ok(V6MutationAck {
            entity_id: id,
            history_written: false,
        })
    })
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
    _state.with_session(|session| {
        let conn = session.db.conn();
        let id = new_id("prf")?;
        let ts = now_ms().to_string();
        let ext = match _request.secret_ref.as_deref() {
            Some(reference) => serde_json::json!({ "secret_ref": reference }).to_string(),
            None => "{}".to_string(),
        };
        let tx = conn
            .unchecked_transaction()
            .map_err(|e| IpcError::storage(format!("quick_setup 事务开启失败: {e}")))?;
        tx.execute(
            "INSERT INTO profiles (id, name, is_default, default_currency, ext_fields_json, \
             created_at, updated_at) VALUES (?1, ?2, 1, 'CNY', ?3, ?4, ?4);",
            params![id, name, ext, ts],
        )
        .map_err(|e| IpcError::storage(format!("写入默认档案失败: {e}")))?;
        tx.execute(
            "UPDATE vault_settings SET active_profile_id=?1 WHERE id=1;",
            params![id],
        )
        .map_err(|e| IpcError::storage(format!("切换活动档案失败: {e}")))?;
        tx.commit()
            .map_err(|e| IpcError::storage(format!("quick_setup 事务提交失败: {e}")))?;
        Ok(V6CapabilityAck {
            capability: id,
            implemented: true,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_quick_add_account(
    _state: State<'_, VaultRuntime>,
    _request: V6QuickAddAccountRequest,
) -> Result<V6MutationAck, IpcError> {
    let display_name = _request.display_name.trim();
    if display_name.is_empty() || display_name.chars().count() > 256 {
        return Err(IpcError::validation_failed(
            "display_name 不得为空且不得超过 256 字符",
        ));
    }
    _state.with_session(|session| {
        let id = create_shell_entity(session, display_name)?;
        if let Some(reference) = _request.secret_ref.as_deref() {
            set_entity_ext(
                session.db.conn(),
                &id,
                "quick_add_secret_ref",
                serde_json::json!(reference),
            )?;
        }
        super::refresh_index(session)?;
        Ok(V6MutationAck {
            entity_id: id,
            history_written: false,
        })
    })
}

// ---------------------------------------------------------------------------
// 8 / 10 / 11 字段更新：唯一公开的 field_history 压栈入口是
// repo::upsert_entity_with_pwd_hmac（内部调 helpers::history_for_entity_update +
// insert_history_row；两者为 pub(super)，commands 层不可直调）。
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V6UpdateEntityFieldRequest {
    pub entity_id: String,
    /// 白名单：display_name / region_code。其余字段无公开写入口。
    pub field_path: String,
    pub new_value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_update_entity_field(
    state: State<'_, VaultRuntime>,
    request: V6UpdateEntityFieldRequest,
) -> Result<V6MutationAck, IpcError> {
    state.with_session(|session| {
        let mut entity = repo::get_entity(&session.db, &request.entity_id)?.entity;
        match request.field_path.as_str() {
            "display_name" => entity.display_name = request.new_value.clone(),
            "region_code" => entity.region_code = Some(request.new_value.clone()),
            other => {
                return Err(IpcError::validation_failed(format!(
                    "field_path={other} 不在白名单；仅 display_name/region_code 可定向更新并压栈 history"
                )));
            }
        }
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
        super::refresh_index(session)?;
        Ok(V6MutationAck {
            entity_id: updated.id,
            history_written: true,
        })
    })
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

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_subscriptions(
    _state: State<'_, VaultRuntime>,
    _request: V6ListRequest,
) -> Result<V6SubscriptionListResponse, IpcError> {
    let limit = _request.limit.unwrap_or(200).min(1000) as i64;
    _state.with_session(|session| {
        let conn = session.db.conn();
        let active = active_profile_id(conn)?;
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
            .query_map(params![active, limit], |row| {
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
pub fn vault_upsert_subscription(
    _state: State<'_, VaultRuntime>,
    _request: V6UpsertSubscriptionRequest,
) -> Result<V6MutationAck, IpcError> {
    let display_name = _request.display_name.trim();
    if display_name.is_empty() || display_name.chars().count() > 256 {
        return Err(IpcError::validation_failed(
            "display_name 不得为空且不得超过 256 字符",
        ));
    }
    _state.with_session(|session| {
        let conn = session.db.conn();
        let existing_entity: Option<String> = conn
            .query_row(
                "SELECT id FROM entities WHERE display_name=?1 ORDER BY created_at LIMIT 1;",
                params![display_name],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| IpcError::storage(format!("查询订阅账号失败: {e}")))?;
        let account_id = match existing_entity {
            Some(id) => id,
            None => create_shell_entity(session, display_name)?,
        };
        let existing: Option<String> = conn
            .query_row(
                "SELECT id FROM subscriptions WHERE account_id=?1 ORDER BY rowid LIMIT 1;",
                params![account_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| IpcError::storage(format!("查询订阅幂等键失败: {e}")))?;
        let id = match existing {
            Some(id) => id,
            None => new_id("sub")?,
        };
        conn.execute(
            "INSERT INTO subscriptions (id, account_id, cycle, amount_minor, currency, \
             auto_renew, status) VALUES (?1, ?2, 'monthly', 0, 'CNY', 1, 'active') \
             ON CONFLICT(id) DO UPDATE SET account_id=excluded.account_id;",
            params![id, account_id],
        )
        .map_err(|e| IpcError::storage(format!("写入订阅失败: {e}")))?;
        if let Some(reference) = _request.card_ref.as_deref() {
            set_entity_ext(
                conn,
                &account_id,
                "subscription_card_ref",
                serde_json::json!(reference),
            )?;
        }
        Ok(V6MutationAck {
            entity_id: id,
            history_written: false,
        })
    })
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V6LifecyclePrefsResponse {
    pub close_action: String,
    pub background_blur_shield: bool,
    pub lock_on_minimize: bool,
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
        Ok(V6LifecyclePrefsResponse {
            close_action: request.close_action,
            background_blur_shield: request.background_blur_shield,
            lock_on_minimize: request.lock_on_minimize,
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
}
