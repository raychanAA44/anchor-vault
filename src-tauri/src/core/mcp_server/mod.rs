//! Wave R4-2 · 外向 MCP Server 宿主状态机、客户端白名单、挂起授权队列与锁屏联动。
//!
//! 安全边界：
//! - 默认关闭（`enabled = false`），零 TCP/UDP/HTTP/SSE 端口监听，仅支持本地 `stdio` / 进程内受控调用；
//! - 显式客户端白名单使用 256-bit 随机握手令牌 + 常量时间比较，DTO 永不回显明文令牌，仅暴露 SHA-256 指纹前缀；
//! - `stop_global_mcp_server()` 由 `VaultRuntime::lock()` 在释放 `self.state.lock()` 之后调用，瞬间停服、清空全部挂起授权与活跃 60s 盲句柄。

pub mod asset_tools;
pub mod blind_exec;
pub mod http_proxy;
pub mod protocol;
pub mod register_session;
pub mod resources;
pub mod transport;

#[cfg(test)]
mod asset_tools_tests;
#[cfg(test)]
mod delivery_tests;

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::core::entities::SecretKind;
use crate::ipc::{
    IpcError, IpcErrorCode, McpAuditEntryDto, McpClientProfile, McpClientWhitelistItemDto,
    McpHostStatusDto, McpLeaseDto, McpPendingAuthDto, ResolveMcpAuthResponse,
    RevokeMcpLeasesResponse,
};

const MAX_AUDIT_ENTRIES: usize = 64;
const MAX_PENDING_AUTH_QUEUE: usize = 32;
const DEFAULT_PENDING_AUTH_TTL_MS: i64 = 60_000;
const MAX_ACTIVE_LEASES: usize = 64;
const MIN_LEASE_TTL_SECS: u64 = 30;
const MAX_LEASE_TTL_SECS: u64 = 3600;
const DEFAULT_LEASE_TTL_SECS: u64 = 300;

/// Wave R5-1 · 外部 AI 会话强隔离边界：鉴权建立时锁死允许访问的档案与项目范围，
/// 后续请求中任何试图覆盖或越权跨档案的参数均强制拦截或忽略。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct McpSessionBoundary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_project_scope: Option<String>,
}

/// Wave R4-12 · 持久化到 SQLCipher `_meta`（`mcp_whitelist_v1`）的白名单条目（零明文令牌，仅存加盐 SHA-256 哈希）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedWhitelistEntry {
    pub client_id: String,
    pub client_name: String,
    pub profile: McpClientProfile,
    pub token_salt_hex: String,
    pub token_hash_hex: String,
    pub token_fingerprint: String,
    pub added_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_project_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_entity_ids: Option<Vec<String>>,
    #[serde(default)]
    pub coding_shield_only: bool,
}

struct WhitelistedClient {
    client_id: String,
    client_name: String,
    token_salt_hex: String,
    token_hash_hex: String,
    token_fingerprint: String,
    added_at_ms: i64,
    profile: McpClientProfile,
    bound_profile_id: Option<String>,
    bound_project_scope: Option<String>,
    allowed_entity_ids: Option<Vec<String>>,
    coding_shield_only: bool,
}

struct TrackedClientHandle {
    handle_token: Zeroizing<String>,
    allowed_program: String,
    expires_at_ms: i64,
}

pub type AuthRequestedHook = Arc<dyn Fn(&McpPendingAuthDto) + Send + Sync>;

#[derive(Debug, Clone)]
pub struct ScopedLease {
    pub lease_id: String,
    pub client_id: String,
    pub scope: String,
    pub delivery_level: String,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
}

impl ScopedLease {
    pub fn to_dto(&self) -> McpLeaseDto {
        McpLeaseDto {
            lease_id: self.lease_id.clone(),
            client_id: self.client_id.clone(),
            scope: self.scope.clone(),
            delivery_level: self.delivery_level.clone(),
            created_at_ms: self.created_at_ms,
            expires_at_ms: self.expires_at_ms,
        }
    }
}

/// WO-P0-03 · 轴 2 `Session` 档位有界审批租约（15m / 1h 上限）。
/// 与 `ScopedLease`（能力范围租约）正交：仅证明「该客户端在 TTL 内已获准以同一指纹重复调用」，
/// 指纹绑定规范化 `(host, method, path_prefix)` 或规范化 `argv` + 绑定指针的 SHA-256。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionApprovalLease {
    pub lease_id: String,
    pub client_id: String,
    pub scope: String,
    pub target_hash: String,
    pub binding_summary: String,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
}

pub const MAX_SESSION_APPROVAL_TTL_MS: i64 = 60 * 60 * 1000;

fn session_approval_key(client_id: &str, scope: &str, target_hash: &str) -> String {
    format!("{client_id}\u{1f}{scope}\u{1f}{target_hash}")
}

/// WO-P0-03 · 轴 2 `Session` 审批租约存储（挂载于 `McpHostManager`，锁屏 `stop()` 瞬间全量清零）。
#[derive(Default)]
pub struct SessionApprovalLeaseStore {
    leases: Mutex<HashMap<String, SessionApprovalLease>>,
}

impl SessionApprovalLeaseStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn issue(
        &self,
        client_id: &str,
        scope: &str,
        target_hash: &str,
        ttl_ms: i64,
        now_ms: i64,
        binding_summary: &str,
    ) -> Result<SessionApprovalLease, IpcError> {
        let cid = client_id.trim();
        let clean_scope = scope.trim();
        let clean_hash = target_hash.trim();
        if cid.is_empty() {
            return Err(IpcError::invalid_argument(
                "session 审批租约 client_id 不能为空",
            ));
        }
        if clean_scope.is_empty() || clean_scope.len() > 128 {
            return Err(IpcError::invalid_argument(
                "session 审批租约 scope 长度须为 1..=128",
            ));
        }
        if clean_hash.is_empty() || clean_hash.len() > 128 {
            return Err(IpcError::invalid_argument(
                "session 审批租约 target_hash 不能为空且长度不得超过 128",
            ));
        }
        if ttl_ms <= 0 || ttl_ms > MAX_SESSION_APPROVAL_TTL_MS {
            return Err(IpcError::validation_failed(format!(
                "session 审批租约 TTL 须位于 1..={MAX_SESSION_APPROVAL_TTL_MS} 毫秒（15m / 1h 有界）"
            )));
        }
        if now_ms < 0 {
            return Err(IpcError::invalid_argument("now_ms 必须 >= 0"));
        }
        let key = session_approval_key(cid, clean_scope, clean_hash);
        let lease = SessionApprovalLease {
            lease_id: generate_prefixed_token("avsa_")?.to_string(),
            client_id: cid.to_string(),
            scope: clean_scope.to_string(),
            target_hash: clean_hash.to_string(),
            binding_summary: binding_summary.trim().chars().take(256).collect(),
            created_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(ttl_ms),
        };
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|_, v| v.expires_at_ms > now_ms);
        guard.insert(key, lease.clone());
        Ok(lease)
    }

    pub fn matches(
        &self,
        client_id: &str,
        scope: &str,
        target_hash: &str,
        now_ms: i64,
    ) -> Option<SessionApprovalLease> {
        let key = session_approval_key(client_id.trim(), scope.trim(), target_hash.trim());
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|_, v| v.expires_at_ms > now_ms);
        guard.get(&key).cloned()
    }

    pub fn has_scope(&self, client_id: &str, scope: &str, now_ms: i64) -> bool {
        let cid = client_id.trim();
        let clean_scope = scope.trim();
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|_, v| v.expires_at_ms > now_ms);
        guard
            .values()
            .any(|v| v.client_id == cid && v.scope == clean_scope)
    }

    pub fn revoke_all(&self) -> u32 {
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let count = guard.len() as u32;
        guard.clear();
        count
    }

    pub fn revoke_for_client(&self, client_id: &str) -> u32 {
        let cid = client_id.trim();
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let before = guard.len();
        guard.retain(|_, v| v.client_id != cid);
        before.saturating_sub(guard.len()) as u32
    }

    pub fn list_active(&self, now_ms: i64) -> Vec<SessionApprovalLease> {
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|_, v| v.expires_at_ms > now_ms);
        guard.values().cloned().collect()
    }
}

/// 从 `action_summary` 抽取 `[av:key=value]` 规范元数据标记（NoticeBar 零 IPC 漂移投影同源）。
pub fn extract_av_summary_marker(summary: &str, key: &str) -> Option<String> {
    let needle = format!("[av:{key}=");
    let start = summary.find(&needle)? + needle.len();
    let rest = &summary[start..];
    let end = rest.find(']')?;
    let value = rest[..end].trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

/// WO-UX-W1-01 · 后端唯一权威源：批准并请求签发会话租约前的校验。
/// 仅 `tier == "session"`（缺失/`each`/`standing` 一律硬拒）、无 `amount_major`（消费审批锁死 `each`）、
/// 具备合法 `session_scope`（1..=128，仅字母数字与 `. _ -`）与 `session_hash`（64-hex）且分钟数位于 `1..=60`
/// 时才允许签发；其余返回 `ValidationFailed + EACH_APPROVAL_REQUIRED`，由调用方在移除待审项前拦截。
fn validate_session_lease_grant(
    action_summary: &str,
    grant_lease_minutes: u32,
) -> Result<(String, String), IpcError> {
    if !(1..=60).contains(&grant_lease_minutes) {
        return Err(IpcError {
            code: IpcErrorCode::ValidationFailed,
            message: format!(
                "会话租约分钟数须位于 1..=60（15m / 1h 有界），收到 {grant_lease_minutes}"
            ),
            detail: Some("LEASE_TTL_OUT_OF_RANGE".to_string()),
        });
    }
    let reject = || IpcError {
        code: IpcErrorCode::ValidationFailed,
        message: "该待审请求为单次确认（each）或消费审批或缺少有效会话绑定，禁止签发会话租约（EACH_APPROVAL_REQUIRED）"
            .to_string(),
        detail: Some(http_proxy::EACH_APPROVAL_REQUIRED.to_string()),
    };
    if extract_av_summary_marker(action_summary, "tier").as_deref() != Some("session") {
        return Err(reject());
    }
    if extract_av_summary_marker(action_summary, "amount_major").is_some() {
        return Err(reject());
    }
    let Some(raw_scope) = extract_av_summary_marker(action_summary, "session_scope") else {
        return Err(reject());
    };
    let Some(target_hash) = extract_av_summary_marker(action_summary, "session_hash") else {
        return Err(reject());
    };
    let scope_valid = raw_scope.len() <= 128
        && raw_scope
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    let hash_valid = target_hash.len() == 64
        && target_hash.chars().all(|c| c.is_ascii_hexdigit());
    if !scope_valid || !hash_valid {
        return Err(reject());
    }
    // NoticeBar 逻辑 scope `inject_env` 映射到 canonical 租约 scope `coding_shield.inject_env`
    let canonical_scope = if raw_scope == "inject_env" {
        http_proxy::SESSION_LEASE_SCOPE_INJECT_ENV.to_string()
    } else {
        raw_scope
    };
    Ok((canonical_scope, target_hash))
}

pub const ALLOWED_AV_POINTER_FIELDS: &[&str] = &[
    "api_key",
    "password",
    "oauth_token",
    "secret",
    "token",
];

/// Wave R4-15 · 统一 `av://` 凭据指针（规范格式 `av://entity/<entity_id>/<field>`，向后兼容 `av://<entity_id>/<field>`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvPointer {
    pub entity_id: String,
    pub field: String,
}

/// 解析并强校验 `av://` 凭据指针：拒绝空段、`..`、控制字符、空白或非法字段名。
pub fn parse_av_pointer(raw: &str) -> Result<AvPointer, String> {
    if raw.chars().any(|c| c.is_control()) {
        return Err("av:// 指针禁止包含换行或控制字符".to_string());
    }
    let trimmed = raw.trim();
    let Some(rest) = trimmed.strip_prefix("av://") else {
        return Err("指针必须以 `av://` 开头".to_string());
    };
    if rest.is_empty()
        || rest.contains("..")
        || rest
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("指针包含空内容、路径穿越 `..` 或非法空白/控制字符".to_string());
    }
    let parts: Vec<&str> = rest.split('/').collect();
    let (entity_id, raw_field) = match parts.as_slice() {
        ["entity", eid, field] => (*eid, *field),
        [eid, field] if *eid != "entity" => (*eid, *field),
        _ => {
            return Err(
                "指针格式须为 `av://entity/<entity_id>/<field>`（兼容 `av://<entity_id>/<field>`）"
                    .to_string(),
            );
        }
    };
    if entity_id.is_empty()
        || entity_id.len() > 128
        || !entity_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("指针 entity_id 非法: `{entity_id}`"));
    }
    let field = raw_field.to_ascii_lowercase();
    if !ALLOWED_AV_POINTER_FIELDS.contains(&field.as_str()) {
        return Err(format!(
            "指针字段 `{raw_field}` 不在允许白名单内（允许: {}）",
            ALLOWED_AV_POINTER_FIELDS.join(", ")
        ));
    }
    Ok(AvPointer {
        entity_id: entity_id.to_string(),
        field,
    })
}

/// 将 `AvPointer.field` 映射为盲注入允许的 `SecretKind`。
pub fn av_pointer_field_to_secret_kind(field: &str) -> Result<SecretKind, IpcError> {
    match field.trim().to_ascii_lowercase().as_str() {
        "api_key" | "secret" => Ok(SecretKind::ApiKey),
        "password" => Ok(SecretKind::Password),
        "oauth_token" | "token" => Ok(SecretKind::OauthToken),
        other => Err(IpcError::validation_failed(format!(
            "av:// 指针字段 `{other}` 不支持盲注入"
        ))),
    }
}

/// Wave R4-15 · 零停机哈希轮换检测结果（仅含 12-hex SHA-256 前缀，零明文）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationCheckOutcome {
    pub rotated: bool,
    pub old_sha256_prefix: Option<String>,
    pub new_sha256_prefix: String,
}

/// 按 `(entity_id, field)` 维护最近一次成功注入时的 12-hex SHA-256 前缀，检测金库改密后的热轮换。
#[derive(Debug, Default)]
pub struct CredRotationTracker {
    last_hashes: Mutex<HashMap<(String, String), String>>,
}

impl CredRotationTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe(
        &self,
        entity_id: &str,
        field: &str,
        new_sha256_prefix: &str,
    ) -> RotationCheckOutcome {
        let key = (
            entity_id.trim().to_string(),
            field.trim().to_ascii_lowercase(),
        );
        let mut guard = self
            .last_hashes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match guard.get(&key).cloned() {
            None => {
                guard.insert(key, new_sha256_prefix.to_string());
                RotationCheckOutcome {
                    rotated: false,
                    old_sha256_prefix: None,
                    new_sha256_prefix: new_sha256_prefix.to_string(),
                }
            }
            Some(old) if old == new_sha256_prefix => RotationCheckOutcome {
                rotated: false,
                old_sha256_prefix: Some(old),
                new_sha256_prefix: new_sha256_prefix.to_string(),
            },
            Some(old) => {
                guard.insert(key, new_sha256_prefix.to_string());
                RotationCheckOutcome {
                    rotated: true,
                    old_sha256_prefix: Some(old),
                    new_sha256_prefix: new_sha256_prefix.to_string(),
                }
            }
        }
    }

    pub fn clear_all(&self) {
        let mut guard = self
            .last_hashes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.clear();
    }
}

pub struct McpHostManager {
    enabled: AtomicBool,
    whitelist: Mutex<HashMap<String, WhitelistedClient>>,
    pending_auth: Mutex<HashMap<String, McpPendingAuthDto>>,
    auth_waiters: Mutex<HashMap<String, mpsc::Sender<Result<ResolveMcpAuthResponse, IpcError>>>>,
    blind_handles: blind_exec::BlindHandleStore,
    client_active_handles: Mutex<HashMap<String, Vec<TrackedClientHandle>>>,
    leases: Mutex<HashMap<String, ScopedLease>>,
    /// WO-P0-03 · 轴 2 `Session` 有界审批租约存储（按 `(client_id, scope, target_hash)` 索引，锁屏 `stop()` 全量清零）。
    session_approval_leases: SessionApprovalLeaseStore,
    register_sessions: register_session::RegisterSessionStore,
    cred_rotation: CredRotationTracker,
    audit_log: Mutex<VecDeque<McpAuditEntryDto>>,
    auth_requested_hook: Mutex<Option<AuthRequestedHook>>,
    /// SEP-2322 MRTR 澄清令牌 HMAC-SHA256 根密钥（进程内随机生成，Zeroizing 自动清零，绝不落盘/回显）。
    mrtr_hmac_key: Zeroizing<[u8; 32]>,
    /// WO-GA2-T04 [P2-3]：MRTR 澄清令牌 5 分钟单次消费防重放表（state -> expires_at_ms，有界防 OOM）。
    mrtr_consumed: Mutex<HashMap<String, i64>>,
}

const MRTR_REPLAY_TTL_MS: i64 = 5 * 60 * 1000;
const MRTR_REPLAY_MAX_ENTRIES: usize = 2048;

impl McpHostManager {
    pub fn new() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            whitelist: Mutex::new(HashMap::new()),
            pending_auth: Mutex::new(HashMap::new()),
            auth_waiters: Mutex::new(HashMap::new()),
            blind_handles: blind_exec::BlindHandleStore::new(),
            client_active_handles: Mutex::new(HashMap::new()),
            leases: Mutex::new(HashMap::new()),
            session_approval_leases: SessionApprovalLeaseStore::new(),
            register_sessions: register_session::RegisterSessionStore::new(),
            cred_rotation: CredRotationTracker::new(),
            audit_log: Mutex::new(VecDeque::with_capacity(MAX_AUDIT_ENTRIES)),
            auth_requested_hook: Mutex::new(None),
            mrtr_hmac_key: generate_mrtr_hmac_key(),
            mrtr_consumed: Mutex::new(HashMap::new()),
        }
    }

    /// 记录一次盲注入的 12-hex 哈希前缀；若较上次变更则立即写入 `secret_rotated` 审计事件（零明文）。
    pub fn observe_credential_injection(
        &self,
        now_ms: i64,
        client_id: &str,
        entity_id: &str,
        field: &str,
        cred_sha256_prefix: &str,
    ) -> RotationCheckOutcome {
        let outcome = self
            .cred_rotation
            .observe(entity_id, field, cred_sha256_prefix);
        if outcome.rotated {
            let old_fp = outcome.old_sha256_prefix.as_deref().unwrap_or("none");
            self.record_audit(
                now_ms,
                client_id,
                "secret_rotated",
                "ok",
                &format!(
                    "凭据哈希热轮换 (entity_id={entity_id}, field={field}, old_sha256_prefix={old_fp}, new_sha256_prefix={}, client_id={client_id})",
                    outcome.new_sha256_prefix
                ),
            );
        }
        outcome
    }

    pub fn register_sessions(&self) -> &register_session::RegisterSessionStore {
        &self.register_sessions
    }

    pub fn set_auth_requested_hook(&self, hook: Option<AuthRequestedHook>) {
        let mut guard = self
            .auth_requested_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = hook;
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    pub fn set_enabled(&self, enabled: bool, now_ms: i64) {
        if enabled {
            self.enabled.store(true, Ordering::SeqCst);
            self.record_audit(now_ms, "desktop", "host_enabled", "ok", "MCP 本地宿主已启用");
        } else {
            self.stop(now_ms);
        }
    }

    pub fn stop(&self, now_ms: i64) {
        self.enabled.store(false, Ordering::SeqCst);
        let killed_children = blind_exec::kill_all_active_children();
        {
            let mut pending = self
                .pending_auth
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            pending.clear();
        }
        {
            let mut waiters = self
                .auth_waiters
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for (_, tx) in waiters.drain() {
                let _ = tx.send(Err(IpcError::new(
                    IpcErrorCode::Forbidden,
                    "MCP 宿主已停止，挂起审批已取消",
                )));
            }
        }
        {
            let mut tracked = self
                .client_active_handles
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            tracked.clear();
        }
        let revoked_leases = {
            let mut leases = self
                .leases
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let c = leases.len() as u32;
            leases.clear();
            c
        };
        let revoked_sessions = self.register_sessions.clear_all();
        let revoked_session_approvals = self.clear_session_approval_leases();
        self.cred_rotation.clear_all();
        self.blind_handles.clear_all();
        self.record_audit(
            now_ms,
            "system",
            "host_stopped",
            "ok",
            &format!(
                "MCP 宿主已停止并清空挂起授权、盲句柄、租约({revoked_leases})、注册会话({revoked_sessions})、正交会话审批租约({revoked_session_approvals})，强杀子进程({killed_children})"
            ),
        );
    }

    /// WO-P0-03 · 签发 `Session` 档位有界审批租约（TTL 上限 1h；同键覆盖旧租约）。
    pub fn issue_session_approval_lease(
        &self,
        client_id: &str,
        scope: &str,
        target_hash: &str,
        ttl_ms: i64,
        now_ms: i64,
        binding_summary: &str,
    ) -> Result<SessionApprovalLease, IpcError> {
        self.session_approval_leases
            .issue(client_id, scope, target_hash, ttl_ms, now_ms, binding_summary)
    }

    /// 命中校验：必须 `(client_id, scope, target_hash)` 全等且未过期，任一参数/绑定指针变更即未命中。
    pub fn match_session_approval_lease(
        &self,
        client_id: &str,
        scope: &str,
        target_hash: &str,
        now_ms: i64,
    ) -> Option<SessionApprovalLease> {
        self.session_approval_leases
            .matches(client_id, scope, target_hash, now_ms)
    }

    /// 是否存在该 `(client_id, scope)` 的任意活跃租约（用于区分「未命中需重新审批」与「从未签发租约」）。
    pub fn has_active_session_approval_scope(
        &self,
        client_id: &str,
        scope: &str,
        now_ms: i64,
    ) -> bool {
        self.session_approval_leases
            .has_scope(client_id, scope, now_ms)
    }

    /// 锁屏 / 停服瞬间清零全部 `Session` 审批租约，返回清零数量。
    pub fn clear_session_approval_leases(&self) -> u32 {
        self.session_approval_leases.revoke_all()
    }

    pub fn list_session_approval_leases(&self, now_ms: i64) -> Vec<SessionApprovalLease> {
        self.session_approval_leases.list_active(now_ms)
    }

    pub fn record_audit(
        &self,
        timestamp_ms: i64,
        client_id: &str,
        action: &str,
        outcome: &str,
        detail: &str,
    ) {
        let mut guard = self
            .audit_log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.len() >= MAX_AUDIT_ENTRIES {
            guard.pop_front();
        }
        guard.push_back(McpAuditEntryDto {
            timestamp_ms,
            client_id: client_id.to_string(),
            action: action.to_string(),
            outcome: outcome.to_string(),
            detail: detail.to_string(),
        });
    }

    /// 注册或轮换信任客户端（兼容旧 3 参数调用，默认赋予 `DevBlindExec`；IPC 入口须走 `add_whitelisted_client_with_profile`）。
    #[allow(dead_code)]
    pub fn add_whitelisted_client(
        &self,
        client_id: &str,
        client_name: &str,
        now_ms: i64,
    ) -> Result<(McpClientWhitelistItemDto, Zeroizing<String>), IpcError> {
        self.add_whitelisted_client_with_profile(
            client_id,
            client_name,
            McpClientProfile::DevBlindExec,
            now_ms,
        )
    }

    /// Wave R4-7 · 按显式最小权限 Profile 注册或轮换信任客户端，返回一次性明文握手令牌（后续列表仅暴露指纹，绝不回显明文）。
    pub fn add_whitelisted_client_with_profile(
        &self,
        client_id: &str,
        client_name: &str,
        profile: McpClientProfile,
        now_ms: i64,
    ) -> Result<(McpClientWhitelistItemDto, Zeroizing<String>), IpcError> {
        let id = client_id.trim();
        let name = client_name.trim();
        if id.is_empty() || id.len() > 64 {
            return Err(IpcError::invalid_argument("client_id 长度须为 1..=64"));
        }
        if name.is_empty() || name.len() > 96 {
            return Err(IpcError::invalid_argument("client_name 长度须为 1..=96"));
        }
        let token = generate_prefixed_token("avm_")?;
        let token_salt_hex = generate_random_hex(16)?;
        let token_hash_hex = compute_salted_token_hash_hex(&token_salt_hex, token.as_str());
        let fingerprint = compute_token_fingerprint(token.as_str());
        let dto = McpClientWhitelistItemDto {
            client_id: id.to_string(),
            client_name: name.to_string(),
            token_fingerprint: fingerprint.clone(),
            added_at_ms: now_ms,
            profile,
            bound_profile_id: None,
            bound_project_scope: None,
        };
        let entry = WhitelistedClient {
            client_id: id.to_string(),
            client_name: name.to_string(),
            token_salt_hex,
            token_hash_hex,
            token_fingerprint: fingerprint,
            added_at_ms: now_ms,
            profile,
            bound_profile_id: None,
            bound_project_scope: None,
            allowed_entity_ids: None,
            coding_shield_only: false,
        };
        {
            let mut guard = self
                .whitelist
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.insert(id.to_string(), entry);
        }
        self.record_audit(
            now_ms,
            id,
            "whitelist_add",
            "ok",
            &format!("已登记信任 MCP 客户端 (profile={})", profile_slug(profile)),
        );
        Ok((dto, token))
    }

    /// P0-5 · 为 Coding Shield 接管目标签发/更新最小权限专用客户端 `coding_shield:<tool_id>`。
    /// 旧客户端注册路径行为不变；本方法强制 `coding_shield_only = true`，按 tool 合并 allowed_entity_ids 并轮换令牌。
    pub fn upsert_coding_shield_client(
        &self,
        tool_id: &str,
        entity_ids: &[String],
        now_ms: i64,
    ) -> Result<(McpClientWhitelistItemDto, Zeroizing<String>), IpcError> {
        let tool = tool_id.trim();
        if tool.is_empty()
            || tool.len() > 80
            || tool.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(IpcError::invalid_argument(
                "coding_shield tool_id 须为 1..=80 个非空白字符",
            ));
        }
        let id = coding_shield_client_id(tool);
        let mut incoming: Vec<String> = entity_ids
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        incoming.sort();
        incoming.dedup();
        if incoming.is_empty() {
            return Err(IpcError::invalid_argument(
                "coding_shield 客户端至少需要一个 allowed_entity_id",
            ));
        }
        let name = format!("Coding Shield · {tool}");
        let token = generate_prefixed_token("avm_")?;
        let token_salt_hex = generate_random_hex(16)?;
        let token_hash_hex = compute_salted_token_hash_hex(&token_salt_hex, token.as_str());
        let fingerprint = compute_token_fingerprint(token.as_str());
        let profile = McpClientProfile::ReadonlyAudit;
        let dto = McpClientWhitelistItemDto {
            client_id: id.clone(),
            client_name: name.clone(),
            token_fingerprint: fingerprint.clone(),
            added_at_ms: now_ms,
            profile,
            bound_profile_id: None,
            bound_project_scope: None,
        };
        let (existed, merged) = {
            let mut guard = self
                .whitelist
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut merged: Vec<String> = guard
                .get(&id)
                .and_then(|c| c.allowed_entity_ids.clone())
                .unwrap_or_default()
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            merged.extend(incoming);
            merged.sort();
            merged.dedup();
            let existed = guard.contains_key(&id);
            guard.insert(
                id.clone(),
                WhitelistedClient {
                    client_id: id.clone(),
                    client_name: name,
                    token_salt_hex,
                    token_hash_hex,
                    token_fingerprint: fingerprint,
                    added_at_ms: now_ms,
                    profile,
                    bound_profile_id: None,
                    bound_project_scope: None,
                    allowed_entity_ids: Some(merged.clone()),
                    coding_shield_only: true,
                },
            );
            (existed, merged)
        };
        self.record_audit(
            now_ms,
            &id,
            if existed {
                "whitelist_update_coding_shield"
            } else {
                "whitelist_add_coding_shield"
            },
            "ok",
            &format!(
                "Coding Shield 专用客户端已签发 (tool_id={tool}, allowed_entities={}, coding_shield_only=true)",
                merged.len()
            ),
        );
        Ok((dto, token))
    }

    /// 兼容别名：语义等同于 `upsert_coding_shield_client`。
    #[allow(dead_code)]
    pub fn add_coding_shield_client(
        &self,
        tool_id: &str,
        entity_ids: &[String],
        now_ms: i64,
    ) -> Result<(McpClientWhitelistItemDto, Zeroizing<String>), IpcError> {
        self.upsert_coding_shield_client(tool_id, entity_ids, now_ms)
    }

    /// P0-5 · 是否为 Coding Shield 最小权限专用客户端（只允许 initialize / ping / coding_shield/resolve_env）。
    pub fn is_coding_shield_only_client(&self, client_id: &str) -> bool {
        let guard = self
            .whitelist
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .get(client_id.trim())
            .is_some_and(|c| c.coding_shield_only)
    }

    /// P0-5 · 读取客户端实体级白名单（`None` = 旧客户端不受实体级限制；`Some([])` = 全部拒绝）。
    pub fn client_allowed_entity_ids(&self, client_id: &str) -> Option<Vec<String>> {
        let guard = self
            .whitelist
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .get(client_id.trim())
            .and_then(|c| c.allowed_entity_ids.clone())
    }

    /// P0-5 · 回滚时从 `coding_shield:<tool_id>` 移除实体授权；无剩余实体时移除整个客户端。
    /// 返回 `true` 表示该客户端已被整移除（不再可用）。
    pub fn remove_coding_shield_entities(
        &self,
        tool_id: &str,
        entity_ids: &[String],
        now_ms: i64,
    ) -> Result<bool, IpcError> {
        let tool = tool_id.trim();
        if tool.is_empty() {
            return Ok(false);
        }
        let id = coding_shield_client_id(tool);
        let remove_ids: std::collections::HashSet<&str> = entity_ids
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        let (mutated, should_remove) = {
            let mut guard = self
                .whitelist
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(entry) = guard.get_mut(&id) else {
                return Ok(false);
            };
            let Some(allowed) = entry.allowed_entity_ids.as_mut() else {
                return Ok(false);
            };
            let before = allowed.len();
            allowed.retain(|e| !remove_ids.contains(e.trim()));
            (before.saturating_sub(allowed.len()) > 0, allowed.is_empty())
        };
        if !mutated {
            return Ok(false);
        }
        if should_remove {
            self.remove_whitelisted_client(&id, now_ms)?;
            return Ok(true);
        }
        self.record_audit(
            now_ms,
            &id,
            "coding_shield_allowed_entities_revoked",
            "ok",
            &format!(
                "回滚接管已撤销实体授权（本次命中 {} 个），保留最小权限专用客户端",
                remove_ids.len()
            ),
        );
        Ok(false)
    }

    /// P0-5 · 吊销指定工具的 `coding_shield:<tool_id>` 客户端（不存在时幂等返回 `Ok(false)`）。
    pub fn revoke_coding_shield_client(&self, tool_id: &str, now_ms: i64) -> Result<bool, IpcError> {
        let tool = tool_id.trim();
        if tool.is_empty() {
            return Ok(false);
        }
        let id = coding_shield_client_id(tool);
        match self.remove_whitelisted_client(&id, now_ms) {
            Ok(()) => Ok(true),
            Err(err) if err.code == IpcErrorCode::NotFound => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Wave R4-7 · 移除信任客户端并同步吊销其全部挂起授权（`pending_auth`）与活跃 `60s` 盲句柄（`blind_handles`）。
    pub fn remove_whitelisted_client(&self, client_id: &str, now_ms: i64) -> Result<(), IpcError> {
        let id = client_id.trim();
        if id.is_empty() {
            return Err(IpcError::invalid_argument("client_id 不能为空"));
        }
        let removed = {
            let mut guard = self
                .whitelist
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.remove(id).is_some()
        };
        if !removed {
            return Err(IpcError::not_found(format!("未找到已登记客户端: {id}")));
        }

        let (revoked_pending, revoked_request_ids) = {
            let mut pending = self
                .pending_auth
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut removed_ids = Vec::new();
            pending.retain(|req_id, v| {
                if v.client_id == id {
                    removed_ids.push(req_id.clone());
                    false
                } else {
                    true
                }
            });
            (removed_ids.len(), removed_ids)
        };
        if !revoked_request_ids.is_empty() {
            let mut waiters = self
                .auth_waiters
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for req_id in revoked_request_ids {
                if let Some(tx) = waiters.remove(&req_id) {
                    let _ = tx.send(Err(IpcError::new(
                        IpcErrorCode::Forbidden,
                        "客户端已被移出白名单，挂起审批已取消",
                    )));
                }
            }
        }

        let tracked_for_client = {
            let mut tracked = self
                .client_active_handles
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            tracked.remove(id).unwrap_or_default()
        };
        let mut revoked_handles = 0usize;
        for h in tracked_for_client {
            if self
                .blind_handles
                .consume_matching(h.handle_token.as_str(), id, &h.allowed_program, now_ms)
                .is_ok()
            {
                revoked_handles = revoked_handles.saturating_add(1);
            }
        }

        let revoked_leases = {
            let mut leases = self
                .leases
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let before = leases.len();
            leases.retain(|_, l| l.client_id != id);
            before.saturating_sub(leases.len())
        };
        let revoked_sessions = self.register_sessions.revoke_for_client(id);
        let revoked_session_approvals = self.session_approval_leases.revoke_for_client(id);

        self.record_audit(
            now_ms,
            id,
            "whitelist_remove",
            "ok",
            &format!(
                "已移除信任 MCP 客户端并同步吊销 pending_auth={revoked_pending}, blind_handles={revoked_handles}, leases={revoked_leases}, register_sessions={revoked_sessions}, session_approvals={revoked_session_approvals}"
            ),
        );
        Ok(())
    }

    pub fn list_whitelisted_clients(&self) -> Vec<McpClientWhitelistItemDto> {
        let guard = self
            .whitelist
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut items: Vec<McpClientWhitelistItemDto> = guard
            .values()
            .map(|c| McpClientWhitelistItemDto {
                client_id: c.client_id.clone(),
                client_name: c.client_name.clone(),
                token_fingerprint: c.token_fingerprint.clone(),
                added_at_ms: c.added_at_ms,
                profile: c.profile,
                bound_profile_id: c.bound_profile_id.clone(),
                bound_project_scope: c.bound_project_scope.clone(),
            })
            .collect();
        items.sort_by(|a, b| a.added_at_ms.cmp(&b.added_at_ms).then(a.client_id.cmp(&b.client_id)));
        items
    }

    /// 查询已登记客户端当前生效的 Profile（若已被吊销则返回 `None`）。
    pub fn client_profile(&self, client_id: &str) -> Option<McpClientProfile> {
        let id = client_id.trim();
        let guard = self
            .whitelist
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.get(id).map(|entry| entry.profile)
    }

    /// Wave R4-12 · 导出白名单持久化快照（仅含加盐哈希与指纹，零明文令牌）。
    pub fn export_persisted_whitelist(&self) -> Vec<PersistedWhitelistEntry> {
        let guard = self
            .whitelist
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut items: Vec<PersistedWhitelistEntry> = guard
            .values()
            .map(|c| PersistedWhitelistEntry {
                client_id: c.client_id.clone(),
                client_name: c.client_name.clone(),
                profile: c.profile,
                token_salt_hex: c.token_salt_hex.clone(),
                token_hash_hex: c.token_hash_hex.clone(),
                token_fingerprint: c.token_fingerprint.clone(),
                added_at_ms: c.added_at_ms,
                bound_profile_id: c.bound_profile_id.clone(),
                bound_project_scope: c.bound_project_scope.clone(),
                allowed_entity_ids: c.allowed_entity_ids.clone(),
                coding_shield_only: c.coding_shield_only,
            })
            .collect();
        items.sort_by(|a, b| a.added_at_ms.cmp(&b.added_at_ms).then(a.client_id.cmp(&b.client_id)));
        items
    }

    /// Wave R4-12 · 从加密持久化快照恢复白名单（仅导入合法非空条目，不覆盖已存在同 ID 内存项）。
    pub fn load_persisted_whitelist(&self, entries: Vec<PersistedWhitelistEntry>) -> usize {
        let mut guard = self
            .whitelist
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut loaded = 0usize;
        for entry in entries {
            let id = entry.client_id.trim();
            let name = entry.client_name.trim();
            if id.is_empty()
                || name.is_empty()
                || entry.token_salt_hex.trim().is_empty()
                || entry.token_hash_hex.trim().len() != 64
            {
                continue;
            }
            if guard.contains_key(id) {
                continue;
            }
            guard.insert(
                id.to_string(),
                WhitelistedClient {
                    client_id: id.to_string(),
                    client_name: name.to_string(),
                    token_salt_hex: entry.token_salt_hex,
                    token_hash_hex: entry.token_hash_hex,
                    token_fingerprint: entry.token_fingerprint,
                    added_at_ms: entry.added_at_ms,
                    profile: entry.profile,
                    bound_profile_id: entry.bound_profile_id,
                    bound_project_scope: entry.bound_project_scope,
                    allowed_entity_ids: entry.allowed_entity_ids,
                    coding_shield_only: entry.coding_shield_only,
                },
            );
            loaded = loaded.saturating_add(1);
        }
        loaded
    }

    /// Wave R5-1 · 为已授信的外部 AI 客户端锁死会话隔离边界（档案 ID 与项目范围）。
    pub fn bind_client_session_boundary(
        &self,
        client_id: &str,
        bound_profile_id: Option<String>,
        bound_project_scope: Option<String>,
    ) -> Result<McpSessionBoundary, IpcError> {
        let mut guard = self
            .whitelist
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let client = guard
            .get_mut(client_id.trim())
            .ok_or_else(|| IpcError::not_found(format!("MCP 客户端不存在: {client_id}")))?;
        client.bound_profile_id = bound_profile_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        client.bound_project_scope = bound_project_scope
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Ok(McpSessionBoundary {
            bound_profile_id: client.bound_profile_id.clone(),
            bound_project_scope: client.bound_project_scope.clone(),
        })
    }

    /// Wave R5-1 · 读取外部 AI 客户端会话建立时锁死的隔离边界。
    pub fn client_session_boundary(&self, client_id: &str) -> Option<McpSessionBoundary> {
        let guard = self
            .whitelist
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.get(client_id.trim()).map(|c| McpSessionBoundary {
            bound_profile_id: c.bound_profile_id.clone(),
            bound_project_scope: c.bound_project_scope.clone(),
        })
    }

    /// SEP-2322 MRTR · 签发绑定 `client_id + McpSessionBoundary + tool + TTL` 的不可伪造 HMAC-SHA256 澄清令牌。
    pub fn mint_mrtr_request_state(
        &self,
        client_id: &str,
        tool_name: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> String {
        let boundary = self.client_session_boundary(client_id).unwrap_or_default();
        let expires_at_ms = now_ms.saturating_add(ttl_ms.max(1));
        let message = mrtr_request_state_message(client_id, tool_name, &boundary, expires_at_ms);
        let mac = hmac_sha256_hex(&self.mrtr_hmac_key[..], message.as_bytes());
        format!("mrtr1.{expires_at_ms}.{mac}")
    }

    /// SEP-2322 MRTR · 校验澄清令牌：篡改 / 跨客户端 / 跨边界 / 超 TTL / 5 分钟内重放一律拒收。
    pub fn verify_mrtr_request_state(
        &self,
        client_id: &str,
        tool_name: &str,
        request_state: &str,
        now_ms: i64,
    ) -> Result<i64, IpcError> {
        let token = request_state.trim();
        let mut parts = token.split('.');
        let (Some(version), Some(expires_raw), Some(mac), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(mrtr_request_state_invalid_error());
        };
        if version != "mrtr1" {
            return Err(mrtr_request_state_invalid_error());
        }
        let Ok(expires_at_ms) = expires_raw.parse::<i64>() else {
            return Err(mrtr_request_state_invalid_error());
        };
        let boundary = self.client_session_boundary(client_id).unwrap_or_default();
        let message = mrtr_request_state_message(client_id, tool_name, &boundary, expires_at_ms);
        let expected = hmac_sha256_hex(&self.mrtr_hmac_key[..], message.as_bytes());
        if !constant_time_eq(mac.as_bytes(), expected.as_bytes()) {
            return Err(mrtr_request_state_invalid_error());
        }
        if now_ms > expires_at_ms {
            return Err(IpcError {
                code: IpcErrorCode::Conflict,
                message: "MRTR requestState 已过期，请重新发起工具调用".to_string(),
                detail: Some("MCP_MRTR_REQUEST_STATE_EXPIRED".to_string()),
            });
        }
        // WO-GA2-T04 [P2-3]：5 分钟单次消费防重放，同一 requestState 第二次提交必拒。
        if let Ok(mut consumed) = self.mrtr_consumed.lock() {
            consumed.retain(|_, &mut exp| exp >= now_ms);
            if consumed.contains_key(token) {
                return Err(IpcError {
                    code: IpcErrorCode::Conflict,
                    message: "MRTR requestState 已消费，拒绝重放，请重新发起工具调用".to_string(),
                    detail: Some("MCP_MRTR_REQUEST_STATE_REPLAYED".to_string()),
                });
            }
            if consumed.len() >= MRTR_REPLAY_MAX_ENTRIES {
                if let Some(oldest_key) = consumed
                    .iter()
                    .min_by_key(|(_, &exp)| exp)
                    .map(|(k, _)| k.clone())
                {
                    consumed.remove(&oldest_key);
                }
            }
            let retain_until = expires_at_ms.max(now_ms.saturating_add(MRTR_REPLAY_TTL_MS));
            consumed.insert(token.to_string(), retain_until);
        }
        Ok(expires_at_ms)
    }

    /// 常量时间校验客户端白名单与握手令牌（`SHA-256(salt || ":" || token)`），返回 `(client_name, profile)`。
    pub fn authenticate_client(
        &self,
        client_id: &str,
        handshake_token: &str,
        now_ms: i64,
    ) -> Result<(String, McpClientProfile), IpcError> {
        let id = client_id.trim();
        let token = handshake_token.trim();
        let guard = self
            .whitelist
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = guard.get(id) {
            let candidate_hash = compute_salted_token_hash_hex(&entry.token_salt_hex, token);
            if constant_time_eq(entry.token_hash_hex.as_bytes(), candidate_hash.as_bytes()) {
                let name = entry.client_name.clone();
                let profile = entry.profile;
                drop(guard);
                self.record_audit(
                    now_ms,
                    id,
                    "handshake",
                    "ok",
                    &format!("客户端握手校验通过 (profile={})", profile_slug(profile)),
                );
                return Ok((name, profile));
            }
        }
        drop(guard);
        self.record_audit(
            now_ms,
            if id.is_empty() { "<empty>" } else { id },
            "handshake",
            "rejected",
            "MCP_CLIENT_NOT_WHITELISTED",
        );
        Err(IpcError {
            code: IpcErrorCode::Forbidden,
            message: "客户端不在显式白名单内或握手令牌无效".to_string(),
            detail: Some("MCP_CLIENT_NOT_WHITELISTED".to_string()),
        })
    }

    pub fn enqueue_pending_auth(
        &self,
        client_id: &str,
        client_name: &str,
        entity_id: &str,
        target_entity_label: &str,
        secret_kind: SecretKind,
        env_var_name: &str,
        allowed_program: &str,
        action_summary: &str,
        now_ms: i64,
    ) -> Result<McpPendingAuthDto, IpcError> {
        self.enqueue_pending_auth_with_raw_payload(
            client_id,
            client_name,
            entity_id,
            target_entity_label,
            secret_kind,
            env_var_name,
            allowed_program,
            action_summary,
            None,
            now_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_pending_auth_with_raw_payload(
        &self,
        client_id: &str,
        client_name: &str,
        entity_id: &str,
        target_entity_label: &str,
        secret_kind: SecretKind,
        env_var_name: &str,
        allowed_program: &str,
        action_summary: &str,
        raw_payload_json: Option<&str>,
        now_ms: i64,
    ) -> Result<McpPendingAuthDto, IpcError> {
        let (dto, _) = self.enqueue_pending_auth_inner(
            client_id,
            client_name,
            entity_id,
            target_entity_label,
            secret_kind,
            env_var_name,
            allowed_program,
            action_summary,
            raw_payload_json,
            now_ms,
            false,
        )?;
        Ok(dto)
    }

    /// WO-UX-W1-01 · 幂等入队：已存在同 `(client_id, session_scope, session_hash)` 且未过期的待审项时
    /// 复用既有 `request_id`（不重复堆叠队列），返回 `(dto, created)`；`created == false` 时调用方不得重复弹窗。
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_or_reuse_pending_auth(
        &self,
        client_id: &str,
        client_name: &str,
        entity_id: &str,
        target_entity_label: &str,
        secret_kind: SecretKind,
        env_var_name: &str,
        allowed_program: &str,
        action_summary: &str,
        now_ms: i64,
    ) -> Result<(McpPendingAuthDto, bool), IpcError> {
        self.enqueue_or_reuse_pending_auth_with_raw_payload(
            client_id,
            client_name,
            entity_id,
            target_entity_label,
            secret_kind,
            env_var_name,
            allowed_program,
            action_summary,
            None,
            now_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_or_reuse_pending_auth_with_raw_payload(
        &self,
        client_id: &str,
        client_name: &str,
        entity_id: &str,
        target_entity_label: &str,
        secret_kind: SecretKind,
        env_var_name: &str,
        allowed_program: &str,
        action_summary: &str,
        raw_payload_json: Option<&str>,
        now_ms: i64,
    ) -> Result<(McpPendingAuthDto, bool), IpcError> {
        let scope = extract_av_summary_marker(action_summary, "session_scope");
        let target_hash = extract_av_summary_marker(action_summary, "session_hash");
        if let (Some(scope), Some(target_hash)) = (scope.as_deref(), target_hash.as_deref()) {
            let mut guard = self
                .pending_auth
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.retain(|_, v| v.expires_at_ms >= now_ms);
            if let Some(existing) = guard
                .values()
                .filter(|v| {
                    v.client_id == client_id
                        && v.expires_at_ms >= now_ms
                        && extract_av_summary_marker(&v.action_summary, "session_scope").as_deref()
                            == Some(scope)
                        && extract_av_summary_marker(&v.action_summary, "session_hash").as_deref()
                            == Some(target_hash)
                })
                .min_by_key(|v| v.created_at_ms)
            {
                return Ok((existing.clone(), false));
            }
        }
        let dto = self.enqueue_pending_auth_with_raw_payload(
            client_id,
            client_name,
            entity_id,
            target_entity_label,
            secret_kind,
            env_var_name,
            allowed_program,
            action_summary,
            raw_payload_json,
            now_ms,
        )?;
        Ok((dto, true))
    }

    /// Wave R4-12 · 原子入队挂起审批并提前注册等待通道（在 `auth_requested_hook` 触发前完成注册，杜绝并发竞态）。
    pub fn enqueue_pending_auth_with_waiter(
        &self,
        client_id: &str,
        client_name: &str,
        entity_id: &str,
        target_entity_label: &str,
        secret_kind: SecretKind,
        env_var_name: &str,
        allowed_program: &str,
        action_summary: &str,
        now_ms: i64,
    ) -> Result<
        (
            McpPendingAuthDto,
            mpsc::Receiver<Result<ResolveMcpAuthResponse, IpcError>>,
        ),
        IpcError,
    > {
        let (dto, rx) = self.enqueue_pending_auth_inner(
            client_id,
            client_name,
            entity_id,
            target_entity_label,
            secret_kind,
            env_var_name,
            allowed_program,
            action_summary,
            None,
            now_ms,
            true,
        )?;
        Ok((dto, rx.expect("waiter receiver must be created")))
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_pending_auth_inner(
        &self,
        client_id: &str,
        client_name: &str,
        entity_id: &str,
        target_entity_label: &str,
        secret_kind: SecretKind,
        env_var_name: &str,
        allowed_program: &str,
        action_summary: &str,
        raw_payload_json: Option<&str>,
        now_ms: i64,
        with_waiter: bool,
    ) -> Result<
        (
            McpPendingAuthDto,
            Option<mpsc::Receiver<Result<ResolveMcpAuthResponse, IpcError>>>,
        ),
        IpcError,
    > {
        blind_exec::validate_blind_secret_kind(&secret_kind)?;
        let clean_env = blind_exec::validate_env_var_name(env_var_name)?;
        let clean_program = blind_exec::validate_allowed_program(allowed_program)?;

        let req_id = generate_prefixed_token("mcpreq_")?;
        let dto = McpPendingAuthDto {
            request_id: req_id.as_str().to_string(),
            client_id: client_id.to_string(),
            client_name: client_name.to_string(),
            entity_id: entity_id.to_string(),
            target_entity_label: target_entity_label.to_string(),
            secret_kind,
            env_var_name: clean_env,
            allowed_program: clean_program,
            action_summary: action_summary.to_string(),
            raw_payload_json: raw_payload_json
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(ToOwned::to_owned),
            created_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(DEFAULT_PENDING_AUTH_TTL_MS),
        };
        let waiter_rx = if with_waiter {
            Some(self.register_auth_waiter(&dto.request_id))
        } else {
            None
        };
        {
            let mut guard = self
                .pending_auth
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.retain(|_, v| v.expires_at_ms >= now_ms);
            if guard.len() >= MAX_PENDING_AUTH_QUEUE {
                drop(guard);
                if with_waiter {
                    self.unregister_auth_waiter(&dto.request_id);
                }
                return Err(IpcError::conflict("待授权队列已满，请先处理桌面端挂起请求"));
            }
            guard.insert(dto.request_id.clone(), dto.clone());
        }
        self.record_audit(
            now_ms,
            client_id,
            "request_blind_handle",
            "pending",
            "已入队等待桌面端人工批准",
        );
        let hook = self
            .auth_requested_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(cb) = hook {
            cb(&dto);
        }
        Ok((dto, waiter_rx))
    }

    pub fn list_pending_auth(&self, now_ms: i64) -> Vec<McpPendingAuthDto> {
        let mut guard = self
            .pending_auth
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|_, v| v.expires_at_ms >= now_ms);
        let mut items: Vec<McpPendingAuthDto> = guard.values().cloned().collect();
        items.sort_by(|a, b| a.created_at_ms.cmp(&b.created_at_ms));
        items
    }

    /// Wave R4-12 · 注册挂起审批阻塞等待通道（供 `wait_for_approval: true` 阻塞等待并定时发送心跳）。
    pub fn register_auth_waiter(
        &self,
        request_id: &str,
    ) -> mpsc::Receiver<Result<ResolveMcpAuthResponse, IpcError>> {
        let (tx, rx) = mpsc::channel();
        let mut waiters = self
            .auth_waiters
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        waiters.insert(request_id.trim().to_string(), tx);
        rx
    }

    pub fn unregister_auth_waiter(&self, request_id: &str) {
        let mut waiters = self
            .auth_waiters
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        waiters.remove(request_id.trim());
    }

    /// Wave R4-12 · 超时或连接中断时清理挂起审批单与等待通道。
    pub fn cancel_pending_auth(&self, request_id: &str, reason: &str, now_ms: i64) -> bool {
        let req_id = request_id.trim();
        self.unregister_auth_waiter(req_id);
        let removed = {
            let mut guard = self
                .pending_auth
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.remove(req_id)
        };
        if let Some(item) = removed {
            self.record_audit(now_ms, &item.client_id, "resolve_auth", "cancelled", reason);
            true
        } else {
            false
        }
    }

    #[allow(dead_code)]
    pub fn resolve_pending_auth(
        &self,
        request_id: &str,
        approve: bool,
        ttl_secs: Option<u64>,
        now_ms: i64,
    ) -> Result<ResolveMcpAuthResponse, IpcError> {
        self.resolve_pending_auth_with_lease(request_id, approve, ttl_secs, None, now_ms)
    }

    /// Wave R4-13 · 审批挂起请求，批准时若指定 `grant_lease_minutes`（如 15 分钟）则顺带签发同范围 `ScopedLease`。
    pub fn resolve_pending_auth_with_lease(
        &self,
        request_id: &str,
        approve: bool,
        ttl_secs: Option<u64>,
        grant_lease_minutes: Option<u32>,
        now_ms: i64,
    ) -> Result<ResolveMcpAuthResponse, IpcError> {
        let req_id = request_id.trim();
        let preview = {
            let mut guard = self
                .pending_auth
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.retain(|_, v| v.expires_at_ms >= now_ms);
            guard.get(req_id).cloned()
        };
        let Some(preview) = preview else {
            return Err(IpcError::not_found("待授权请求不存在或已过期"));
        };
        // WO-UX-W1-01 · 后端为唯一权威源：先校验再移除/签发；非法租约请求硬拒并保留原待审项、零句柄/零租约。
        let mut validated_session_lease: Option<(String, String)> = None;
        if approve {
            if let Some(mins) = grant_lease_minutes.filter(|&m| m > 0) {
                match validate_session_lease_grant(&preview.action_summary, mins) {
                    Ok(binding) => validated_session_lease = Some(binding),
                    Err(err) => {
                        let reason = err
                            .detail
                            .as_deref()
                            .unwrap_or(http_proxy::EACH_APPROVAL_REQUIRED);
                        self.record_audit(
                            now_ms,
                            &preview.client_id,
                            "resolve_auth",
                            "blocked",
                            reason,
                        );
                        return Err(err);
                    }
                }
            }
        }
        let item = {
            let mut guard = self
                .pending_auth
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.remove(req_id)
        };
        let Some(item) = item else {
            return Err(IpcError::not_found("待授权请求不存在或已过期"));
        };
        if !approve {
            self.record_audit(
                now_ms,
                &item.client_id,
                "resolve_auth",
                "rejected",
                "桌面端用户已拒绝盲句柄授权请求",
            );
            let resp = ResolveMcpAuthResponse {
                request_id: item.request_id,
                approved: false,
                blind_handle: None,
            };
            let waiter = self
                .auth_waiters
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(req_id);
            if let Some(tx) = waiter {
                let _ = tx.send(Ok(resp.clone()));
            }
            return Ok(resp);
        }

        let ttl = ttl_secs.unwrap_or(blind_exec::MAX_BLIND_HANDLE_TTL_SECS);
        let client_id_for_lease = item.client_id.clone();
        let entity_id_for_lease = item.entity_id.clone();
        let program_for_lease = item.allowed_program.clone();
        let receipt = self.blind_handles.issue(
            item.client_id.clone(),
            item.entity_id,
            item.secret_kind,
            item.env_var_name,
            item.allowed_program,
            ttl,
            now_ms,
        )?;
        {
            let mut tracked = self
                .client_active_handles
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let entry = tracked.entry(item.client_id.clone()).or_default();
            entry.retain(|h| h.expires_at_ms >= now_ms);
            entry.push(TrackedClientHandle {
                handle_token: Zeroizing::new(receipt.handle_token.clone()),
                allowed_program: receipt.allowed_program.clone(),
                expires_at_ms: receipt.expires_at_ms,
            });
        }
        let audit_detail = if let Some(mins) = grant_lease_minutes.filter(|&m| m > 0) {
            let lease_ttl_secs = (u64::from(mins).saturating_mul(60))
                .clamp(MIN_LEASE_TTL_SECS, MAX_LEASE_TTL_SECS);
            let scope = format!("blind_exec:{entity_id_for_lease}:{program_for_lease}");
            let lease_outcome = self.issue_lease(
                &client_id_for_lease,
                &scope,
                "L2",
                Some(lease_ttl_secs),
                now_ms,
            );
            let mut detail = match lease_outcome {
                Ok(_) => format!("桌面端用户已批准并签发 60s 一次性盲句柄 + {mins}m 作用域租约"),
                Err(err) => format!(
                    "已签发 60s 一次性盲句柄，但 {mins}m 租约签发未生效: {}",
                    err.message
                ),
            };
            if let Some((scope, target_hash)) = validated_session_lease {
                let ttl_ms = i64::from(mins)
                    .saturating_mul(60_000)
                    .clamp(1, MAX_SESSION_APPROVAL_TTL_MS);
                match self.issue_session_approval_lease(
                    &client_id_for_lease,
                    &scope,
                    &target_hash,
                    ttl_ms,
                    now_ms,
                    &format!("blind_exec:{program_for_lease}"),
                ) {
                    Ok(lease) => detail.push_str(&format!(
                        "；已签发 {mins}m 正交会话审批租约({}, argv/绑定指纹 SHA-256)",
                        lease.lease_id
                    )),
                    Err(err) => detail.push_str(&format!(
                        "；正交会话审批租约签发未生效: {}",
                        err.message
                    )),
                }
            }
            detail
        } else {
            "桌面端用户已批准并签发 60s 一次性盲句柄".to_string()
        };
        self.record_audit(
            now_ms,
            &item.client_id,
            "resolve_auth",
            "approved",
            &audit_detail,
        );
        let resp = ResolveMcpAuthResponse {
            request_id: item.request_id,
            approved: true,
            blind_handle: Some(receipt),
        };
        let waiter = self
            .auth_waiters
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(req_id);
        if let Some(tx) = waiter {
            let _ = tx.send(Ok(resp.clone()));
        }
        Ok(resp)
    }

    pub fn consume_blind_handle(
        &self,
        handle_token: &str,
        client_id: &str,
        program: &str,
        now_ms: i64,
    ) -> Result<blind_exec::BlindHandleRecord, IpcError> {
        let res = self
            .blind_handles
            .consume_matching(handle_token, client_id, program, now_ms);
        {
            let trimmed_token = handle_token.trim();
            let trimmed_client = client_id.trim();
            let mut tracked = self
                .client_active_handles
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(list) = tracked.get_mut(trimmed_client) {
                list.retain(|h| h.handle_token.as_str() != trimmed_token && h.expires_at_ms >= now_ms);
                if list.is_empty() {
                    tracked.remove(trimmed_client);
                }
            }
        }
        match &res {
            Ok(_) => self.record_audit(
                now_ms,
                client_id,
                "exec_blind_handle",
                "consumed",
                "一次性盲句柄已消费并进入受控子进程注入",
            ),
            Err(err) => self.record_audit(
                now_ms,
                client_id,
                "exec_blind_handle",
                "rejected",
                err.detail.as_deref().unwrap_or(&err.message),
            ),
        }
        res
    }

    /// Wave R4-7 · 哈希级不可逆审计：记录盲句柄取用密料的 SHA-256 前 12 位指纹（`cred_sha256=<12hex>`），严禁记录明文片段。
    pub fn record_blind_handle_execution_audit(
        &self,
        now_ms: i64,
        client_id: &str,
        outcome: &str,
        cred_sha256_12: &str,
        program: &str,
        exit_code: Option<i32>,
    ) {
        let detail = match exit_code {
            Some(code) => format!(
                "盲句柄子进程执行完成 (program={program}, exit_code={code}, cred_sha256={cred_sha256_12})"
            ),
            None => format!(
                "盲句柄子进程执行失败 (program={program}, cred_sha256={cred_sha256_12})"
            ),
        };
        self.record_audit(now_ms, client_id, "exec_blind_handle", outcome, &detail);
    }

    /// Wave R4-9 · 为单个客户端签发严格隔离的 Scoped Lease（禁止跨客户端共享/越权使用）。
    pub fn issue_lease(
        &self,
        client_id: &str,
        scope: &str,
        delivery_level: &str,
        ttl_secs: Option<u64>,
        now_ms: i64,
    ) -> Result<McpLeaseDto, IpcError> {
        let cid = client_id.trim();
        let clean_scope = scope.trim();
        let clean_level = delivery_level.trim();
        if cid.is_empty() || clean_scope.is_empty() || clean_scope.len() > 128 {
            return Err(IpcError::invalid_argument("lease scope 长度须为 1..=128"));
        }
        if !matches!(clean_level, "L1" | "L2" | "L3" | "dev_env") {
            return Err(IpcError::invalid_argument(
                "delivery_level 仅允许 L1 / L2 / L3 / dev_env",
            ));
        }
        let ttl = ttl_secs
            .unwrap_or(DEFAULT_LEASE_TTL_SECS)
            .clamp(MIN_LEASE_TTL_SECS, MAX_LEASE_TTL_SECS);
        let lease_id = generate_prefixed_token("avl_")?;
        let lease = ScopedLease {
            lease_id: lease_id.as_str().to_string(),
            client_id: cid.to_string(),
            scope: clean_scope.to_string(),
            delivery_level: clean_level.to_string(),
            created_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add((ttl as i64) * 1000),
        };
        let dto = lease.to_dto();
        {
            let mut guard = self
                .leases
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.retain(|_, l| l.expires_at_ms >= now_ms);
            if guard.len() >= MAX_ACTIVE_LEASES {
                return Err(IpcError::conflict("活跃租约数量已达上限"));
            }
            guard.insert(lease.lease_id.clone(), lease);
        }
        self.record_audit(
            now_ms,
            cid,
            "control.lease.issue",
            "ok",
            &format!("签发租约 scope={clean_scope}, level={clean_level}, ttl={ttl}s"),
        );
        Ok(dto)
    }

    /// 校验租约归属（严格多客户端隔离：Client B 绝不可使用 Client A 的租约）。
    pub fn verify_lease(
        &self,
        lease_id: &str,
        client_id: &str,
        now_ms: i64,
    ) -> Result<McpLeaseDto, IpcError> {
        let lid = lease_id.trim();
        let cid = client_id.trim();
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|_, l| l.expires_at_ms >= now_ms);
        let Some(lease) = guard.get(lid) else {
            return Err(IpcError::not_found("租约不存在或已过期"));
        };
        if lease.client_id != cid {
            return Err(IpcError {
                code: IpcErrorCode::Forbidden,
                message: "租约归属不匹配，禁止跨客户端复用租约".to_string(),
                detail: Some("MCP_LEASE_CLIENT_MISMATCH".to_string()),
            });
        }
        Ok(lease.to_dto())
    }

    pub fn list_leases_for_client(&self, client_id: &str, now_ms: i64) -> Vec<McpLeaseDto> {
        let cid = client_id.trim();
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|_, l| l.expires_at_ms >= now_ms);
        let mut items: Vec<McpLeaseDto> = guard
            .values()
            .filter(|l| l.client_id == cid)
            .map(ScopedLease::to_dto)
            .collect();
        items.sort_by(|a, b| a.created_at_ms.cmp(&b.created_at_ms));
        items
    }

    pub fn revoke_lease_for_client(
        &self,
        lease_id: &str,
        client_id: &str,
        now_ms: i64,
    ) -> Result<(), IpcError> {
        let lid = lease_id.trim();
        let cid = client_id.trim();
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(existing) = guard.get(lid) else {
            return Err(IpcError::not_found("租约不存在或已过期"));
        };
        if existing.client_id != cid {
            return Err(IpcError {
                code: IpcErrorCode::Forbidden,
                message: "无权吊销其他客户端的租约".to_string(),
                detail: Some("MCP_LEASE_CLIENT_MISMATCH".to_string()),
            });
        }
        guard.remove(lid);
        drop(guard);
        self.record_audit(now_ms, cid, "control.lease.revoke", "ok", "已吊销客户端租约");
        Ok(())
    }

    /// Wave R4-13 · 列出全部未过期的活跃客户端租约（供桌面端 MCP 宿主面板展示明细与单条吊销）。
    pub fn list_all_leases(&self, now_ms: i64) -> Vec<McpLeaseDto> {
        let mut guard = self
            .leases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|_, l| l.expires_at_ms >= now_ms);
        let mut items: Vec<McpLeaseDto> = guard.values().map(ScopedLease::to_dto).collect();
        items.sort_by(|a, b| a.created_at_ms.cmp(&b.created_at_ms).then(a.lease_id.cmp(&b.lease_id)));
        items
    }

    /// Wave R4-13 · 桌面端按 `lease_id` 单条吊销活跃租约。
    pub fn revoke_lease_by_id(&self, lease_id: &str, now_ms: i64) -> Result<(), IpcError> {
        let lid = lease_id.trim();
        if lid.is_empty() {
            return Err(IpcError::invalid_argument("lease_id 不能为空"));
        }
        let removed = {
            let mut guard = self
                .leases
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.retain(|_, l| l.expires_at_ms >= now_ms);
            guard.remove(lid)
        };
        let Some(lease) = removed else {
            return Err(IpcError::not_found("租约不存在或已过期"));
        };
        self.record_audit(
            now_ms,
            &lease.client_id,
            "control.lease.revoke",
            "ok",
            &format!("桌面端已单条吊销租约 scope={}", lease.scope),
        );
        Ok(())
    }

    /// 桌面端一键「吊销全部租约与会话」并强杀活跃受控子进程。
    pub fn revoke_all_leases_and_sessions(&self, now_ms: i64) -> RevokeMcpLeasesResponse {
        let killed_children_count = blind_exec::kill_all_active_children();
        let revoked_leases_count = {
            let mut leases = self
                .leases
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let c = leases.len() as u32;
            leases.clear();
            c
        };
        let revoked_register_sessions_count = self.register_sessions.clear_all();
        {
            let mut pending = self
                .pending_auth
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            pending.clear();
        }
        {
            let mut waiters = self
                .auth_waiters
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for (_, tx) in waiters.drain() {
                let _ = tx.send(Err(IpcError::new(
                    IpcErrorCode::Forbidden,
                    "桌面端已吊销全部 MCP 会话，挂起审批已取消",
                )));
            }
        }
        {
            let mut tracked = self
                .client_active_handles
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            tracked.clear();
        }
        self.blind_handles.clear_all();
        self.record_audit(
            now_ms,
            "desktop",
            "revoke_all_leases",
            "ok",
            &format!(
                "已吊销全部租约({revoked_leases_count})、注册会话({revoked_register_sessions_count})与盲句柄，强杀子进程({killed_children_count})"
            ),
        );
        RevokeMcpLeasesResponse {
            revoked_leases_count,
            revoked_register_sessions_count,
            killed_children_count,
        }
    }

    pub fn status(&self, vault_locked: bool, now_ms: i64) -> McpHostStatusDto {
        let whitelisted_clients_count = self
            .whitelist
            .lock()
            .map(|g| g.len() as u32)
            .unwrap_or(0);
        let pending_auth_count = self.list_pending_auth(now_ms).len() as u32;
        let active_blind_handles_count = self.blind_handles.active_count(now_ms);
        let active_leases_count = self
            .leases
            .lock()
            .map(|mut g| {
                g.retain(|_, l| l.expires_at_ms >= now_ms);
                g.len() as u32
            })
            .unwrap_or(0);
        let active_register_sessions_count = self.register_sessions.active_count(now_ms);
        let recent_audit = self
            .audit_log
            .lock()
            .map(|g| g.iter().rev().take(20).cloned().collect())
            .unwrap_or_default();
        McpHostStatusDto {
            enabled: self.is_enabled(),
            transport: "stdio".to_string(),
            vault_locked,
            whitelisted_clients_count,
            pending_auth_count,
            active_blind_handles_count,
            active_leases_count,
            active_register_sessions_count,
            bridge_executable_path: crate::commands_ch02::resolve_bridge_executable_path(),
            recent_audit,
        }
    }
}

fn generate_random_hex(byte_len: usize) -> Result<String, IpcError> {
    let mut entropy = vec![0u8; byte_len];
    getrandom::getrandom(&mut entropy)
        .map_err(|e| IpcError::storage(format!("生成随机盐失败: {e}")))?;
    let mut out = String::with_capacity(byte_len * 2);
    for b in entropy {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

fn compute_salted_token_hash_hex(salt_hex: &str, token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt_hex.as_bytes());
    hasher.update(b":");
    hasher.update(token.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn generate_prefixed_token(prefix: &str) -> Result<Zeroizing<String>, IpcError> {
    let mut entropy = [0u8; 24];
    getrandom::getrandom(&mut entropy)
        .map_err(|e| IpcError::storage(format!("生成随机令牌失败: {e}")))?;
    let mut out = String::with_capacity(prefix.len() + 48);
    out.push_str(prefix);
    for b in entropy {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(Zeroizing::new(out))
}

pub fn profile_slug(profile: McpClientProfile) -> &'static str {
    match profile {
        McpClientProfile::ReadonlyAudit => "readonly_audit",
        McpClientProfile::DevBlindExec => "dev_blind_exec",
        McpClientProfile::AdminCurator => "admin_curator",
    }
}

/// Wave R4-7 · 计算取用密料的 SHA-256 前 12 位不可逆指纹（`12hex`），严禁暴露任何明文。
pub fn compute_credential_sha256_12(secret: &str) -> String {
    compute_token_fingerprint(secret)
}

fn compute_token_fingerprint(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    let mut hex = String::with_capacity(12);
    for b in &digest[..6] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn mrtr_request_state_invalid_error() -> IpcError {
    IpcError {
        code: IpcErrorCode::InvalidArgument,
        message: "MRTR requestState 无效或已被篡改".to_string(),
        detail: Some("MCP_MRTR_REQUEST_STATE_INVALID".to_string()),
    }
}

fn mrtr_request_state_message(
    client_id: &str,
    tool_name: &str,
    boundary: &McpSessionBoundary,
    expires_at_ms: i64,
) -> String {
    format!(
        "mrtr1|{}|{}|{}|{}|{}",
        client_id.trim(),
        boundary.bound_profile_id.as_deref().unwrap_or(""),
        boundary.bound_project_scope.as_deref().unwrap_or(""),
        tool_name,
        expires_at_ms
    )
}

fn generate_mrtr_hmac_key() -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    if getrandom::getrandom(&mut key[..]).is_ok() {
        return key;
    }
    // 极端熵源故障下的进程内回退：仍混合 PID、时间与栈地址，避免固定密钥。
    let mut hasher = Sha256::new();
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(crate::mail::parser::now_millis().to_le_bytes());
    hasher.update((key.as_ptr() as usize).to_le_bytes());
    let digest = hasher.finalize();
    key[..].copy_from_slice(&digest[..32]);
    key
}

/// RFC 2104 HMAC-SHA256（复用仓内 `sha2`，零新增依赖）。
fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    const BLOCK: usize = 64;
    let mut padded_key = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        padded_key[..32].copy_from_slice(&digest);
    } else {
        padded_key[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36u8; BLOCK];
    let mut outer_pad = [0x5cu8; BLOCK];
    for idx in 0..BLOCK {
        inner_pad[idx] ^= padded_key[idx];
        outer_pad[idx] ^= padded_key[idx];
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(message);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_digest);
    let mac = outer.finalize();
    let mut hex = String::with_capacity(64);
    for b in mac {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

static GLOBAL_MCP_HOST: OnceLock<McpHostManager> = OnceLock::new();

pub fn global_mcp_host_manager() -> &'static McpHostManager {
    GLOBAL_MCP_HOST.get_or_init(McpHostManager::new)
}

/// 锁屏 / 退出时强制停止外向 MCP Server 宿主与本地传输监听，清空全部挂起授权与活跃 60s 盲句柄。
pub fn stop_global_mcp_server() {
    if let Some(mgr) = GLOBAL_MCP_HOST.get() {
        mgr.stop(crate::mail::parser::now_millis());
    }
    transport::stop_global_mcp_transport();
}

/// P0-5 · `_meta` 中持久化白名单快照的键名（零明文令牌，仅加盐哈希）。
pub const MCP_WHITELIST_META_KEY: &str = "mcp_whitelist_v1";

/// P0-5 · Coding Shield 最小权限专用客户端身份 `coding_shield:<tool_id>`。
pub fn coding_shield_client_id(tool_id: &str) -> String {
    format!("coding_shield:{}", tool_id.trim())
}

/// P0-5 · 将当前 manager 白名单快照写入 SQLCipher `_meta`（零明文令牌）。
pub fn persist_whitelist_snapshot_to_conn(
    conn: &Connection,
    mgr: &McpHostManager,
) -> Result<(), IpcError> {
    let snapshot = mgr.export_persisted_whitelist();
    let encoded = serde_json::to_string(&snapshot)
        .map_err(|e| IpcError::storage(format!("序列化 MCP 白名单快照失败: {e}")))?;
    conn.execute(
        "INSERT INTO _meta (key, value) VALUES (?1, ?2) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
        params![MCP_WHITELIST_META_KEY, encoded.as_str()],
    )
    .map_err(|e| IpcError::storage(format!("写入 _meta.{MCP_WHITELIST_META_KEY} 失败: {e}")))?;
    Ok(())
}

fn read_meta_text_optional(conn: &Connection, key: &str) -> Result<Option<String>, IpcError> {
    conn.query_row(
        "SELECT value FROM _meta WHERE key = ?1;",
        params![key],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .map_err(|e| IpcError::storage(format!("读取 _meta.{key} 失败: {e}")))
}

/// P0-5 · 从 SQLCipher `_meta` 恢复白名单快照（含 allowed_entity_ids / coding_shield_only，旧版条目默认兼容）。
pub fn restore_whitelist_snapshot_from_conn(
    conn: &Connection,
    mgr: &McpHostManager,
) -> Result<usize, IpcError> {
    let Some(raw) = read_meta_text_optional(conn, MCP_WHITELIST_META_KEY)? else {
        return Ok(0);
    };
    if raw.trim().is_empty() {
        return Ok(0);
    }
    let entries: Vec<PersistedWhitelistEntry> = serde_json::from_str(&raw)
        .map_err(|e| IpcError::storage(format!("解析 _meta.{MCP_WHITELIST_META_KEY} 失败: {e}")))?;
    Ok(mgr.load_persisted_whitelist(entries))
}

/// P0-5 · 将 manager 中指定客户端的最新状态（或删除）同步到 `_meta` 快照；`_meta` 无该键时不动。
fn sync_client_entry_to_meta(
    conn: &Connection,
    mgr: &McpHostManager,
    client_id: &str,
) -> Result<bool, IpcError> {
    let Some(raw) = read_meta_text_optional(conn, MCP_WHITELIST_META_KEY)? else {
        return Ok(false);
    };
    if raw.trim().is_empty() {
        return Ok(false);
    }
    let mut entries: Vec<PersistedWhitelistEntry> = serde_json::from_str(&raw)
        .map_err(|e| IpcError::storage(format!("解析 _meta.{MCP_WHITELIST_META_KEY} 失败: {e}")))?;
    let before = serde_json::to_string(&entries).unwrap_or_default();
    let current = mgr
        .export_persisted_whitelist()
        .into_iter()
        .find(|e| e.client_id == client_id);
    entries.retain(|e| e.client_id != client_id);
    if let Some(entry) = current {
        entries.push(entry);
    }
    let after = serde_json::to_string(&entries)
        .map_err(|e| IpcError::storage(format!("序列化 MCP 白名单快照失败: {e}")))?;
    if after == before {
        return Ok(false);
    }
    conn.execute(
        "INSERT INTO _meta (key, value) VALUES (?1, ?2) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
        params![MCP_WHITELIST_META_KEY, after.as_str()],
    )
    .map_err(|e| IpcError::storage(format!("写入 _meta.{MCP_WHITELIST_META_KEY} 失败: {e}")))?;
    Ok(true)
}

/// P0-5 · 回滚接管：从 `coding_shield:<tool_id>` 撤销该配置关联的实体授权并同步内存与 `_meta`；无剩余实体则整客户端移除。
pub fn revoke_coding_shield_entities_everywhere(
    conn: &Connection,
    mgr: &McpHostManager,
    tool_id: &str,
    entity_ids: &[String],
    now_ms: i64,
) -> Result<bool, IpcError> {
    let client_id = coding_shield_client_id(tool_id);
    // 进程重启后 manager 可能尚未从 `_meta` 恢复：先幂等加载（不覆盖同 ID 内存项），
    // 避免误判为“无该客户端”而丢失同 tool 其他配置的剩余绑定。
    restore_whitelist_snapshot_from_conn(conn, mgr)?;
    let removed_from_manager = mgr.remove_coding_shield_entities(tool_id, entity_ids, now_ms)?;
    let meta_changed = sync_client_entry_to_meta(conn, mgr, &client_id)?;
    let client_gone = mgr.client_profile(&client_id).is_none();
    if meta_changed && client_gone && !removed_from_manager {
        mgr.record_audit(
            now_ms,
            &client_id,
            "whitelist_remove",
            "ok",
            "回滚接管：已从持久化 _meta 移除无剩余绑定的 coding_shield 专用客户端",
        );
    }
    Ok(removed_from_manager || (meta_changed && client_gone))
}

/// P0-5 · 卸载护盾：吊销并移除 `coding_shield:<tool_id>` 客户端并清理 `_meta`（幂等）。
pub fn revoke_coding_shield_client_everywhere(
    conn: &Connection,
    mgr: &McpHostManager,
    tool_id: &str,
    now_ms: i64,
) -> Result<bool, IpcError> {
    let client_id = coding_shield_client_id(tool_id);
    let removed_from_manager = mgr.revoke_coding_shield_client(tool_id, now_ms)?;
    let meta_changed = sync_client_entry_to_meta(conn, mgr, &client_id)?;
    if meta_changed && mgr.client_profile(&client_id).is_none() && !removed_from_manager {
        mgr.record_audit(
            now_ms,
            &client_id,
            "whitelist_remove",
            "ok",
            "卸载护盾：已从持久化 _meta 清理 coding_shield 专用客户端",
        );
    }
    Ok(removed_from_manager || meta_changed)
}

#[cfg(test)]
mod r4_15_av_pointer_tests {
    use super::*;

    #[test]
    fn parse_av_pointer_supports_canonical_and_legacy_and_rejects_malformed() {
        let canonical = parse_av_pointer("av://entity/ent_openai_01/api_key").expect("canonical");
        assert_eq!(canonical.entity_id, "ent_openai_01");
        assert_eq!(canonical.field, "api_key");

        let legacy = parse_av_pointer("av://ent_gh_02/PASSWORD").expect("legacy");
        assert_eq!(legacy.entity_id, "ent_gh_02");
        assert_eq!(legacy.field, "password");

        for bad in [
            "http://entity/ent_1/api_key",
            "av://",
            "av://entity//api_key",
            "av://entity/ent_1/",
            "av://entity/../api_key",
            "av://entity/ent_1/backup_codes",
            "av://entity/ent_1/cvv",
            "av://entity/ent_1/api_key/extra",
            "av://entity/ent 1/api_key",
            "av://entity/ent_1/api_key\n",
        ] {
            assert!(
                parse_av_pointer(bad).is_err(),
                "expected invalid av:// pointer to be rejected: {bad}"
            );
        }
    }

    #[test]
    fn cred_rotation_tracker_detects_hash_change_and_emits_secret_rotated_audit() {
        let mgr = McpHostManager::new();
        let old_secret = "sk-old-plaintext-never-log-001";
        let new_secret = "sk-new-plaintext-never-log-002";
        let old_fp = compute_credential_sha256_12(old_secret);
        let new_fp = compute_credential_sha256_12(new_secret);
        assert_ne!(old_fp, new_fp);

        let first = mgr.observe_credential_injection(
            1_763_000_000_000,
            "cursor-1",
            "ent_rot_1",
            "api_key",
            &old_fp,
        );
        assert!(!first.rotated);
        assert_eq!(first.old_sha256_prefix, None);

        let same = mgr.observe_credential_injection(
            1_763_000_001_000,
            "cursor-1",
            "ent_rot_1",
            "api_key",
            &old_fp,
        );
        assert!(!same.rotated);

        let rotated = mgr.observe_credential_injection(
            1_763_000_002_000,
            "cursor-1",
            "ent_rot_1",
            "api_key",
            &new_fp,
        );
        assert!(rotated.rotated);
        assert_eq!(rotated.old_sha256_prefix.as_deref(), Some(old_fp.as_str()));
        assert_eq!(rotated.new_sha256_prefix, new_fp);

        let status = mgr.status(false, 1_763_000_003_000);
        let entry = status
            .recent_audit
            .iter()
            .find(|a| a.action == "secret_rotated")
            .expect("secret_rotated audit entry must exist");
        assert_eq!(entry.client_id, "cursor-1");
        assert!(entry.detail.contains("ent_rot_1"));
        assert!(entry.detail.contains("api_key"));
        assert!(entry.detail.contains(&old_fp));
        assert!(entry.detail.contains(&new_fp));
        assert!(!entry.detail.contains(old_secret));
        assert!(!entry.detail.contains(new_secret));
    }
}
