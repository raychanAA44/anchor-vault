//! Wave R4-2 · 纯本地 JSON-RPC 2.0 + MCP 协议路由、单队列写提案与 `mail_messages` 零权限隔离。
//!
//! 严格 5 工具白名单：
//! 1. `vault.list_entities_summary`
//! 2. `vault.get_entity_metadata`
//! 3. `vault.check_risk_propagation`
//! 4. `vault.propose_change`（模块级单队列 Mutex -> `core::staging::create_staging_proposal`，强制 `source = StagingSource::Mcp`）
//! 5. `vault.request_blind_handle`（挂起人工审批队列，绝不直接返回密料）

mod catalog;
mod dispatch;
mod provider;
#[cfg(test)]
mod tests;
mod tool_handlers;
mod transport_loop;

#[allow(unused_imports)]
pub use catalog::{assert_no_mail_zero_permission, contains_mail_zero_permission_token};
#[allow(unused_imports)]
pub use dispatch::{handle_mcp_jsonrpc_line, handle_mcp_jsonrpc_line_opt, McpEraAdapter};
pub use provider::VaultRuntimeMcpProvider;
#[allow(unused_imports)]
pub use transport_loop::{build_approval_progress_notification, run_mcp_stdio_loop, run_mcp_stdio_loop_with_heartbeat};

use std::io::{BufRead, Write};
use std::sync::Mutex;

use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::core::entities::{EntityType, SecretKind};
use crate::core::mcp_server::{
    asset_tools, blind_exec, compute_credential_sha256_12, http_proxy, profile_slug,
    register_session, resources, McpHostManager,
};
use crate::core::risk;
use crate::core::staging;
use crate::core::storage::sqlcipher::repo;
use crate::core::totp;
use crate::ipc::{
    CreateStagingProposalRequest, IpcError, IpcErrorCode, McpClientProfile, McpPendingAuthDto,
    StagingSource,
};
use crate::local_engine::airlock;
use crate::runtime::VaultRuntime;

#[cfg(test)]
pub(crate) use catalog::{
    is_tool_allowed_for_profile, mcp_tools_catalog, mcp_tools_catalog_for_era, tool_metadata,
    MCP_TOOL_METADATA,
};

pub const MAX_MCP_FRAME_BYTES: usize = 128 * 1024;
pub const MCP_PROTOCOL_VERSION: &str = "2026-07-28";
pub const MCP_COMPAT_PROTOCOL_VERSION: &str = "2025-11-25";
pub const MCP_LEGACY_PROTOCOL_VERSION: &str = "2024-11-05";
/// SEP-2549 缓存提示 TTL（毫秒）：静态工具目录 / 资源列表 / 只读资源内容。
pub const MCP_TOOLS_LIST_CACHE_TTL_MS: u64 = 300_000;
pub const MCP_RESOURCES_LIST_CACHE_TTL_MS: u64 = 600_000;
pub const MCP_RESOURCE_READ_CACHE_TTL_MS: u64 = 60_000;
/// SEP-2322 MRTR 澄清令牌默认有效期（毫秒）。
pub const MCP_MRTR_TTL_MS: i64 = 300_000;

/// SEP-2549 · 构造 `_meta.cache` 提示对象：`{ ttlMs, cacheScope: "private" }`（按客户端私有，非跨会话共享）。
pub fn mcp_cache_meta(ttl_ms: u64) -> Value {
    json!({
        "cache": {
            "ttlMs": ttl_ms,
            "cacheScope": "private"
        }
    })
}

const SENSITIVE_FIELD_SUBSTRINGS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "totp",
    "cvv",
    "cvc",
    "pan_ref",
    "payment_pin",
    "private_key",
    "backup_code",
    "recovery_key",
    "session_state",
    "credential",
    "oauth_token",
    "access_token",
    "refresh_token",
    "api_export",
    "verification_code",
    "cold_blob_id",
    "blob_id",
    "mail_channel",
];

/// MCP `2026-07-28` 安全治理硬门禁：严禁上游令牌透传（Token Passthrough）。
fn reject_mcp_token_passthrough(node: &Value) -> Result<(), IpcError> {
    const FORBIDDEN_KEYS: &[&str] = &[
        "passthrough_token",
        "upstream_token",
        "forward_token",
        "x-forwarded-authorization",
        "forwarded_authorization",
        "client_bearer_token",
    ];
    match node {
        Value::Object(map) => {
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if FORBIDDEN_KEYS.iter().any(|bad| lower == *bad) {
                    return Err(IpcError {
                        code: IpcErrorCode::Forbidden,
                        message: "MCP 2026-07-28 安全策略禁止透传上游访问令牌".to_string(),
                        detail: Some("MCP_TOKEN_PASSTHROUGH_FORBIDDEN".to_string()),
                    });
                }
                if lower == "authorization" {
                    if let Some(s) = v.as_str() {
                        if s.trim_start().to_ascii_lowercase().starts_with("bearer ") {
                            return Err(IpcError {
                                code: IpcErrorCode::Forbidden,
                                message: "MCP 2026-07-28 安全策略禁止透传 Bearer 令牌，请使用受控盲句柄或 av:// 指针".to_string(),
                                detail: Some("MCP_TOKEN_PASSTHROUGH_FORBIDDEN".to_string()),
                            });
                        }
                    }
                }
                reject_mcp_token_passthrough(v)?;
            }
        }
        Value::Array(arr) => {
            for item in arr {
                reject_mcp_token_passthrough(item)?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct AuthenticatedMcpClient {
    pub client_id: String,
    pub client_name: String,
    pub profile: McpClientProfile,
    /// WO-AG-01 · 会话协商/绑定的协议纪元（`initialize` 协商结果或无状态逐请求绑定版本）。
    pub negotiated_protocol_version: Option<&'static str>,
}

pub trait McpVaultProvider {
    fn is_unlocked(&self) -> bool;
    fn assert_not_full_masking(&self) -> Result<(), IpcError>;
    fn list_entities_summary(&self, limit: u32) -> Result<Value, IpcError>;
    fn get_entity_metadata(&self, entity_id: &str) -> Result<Value, IpcError>;
    fn check_risk_propagation(&self, entity_id: &str) -> Result<Value, IpcError>;
    fn propose_change(&self, request: CreateStagingProposalRequest) -> Result<Value, IpcError>;
    fn resolve_entity_label_for_blind_handle(&self, entity_id: &str) -> Result<String, IpcError>;
    fn active_mail_otps(&self) -> Vec<Zeroizing<String>>;
    fn on_auth_requested(&self, _pending: &McpPendingAuthDto) {}

    fn vault_overview(&self) -> Result<Value, IpcError> {
        Ok(json!({ "entities_total": 0, "by_type": {}, "edges_total": 0, "pending_proposals": 0 }))
    }

    fn env_bindings_summary(&self) -> Result<Value, IpcError> {
        Ok(json!({ "bindings": [], "count": 0 }))
    }

    fn resolve_secret_for_blind_exec(
        &self,
        _entity_id: &str,
        _secret_kind: &SecretKind,
    ) -> Result<Zeroizing<String>, IpcError> {
        Err(IpcError::not_found("当前 Provider 未实现盲句柄密料解析"))
    }

    /// P0-5 · 按实际调用来源记录 NHI 无密观测（`Some(client_id)` 为 Coding Shield 专用身份；`None` 保持盲执行兼容）。
    fn resolve_secret_for_blind_exec_for_client(
        &self,
        entity_id: &str,
        secret_kind: &SecretKind,
        _client_id: Option<&str>,
    ) -> Result<Zeroizing<String>, IpcError> {
        self.resolve_secret_for_blind_exec(entity_id, secret_kind)
    }

    fn resolve_secret_and_domains_for_http(
        &self,
        _entity_id: &str,
        _secret_kind: &SecretKind,
    ) -> Result<(Zeroizing<String>, Vec<String>), IpcError> {
        Err(IpcError::not_found("当前 Provider 未实现域锁定 HTTP 密料解析"))
    }

    /// Wave R6-3A · 解析持久化 `http_acl_rules`（单源三维 ACL）；默认 `Ok(None)` 保持既有 Mock/兼容路径。
    fn resolve_http_acl_policy(
        &self,
        _client_id: &str,
        _entity_id: &str,
    ) -> Result<Option<http_proxy::HttpProxyAclPolicy>, IpcError> {
        Ok(None)
    }

    fn derive_ephemeral_totp(&self, _entity_id: &str, _now_ms: i64) -> Result<Value, IpcError> {
        Err(IpcError::not_found("当前 Provider 未实现 TOTP 动态码派生"))
    }

    fn register_prepare(
        &self,
        _manager: &McpHostManager,
        _input: register_session::RegisterPrepareInput<'_>,
    ) -> Result<Value, IpcError> {
        Err(IpcError::not_found("当前 Provider 未实现 session.register prepare"))
    }

    fn register_wait_otp(
        &self,
        _manager: &McpHostManager,
        _client_id: &str,
        _session_id: &str,
        _burn_on_miss: bool,
        _now_ms: i64,
    ) -> Result<Value, IpcError> {
        Err(IpcError::not_found("当前 Provider 未实现 session.register wait_otp"))
    }

    fn register_backfill(
        &self,
        _manager: &McpHostManager,
        _input: register_session::RegisterBackfillInput<'_>,
    ) -> Result<Value, IpcError> {
        Err(IpcError::not_found("当前 Provider 未实现 session.register backfill"))
    }

    fn register_abort(
        &self,
        _manager: &McpHostManager,
        _client_id: &str,
        _session_id: &str,
    ) -> Result<Value, IpcError> {
        Err(IpcError::not_found("当前 Provider 未实现 session.register abort"))
    }

    fn vault_query(&self, _args: &Value, _now_ms: i64) -> Result<Value, IpcError> {
        Err(IpcError::not_found("当前 Provider 未实现 vault.query"))
    }

    fn vault_query_scoped(
        &self,
        args: &Value,
        boundary: Option<&super::McpSessionBoundary>,
        now_ms: i64,
    ) -> Result<Value, IpcError> {
        if boundary
            .and_then(|b| b.bound_profile_id.as_deref())
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
        {
            return Err(IpcError {
                code: IpcErrorCode::Forbidden,
                message: "当前 Provider 未实现会话档案边界隔离的 vault.query，拒绝绑定档案查询"
                    .to_string(),
                detail: Some("MCP_SCOPE_UNSUPPORTED".to_string()),
            });
        }
        self.vault_query(args, now_ms)
    }

    fn vault_scan(&self, _args: &Value, _now_ms: i64) -> Result<Value, IpcError> {
        Err(IpcError::not_found("当前 Provider 未实现 vault.scan"))
    }

    fn vault_probe(&self, _args: &Value, _now_ms: i64) -> Result<Value, IpcError> {
        Err(IpcError::not_found("当前 Provider 未实现 vault.probe"))
    }

    fn vault_stage(&self, _args: &Value) -> Result<Value, IpcError> {
        Err(IpcError::not_found("当前 Provider 未实现 vault.stage"))
    }

    fn vault_compile(&self, _args: &Value) -> Result<Value, IpcError> {
        Err(IpcError::not_found("当前 Provider 未实现 vault.compile"))
    }

    fn control_provider(
        &self,
        _profile: McpClientProfile,
        _args: &Value,
        _now_ms: i64,
    ) -> Result<Value, IpcError> {
        Err(IpcError::not_found("当前 Provider 未实现 control.provider"))
    }

    fn policies_summary(&self, _now_ms: i64) -> Result<Value, IpcError> {
        Ok(json!({
            "total_policies": 0,
            "stale_count": 0,
            "user_overridden_count": 0,
            "policies": []
        }))
    }

    fn policy_query(
        &self,
        _profile: McpClientProfile,
        _args: &Value,
        _now_ms: i64,
    ) -> Result<Value, IpcError> {
        Err(IpcError::not_found("当前 Provider 未实现 policy.query"))
    }

    fn prepare_browser_autofill(
        &self,
        _client_id: &str,
        _client_name: &str,
        _args: &Value,
        _boundary: Option<&super::McpSessionBoundary>,
    ) -> Result<
        (
            crate::core::agentic_autofill::AgenticAutofillApprovalDto,
            std::sync::mpsc::Receiver<
                Result<crate::core::agentic_autofill::AgenticAutofillResultDto, IpcError>,
            >,
        ),
        IpcError,
    > {
        Err(IpcError::not_found("当前 Provider 未实现 vault.browser_autofill"))
    }

    fn on_browser_autofill_requested(
        &self,
        _approval: &crate::core::agentic_autofill::AgenticAutofillApprovalDto,
    ) {
    }

    fn cancel_browser_autofill(&self, _request_id: &str, _reason: &str) {}
}

fn strip_sensitive_fields(node: &mut Value) {
    match node {
        Value::Object(map) => {
            if map.contains_key("cold_blob_id") || map.contains_key("blob_id") {
                *node = Value::String("[REDACTED:SECRET_REF]".to_string());
                return;
            }
            let keys: Vec<String> = map.keys().cloned().collect();
            for k in keys {
                let lower = k.to_ascii_lowercase();
                if SENSITIVE_FIELD_SUBSTRINGS
                    .iter()
                    .any(|bad| lower.contains(bad))
                {
                    map.remove(&k);
                } else if let Some(v) = map.get_mut(&k) {
                    strip_sensitive_fields(v);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                strip_sensitive_fields(item);
            }
        }
        _ => {}
    }
}

fn sanitize_json_with_airlock(node: &mut Value, active_mail_otps: &[Zeroizing<String>]) {
    match node {
        Value::String(s) => {
            let air = airlock::sanitize_outbound(s, active_mail_otps, &[] as &[&str]);
            if air.redacted_count > 0 || air.blocked_otp {
                *s = air.sanitized_text;
            }
        }
        Value::Array(items) => {
            for item in items {
                sanitize_json_with_airlock(item, active_mail_otps);
            }
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                sanitize_json_with_airlock(v, active_mail_otps);
            }
        }
        _ => {}
    }
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn classify_self_healing_error(ipc_err: &IpcError) -> (String, bool, bool, Option<&'static str>) {
    let code_str = ipc_err
        .detail
        .clone()
        .unwrap_or_else(|| format!("{:?}", ipc_err.code));
    match code_str.as_str() {
        "MCP_HOST_DISABLED" => (code_str, true, true, Some("control.capabilities")),
        "PRIVACY_MASK_BLOCKED" => (code_str, true, true, Some("control.capabilities")),
        "MCP_CLIENT_NOT_WHITELISTED" => (code_str, false, true, None),
        "MCP_PROFILE_FORBIDDEN" => (code_str, false, true, Some("control.capabilities")),
        "MCP_LEASE_CLIENT_MISMATCH" => (code_str, false, false, Some("control.lease")),
        "MCP_HTTP_DOMAIN_NOT_ALLOWED" => (code_str, false, false, Some("vault.get_entity_metadata")),
        "MCP_HTTP_REDIRECT_FORBIDDEN" => (code_str, false, false, Some("vault.get_entity_metadata")),
        "MCP_REGISTER_OTP_ALREADY_CONSUMED" => (code_str, false, false, Some("session.register")),
        _ => match ipc_err.code {
            IpcErrorCode::CryptoLocked => (code_str, true, true, Some("control.capabilities")),
            IpcErrorCode::InvalidArgument | IpcErrorCode::ValidationFailed => {
                (code_str, false, false, Some("control.capabilities"))
            }
            IpcErrorCode::NotFound => (code_str, false, false, Some("vault.list_entities_summary")),
            IpcErrorCode::Conflict => (code_str, true, false, Some("control.lease")),
            _ => (code_str, false, false, None),
        },
    }
}

fn jsonrpc_err(id: Value, code: i32, ipc_err: &IpcError) -> Value {
    let (err_code, retryable, user_action_required, suggested_next_tool) =
        classify_self_healing_error(ipc_err);
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": ipc_err.message,
            "data": {
                "ipc_code": ipc_err.code,
                "detail": ipc_err.detail,
                "code": err_code,
                "reason": ipc_err.message,
                "retryable": retryable,
                "user_action_required": user_action_required,
                "suggested_next_tool": suggested_next_tool,
            }
        }
    })
}


fn map_ipc_error_to_rpc_code(err: &IpcError) -> i32 {
    match err.code {
        IpcErrorCode::InvalidArgument | IpcErrorCode::ValidationFailed => -32602,
        IpcErrorCode::NotFound => -32601,
        IpcErrorCode::Forbidden | IpcErrorCode::CryptoLocked => -32001,
        _ => -32000,
    }
}
