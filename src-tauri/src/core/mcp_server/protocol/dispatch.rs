//! MCP JSON-RPC 2.0 方法分发（initialize / resources / prompts / tools/list 等）与会话锁档边界守卫。

use super::*;
use super::catalog::{
    deprecation_notice, effective_client_profile, mcp_catalog_sha256, mcp_tools_catalog_for_era,
};
use super::tool_handlers::{
    handle_coding_shield_resolve_env, handle_coding_shield_seal_from_command, handle_tools_call,
};

/// 双纪元传输适配器（SEP-2575 / SEP-2567）：
/// - 默认无状态纪元 `2026-07-28`：无需 `initialize` 握手，每笔请求由 `_meta` 携带协议版本与客户端元数据；
/// - 向下兼容 `2025-11-25` / `2024-11-05` `initialize` 握手。
#[derive(Debug, Clone, Copy)]
pub struct McpEraAdapter;

impl McpEraAdapter {
    /// `initialize` 协商：兼容旧版回显，未知版本回落至默认无状态纪元。
    pub fn negotiate_initialize_version(requested: Option<&str>) -> &'static str {
        match requested.map(str::trim) {
            Some(v) if v == MCP_COMPAT_PROTOCOL_VERSION => MCP_COMPAT_PROTOCOL_VERSION,
            Some(v) if v == MCP_LEGACY_PROTOCOL_VERSION => MCP_LEGACY_PROTOCOL_VERSION,
            _ => MCP_PROTOCOL_VERSION,
        }
    }

    pub fn request_protocol_version(params: &Value) -> Option<&str> {
        params
            .get("_meta")
            .and_then(|meta| meta.get("protocolVersion"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    /// 是否为无状态纪元 `2026-07-28` 请求（从每笔请求 `_meta.protocolVersion` 判定）。
    pub fn is_stateless_request(params: &Value) -> bool {
        Self::request_protocol_version(params) == Some(MCP_PROTOCOL_VERSION)
    }

    /// WO-AG-01 · 有效纪元解析：显式 `_meta.protocolVersion` 优先，其次会话协商/绑定版本。
    pub fn resolve_effective_version<'a>(
        session_version: Option<&'a str>,
        params: &'a Value,
    ) -> Option<&'a str> {
        Self::request_protocol_version(params).or(session_version)
    }

    /// 现代 `2026-07-28` 纪元语义（默认隐藏弃用工具 + 成功结果 `resultType: "complete"`）；
    /// 版本未知时默认按现代纪元 Fail-Closed。
    pub fn is_modern_era(session_version: Option<&str>, params: &Value) -> bool {
        match Self::resolve_effective_version(session_version, params) {
            Some(version) => version == MCP_PROTOCOL_VERSION,
            None => true,
        }
    }

    pub fn request_client_id(params: &Value) -> Option<&str> {
        params
            .get("_meta")
            .and_then(|meta| meta.get("client_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    pub fn request_handshake_token(params: &Value) -> Option<&str> {
        params
            .get("_meta")
            .and_then(|meta| meta.get("handshake_token"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    /// 解析/建立当前请求的已认证客户端：
    /// - 已有管道会话（旧版 initialize 或本句柄上一笔无状态请求）时保持 `per_client_per_handle` 隔离；
    /// - 无会话时仅接受 `_meta.protocolVersion = "2026-07-28"` 携带的 `client_id + handshake_token` 逐请求鉴权；
    /// - 静态 `server/discover` / `ping` 允许匿名探活（零档案数据）。
    pub(super) fn resolve_request_session(
        manager: &McpHostManager,
        session_client: &mut Option<AuthenticatedMcpClient>,
        method: &str,
        params: &Value,
        now_ms: i64,
    ) -> Result<(), IpcError> {
        let meta_client_id = Self::request_client_id(params);
        let meta_token = Self::request_handshake_token(params);
        let stateless = Self::is_stateless_request(params);
        if let Some(existing) = session_client.as_ref() {
            if let Some(cid) = meta_client_id {
                if cid != existing.client_id {
                    return Err(IpcError {
                        code: IpcErrorCode::Forbidden,
                        message:
                            "per_client_per_handle 会话隔离：当前管道句柄已绑定其它客户端"
                                .to_string(),
                        detail: Some("MCP_SESSION_CLIENT_MISMATCH".to_string()),
                    });
                }
                if let Some(tok) = meta_token {
                    manager.authenticate_client(cid, tok, now_ms)?;
                }
            }
            return Ok(());
        }
        if let (Some(cid), Some(tok)) = (meta_client_id, meta_token) {
            if stateless || method == "server/discover" || method == "coding_shield/resolve_env" {
                let (client_name, profile) = manager.authenticate_client(cid, tok, now_ms)?;
                *session_client = Some(AuthenticatedMcpClient {
                    client_id: cid.to_string(),
                    client_name,
                    profile,
                    negotiated_protocol_version: Some(Self::negotiate_initialize_version(
                        Self::request_protocol_version(params),
                    )),
                });
                return Ok(());
            }
        }
        if matches!(method, "server/discover" | "ping") {
            return Ok(());
        }
        Err(IpcError {
            code: IpcErrorCode::Forbidden,
            message: "请先通过白名单 initialize 握手，或在 _meta 中携带 2026-07-28 客户端凭据"
                .to_string(),
            detail: Some("MCP_CLIENT_NOT_WHITELISTED".to_string()),
        })
    }
}

fn handle_server_discover(
    manager: &McpHostManager,
    session_client: Option<&AuthenticatedMcpClient>,
    id: Value,
) -> Value {
    let mut authenticated_client = None;
    let effective_profile = match session_client {
        Some(client) => {
            let Some(active) = manager.client_profile(&client.client_id) else {
                return jsonrpc_err(
                    id,
                    -32001,
                    &IpcError {
                        code: IpcErrorCode::Forbidden,
                        message: "客户端已从白名单移除或被吊销".to_string(),
                        detail: Some("MCP_CLIENT_NOT_WHITELISTED".to_string()),
                    },
                );
            };
            let effective = effective_client_profile(client.profile, active);
            authenticated_client = Some(json!({
                "client_id": client.client_id.clone(),
                "client_name": client.client_name.clone(),
                "profile": effective,
            }));
            effective
        }
        None => McpClientProfile::ReadonlyAudit,
    };
    let catalog_sha256 = mcp_catalog_sha256(effective_profile);
    let mut result = json!({
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "supportedProtocolVersions": [
            MCP_PROTOCOL_VERSION,
            MCP_COMPAT_PROTOCOL_VERSION,
            MCP_LEGACY_PROTOCOL_VERSION
        ],
        "securityGovernance": {
            "spec": MCP_PROTOCOL_VERSION,
            "tokenPassthroughForbidden": true,
            "sessionIsolation": "per_client_per_handle"
        },
        "capabilities": {
            "tools": { "listChanged": false },
            "resources": { "subscribe": false, "listChanged": false },
            "prompts": { "listChanged": false },
            "discovery": { "method": "server/discover", "stateless": true },
            "inputRequired": { "supported": true, "ttlMs": MCP_MRTR_TTL_MS }
        },
        "serverInfo": {
            "name": "anchor-vault-mcp",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "catalog_sha256": catalog_sha256,
        "requestMeta": {
            "protocolVersionField": "_meta.protocolVersion",
            "statelessAuthFields": ["_meta.client_id", "_meta.handshake_token"],
            "clientMetadataField": "_meta.clientInfo"
        },
        "_meta": mcp_cache_meta(MCP_TOOLS_LIST_CACHE_TTL_MS)
    });
    if let Some(client) = authenticated_client {
        result["authenticatedClient"] = client;
    }
    jsonrpc_ok(id, result)
}

/// 处理单条本地 JSON-RPC 2.0 + MCP 请求帧（硬上限 128 KiB；兼容既有单测，通知帧回退空 result）。
#[allow(dead_code)]
pub fn handle_mcp_jsonrpc_line<P: McpVaultProvider>(
    manager: &McpHostManager,
    provider: &P,
    session_client: &mut Option<AuthenticatedMcpClient>,
    line: &str,
    now_ms: i64,
) -> Value {
    handle_mcp_jsonrpc_line_opt(manager, provider, session_client, line, now_ms)
        .unwrap_or_else(|| json!({ "jsonrpc": "2.0", "id": Value::Null, "result": {} }))
}

/// Wave R4-12 · 标准 MCP JSON-RPC 2.0 帧处理：无 `id` 的通知帧（如 `notifications/initialized`、`notifications/cancelled`）静默消费并返回 `None`（绝不回包）。
pub fn handle_mcp_jsonrpc_line_opt<P: McpVaultProvider>(
    manager: &McpHostManager,
    provider: &P,
    session_client: &mut Option<AuthenticatedMcpClient>,
    line: &str,
    now_ms: i64,
) -> Option<Value> {
    if line.len() > MAX_MCP_FRAME_BYTES {
        return Some(jsonrpc_err(
            Value::Null,
            -32600,
            &IpcError::validation_failed("MCP 请求帧超过 128 KiB 上限"),
        ));
    }
    let req: Value = match serde_json::from_str::<Value>(line) {
        Ok(v) if v.is_object() => v,
        _ => {
            return Some(jsonrpc_err(
                Value::Null,
                -32700,
                &IpcError::invalid_argument("MCP 请求不是有效的 JSON-RPC 2.0 对象"),
            ));
        }
    };
    let Some(method) = req.get("method").and_then(|v| v.as_str()) else {
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        return Some(jsonrpc_err(
            id,
            -32600,
            &IpcError::invalid_argument("缺少 method 字段"),
        ));
    };
    // JSON-RPC 2.0 Notification（无 `id` 字段）：静默消费，绝不回包。
    let Some(id) = req.get("id").cloned() else {
        return None;
    };
    let mut params = req.get("params").cloned().unwrap_or_else(|| json!({}));
    // 兼容顶层 `_meta`：若 params._meta 缺失则无损并入，所有传输语义统一读取 `params._meta`。
    if params.get("_meta").is_none() {
        if let (Some(top_meta), Some(params_obj)) =
            (req.get("_meta").cloned(), params.as_object_mut())
        {
            params_obj.insert("_meta".to_string(), top_meta);
        }
    }

    Some(dispatch_mcp_jsonrpc_request(
        manager,
        provider,
        session_client,
        id,
        method,
        params,
        now_ms,
    ))
}

pub(super) fn boundary_locked_profile_id(boundary: Option<&super::super::McpSessionBoundary>) -> Option<&str> {
    boundary
        .and_then(|b| b.bound_profile_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn scope_violation_for_entity(entity_id: &str, locked_profile_id: &str) -> IpcError {
    IpcError::validation_failed(format!(
        "SCOPE_VIOLATION: 外部 AI 会话边界已锁死于档案 {locked_profile_id}，禁止访问其它档案实体 {entity_id}"
    ))
}

fn entity_visible_via_provider<P: McpVaultProvider>(
    provider: &P,
    boundary: Option<&super::super::McpSessionBoundary>,
    entity_id: &str,
    now_ms: i64,
) -> Result<bool, IpcError> {
    let scoped = provider.vault_query_scoped(
        &json!({ "mode": "entities", "exact_id": entity_id, "limit": 1 }),
        boundary,
        now_ms,
    )?;
    Ok(scoped
        .get("items")
        .and_then(|v| v.as_array())
        .is_some_and(|items| {
            items
                .iter()
                .any(|item| item.get("id").and_then(|v| v.as_str()) == Some(entity_id))
        }))
}

/// 绑定会话档案时强校验实体归属；未绑定档案保持既有内部/旧白名单调用语义。
pub(super) fn ensure_entity_visible_in_locked_profile<P: McpVaultProvider>(
    provider: &P,
    boundary: Option<&super::super::McpSessionBoundary>,
    entity_id: &str,
    now_ms: i64,
) -> Result<(), IpcError> {
    let Some(locked_pid) = boundary_locked_profile_id(boundary) else {
        return Ok(());
    };
    let trimmed = entity_id.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if entity_visible_via_provider(provider, boundary, trimmed, now_ms)? {
        Ok(())
    } else {
        Err(scope_violation_for_entity(trimmed, locked_pid))
    }
}

pub(super) fn ensure_argument_entities_visible_in_locked_profile<P: McpVaultProvider>(
    provider: &P,
    boundary: Option<&super::super::McpSessionBoundary>,
    args: &Value,
    now_ms: i64,
) -> Result<(), IpcError> {
    if boundary_locked_profile_id(boundary).is_none() {
        return Ok(());
    }
    if let Some(entity_id) = args.get("entity_id").and_then(|v| v.as_str()) {
        ensure_entity_visible_in_locked_profile(provider, boundary, entity_id, now_ms)?;
    }
    if let Some(ids) = args.get("entity_ids").and_then(|v| v.as_array()) {
        for id in ids {
            if let Some(entity_id) = id.as_str() {
                ensure_entity_visible_in_locked_profile(provider, boundary, entity_id, now_ms)?;
            }
        }
    }
    Ok(())
}

pub(super) fn session_scoped_entities_summary<P: McpVaultProvider>(
    provider: &P,
    boundary: Option<&super::super::McpSessionBoundary>,
    limit: u32,
    now_ms: i64,
) -> Result<Value, IpcError> {
    if boundary_locked_profile_id(boundary).is_none() {
        return provider.list_entities_summary(limit);
    }
    let capped = limit.clamp(1, 200);
    let scoped = provider.vault_query_scoped(
        &json!({ "mode": "entities", "limit": capped }),
        boundary,
        now_ms,
    )?;
    let items: Vec<Value> = scoped
        .get("items")
        .and_then(|v| v.as_array())
        .map(|rows| {
            rows.iter()
                .map(|item| {
                    json!({
                        "id": item.get("id").cloned().unwrap_or(Value::Null),
                        "entity_type": item.get("entity_type").cloned().unwrap_or(Value::Null),
                        "display_name": item.get("display_name").cloned().unwrap_or(Value::Null),
                        "tags": item.get("tags").cloned().unwrap_or_else(|| json!([])),
                        "lifecycle_status": item.get("lifecycle_status").cloned().unwrap_or(Value::Null),
                        "updated_at": item.get("updated_at").cloned().unwrap_or(Value::Null),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(json!({ "items": items, "count": items.len() }))
}

fn dispatch_mcp_jsonrpc_request<P: McpVaultProvider>(
    manager: &McpHostManager,
    provider: &P,
    session_client: &mut Option<AuthenticatedMcpClient>,
    id: Value,
    method: &str,
    params: Value,
    now_ms: i64,
) -> Value {
    // 默认关闭门禁：宿主未启用时一律拒连。
    if !manager.is_enabled() {
        return jsonrpc_err(
            id,
            -32001,
            &IpcError {
                code: IpcErrorCode::Forbidden,
                message: "外向 MCP Server 默认关闭，请先在桌面端显式启用".to_string(),
                detail: Some("MCP_HOST_DISABLED".to_string()),
            },
        );
    }
    if !provider.is_unlocked() {
        return jsonrpc_err(
            id,
            -32001,
            &IpcError {
                code: IpcErrorCode::CryptoLocked,
                message: "金库已锁定，拒绝 MCP 请求".to_string(),
                detail: Some("CRYPTO_LOCKED".to_string()),
            },
        );
    }
    if let Err(err) = provider.assert_not_full_masking() {
        return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
    }
    if method != "initialize" {
        if let Err(err) = reject_mcp_token_passthrough(&params) {
            return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
        }
        // 双纪元适配：旧版会话沿用 initialize 建立的 session_client；
        // 2026-07-28 无状态请求可由 `_meta` 逐请求鉴权并绑定到当前管道句柄。
        if let Err(err) =
            McpEraAdapter::resolve_request_session(manager, session_client, method, &params, now_ms)
        {
            return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
        }
    }
    // P0-5 · Coding Shield 最小权限专用客户端：仅允许 initialize / ping / server/discover /
    // coding_shield/resolve_env / coding_shield/seal_from_command，其余方法（tools/list、tools/call、
    // resources/*、prompts/* 等）一律硬拒并记审计。
    if method != "initialize"
        && method != "ping"
        && method != "server/discover"
        && method != "coding_shield/resolve_env"
        && method != "coding_shield/seal_from_command"
    {
        if let Some(client) = session_client.as_ref() {
            if manager.is_coding_shield_only_client(&client.client_id) {
                manager.record_audit(
                    now_ms,
                    &client.client_id,
                    method,
                    "blocked",
                    "MCP_PROFILE_FORBIDDEN",
                );
                return jsonrpc_err(
                    id,
                    -32001,
                    &IpcError {
                        code: IpcErrorCode::Forbidden,
                        message: format!(
                            "Coding Shield 专用客户端仅允许 initialize / ping / server/discover / coding_shield/resolve_env / coding_shield/seal_from_command，禁止调用: {method}"
                        ),
                        detail: Some("MCP_PROFILE_FORBIDDEN".to_string()),
                    },
                );
            }
        }
    }

    match method {
        "ping" => jsonrpc_ok(id, json!({})),
        "server/discover" => handle_server_discover(manager, session_client.as_ref(), id),
        "initialize" => {
            let client_id = params
                .get("client_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let handshake_token = params
                .get("handshake_token")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let negotiated_version = McpEraAdapter::negotiate_initialize_version(
                params.get("protocolVersion").and_then(|v| v.as_str()),
            );
            match manager.authenticate_client(client_id, handshake_token, now_ms) {
                Ok((client_name, profile)) => {
                    *session_client = Some(AuthenticatedMcpClient {
                        client_id: client_id.trim().to_string(),
                        client_name: client_name.clone(),
                        profile,
                        negotiated_protocol_version: Some(negotiated_version),
                    });
                    jsonrpc_ok(
                        id,
                        json!({
                            "protocolVersion": negotiated_version,
                            "serverInfo": {
                                "name": "anchor-vault-mcp",
                                "version": env!("CARGO_PKG_VERSION"),
                            },
                            "capabilities": {
                                "tools": { "listChanged": false },
                                "resources": { "subscribe": false, "listChanged": false },
                                "prompts": { "listChanged": false }
                            },
                            "securityGovernance": {
                                "spec": "2026-07-28",
                                "tokenPassthroughForbidden": true,
                                "sessionIsolation": "per_client_per_handle"
                            },
                            "authenticatedClient": {
                                "client_id": client_id.trim(),
                                "client_name": client_name,
                                "profile": profile,
                            }
                        }),
                    )
                }
                Err(err) => jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err),
            }
        }
        "resources/list" => {
            let Some(client) = session_client.as_ref() else {
                return jsonrpc_err(
                    id,
                    -32001,
                    &IpcError {
                        code: IpcErrorCode::Forbidden,
                        message: "请先通过白名单 initialize 握手".to_string(),
                        detail: Some("MCP_CLIENT_NOT_WHITELISTED".to_string()),
                    },
                );
            };
            if manager.client_profile(&client.client_id).is_none() {
                return jsonrpc_err(
                    id,
                    -32001,
                    &IpcError {
                        code: IpcErrorCode::Forbidden,
                        message: "客户端已从白名单移除或被吊销".to_string(),
                        detail: Some("MCP_CLIENT_NOT_WHITELISTED".to_string()),
                    },
                );
            }
            jsonrpc_ok(id, resources::list_resources())
        }
        "resources/read" => {
            let Some(client) = session_client.as_ref() else {
                return jsonrpc_err(
                    id,
                    -32001,
                    &IpcError {
                        code: IpcErrorCode::Forbidden,
                        message: "请先通过白名单 initialize 握手".to_string(),
                        detail: Some("MCP_CLIENT_NOT_WHITELISTED".to_string()),
                    },
                );
            };
            if manager.client_profile(&client.client_id).is_none() {
                return jsonrpc_err(
                    id,
                    -32001,
                    &IpcError {
                        code: IpcErrorCode::Forbidden,
                        message: "客户端已从白名单移除或被吊销".to_string(),
                        detail: Some("MCP_CLIENT_NOT_WHITELISTED".to_string()),
                    },
                );
            }
            let uri = params
                .get("uri")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            // DB-27 / [P2-1]：全部 resources/read 只读路径（含 av://policies/summary）统一
            // 下沉至首句 PRAGMA query_only = ON 的只读连接句柄，零例外。
            let _l0_readonly_scope =
                crate::core::storage::sqlcipher::enter_query_only_scope();
            let active_otps = provider.active_mail_otps();
            let session_boundary = manager.client_session_boundary(&client.client_id);
            if boundary_locked_profile_id(session_boundary.as_ref()).is_some() {
                let scoped_mode = match uri.trim() {
                    "av://vault/overview" => Some("overview"),
                    "av://env/bindings" => Some("env_bindings"),
                    _ => None,
                };
                if let Some(mode) = scoped_mode {
                    return match provider.vault_query_scoped(
                        &json!({ "mode": mode }),
                        session_boundary.as_ref(),
                        now_ms,
                    ) {
                    Ok(payload) => match serde_json::to_string_pretty(&payload) {
                        Ok(clean) => jsonrpc_ok(
                            id,
                            json!({
                                "contents": [{
                                    "uri": uri.trim(),
                                    "mimeType": "application/json",
                                    "text": clean,
                                }],
                                "_meta": mcp_cache_meta(MCP_RESOURCE_READ_CACHE_TTL_MS)
                            }),
                        ),
                        Err(err) => {
                            let ipc_err = IpcError::storage(format!(
                                "序列化 MCP 资源失败: {err}"
                            ));
                            jsonrpc_err(
                                id,
                                map_ipc_error_to_rpc_code(&ipc_err),
                                &ipc_err,
                            )
                        }
                    },
                        Err(err) => jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err),
                    };
                }
            }
            match resources::read_resource(uri, provider, &active_otps) {
                Ok(res) => jsonrpc_ok(id, res),
                Err(err) => jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err),
            }
        }
        "prompts/list" => {
            let Some(client) = session_client.as_ref() else {
                return jsonrpc_err(
                    id,
                    -32001,
                    &IpcError {
                        code: IpcErrorCode::Forbidden,
                        message: "请先通过白名单 initialize 握手".to_string(),
                        detail: Some("MCP_CLIENT_NOT_WHITELISTED".to_string()),
                    },
                );
            };
            if manager.client_profile(&client.client_id).is_none() {
                return jsonrpc_err(
                    id,
                    -32001,
                    &IpcError {
                        code: IpcErrorCode::Forbidden,
                        message: "客户端已从白名单移除或被吊销".to_string(),
                        detail: Some("MCP_CLIENT_NOT_WHITELISTED".to_string()),
                    },
                );
            }
            jsonrpc_ok(id, resources::list_prompts())
        }
        "prompts/get" => {
            let Some(client) = session_client.as_ref() else {
                return jsonrpc_err(
                    id,
                    -32001,
                    &IpcError {
                        code: IpcErrorCode::Forbidden,
                        message: "请先通过白名单 initialize 握手".to_string(),
                        detail: Some("MCP_CLIENT_NOT_WHITELISTED".to_string()),
                    },
                );
            };
            if manager.client_profile(&client.client_id).is_none() {
                return jsonrpc_err(
                    id,
                    -32001,
                    &IpcError {
                        code: IpcErrorCode::Forbidden,
                        message: "客户端已从白名单移除或被吊销".to_string(),
                        detail: Some("MCP_CLIENT_NOT_WHITELISTED".to_string()),
                    },
                );
            }
            let name = params
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let prompt_args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            match resources::get_prompt(name, &prompt_args) {
                Ok(res) => jsonrpc_ok(id, res),
                Err(err) => jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err),
            }
        }
        "tools/list" => {
            let Some(client) = session_client.as_ref() else {
                return jsonrpc_err(
                    id,
                    -32001,
                    &IpcError {
                        code: IpcErrorCode::Forbidden,
                        message: "请先通过白名单 initialize 握手".to_string(),
                        detail: Some("MCP_CLIENT_NOT_WHITELISTED".to_string()),
                    },
                );
            };
            let Some(active_profile) = manager.client_profile(&client.client_id) else {
                return jsonrpc_err(
                    id,
                    -32001,
                    &IpcError {
                        code: IpcErrorCode::Forbidden,
                        message: "客户端已从白名单移除或被吊销".to_string(),
                        detail: Some("MCP_CLIENT_NOT_WHITELISTED".to_string()),
                    },
                );
            };
            let effective_profile = effective_client_profile(client.profile, active_profile);
            let include_deprecated = params.get("include_deprecated").and_then(Value::as_bool)
                == Some(true)
                || params
                    .get("_meta")
                    .and_then(|meta| meta.get("includeDeprecated"))
                    .and_then(Value::as_bool)
                    == Some(true);
            let hide_deprecated =
                McpEraAdapter::is_modern_era(client.negotiated_protocol_version, &params)
                    && !include_deprecated;
            let mut catalog = mcp_tools_catalog_for_era(effective_profile, hide_deprecated);
            // SEP-2549：工具目录随响应携带 `_meta.cache`，降低宿主重复拉取的 Token 税。
            catalog["_meta"] = mcp_cache_meta(MCP_TOOLS_LIST_CACHE_TTL_MS);
            jsonrpc_ok(id, catalog)
        }
        "tools/call" => {
            let modern = McpEraAdapter::is_modern_era(
                session_client
                    .as_ref()
                    .and_then(|client| client.negotiated_protocol_version),
                &params,
            );
            let notice = params
                .get("name")
                .and_then(Value::as_str)
                .and_then(deprecation_notice);
            let mut response =
                handle_tools_call(manager, provider, session_client, id, params, now_ms);
            if modern {
                if let Some(result) = response.get_mut("result").and_then(Value::as_object_mut) {
                    // SEP-2322 MRTR：input_required 澄清结果不是完成结果，禁止标注 resultType。
                    let is_mrtr = result.get("status").and_then(Value::as_str)
                        == Some("input_required");
                    if !is_mrtr && !result.contains_key("resultType") {
                        result.insert(
                            "resultType".to_string(),
                            Value::String("complete".to_string()),
                        );
                    }
                    if let Some(notice) = notice {
                        result.insert("deprecationNotice".to_string(), Value::String(notice));
                    }
                }
            }
            response
        }
        "coding_shield/resolve_env" => {
            handle_coding_shield_resolve_env(manager, provider, session_client, id, params, now_ms)
        }
        "coding_shield/seal_from_command" => handle_coding_shield_seal_from_command(
            manager,
            provider,
            session_client,
            id,
            params,
            now_ms,
        ),
        _ => jsonrpc_err(
            id,
            -32601,
            &IpcError::invalid_argument(format!("不支持的 MCP 方法: {method}")),
        ),
    }
}
