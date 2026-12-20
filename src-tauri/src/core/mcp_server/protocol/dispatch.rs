//! MCP JSON-RPC 2.0 方法分发（initialize / resources / prompts / tools/list 等）与会话锁档边界守卫。

use super::*;
use super::catalog::{effective_client_profile, mcp_tools_catalog};
use super::tool_handlers::{handle_coding_shield_resolve_env, handle_tools_call};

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
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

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
    }
    // P0-5 · Coding Shield 最小权限专用客户端：仅允许 initialize / ping / coding_shield/resolve_env，
    // 其余方法（tools/list、tools/call、resources/*、prompts/* 等）一律硬拒并记审计。
    if method != "initialize" && method != "ping" && method != "coding_shield/resolve_env" {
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
                            "Coding Shield 专用客户端仅允许 initialize / ping / coding_shield/resolve_env，禁止调用: {method}"
                        ),
                        detail: Some("MCP_PROFILE_FORBIDDEN".to_string()),
                    },
                );
            }
        }
    }

    match method {
        "ping" => jsonrpc_ok(id, json!({})),
        "initialize" => {
            let client_id = params
                .get("client_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let handshake_token = params
                .get("handshake_token")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let negotiated_version = match params.get("protocolVersion").and_then(|v| v.as_str()) {
                Some(v) if v == MCP_LEGACY_PROTOCOL_VERSION => MCP_LEGACY_PROTOCOL_VERSION,
                _ => MCP_PROTOCOL_VERSION,
            };
            match manager.authenticate_client(client_id, handshake_token, now_ms) {
                Ok((client_name, profile)) => {
                    *session_client = Some(AuthenticatedMcpClient {
                        client_id: client_id.trim().to_string(),
                        client_name: client_name.clone(),
                        profile,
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
                                }]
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
            jsonrpc_ok(id, mcp_tools_catalog(effective_profile))
        }
        "tools/call" => handle_tools_call(manager, provider, session_client, id, params, now_ms),
        "coding_shield/resolve_env" => {
            handle_coding_shield_resolve_env(manager, provider, session_client, id, params, now_ms)
        }
        _ => jsonrpc_err(
            id,
            -32601,
            &IpcError::invalid_argument(format!("不支持的 MCP 方法: {method}")),
        ),
    }
}
