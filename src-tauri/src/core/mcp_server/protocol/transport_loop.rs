//! MCP 本地 stdio 传输循环、心跳通知构造与人工审批等待（blind handle / browser autofill）。

use super::*;
use super::catalog::{effective_client_profile, is_tool_allowed_for_profile};

/// Wave R4-9 · 构造桌面审批心跳 `notifications/progress` JSON-RPC 2.0 通知帧。
pub fn build_approval_progress_notification(
    request_id: &str,
    progress: u64,
    total: u64,
    message: &str,
) -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": "notifications/progress",
        "params": {
            "progressToken": request_id,
            "progress": progress,
            "total": total,
            "message": message,
        }
    })
}

/// 纯本地 `stdin`/`stdout` NDJSON（JSON-RPC 2.0）循环，单行硬上限 128 KiB，干净 EOF 返回 `Ok(count)`。
/// - 无 `id` 的 JSON-RPC 通知帧静默消费不回包；
/// - `vault.request_blind_handle` 携带 `wait_for_approval: true` 时阻塞等待审批，期间每 5 秒发送 `notifications/progress` 保活帧。
pub fn run_mcp_stdio_loop<R: BufRead, W: Write, P: McpVaultProvider>(
    reader: &mut R,
    writer: &mut W,
    manager: &McpHostManager,
    provider: &P,
) -> Result<usize, IpcError> {
    run_mcp_stdio_loop_with_heartbeat(
        reader,
        writer,
        manager,
        provider,
        std::time::Duration::from_secs(5),
    )
}

/// 可配置保活心跳间隔的本地 MCP stdio 循环（默认生产间隔 5s，单测可注入短间隔验证心跳帧与超时清理）。
pub fn run_mcp_stdio_loop_with_heartbeat<R: BufRead, W: Write, P: McpVaultProvider>(
    reader: &mut R,
    writer: &mut W,
    manager: &McpHostManager,
    provider: &P,
    heartbeat_interval: std::time::Duration,
) -> Result<usize, IpcError> {
    let mut processed = 0usize;
    let mut session_client: Option<AuthenticatedMcpClient> = None;
    let mut buf = Vec::new();
    let heartbeat = if heartbeat_interval.is_zero() {
        std::time::Duration::from_secs(5)
    } else {
        heartbeat_interval
    };

    loop {
        buf.clear();
        let bytes_read = read_bounded_line(reader, &mut buf, MAX_MCP_FRAME_BYTES + 1)
            .map_err(|e| IpcError::storage(format!("读取 MCP stdio 帧失败: {e}")))?;
        if bytes_read == 0 {
            break;
        }
        let now_ms = crate::mail::parser::now_millis();
        let response_opt: Option<Value> = if buf.len() > MAX_MCP_FRAME_BYTES {
            Some(jsonrpc_err(
                Value::Null,
                -32600,
                &IpcError::validation_failed("MCP 请求帧超过 128 KiB 上限"),
            ))
        } else {
            let line = String::from_utf8_lossy(&buf);
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((req_id, tool_args)) = parse_wait_for_approval_blind_handle_request(trimmed)
            {
                Some(execute_wait_for_approval_blind_handle(
                    manager,
                    provider,
                    &session_client,
                    req_id,
                    &tool_args,
                    now_ms,
                    writer,
                    heartbeat,
                )?)
            } else if let Some((req_id, tool_args)) = parse_browser_autofill_request(trimmed) {
                Some(execute_wait_for_approval_browser_autofill(
                    manager,
                    provider,
                    &session_client,
                    req_id,
                    &tool_args,
                    now_ms,
                    writer,
                    heartbeat,
                )?)
            } else {
                handle_mcp_jsonrpc_line_opt(
                    manager,
                    provider,
                    &mut session_client,
                    trimmed,
                    now_ms,
                )
            }
        };

        if let Some(response) = response_opt {
            write_ndjson_frame(writer, &response)?;
        }
        processed = processed.saturating_add(1);
    }

    Ok(processed)
}

fn write_ndjson_frame<W: Write>(writer: &mut W, frame: &Value) -> Result<(), IpcError> {
    let mut encoded = serde_json::to_string(frame)
        .map_err(|e| IpcError::storage(format!("编码 MCP JSON-RPC 帧失败: {e}")))?;
    encoded.push('\n');
    writer
        .write_all(encoded.as_bytes())
        .map_err(|e| IpcError::storage(format!("写入 MCP stdio 帧失败: {e}")))?;
    writer
        .flush()
        .map_err(|e| IpcError::storage(format!("刷新 MCP stdio 输出流失败: {e}")))?;
    Ok(())
}

/// 双纪元适配：2026-07-28 无状态纪元的请求不进入旧版阻塞式等待/心跳循环，
/// 统一交由 dispatch / tool_handlers 走 SEP-2322 MRTR（InputRequiredResult + requestState）。
fn request_is_stateless_2026(req: &Value) -> bool {
    let meta = req
        .get("params")
        .and_then(|p| p.get("_meta"))
        .or_else(|| req.get("_meta"));
    meta.and_then(|m| m.get("protocolVersion"))
        .and_then(Value::as_str)
        .map(str::trim)
        == Some(super::MCP_PROTOCOL_VERSION)
}

fn parse_wait_for_approval_blind_handle_request(line: &str) -> Option<(Value, Value)> {
    let req: Value = serde_json::from_str(line).ok()?;
    if request_is_stateless_2026(&req) {
        return None;
    }
    let id = req.get("id")?.clone();
    if req.get("method").and_then(|v| v.as_str()) != Some("tools/call") {
        return None;
    }
    let params = req.get("params")?;
    if params.get("name").and_then(|v| v.as_str()) != Some("vault.request_blind_handle") {
        return None;
    }
    let tool_args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
    if tool_args.get("wait_for_approval").and_then(|v| v.as_bool()) != Some(true) {
        return None;
    }
    Some((id, tool_args))
}

fn parse_browser_autofill_request(line: &str) -> Option<(Value, Value)> {
    let req: Value = serde_json::from_str(line).ok()?;
    if request_is_stateless_2026(&req) {
        return None;
    }
    let id = req.get("id")?.clone();
    if req.get("method").and_then(|v| v.as_str()) != Some("tools/call") {
        return None;
    }
    let params = req.get("params")?;
    if params.get("name").and_then(|v| v.as_str()) != Some("vault.browser_autofill") {
        return None;
    }
    let tool_args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
    Some((id, tool_args))
}

fn execute_wait_for_approval_browser_autofill<W: Write, P: McpVaultProvider>(
    manager: &McpHostManager,
    provider: &P,
    session_client: &Option<AuthenticatedMcpClient>,
    id: Value,
    tool_args: &Value,
    now_ms: i64,
    writer: &mut W,
    heartbeat_interval: std::time::Duration,
) -> Result<Value, IpcError> {
    if !manager.is_enabled() {
        return Ok(jsonrpc_err(
            id,
            -32001,
            &IpcError {
                code: IpcErrorCode::Forbidden,
                message: "外向 MCP Server 默认关闭，请先在桌面端显式启用".to_string(),
                detail: Some("MCP_HOST_DISABLED".to_string()),
            },
        ));
    }
    if !provider.is_unlocked() {
        return Ok(jsonrpc_err(
            id,
            -32001,
            &IpcError::crypto_locked("金库已锁定，拒绝 MCP 请求"),
        ));
    }
    if let Err(err) = provider.assert_not_full_masking() {
        return Ok(jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err));
    }
    let Some(client) = session_client.as_ref() else {
        return Ok(jsonrpc_err(
            id,
            -32001,
            &IpcError {
                code: IpcErrorCode::Forbidden,
                message: "请先通过白名单 initialize 握手".to_string(),
                detail: Some("MCP_CLIENT_NOT_WHITELISTED".to_string()),
            },
        ));
    };
    let Some(active_profile) = manager.client_profile(&client.client_id) else {
        return Ok(jsonrpc_err(
            id,
            -32001,
            &IpcError {
                code: IpcErrorCode::Forbidden,
                message: "客户端已从白名单移除或被吊销".to_string(),
                detail: Some("MCP_CLIENT_NOT_WHITELISTED".to_string()),
            },
        ));
    };
    let effective_profile = effective_client_profile(client.profile, active_profile);
    if !is_tool_allowed_for_profile("vault.browser_autofill", effective_profile) {
        return Ok(jsonrpc_err(
            id,
            -32001,
            &IpcError {
                code: IpcErrorCode::Forbidden,
                message: format!(
                    "当前客户端 Profile ({}) 禁止调用工具: vault.browser_autofill",
                    profile_slug(effective_profile)
                ),
                detail: Some("MCP_PROFILE_FORBIDDEN".to_string()),
            },
        ));
    }
    let boundary = manager.client_session_boundary(&client.client_id);
    let (approval, rx) = match provider.prepare_browser_autofill(
        &client.client_id,
        &client.client_name,
        tool_args,
        boundary.as_ref(),
    ) {
        Ok(pair) => pair,
        Err(err) => return Ok(jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err)),
    };
    provider.on_browser_autofill_requested(&approval);

    let wait_timeout_secs = tool_args
        .get("wait_timeout_secs")
        .and_then(|v| v.as_u64())
        .unwrap_or(60)
        .clamp(1, 120);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(wait_timeout_secs);
    let mut progress_ticks: u64 = 0;

    loop {
        let now_inst = std::time::Instant::now();
        if now_inst >= deadline {
            provider.cancel_browser_autofill(&approval.request_id, "等待桌面端人工审批超时");
            return Ok(jsonrpc_err(
                id,
                -32001,
                &IpcError {
                    code: IpcErrorCode::Conflict,
                    message: format!("等待桌面端人工审批超时 ({wait_timeout_secs}s)，已自动清理挂起请求"),
                    detail: Some("MCP_APPROVAL_TIMEOUT".to_string()),
                },
            ));
        }
        let step = deadline.saturating_duration_since(now_inst).min(heartbeat_interval);
        match rx.recv_timeout(step) {
            Ok(Ok(result)) => {
                manager.record_audit(
                    now_ms,
                    &client.client_id,
                    "vault.browser_autofill",
                    "ok",
                    "桌面端人工审批已批准并完成零暴露直填",
                );
                return Ok(jsonrpc_ok(
                    id,
                    json!({
                        "content": [{
                            "type": "json",
                            "json": result,
                        }],
                        "isError": false,
                    }),
                ));
            }
            Ok(Err(err)) => {
                return Ok(jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                progress_ticks = progress_ticks.saturating_add(1);
                let _ = write_ndjson_frame(
                    writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/progress",
                        "params": {
                            "progressToken": approval.request_id,
                            "progress": progress_ticks,
                            "message": "waiting_for_human_approval"
                        }
                    }),
                );
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Ok(jsonrpc_err(
                    id,
                    -32001,
                    &IpcError::storage("人工审批等待通道已断开"),
                ));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_wait_for_approval_blind_handle<W: Write, P: McpVaultProvider>(
    manager: &McpHostManager,
    provider: &P,
    session_client: &Option<AuthenticatedMcpClient>,
    id: Value,
    tool_args: &Value,
    now_ms: i64,
    writer: &mut W,
    heartbeat_interval: std::time::Duration,
) -> Result<Value, IpcError> {
    if !manager.is_enabled() {
        return Ok(jsonrpc_err(
            id,
            -32001,
            &IpcError {
                code: IpcErrorCode::Forbidden,
                message: "外向 MCP Server 默认关闭，请先在桌面端显式启用".to_string(),
                detail: Some("MCP_HOST_DISABLED".to_string()),
            },
        ));
    }
    if !provider.is_unlocked() {
        return Ok(jsonrpc_err(
            id,
            -32001,
            &IpcError::crypto_locked("金库已锁定，拒绝 MCP 请求"),
        ));
    }
    if let Err(err) = provider.assert_not_full_masking() {
        return Ok(jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err));
    }
    let Some(client) = session_client.as_ref() else {
        return Ok(jsonrpc_err(
            id,
            -32001,
            &IpcError {
                code: IpcErrorCode::Forbidden,
                message: "请先通过白名单 initialize 握手".to_string(),
                detail: Some("MCP_CLIENT_NOT_WHITELISTED".to_string()),
            },
        ));
    };
    let Some(active_profile) = manager.client_profile(&client.client_id) else {
        return Ok(jsonrpc_err(
            id,
            -32001,
            &IpcError {
                code: IpcErrorCode::Forbidden,
                message: "客户端已从白名单移除或被吊销".to_string(),
                detail: Some("MCP_CLIENT_NOT_WHITELISTED".to_string()),
            },
        ));
    };
    let effective_profile = effective_client_profile(client.profile, active_profile);
    if !is_tool_allowed_for_profile("vault.request_blind_handle", effective_profile) {
        manager.record_audit(
            now_ms,
            &client.client_id,
            "vault.request_blind_handle",
            "blocked",
            "MCP_PROFILE_FORBIDDEN",
        );
        return Ok(jsonrpc_err(
            id,
            -32001,
            &IpcError {
                code: IpcErrorCode::Forbidden,
                message: format!(
                    "当前客户端 Profile ({}) 禁止调用工具: vault.request_blind_handle",
                    profile_slug(effective_profile)
                ),
                detail: Some("MCP_PROFILE_FORBIDDEN".to_string()),
            },
        ));
    }
    if let Err(err) = assert_no_mail_zero_permission("vault.request_blind_handle", tool_args) {
        manager.record_audit(
            now_ms,
            &client.client_id,
            "vault.request_blind_handle",
            "blocked",
            "MCP_MAIL_ZERO_PERMISSION",
        );
        return Ok(jsonrpc_err(id, -32001, &err));
    }

    let entity_id = tool_args
        .get("entity_id")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let env_var_name = tool_args
        .get("env_var_name")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let allowed_program = tool_args
        .get("allowed_program")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let action_summary = tool_args
        .get("action_summary")
        .and_then(|v| v.as_str())
        .unwrap_or("请求 60s 一次性盲句柄注入");
    let wait_timeout_secs = tool_args
        .get("wait_timeout_secs")
        .and_then(|v| v.as_u64())
        .unwrap_or(60)
        .clamp(1, 120);
    let secret_kind_val = tool_args
        .get("secret_kind")
        .cloned()
        .unwrap_or(Value::Null);
    let kind = match serde_json::from_value::<SecretKind>(secret_kind_val) {
        Ok(k) => k,
        Err(_) => {
            return Ok(jsonrpc_err(
                id,
                -32602,
                &IpcError::invalid_argument("secret_kind 非法"),
            ));
        }
    };
    if let Err(err) = blind_exec::validate_blind_secret_kind(&kind) {
        return Ok(jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err));
    }
    let label = match provider.resolve_entity_label_for_blind_handle(entity_id) {
        Ok(l) => l,
        Err(err) => return Ok(jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err)),
    };
    let (pending, rx) = match manager.enqueue_pending_auth_with_waiter(
        &client.client_id,
        &client.client_name,
        entity_id,
        &label,
        kind,
        env_var_name,
        allowed_program,
        action_summary,
        now_ms,
    ) {
        Ok(pair) => pair,
        Err(err) => return Ok(jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err)),
    };
    provider.on_auth_requested(&pending);

    let started = std::time::Instant::now();
    let deadline = started + std::time::Duration::from_secs(wait_timeout_secs);
    let mut progress_ticks: u64 = 0;

    loop {
        let now_inst = std::time::Instant::now();
        if now_inst >= deadline {
            manager.cancel_pending_auth(
                &pending.request_id,
                "等待桌面端人工审批超时",
                crate::mail::parser::now_millis(),
            );
            return Ok(jsonrpc_err(
                id,
                -32001,
                &IpcError {
                    code: IpcErrorCode::Conflict,
                    message: format!(
                        "等待桌面端人工审批超时 ({wait_timeout_secs}s)，已自动清理挂起请求"
                    ),
                    detail: Some("MCP_APPROVAL_TIMEOUT".to_string()),
                },
            ));
        }
        let step = deadline.saturating_duration_since(now_inst).min(heartbeat_interval);
        match rx.recv_timeout(step) {
            Ok(Ok(resolved)) => {
                if resolved.approved {
                    let payload = json!({
                        "request_id": resolved.request_id,
                        "status": "approved",
                        "approved": true,
                        "blind_handle": resolved.blind_handle,
                    });
                    manager.record_audit(
                        crate::mail::parser::now_millis(),
                        &client.client_id,
                        "vault.request_blind_handle",
                        "ok",
                        "桌面端人工审批已批准并返回盲句柄",
                    );
                    return Ok(jsonrpc_ok(
                        id,
                        json!({
                            "content": [{
                                "type": "json",
                                "json": payload,
                            }],
                            "isError": false,
                        }),
                    ));
                } else {
                    return Ok(jsonrpc_err(
                        id,
                        -32001,
                        &IpcError {
                            code: IpcErrorCode::Forbidden,
                            message: "桌面端用户已拒绝盲句柄授权请求".to_string(),
                            detail: Some("MCP_APPROVAL_REJECTED".to_string()),
                        },
                    ));
                }
            }
            Ok(Err(err)) => {
                return Ok(jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                manager.cancel_pending_auth(
                    &pending.request_id,
                    "审批等待通道断开",
                    crate::mail::parser::now_millis(),
                );
                return Ok(jsonrpc_err(
                    id,
                    -32001,
                    &IpcError::new(
                        IpcErrorCode::Forbidden,
                        "MCP 审批等待通道已断开，挂起请求已清理",
                    ),
                ));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if !manager.is_enabled() || !provider.is_unlocked() {
                    manager.cancel_pending_auth(
                        &pending.request_id,
                        "宿主已停服或金库已锁定",
                        crate::mail::parser::now_millis(),
                    );
                    return Ok(jsonrpc_err(
                        id,
                        -32001,
                        &IpcError::new(
                            IpcErrorCode::Forbidden,
                            "MCP 宿主已停止或金库已锁定，挂起审批已取消",
                        ),
                    ));
                }
                if let Err(mask_err) = provider.assert_not_full_masking() {
                    manager.cancel_pending_auth(
                        &pending.request_id,
                        "等待期间切入全防窥态，挂起审批已取消",
                        crate::mail::parser::now_millis(),
                    );
                    return Ok(jsonrpc_err(
                        id,
                        map_ipc_error_to_rpc_code(&mask_err),
                        &mask_err,
                    ));
                }
                if std::time::Instant::now() < deadline {
                    progress_ticks = progress_ticks.saturating_add(1);
                    let elapsed = started.elapsed().as_secs().min(wait_timeout_secs);
                    let prog_val = if elapsed > 0 { elapsed } else { progress_ticks };
                    let notif = build_approval_progress_notification(
                        &pending.request_id,
                        prog_val,
                        wait_timeout_secs,
                        "等待桌面端用户审批盲句柄请求（保活心跳）",
                    );
                    if let Err(io_err) = write_ndjson_frame(writer, &notif) {
                        manager.cancel_pending_auth(
                            &pending.request_id,
                            "管道写入保活帧失败，清理挂起审批",
                            crate::mail::parser::now_millis(),
                        );
                        return Err(io_err);
                    }
                }
            }
        }
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<usize> {
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = (pos + 1).min(max_bytes.saturating_sub(out.len()));
            out.extend_from_slice(&available[..take]);
            reader.consume(pos + 1);
            total += pos + 1;
            return Ok(total);
        } else {
            let len = available.len();
            let take = len.min(max_bytes.saturating_sub(out.len()));
            out.extend_from_slice(&available[..take]);
            reader.consume(len);
            total += len;
        }
    }
}
