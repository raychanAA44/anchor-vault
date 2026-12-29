//! MCP `tools/call` 工具执行分发与 `coding_shield/resolve_env` 专用解析通道。

use super::*;
use super::catalog::{effective_client_profile, is_tool_allowed_for_profile, mcp_tools_catalog};
use super::dispatch::{boundary_locked_profile_id, ensure_argument_entities_visible_in_locked_profile, ensure_entity_visible_in_locked_profile, session_scoped_entities_summary};
use crate::core::storage::sqlcipher::enter_query_only_scope;

/// WO-P0-03 · 解析请求声明的审批档位（`approval_tier` / `approval_mode`，缺省 `None` 走各工具默认口径）。
fn requested_approval_tier(args: &Value) -> Result<Option<http_proxy::ApprovalTier>, IpcError> {
    let Some(raw_val) = args
        .get("approval_tier")
        .or_else(|| args.get("approval_mode"))
    else {
        return Ok(None);
    };
    if raw_val.is_null() {
        return Ok(None);
    }
    let raw = raw_val
        .as_str()
        .ok_or_else(|| IpcError::invalid_argument("approval_tier 必须为字符串"))?;
    http_proxy::ApprovalTier::parse(raw).map(Some).ok_or_else(|| IpcError {
        code: IpcErrorCode::ValidationFailed,
        message: format!("不支持的 approval_tier: {raw}"),
        detail: Some("APPROVAL_TIER_INVALID".to_string()),
    })
}

/// WO-P0-03 · 通过既有 `control_provider` trait 委托写非敏 `audit_chain_events`（mock provider 失败静默忽略）。
#[allow(clippy::too_many_arguments)]
fn append_audit_via_provider<P: McpVaultProvider>(
    provider: &P,
    profile: McpClientProfile,
    client_id: &str,
    audit_action: &str,
    entity_id: Option<&str>,
    detail: Value,
    now_ms: i64,
) {
    let args = json!({
        "action": "__mcp_audit_append",
        "__mcp_internal_token": http_proxy::internal_control_hook_token(),
        "audit_action": audit_action,
        "actor": client_id,
        "entity_id": entity_id,
        "detail": detail,
    });
    let _ = provider.control_provider(profile, &args, now_ms);
}

fn strip_av_markers_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("[av:") {
        out.push_str(&rest[..start]);
        match rest[start..].find(']') {
            Some(end) => rest = &rest[start + end + 1..],
            None => {
                rest = "";
                break;
            }
        }
    }
    out.push_str(rest);
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn sanitize_av_marker_value(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() && *c != '[' && *c != ']')
        .take(96)
        .collect()
}

const MAX_PENDING_AUTH_RAW_PAYLOAD_BYTES: usize = 16 * 1024;

fn redact_pending_auth_raw_payload(node: &mut Value) {
    match node {
        Value::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                let lower = key.to_ascii_lowercase();
                let sensitive = SENSITIVE_FIELD_SUBSTRINGS
                    .iter()
                    .any(|bad| lower.contains(bad))
                    || lower.contains("token")
                    || lower.contains("passphrase")
                    || lower.contains("authorization")
                    || lower.contains("cookie");
                if sensitive {
                    map.insert(key, Value::String("[REDACTED]".to_string()));
                } else if let Some(value) = map.get_mut(&key) {
                    redact_pending_auth_raw_payload(value);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_pending_auth_raw_payload(item);
            }
        }
        _ => {}
    }
}

fn build_redacted_raw_payload_json(
    raw: &Value,
    active_otps: &[Zeroizing<String>],
) -> String {
    let mut sanitized = raw.clone();
    redact_pending_auth_raw_payload(&mut sanitized);
    let mut serialized =
        serde_json::to_string_pretty(&sanitized).unwrap_or_else(|_| "{}".to_string());
    let air = airlock::sanitize_outbound(&serialized, active_otps, &[] as &[&str]);
    if air.redacted_count > 0 || air.blocked_otp {
        serialized = air.sanitized_text;
    }
    let total_bytes = serialized.len();
    if total_bytes > MAX_PENDING_AUTH_RAW_PAYLOAD_BYTES {
        let mut cut = MAX_PENDING_AUTH_RAW_PAYLOAD_BYTES;
        while cut > 0 && !serialized.is_char_boundary(cut) {
            cut -= 1;
        }
        serialized.truncate(cut);
        serialized.push_str(&format!(
            "\n...[TRUNCATED: original_bytes={total_bytes}, omitted_bytes={}]",
            total_bytes.saturating_sub(cut)
        ));
    }
    serialized
}

/// WO-P0-03 · 为 `vault.request_blind_handle` 的 `action_summary` 注入 NoticeBar 可解析的规范元数据标记
/// （零新增 DTO 字段 / 零 IPC 漂移）：审批档位、argv SHA-256、scope 与金额主单位。
#[allow(clippy::too_many_arguments)]
fn build_blind_handle_action_summary(
    raw_summary: &str,
    tier: http_proxy::ApprovalTier,
    entity_id: &str,
    kind: &SecretKind,
    env_var_name: &str,
    allowed_program: &str,
    argv_args: Option<&[String]>,
    amount_major: Option<&str>,
) -> Result<String, IpcError> {
    let cleaned_raw = strip_av_markers_text(raw_summary);
    let base = cleaned_raw.trim();
    let base = if base.is_empty() {
        "请求 60s 一次性盲句柄注入"
    } else {
        base
    };
    if tier == http_proxy::ApprovalTier::Session && argv_args.is_none() {
        return Err(IpcError {
            code: IpcErrorCode::ValidationFailed,
            message: "session 档位必须提供 args 以绑定规范化 argv SHA-256".to_string(),
            detail: Some("ARGV_BINDING_REQUIRED".to_string()),
        });
    }
    let mut out = String::with_capacity(base.len() + 256);
    out.push_str(&base.chars().take(256).collect::<String>());
    out.push_str(&format!(" [av:tier={}]", tier.as_str()));
    out.push_str(" [av:scope=exec.cli]");
    out.push_str(&format!(
        " [av:program={}]",
        sanitize_av_marker_value(allowed_program)
    ));
    if let Some(argv_args) = argv_args {
        let argv_hash = blind_exec::argv_sha256_hex(allowed_program, argv_args)?;
        out.push_str(&format!(" [av:argv_sha256={argv_hash}]"));
        if tier == http_proxy::ApprovalTier::Session {
            let binding_ptr = format!(
                "{}=av://{}/{}",
                env_var_name.trim(),
                entity_id.trim(),
                blind_exec::secret_kind_pointer_field(kind)
            );
            let session_hash = blind_exec::cli_session_binding_sha256(
                allowed_program,
                argv_args,
                &[binding_ptr],
            )?;
            out.push_str(&format!(
                " [av:session_scope={}] [av:session_hash={session_hash}]",
                http_proxy::SESSION_LEASE_SCOPE_EXEC_CLI
            ));
        }
    }
    if let Some(amount) = amount_major {
        out.push_str(&format!(
            " [av:amount_major={}]",
            sanitize_av_marker_value(amount)
        ));
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn run_exec_cli_with_session_lease<P: McpVaultProvider>(
    manager: &McpHostManager,
    provider: &P,
    client: &AuthenticatedMcpClient,
    lease: &crate::core::mcp_server::SessionApprovalLease,
    entity_id: &str,
    kind: &SecretKind,
    env_var_name: &str,
    program: &str,
    args: &[String],
    timeout_secs: u64,
    active_otps: &[Zeroizing<String>],
    now_ms: i64,
) -> Result<Value, IpcError> {
    blind_exec::validate_blind_secret_kind(kind)?;
    let secret = provider.resolve_secret_for_blind_exec(entity_id, kind)?;
    let cred_fp = compute_credential_sha256_12(secret.as_str());
    let exec_res = blind_exec::execute_blind_command(
        program,
        args,
        env_var_name,
        &secret,
        active_otps,
        timeout_secs,
        now_ms,
    );
    match &exec_res {
        Ok(r) => manager.record_blind_handle_execution_audit(
            now_ms,
            &client.client_id,
            "ok",
            &cred_fp,
            program,
            Some(r.exit_code),
        ),
        Err(_) => manager.record_blind_handle_execution_audit(
            now_ms,
            &client.client_id,
            "error",
            &cred_fp,
            program,
            None,
        ),
    }
    let out = exec_res?;
    let argv_hash = blind_exec::argv_sha256_hex(program, args)?;
    let detail = format!(
        "exec.cli 经 session 租约精确 argv 放行 (lease_id={}, scope={}, argv_sha256={}, cred_sha256={}, exit_code={})",
        lease.lease_id, lease.scope, argv_hash, cred_fp, out.exit_code
    );
    manager.record_audit(now_ms, &client.client_id, "exec.cli", "ok", &detail);
    append_audit_via_provider(
        provider,
        client.profile,
        &client.client_id,
        "mcp_exec_cli_session_lease",
        Some(entity_id),
        json!({
            "lease_id": lease.lease_id,
            "scope": lease.scope,
            "argv_sha256": argv_hash,
            "cred_sha256": cred_fp,
            "exit_code": out.exit_code,
            "non_sensitive": true,
        }),
        now_ms,
    );
    serde_json::to_value(out)
        .map_err(|e| IpcError::storage(format!("序列化 exec.cli 结果失败: {e}")))
}

#[allow(clippy::too_many_arguments)]
fn run_exec_cli_with_blind_handle<P: McpVaultProvider>(
    manager: &McpHostManager,
    provider: &P,
    client: &AuthenticatedMcpClient,
    handle_token: &str,
    program: &str,
    args: &[String],
    timeout_secs: u64,
    active_otps: &[Zeroizing<String>],
    now_ms: i64,
) -> Result<Value, IpcError> {
    let record = manager.consume_blind_handle(handle_token, &client.client_id, program, now_ms)?;
    let secret = provider.resolve_secret_for_blind_exec(&record.entity_id, &record.secret_kind)?;
    let cred_fp = compute_credential_sha256_12(secret.as_str());
    let exec_res = blind_exec::execute_blind_command(
        program,
        args,
        &record.env_var_name,
        &secret,
        active_otps,
        timeout_secs,
        now_ms,
    );
    match &exec_res {
        Ok(r) => manager.record_blind_handle_execution_audit(
            now_ms,
            &client.client_id,
            "ok",
            &cred_fp,
            program,
            Some(r.exit_code),
        ),
        Err(_) => manager.record_blind_handle_execution_audit(
            now_ms,
            &client.client_id,
            "error",
            &cred_fp,
            program,
            None,
        ),
    }
    let out = exec_res?;
    serde_json::to_value(out)
        .map_err(|e| IpcError::storage(format!("序列化 exec.cli 结果失败: {e}")))
}

/// SEP-2322 MRTR：需人类审批或补参的长交互工具集合。
fn is_mrtr_gated_tool(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "vault.request_blind_handle" | "vault.browser_autofill" | "session.register"
    )
}

fn extract_mrtr_request_state<'a>(params: &'a Value, tool_args: &'a Value) -> Option<&'a str> {
    let meta_state = params
        .get("_meta")
        .and_then(|meta| meta.get("requestState").or_else(|| meta.get("request_state")))
        .and_then(Value::as_str);
    let params_state = params
        .get("requestState")
        .or_else(|| params.get("request_state"))
        .and_then(Value::as_str);
    let args_state = tool_args
        .get("requestState")
        .or_else(|| tool_args.get("request_state"))
        .and_then(Value::as_str);
    meta_state
        .or(params_state)
        .or(args_state)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn mrtr_prompt_for(tool_name: &str, tool_args: &Value) -> String {
    if tool_name == "vault.request_blind_handle" {
        let mut missing = Vec::new();
        for field in ["entity_id", "secret_kind", "env_var_name", "allowed_program"] {
            let empty = tool_args
                .get(field)
                .and_then(Value::as_str)
                .map(str::trim)
                .map_or(true, str::is_empty);
            if empty {
                missing.push(field);
            }
        }
        if !missing.is_empty() {
            return format!(
                "需补充参数 {} 并完成桌面端人工审批；请携带 requestState 重试 tools/call",
                missing.join(", ")
            );
        }
    }
    format!(
        "{tool_name} 需桌面端人工审批或进一步澄清；请携带 requestState 重试同一 tools/call 请求"
    )
}

pub(super) fn handle_tools_call<P: McpVaultProvider>(
    manager: &McpHostManager,
    provider: &P,
    session_client: &mut Option<AuthenticatedMcpClient>,
    id: Value,
    params: Value,
    now_ms: i64,
) -> Value {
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
            let Some(tool_name) = params.get("name").and_then(|v| v.as_str()) else {
                return jsonrpc_err(
                    id,
                    -32602,
                    &IpcError::invalid_argument("tools/call 缺少 name 字段"),
                );
            };
            let tool_args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));

            if let Err(err) = assert_no_mail_zero_permission(tool_name, &tool_args) {
                manager.record_audit(
                    now_ms,
                    &client.client_id,
                    tool_name,
                    "blocked",
                    "MCP_MAIL_ZERO_PERMISSION",
                );
                return jsonrpc_err(id, -32001, &err);
            }

            let is_known_tool = matches!(
                tool_name,
                "vault.list_entities_summary"
                    | "vault.get_entity_metadata"
                    | "vault.check_risk_propagation"
                    | "vault.propose_change"
                    | "vault.request_blind_handle"
                    | "vault.query"
                    | "vault.scan"
                    | "vault.probe"
                    | "vault.stage"
                    | "vault.compile"
                    | "policy.query"
                    | "control.provider"
                    | "exec.cli"
                    | "exec.http"
                    | "session.register"
                    | "payment.spend_request"
                    | "auth.ephemeral"
                    | "control.lease"
                    | "control.capabilities"
            );
            if is_known_tool && !is_tool_allowed_for_profile(tool_name, effective_profile) {
                manager.record_audit(
                    now_ms,
                    &client.client_id,
                    tool_name,
                    "blocked",
                    "MCP_PROFILE_FORBIDDEN",
                );
                return jsonrpc_err(
                    id,
                    -32001,
                    &IpcError {
                        code: IpcErrorCode::Forbidden,
                        message: format!(
                            "当前客户端 Profile ({}) 禁止调用工具: {tool_name}",
                            profile_slug(effective_profile)
                        ),
                        detail: Some("MCP_PROFILE_FORBIDDEN".to_string()),
                    },
                );
            }

            // WO-P0-03 · 轴 2：双轴正交审批前置硬门禁（standing 降级写/执行/代登/支付一律 STANDING_FORBIDDEN_FOR_MUTATION）
            let requested_tier = match requested_approval_tier(&tool_args) {
                Ok(tier) => tier,
                Err(err) => {
                    manager.record_audit(
                        now_ms,
                        &client.client_id,
                        tool_name,
                        "blocked",
                        err.detail.as_deref().unwrap_or("APPROVAL_TIER_INVALID"),
                    );
                    return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
                }
            };
            if let Some(tier) = requested_tier {
                if let Err(err) = http_proxy::assert_tool_approval_tier(tool_name, tier, &tool_args)
                {
                    manager.record_audit(
                        now_ms,
                        &client.client_id,
                        tool_name,
                        "blocked",
                        err.detail.as_deref().unwrap_or("STANDING_FORBIDDEN_FOR_MUTATION"),
                    );
                    return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
                }
            }

            let active_otps = provider.active_mail_otps();
            let session_boundary = manager.client_session_boundary(&client.client_id);

            // SEP-2322 MRTR：2026-07-28 无状态纪元下，人类审批/补参长交互先回 InputRequiredResult，
            // 客户端须携带未篡改且未过期的 HMAC requestState 重试同一 tools/call。
            if McpEraAdapter::is_stateless_request(&params) && is_mrtr_gated_tool(tool_name) {
                if let Some(state) = extract_mrtr_request_state(&params, &tool_args) {
                    if let Err(err) = manager.verify_mrtr_request_state(
                        &client.client_id,
                        tool_name,
                        state,
                        now_ms,
                    ) {
                        manager.record_audit(
                            now_ms,
                            &client.client_id,
                            tool_name,
                            "blocked",
                            err.detail
                                .as_deref()
                                .unwrap_or("MCP_MRTR_REQUEST_STATE_INVALID"),
                        );
                        return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
                    }
                } else {
                    let request_state = manager.mint_mrtr_request_state(
                        &client.client_id,
                        tool_name,
                        now_ms,
                        MCP_MRTR_TTL_MS,
                    );
                    manager.record_audit(
                        now_ms,
                        &client.client_id,
                        tool_name,
                        "blocked",
                        "MCP_MRTR_INPUT_REQUIRED",
                    );
                    return jsonrpc_ok(
                        id,
                        json!({
                            "status": "input_required",
                            "requestState": request_state,
                            "prompt": mrtr_prompt_for(tool_name, &tool_args),
                        }),
                    );
                }
            }

            // DB-27 / WO-GA2-T04 [P2-1]：MCP L0 只读路径（vault.query、policy.query 只读查询）与
            // ReadonlyAudit Profile 统一切入首句 PRAGMA query_only = ON 的只读连接句柄，
            // SQLCipher 引擎层物理阻断任何写语句（policy_engine::ensure_baseline_seeded 已改为先只读查表）。
            let policy_action = tool_args
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let policy_query_is_readonly = tool_name == "policy.query"
                && !matches!(
                    policy_action,
                    "set_override" | "apply_diff" | "refresh" | "import_pack"
                );
            let l0_readonly = effective_profile == McpClientProfile::ReadonlyAudit
                || tool_name == "vault.query"
                || policy_query_is_readonly;
            let l0_readonly_guard = l0_readonly.then(enter_query_only_scope);

            let result = match tool_name {
                "vault.list_entities_summary" => {
                    let limit = tool_args
                        .get("limit")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(50) as u32;
                    session_scoped_entities_summary(
                        provider,
                        session_boundary.as_ref(),
                        limit,
                        now_ms,
                    )
                    .map(|mut val| {
                        sanitize_json_with_airlock(&mut val, &active_otps);
                        val
                    })
                }
                "vault.get_entity_metadata" => {
                    let entity_id = tool_args
                        .get("entity_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default();
                    ensure_entity_visible_in_locked_profile(
                        provider,
                        session_boundary.as_ref(),
                        entity_id,
                        now_ms,
                    )
                    .and_then(|()| provider.get_entity_metadata(entity_id))
                    .map(|mut val| {
                        sanitize_json_with_airlock(&mut val, &active_otps);
                        val
                    })
                }
                "vault.check_risk_propagation" => {
                    let entity_id = tool_args
                        .get("entity_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default();
                    ensure_entity_visible_in_locked_profile(
                        provider,
                        session_boundary.as_ref(),
                        entity_id,
                        now_ms,
                    )
                    .and_then(|()| {
                        if boundary_locked_profile_id(session_boundary.as_ref()).is_some() {
                            provider.vault_query_scoped(
                                &json!({
                                    "mode": "risk_propagation",
                                    "entity_id": entity_id
                                }),
                                session_boundary.as_ref(),
                                now_ms,
                            )
                        } else {
                            provider.check_risk_propagation(entity_id)
                        }
                    })
                    .map(|mut val| {
                        sanitize_json_with_airlock(&mut val, &active_otps);
                        val
                    })
                }
                "vault.propose_change" => {
                    let proposal_val = tool_args
                        .get("proposal")
                        .cloned()
                        .unwrap_or(tool_args.clone());
                    serde_json::from_value::<CreateStagingProposalRequest>(proposal_val)
                        .map_err(|e| {
                            IpcError::invalid_argument(format!("proposal 载荷解析失败: {e}"))
                        })
                        .and_then(|req| provider.propose_change(req))
                }
                "vault.request_blind_handle" => {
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
                    let argv_args: Result<Option<Vec<String>>, IpcError> = match tool_args.get("args")
                    {
                        None | Some(Value::Null) => Ok(None),
                        Some(Value::Array(items)) => {
                            let mut out = Vec::with_capacity(items.len());
                            let mut all_strings = true;
                            for item in items {
                                match item.as_str() {
                                    Some(s) => out.push(s.to_string()),
                                    None => {
                                        all_strings = false;
                                        break;
                                    }
                                }
                            }
                            if all_strings {
                                Ok(Some(out))
                            } else {
                                Err(IpcError::invalid_argument("args 必须为字符串数组"))
                            }
                        }
                        Some(_) => Err(IpcError::invalid_argument("args 必须为字符串数组")),
                    };
                    let amount_major_text = tool_args
                        .get("amount_major")
                        .and_then(|v| match v {
                            Value::String(s) => {
                                let t = s.trim();
                                if t.is_empty() { None } else { Some(t.to_string()) }
                            }
                            Value::Number(n) => Some(n.to_string()),
                            _ => None,
                        });
                    let secret_kind_val = tool_args
                        .get("secret_kind")
                        .cloned()
                        .unwrap_or(Value::Null);
                    argv_args.and_then(|argv_opt| {
                        serde_json::from_value::<SecretKind>(secret_kind_val)
                            .map_err(|_| IpcError::invalid_argument("secret_kind 非法"))
                            .and_then(|kind| {
                                ensure_entity_visible_in_locked_profile(
                                    provider,
                                    session_boundary.as_ref(),
                                    entity_id,
                                    now_ms,
                                )?;
                                blind_exec::validate_blind_secret_kind(&kind)?;
                                let tier =
                                    requested_tier.unwrap_or(http_proxy::ApprovalTier::Each);
                                http_proxy::assert_tool_approval_tier(
                                    "vault.request_blind_handle",
                                    tier,
                                    &tool_args,
                                )?;
                                let summary = build_blind_handle_action_summary(
                                    action_summary,
                                    tier,
                                    entity_id,
                                    &kind,
                                    env_var_name,
                                    allowed_program,
                                    argv_opt.as_deref(),
                                    amount_major_text.as_deref(),
                                )?;
                                let label =
                                    provider.resolve_entity_label_for_blind_handle(entity_id)?;
                                let raw_payload_json =
                                    build_redacted_raw_payload_json(&tool_args, &active_otps);
                                let pending = manager.enqueue_pending_auth_with_raw_payload(
                                    &client.client_id,
                                    &client.client_name,
                                    entity_id,
                                    &label,
                                    kind,
                                    env_var_name,
                                    allowed_program,
                                    &summary,
                                    Some(&raw_payload_json),
                                    now_ms,
                                )?;
                                provider.on_auth_requested(&pending);
                                Ok(json!({
                                    "request_id": pending.request_id,
                                    "status": "pending_approval",
                                    "expires_at_ms": pending.expires_at_ms,
                                    "progress_notification": build_approval_progress_notification(
                                        &pending.request_id,
                                        0,
                                        1,
                                        "等待桌面端用户审批盲句柄请求"
                                    ),
                                }))
                            })
                    })
                }
                "exec.cli" => (|| -> Result<Value, IpcError> {
                    let handle_token = tool_args
                        .get("handle_token")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .unwrap_or_default();
                    let program = tool_args
                        .get("program")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default();
                    let args: Vec<String> = tool_args
                        .get("args")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|x| x.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    let timeout_secs = tool_args
                        .get("timeout_secs")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(blind_exec::MAX_BLIND_EXEC_TIMEOUT_SECS);
                    let tier = requested_tier.unwrap_or(http_proxy::ApprovalTier::Each);
                    http_proxy::assert_tool_approval_tier("exec.cli", tier, &tool_args)?;
                    if handle_token.is_empty()
                        && requested_tier != Some(http_proxy::ApprovalTier::Each)
                    {
                        // WO-P0-03 · Session 档位：强制绑定规范化 argv 全参数数组 + 绑定指针 SHA-256
                        let argv_hash = blind_exec::argv_sha256_hex(program, &args)?;
                        let entity_id = tool_args
                            .get("entity_id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .trim();
                        let env_var_name = tool_args
                            .get("env_var_name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .trim();
                        let kind: SecretKind = serde_json::from_value(
                            tool_args
                                .get("secret_kind")
                                .cloned()
                                .unwrap_or_else(|| json!("api_key")),
                        )
                        .map_err(|_| IpcError::invalid_argument("secret_kind 非法"))?;
                        blind_exec::validate_blind_secret_kind(&kind)?;
                        let binding_ptr = if !entity_id.is_empty() && !env_var_name.is_empty() {
                            format!(
                                "{env_var_name}=av://{entity_id}/{}",
                                blind_exec::secret_kind_pointer_field(&kind)
                            )
                        } else {
                            String::new()
                        };
                        let session_hash = blind_exec::cli_session_binding_sha256(
                            program,
                            &args,
                            &[binding_ptr],
                        )?;
                        if let Some(lease) = manager.match_session_approval_lease(
                            &client.client_id,
                            http_proxy::SESSION_LEASE_SCOPE_EXEC_CLI,
                            &session_hash,
                            now_ms,
                        ) {
                            if entity_id.is_empty() || env_var_name.is_empty() {
                                Err(IpcError {
                                    code: IpcErrorCode::ValidationFailed,
                                    message:
                                        "exec.cli 经 session 租约执行必须提供 entity_id 与 env_var_name"
                                            .to_string(),
                                    detail: Some("ARGV_BINDING_REQUIRED".to_string()),
                                })
                            } else {
                                run_exec_cli_with_session_lease(
                                    manager,
                                    provider,
                                    client,
                                    &lease,
                                    entity_id,
                                    &kind,
                                    env_var_name,
                                    program,
                                    &args,
                                    timeout_secs,
                                    &active_otps,
                                    now_ms,
                                )
                            }
                        } else if manager.has_active_session_approval_scope(
                            &client.client_id,
                            http_proxy::SESSION_LEASE_SCOPE_EXEC_CLI,
                            now_ms,
                        ) {
                            manager.record_audit(
                                now_ms,
                                &client.client_id,
                                "exec.cli",
                                "blocked",
                                http_proxy::SESSION_APPROVAL_REQUIRED,
                            );
                            Err(IpcError {
                                code: IpcErrorCode::Forbidden,
                                message: format!(
                                    "exec.cli 会话租约未命中（argv 或绑定指针已变更，argv_sha256={argv_hash}），需重新人工审批"
                                ),
                                detail: Some(http_proxy::SESSION_APPROVAL_REQUIRED.to_string()),
                            })
                        } else {
                            // 无 handle 且无租约：走既有盲句柄校验失败路径（MCP_BLIND_HANDLE_INVALID_OR_EXPIRED）
                            run_exec_cli_with_blind_handle(
                                manager,
                                provider,
                                client,
                                handle_token,
                                program,
                                &args,
                                timeout_secs,
                                &active_otps,
                                now_ms,
                            )
                        }
                    } else {
                        run_exec_cli_with_blind_handle(
                            manager,
                            provider,
                            client,
                            handle_token,
                            program,
                            &args,
                            timeout_secs,
                            &active_otps,
                            now_ms,
                        )
                    }
                })(),
                "exec.http" => {
                    let entity_id = tool_args
                        .get("entity_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default();
                    let method = tool_args
                        .get("method")
                        .and_then(|v| v.as_str())
                        .unwrap_or("GET");
                    let url = tool_args
                        .get("url")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default();
                    let header_name = tool_args
                        .get("header_name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Authorization");
                    let header_prefix = tool_args
                        .get("header_prefix")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Bearer ");
                    let body = tool_args.get("body").and_then(|v| v.as_str());
                    let explicit_write_approved = tool_args
                        .get("explicit_write_approved")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let secret_kind_val = tool_args
                        .get("secret_kind")
                        .cloned()
                        .unwrap_or_else(|| json!("api_key"));
                    serde_json::from_value::<SecretKind>(secret_kind_val)
                        .map_err(|_| IpcError::invalid_argument("secret_kind 非法"))
                        .and_then(|kind| {
                            blind_exec::validate_blind_secret_kind(&kind)?;
                            let (secret, allowed_domains) =
                                provider.resolve_secret_and_domains_for_http(entity_id, &kind)?;
                            let metadata = provider.get_entity_metadata(entity_id)?;
                            let attr_val = metadata
                                .get("attributes")
                                .cloned()
                                .unwrap_or_else(|| json!({}));
                            let (mut acl_policy, policy_from_db_rule) = match provider
                                .resolve_http_acl_policy(&client.client_id, entity_id)?
                            {
                                Some(policy) => (policy, true),
                                None => (http_proxy::extract_http_acl_policy(&attr_val), false),
                            };
                            acl_policy.allowed_domains = allowed_domains;
                            if !policy_from_db_rule {
                                // 实体属性策略显式 standing/auto_readonly + 写方法一律 Fail-Closed；
                                // DB 规则路径保持既有 http_acl_persistence_e2e 的 ReadOnlyAuto 运行时文案契约。
                                http_proxy::validate_http_acl_policy_tier(&acl_policy)?;
                            }
                            let tier = requested_tier.unwrap_or(http_proxy::ApprovalTier::Each);
                            http_proxy::assert_tool_approval_tier("exec.http", tier, &tool_args)?;
                            let clean_method = method.trim().to_ascii_uppercase();
                            let (acl_host, acl_path_and_query) =
                                http_proxy::http_acl_target_parts(url)?;
                            let matched_prefix = http_proxy::match_http_acl_path_prefix(
                                &acl_path_and_query,
                                &acl_policy,
                            )?
                            .unwrap_or_else(|| "/".to_string());
                            let http_lease_hash = http_proxy::http_session_approval_hash(
                                &client.client_id,
                                &acl_host,
                                &clean_method,
                                &matched_prefix,
                            )?;
                            let session_lease = manager.match_session_approval_lease(
                                &client.client_id,
                                http_proxy::SESSION_LEASE_SCOPE_EXEC_HTTP,
                                &http_lease_hash,
                                now_ms,
                            );
                            let session_lease_matched = session_lease.is_some();
                            let cred_fp = compute_credential_sha256_12(secret.as_str());
                            let resp = http_proxy::execute_domain_locked_http_with_acl_session(
                                method,
                                url,
                                &acl_policy,
                                header_name,
                                header_prefix,
                                &secret,
                                body,
                                &active_otps,
                                explicit_write_approved,
                                session_lease_matched,
                            )?;
                            let target_host = http_proxy::normalize_host_from_url_or_domain(url)
                                .unwrap_or_else(|| "<unknown>".to_string());
                            manager.record_audit(
                                now_ms,
                                &client.client_id,
                                "exec.http",
                                "ok",
                                &format!(
                                    "域锁定代理完成 (host={target_host}, cred_sha256={cred_fp}, tier={}, session_lease={}, path_prefix={matched_prefix})",
                                    tier.as_str(),
                                    session_lease
                                        .as_ref()
                                        .map(|l| l.lease_id.as_str())
                                        .unwrap_or("none")
                                ),
                            );
                            let policy_tier = acl_policy.approval_mode.approval_tier();
                            if tier != http_proxy::ApprovalTier::Standing
                                && policy_tier == http_proxy::ApprovalTier::Standing
                            {
                                manager.record_audit(
                                    now_ms,
                                    &client.client_id,
                                    "exec.http",
                                    "standing_auto",
                                    "standing 只读 http_acl 自动放行（免弹 NoticeBar，写非敏审计链）",
                                );
                                append_audit_via_provider(
                                    provider,
                                    effective_profile,
                                    &client.client_id,
                                    "mcp_standing_auto_readonly",
                                    Some(entity_id),
                                    json!({
                                        "tool": "exec.http",
                                        "host": acl_host,
                                        "method": clean_method,
                                        "path_prefix": matched_prefix,
                                        "approval_tier": "standing",
                                        "non_sensitive": true,
                                    }),
                                    now_ms,
                                );
                            }
                            if let Some(lease) = session_lease.as_ref() {
                                append_audit_via_provider(
                                    provider,
                                    effective_profile,
                                    &client.client_id,
                                    "mcp_exec_http_session_lease",
                                    Some(entity_id),
                                    json!({
                                        "lease_id": lease.lease_id,
                                        "host": acl_host,
                                        "method": clean_method,
                                        "path_prefix": matched_prefix,
                                        "lease_hash": http_lease_hash,
                                        "cred_sha256": cred_fp,
                                        "non_sensitive": true,
                                    }),
                                    now_ms,
                                );
                            }
                            Ok(resp)
                        })
                }
                "session.register" => {
                    let action = tool_args
                        .get("action")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default();
                    match action {
                        "prepare" => {
                            let platform_name = tool_args
                                .get("platform_name")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default();
                            let platform_domain = tool_args
                                .get("platform_domain")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default();
                            let email_entity_id = tool_args
                                .get("email_entity_id")
                                .and_then(|v| v.as_str());
                            let ttl_secs = tool_args.get("ttl_secs").and_then(|v| v.as_u64());
                            provider.register_prepare(
                                manager,
                                register_session::RegisterPrepareInput {
                                    client_id: &client.client_id,
                                    platform_name,
                                    platform_domain,
                                    email_entity_id,
                                    ttl_secs,
                                    now_ms,
                                },
                            )
                        }
                        "wait_otp" => {
                            let session_id = tool_args
                                .get("session_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default();
                            let burn_on_miss = tool_args
                                .get("burn_on_miss")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false);
                            provider.register_wait_otp(
                                manager,
                                &client.client_id,
                                session_id,
                                burn_on_miss,
                                now_ms,
                            )
                        }
                        "backfill" => {
                            let session_id = tool_args
                                .get("session_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default();
                            provider.register_backfill(
                                manager,
                                register_session::RegisterBackfillInput {
                                    client_id: &client.client_id,
                                    session_id,
                                    account_handle: tool_args
                                        .get("account_handle")
                                        .and_then(|v| v.as_str()),
                                    totp_secret: tool_args
                                        .get("totp_secret")
                                        .and_then(|v| v.as_str()),
                                    recovery_codes: tool_args
                                        .get("recovery_codes")
                                        .and_then(|v| v.as_str()),
                                    api_key: tool_args.get("api_key").and_then(|v| v.as_str()),
                                    expires_at: tool_args
                                        .get("expires_at")
                                        .and_then(|v| v.as_str()),
                                    notes: tool_args.get("notes").and_then(|v| v.as_str()),
                                },
                            )
                        }
                        "abort" => {
                            let session_id = tool_args
                                .get("session_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default();
                            provider.register_abort(manager, &client.client_id, session_id)
                        }
                        other => Err(IpcError::invalid_argument(format!(
                            "不支持的 session.register action: {other}"
                        ))),
                    }
                }
                "auth.ephemeral" => {
                    let kind = tool_args
                        .get("kind")
                        .and_then(|v| v.as_str())
                        .unwrap_or("totp");
                    match kind {
                        "totp" => {
                            let entity_id = tool_args
                                .get("entity_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default();
                            ensure_entity_visible_in_locked_profile(
                                provider,
                                session_boundary.as_ref(),
                                entity_id,
                                now_ms,
                            )
                            .and_then(|()| provider.derive_ephemeral_totp(entity_id, now_ms))
                        }
                        "dev_env" => {
                            let scope = tool_args
                                .get("scope")
                                .and_then(|v| v.as_str())
                                .unwrap_or("dev_env:default");
                            let ttl_secs = tool_args.get("ttl_secs").and_then(|v| v.as_u64());
                            manager
                                .issue_lease(
                                    &client.client_id,
                                    scope,
                                    "dev_env",
                                    ttl_secs,
                                    now_ms,
                                )
                                .map(|lease| {
                                    json!({
                                        "kind": "dev_env",
                                        "delivery_level": "L2",
                                        "memory_only": true,
                                        "lease": lease,
                                    })
                                })
                        }
                        other => Err(IpcError::invalid_argument(format!(
                            "不支持的 auth.ephemeral kind: {other}"
                        ))),
                    }
                }
                "control.lease" => {
                    let action = tool_args
                        .get("action")
                        .and_then(|v| v.as_str())
                        .unwrap_or("list");
                    match action {
                        "issue" => {
                            let scope = tool_args
                                .get("scope")
                                .and_then(|v| v.as_str())
                                .unwrap_or("default");
                            let level = tool_args
                                .get("delivery_level")
                                .and_then(|v| v.as_str())
                                .unwrap_or("L2");
                            let ttl_secs = tool_args.get("ttl_secs").and_then(|v| v.as_u64());
                            manager
                                .issue_lease(&client.client_id, scope, level, ttl_secs, now_ms)
                                .and_then(|lease| {
                                    serde_json::to_value(lease).map_err(|e| {
                                        IpcError::storage(format!("序列化 lease 失败: {e}"))
                                    })
                                })
                        }
                        "verify" => {
                            let lease_id = tool_args
                                .get("lease_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default();
                            manager
                                .verify_lease(lease_id, &client.client_id, now_ms)
                                .and_then(|lease| {
                                    serde_json::to_value(lease).map_err(|e| {
                                        IpcError::storage(format!("序列化 lease 失败: {e}"))
                                    })
                                })
                        }
                        "list" => {
                            let leases = manager.list_leases_for_client(&client.client_id, now_ms);
                            Ok(json!({ "leases": leases, "count": leases.len() }))
                        }
                        "revoke" => {
                            let lease_id = tool_args
                                .get("lease_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default();
                            manager
                                .revoke_lease_for_client(lease_id, &client.client_id, now_ms)
                                .map(|()| json!({ "lease_id": lease_id, "revoked": true }))
                        }
                        other => Err(IpcError::invalid_argument(format!(
                            "不支持的 control.lease action: {other}"
                        ))),
                    }
                }
                "vault.query" => {
                    let boundary = manager.client_session_boundary(&client.client_id);
                    provider.vault_query_scoped(&tool_args, boundary.as_ref(), now_ms)
                }
                "vault.browser_autofill" => {
                    let boundary = manager.client_session_boundary(&client.client_id);
                    provider
                        .prepare_browser_autofill(
                            &client.client_id,
                            &client.client_name,
                            &tool_args,
                            boundary.as_ref(),
                        )
                        .map(|(approval, _rx)| {
                            provider.on_browser_autofill_requested(&approval);
                            json!({
                                "status": "pending_approval",
                                "request_id": approval.request_id,
                                "requires_reauth": approval.requires_reauth,
                                "real_domain_etld1": approval.real_domain.etld1,
                                "message": "请在 Anchor Vault 桌面端确认或拒绝本次零暴露代登请求",
                            })
                        })
                }
                "vault.scan" => provider.vault_scan(&tool_args, now_ms),
                "vault.probe" => ensure_argument_entities_visible_in_locked_profile(
                    provider,
                    session_boundary.as_ref(),
                    &tool_args,
                    now_ms,
                )
                .and_then(|()| provider.vault_probe(&tool_args, now_ms)),
                "vault.stage" => {
                    // 注入已认证 client_id 供 `(client_id, request_key)` 幂等去重命名空间使用（覆盖客户端伪造值）
                    let mut stage_args = tool_args.clone();
                    if let Some(obj) = stage_args.as_object_mut() {
                        obj.insert("client_id".to_string(), json!(client.client_id));
                    }
                    provider.vault_stage(&stage_args)
                }
                "payment.spend_request" => {
                    // 复用既有 `control_provider` trait 委托接缝（trait 定义位于白名单外 protocol/mod.rs）
                    // 并携进程内随机内部令牌，外部 MCP 客户端伪造同名 action 会被 provider 拒绝。
                    let mut pay_args = tool_args.clone();
                    if let Some(obj) = pay_args.as_object_mut() {
                        obj.insert(
                            "action".to_string(),
                            json!("__mcp_payment_spend_request"),
                        );
                        obj.insert(
                            "__mcp_internal_token".to_string(),
                            json!(http_proxy::internal_control_hook_token()),
                        );
                        obj.insert(
                            "__mcp_client_id".to_string(),
                            json!(client.client_id),
                        );
                    }
                    provider.control_provider(effective_profile, &pay_args, now_ms)
                }
                "vault.compile" => ensure_argument_entities_visible_in_locked_profile(
                    provider,
                    session_boundary.as_ref(),
                    &tool_args,
                    now_ms,
                )
                .and_then(|()| provider.vault_compile(&tool_args)),
                "policy.query" => {
                    provider.policy_query(effective_profile, &tool_args, now_ms)
                }
                "control.provider" => {
                    provider.control_provider(effective_profile, &tool_args, now_ms)
                }
                "control.capabilities" => {
                    let catalog = mcp_tools_catalog(effective_profile);
                    let tool_names: Vec<String> = catalog["tools"]
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|t| t["name"].as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    let active_leases = manager.list_leases_for_client(&client.client_id, now_ms);
                    Ok(json!({
                        "client_id": client.client_id,
                        "client_name": client.client_name,
                        "profile": effective_profile,
                        "allowed_tools": tool_names,
                        "resources": [
                            "av://schema/entities",
                            "av://vault/overview",
                            "av://env/bindings",
                            "av://policies/summary"
                        ],
                        "prompts": [
                            "onboard-project-secrets",
                            "register-and-backfill",
                            "rotate-leaked-credential",
                            "audit-vault-and-billing"
                        ],
                        "active_leases_count": active_leases.len(),
                        "active_register_sessions_count": manager.register_sessions().active_count(now_ms),
                    }))
                }
                _ => {
                    return jsonrpc_err(
                        id,
                        -32601,
                        &IpcError {
                            code: IpcErrorCode::Forbidden,
                            message: format!("未知或未授权的 MCP 工具: {tool_name}"),
                            detail: Some("MCP_TOOL_NOT_ALLOWED".to_string()),
                        },
                    );
                }
            };

            // WO-P0-03 · 先释放 DB-27 `query_only` 作用域，再写 `standing` 档位的非敏审计链事件
            drop(l0_readonly_guard);

            match result {
                Ok(payload) => {
                    if requested_tier == Some(http_proxy::ApprovalTier::Standing) {
                        manager.record_audit(
                            now_ms,
                            &client.client_id,
                            tool_name,
                            "standing_auto",
                            "standing 档位 L0 唯读/探活自动放行（免弹 NoticeBar，写非敏审计链）",
                        );
                        append_audit_via_provider(
                            provider,
                            effective_profile,
                            &client.client_id,
                            "mcp_standing_auto_readonly",
                            None,
                            json!({
                                "tool": tool_name,
                                "client_id": client.client_id,
                                "profile": profile_slug(effective_profile),
                                "approval_tier": "standing",
                                "non_sensitive": true,
                            }),
                            now_ms,
                        );
                    }
                    manager.record_audit(now_ms, &client.client_id, tool_name, "ok", "工具调用完成");
                    jsonrpc_ok(
                        id,
                        json!({
                            "content": [{
                                "type": "json",
                                "json": payload,
                            }],
                            "isError": false,
                        }),
                    )
                }
                Err(err) => {
                    manager.record_audit(
                        now_ms,
                        &client.client_id,
                        tool_name,
                        "error",
                        err.detail.as_deref().unwrap_or(&err.message),
                    );
                    jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err)
                }
            }
}

pub(super) fn handle_coding_shield_resolve_env<P: McpVaultProvider>(
    manager: &McpHostManager,
    provider: &P,
    session_client: &mut Option<AuthenticatedMcpClient>,
    id: Value,
    params: Value,
    now_ms: i64,
) -> Value {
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
            // P0-B · Coding Shield 专用解析通道：仅持有非空实体白名单的
            // `coding_shield_only` 专用客户端可用；普通白名单客户端（含 ReadonlyAudit 等）一律拒绝并记审计。
            let allowed_entities = manager
                .is_coding_shield_only_client(&client.client_id)
                .then(|| manager.client_allowed_entity_ids(&client.client_id))
                .flatten()
                .filter(|ids| !ids.is_empty());
            let Some(allowed_entities) = allowed_entities else {
                manager.record_audit(
                    now_ms,
                    &client.client_id,
                    "coding_shield/resolve_env",
                    "blocked",
                    "MCP_PROFILE_FORBIDDEN",
                );
                let err = IpcError {
                    code: IpcErrorCode::Forbidden,
                    message: format!(
                        "Coding Shield 专用解析通道拒绝非专用或缺少实体白名单的客户端: {}",
                        client.client_id
                    ),
                    detail: Some("MCP_PROFILE_FORBIDDEN".to_string()),
                };
                return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
            };
            let boundary = manager.client_session_boundary(&client.client_id);
            if let Some(locked_pid) = boundary
                .as_ref()
                .and_then(|b| b.bound_profile_id.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if let Some(req_pid) = params
                    .get("profile_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if req_pid != locked_pid {
                        let err = IpcError::validation_failed(format!(
                            "SCOPE_VIOLATION: 外部 AI 会话边界已锁死于档案 {locked_pid}，禁止越权访问 {req_pid}"
                        ));
                        return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
                    }
                }
            }

            let Some(bindings) = params.get("bindings").and_then(|v| v.as_array()) else {
                let err = IpcError::invalid_argument("coding_shield/resolve_env 缺少 bindings 数组");
                return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
            };
            if bindings.is_empty() || bindings.len() > 64 {
                let err = IpcError::invalid_argument("bindings 数量必须在 1..=64 之间");
                return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
            }

            // WO-P0-03 · 轴 2 审批档位硬门禁：`--inject-env` 严禁降级为 standing
            match requested_approval_tier(&params) {
                Ok(Some(http_proxy::ApprovalTier::Standing)) => {
                    manager.record_audit(
                        now_ms,
                        &client.client_id,
                        "coding_shield/resolve_env",
                        "blocked",
                        http_proxy::STANDING_FORBIDDEN_FOR_MUTATION,
                    );
                    let err = IpcError {
                        code: IpcErrorCode::ValidationFailed,
                        message: "standing 审批档位仅限 L0 唯读/无状态探活，禁止用于 coding_shield/resolve_env（STANDING_FORBIDDEN_FOR_MUTATION）"
                            .to_string(),
                        detail: Some(http_proxy::STANDING_FORBIDDEN_FOR_MUTATION.to_string()),
                    };
                    return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
                }
                Ok(_) => {}
                Err(err) => {
                    manager.record_audit(
                        now_ms,
                        &client.client_id,
                        "coding_shield/resolve_env",
                        "blocked",
                        err.detail.as_deref().unwrap_or("APPROVAL_TIER_INVALID"),
                    );
                    return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
                }
            }

            // 轴 1 · 能力边界前置校验（在校验租约与解析任何密料之前，先完成 env_var / av:// / 实体白名单校验）
            struct ValidatedResolveBinding {
                env_var: String,
                entity_id: String,
                primary_kind: SecretKind,
            }
            let mut validated_bindings: Vec<ValidatedResolveBinding> =
                Vec::with_capacity(bindings.len());
            let mut binding_pointers: Vec<String> = Vec::with_capacity(bindings.len());
            for item in bindings {
                let env_var = item
                    .get("env_var")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or_default();
                let valid_env_name = !env_var.is_empty()
                    && env_var.len() <= 128
                    && env_var
                        .as_bytes()
                        .first()
                        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
                    && env_var
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_');
                if !valid_env_name {
                    let err = IpcError::invalid_argument(format!("非法环境变量名: {env_var}"));
                    return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
                }

                let pointer_raw = item
                    .get("pointer")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or_default();
                let parsed = match crate::core::mcp_server::parse_av_pointer(pointer_raw) {
                    Ok(p) => p,
                    Err(msg) => {
                        let err = IpcError::invalid_argument(msg);
                        return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
                    }
                };
                // P0-5 · 实体级最小权限校验：专用客户端必须命中 allowed_entity_ids 白名单。
                if !allowed_entities
                    .iter()
                    .any(|eid| eid == &parsed.entity_id)
                {
                    manager.record_audit(
                        now_ms,
                        &client.client_id,
                        "coding_shield/resolve_env",
                        "blocked",
                        "SCOPE_VIOLATION",
                    );
                    let err = IpcError {
                        code: IpcErrorCode::Forbidden,
                        message: format!(
                            "SCOPE_VIOLATION: 客户端 {} 未被授权解析实体 {} 的凭据",
                            client.client_id, parsed.entity_id
                        ),
                        detail: Some("SCOPE_VIOLATION".to_string()),
                    };
                    return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
                }
                let primary_kind = match parsed.field.as_str() {
                    "password" | "secret" => SecretKind::Password,
                    "api_key" => SecretKind::ApiKey,
                    "oauth_token" | "token" => SecretKind::OauthToken,
                    other => {
                        let err = IpcError::invalid_argument(format!(
                            "av:// 指针字段 `{other}` 不支持环境变量注入"
                        ));
                        return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
                    }
                };
                binding_pointers.push(format!("{env_var}={pointer_raw}"));
                validated_bindings.push(ValidatedResolveBinding {
                    env_var: env_var.to_string(),
                    entity_id: parsed.entity_id,
                    primary_kind,
                });
            }

            // WO-P0-03 · 轴 2 严格 Fail-Closed：桥接 `--inject-env` 必须提供规范化 argv、argv_sha256、binding_sha256
            // 且精确命中有效 SessionApprovalLease（未签发 / 变更 / 过期 / 锁屏清零一律硬拒，零回退）。
            let Some(argv_arr) = params.get("argv").and_then(|v| v.as_array()) else {
                manager.record_audit(
                    now_ms,
                    &client.client_id,
                    "coding_shield/resolve_env",
                    "blocked",
                    "ARGV_BINDING_REQUIRED",
                );
                let err = IpcError {
                    code: IpcErrorCode::InvalidArgument,
                    message: "coding_shield/resolve_env 必须提供 argv 数组以绑定规范化 argv SHA-256（ARGV_BINDING_REQUIRED）"
                        .to_string(),
                    detail: Some("ARGV_BINDING_REQUIRED".to_string()),
                };
                return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
            };
            if argv_arr.is_empty() || argv_arr.len() > 129 {
                let err = IpcError::invalid_argument("argv 数量必须在 1..=129 之间");
                return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
            }
            let Some(claimed_argv_sha) = params
                .get("argv_sha256")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                manager.record_audit(
                    now_ms,
                    &client.client_id,
                    "coding_shield/resolve_env",
                    "blocked",
                    "ARGV_BINDING_REQUIRED",
                );
                let err = IpcError {
                    code: IpcErrorCode::InvalidArgument,
                    message: "coding_shield/resolve_env 必须提供 argv_sha256（ARGV_BINDING_REQUIRED）"
                        .to_string(),
                    detail: Some("ARGV_BINDING_REQUIRED".to_string()),
                };
                return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
            };
            let Some(claimed_binding_sha) = params
                .get("binding_sha256")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                manager.record_audit(
                    now_ms,
                    &client.client_id,
                    "coding_shield/resolve_env",
                    "blocked",
                    "ARGV_BINDING_REQUIRED",
                );
                let err = IpcError {
                    code: IpcErrorCode::InvalidArgument,
                    message: "coding_shield/resolve_env 必须提供 binding_sha256（ARGV_BINDING_REQUIRED）"
                        .to_string(),
                    detail: Some("ARGV_BINDING_REQUIRED".to_string()),
                };
                return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
            };

            let mut argv_vec: Vec<String> = Vec::with_capacity(argv_arr.len());
            for item in argv_arr {
                let Some(s) = item.as_str() else {
                    let err = IpcError::invalid_argument("argv 必须为字符串数组");
                    return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
                };
                argv_vec.push(s.to_string());
            }
            let computed_argv_sha = match blind_exec::argv_sha256_from_array(&argv_vec) {
                Ok(v) => v,
                Err(err) => return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err),
            };
            if !claimed_argv_sha.eq_ignore_ascii_case(&computed_argv_sha) {
                manager.record_audit(
                    now_ms,
                    &client.client_id,
                    "coding_shield/resolve_env",
                    "blocked",
                    "ARGV_HASH_MISMATCH",
                );
                let err = IpcError {
                    code: IpcErrorCode::ValidationFailed,
                    message: "桥接层 argv_sha256 与规范化 argv 全参数数组不一致（ARGV_HASH_MISMATCH）"
                        .to_string(),
                    detail: Some("ARGV_HASH_MISMATCH".to_string()),
                };
                return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
            }
            let computed_binding_sha = match blind_exec::session_binding_sha256(
                &computed_argv_sha,
                &binding_pointers,
            ) {
                Ok(v) => v,
                Err(err) => return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err),
            };
            if !claimed_binding_sha.eq_ignore_ascii_case(&computed_binding_sha) {
                manager.record_audit(
                    now_ms,
                    &client.client_id,
                    "coding_shield/resolve_env",
                    "blocked",
                    "SESSION_HASH_MISMATCH",
                );
                let err = IpcError {
                    code: IpcErrorCode::ValidationFailed,
                    message: "桥接层 binding_sha256 与规范化绑定指针集合不一致（SESSION_HASH_MISMATCH）"
                        .to_string(),
                    detail: Some("SESSION_HASH_MISMATCH".to_string()),
                };
                return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
            }
            let Some(inject_env_lease) = manager.match_session_approval_lease(
                &client.client_id,
                http_proxy::SESSION_LEASE_SCOPE_INJECT_ENV,
                &computed_binding_sha,
                now_ms,
            ) else {
                // WO-UX-W1-01 · 首跑 `--inject-env` 自动入队待审（幂等去重），由桌面 `NoticeBar` 一键签发 15m/60m 租约；
                // 本次调用仍严格 Fail-Closed 返回 SESSION_APPROVAL_REQUIRED，绝不放行未授权解析。
                let pending_request_id: Option<String> =
                    match blind_exec::validate_allowed_program(&argv_vec[0]) {
                        Ok(clean_program) => {
                            let first = &validated_bindings[0];
                            let entity_label = provider
                                .resolve_entity_label_for_blind_handle(&first.entity_id)
                                .unwrap_or_else(|_| first.entity_id.clone());
                            let target_label = if validated_bindings.len() > 1 {
                                format!("{entity_label} (+{})", validated_bindings.len() - 1)
                            } else {
                                entity_label
                            };
                            let env_var_name = blind_exec::validate_env_var_name(&first.env_var)
                                .unwrap_or_else(|_| "AV_INJECT_ENV".to_string());
                            let base_summary = strip_av_markers_text(&format!(
                                "--inject-env 请求授权 ({target_label})"
                            ));
                            let action_summary = format!(
                                "{base_summary} [av:tier=session] [av:argv_sha256={computed_argv_sha}] [av:session_scope=inject_env] [av:session_hash={computed_binding_sha}]"
                            );
                            let raw_payload_json = build_redacted_raw_payload_json(
                                &params,
                                &provider.active_mail_otps(),
                            );
                            match manager.enqueue_or_reuse_pending_auth_with_raw_payload(
                                &client.client_id,
                                &client.client_name,
                                &first.entity_id,
                                &target_label,
                                first.primary_kind.clone(),
                                &env_var_name,
                                &clean_program,
                                &action_summary,
                                Some(&raw_payload_json),
                                now_ms,
                            ) {
                                Ok((pending, created)) => {
                                    if created {
                                        provider.on_auth_requested(&pending);
                                    }
                                    Some(pending.request_id)
                                }
                                Err(_) => None,
                            }
                        }
                        Err(_) => None,
                    };
                manager.record_audit(
                    now_ms,
                    &client.client_id,
                    "coding_shield/resolve_env",
                    "blocked",
                    http_proxy::SESSION_APPROVAL_REQUIRED,
                );
                let pending_hint = match &pending_request_id {
                    Some(pid) => format!("；已入队待审请求，pending_request_id={pid}"),
                    None => String::new(),
                };
                let err = IpcError {
                    code: IpcErrorCode::Forbidden,
                    message: format!(
                        "--inject-env 会话租约未命中或已失效（argv/绑定指针须精确匹配有效租约，argv_sha256={computed_argv_sha}），需重新人工确认{pending_hint}"
                    ),
                    detail: Some(http_proxy::SESSION_APPROVAL_REQUIRED.to_string()),
                };
                return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
            };

            let mut resolved_obj = serde_json::Map::new();
            for item in &validated_bindings {
                let secret = match provider
                    .resolve_secret_for_blind_exec_for_client(
                        &item.entity_id,
                        &item.primary_kind,
                        Some(&client.client_id),
                    )
                {
                    Ok(s) => s,
                    Err(_) if !matches!(item.primary_kind, SecretKind::Password) => {
                        match provider.resolve_secret_for_blind_exec_for_client(
                            &item.entity_id,
                            &SecretKind::Password,
                            Some(&client.client_id),
                        ) {
                            Ok(s) => s,
                            Err(err) => {
                                manager.record_audit(
                                    now_ms,
                                    &client.client_id,
                                    "coding_shield/resolve_env",
                                    "error",
                                    "凭据解析失败",
                                );
                                return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
                            }
                        }
                    }
                    Err(err) => {
                        manager.record_audit(
                            now_ms,
                            &client.client_id,
                            "coding_shield/resolve_env",
                            "error",
                            "凭据解析失败",
                        );
                        return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
                    }
                };
                resolved_obj.insert(
                    item.env_var.clone(),
                    Value::String(secret.as_str().to_string()),
                );
            }

            let audit_detail = format!(
                "按需内存环境变量注入解析完成（零明文落盘，session_lease={}，argv_sha256={}，argv/绑定指针精确命中）",
                inject_env_lease.lease_id, computed_argv_sha
            );
            manager.record_audit(
                now_ms,
                &client.client_id,
                "coding_shield/resolve_env",
                "ok",
                &audit_detail,
            );
            append_audit_via_provider(
                provider,
                client.profile,
                &client.client_id,
                "mcp_inject_env_session_lease",
                None,
                json!({
                    "lease_id": inject_env_lease.lease_id,
                    "argv_sha256": computed_argv_sha,
                    "count": validated_bindings.len(),
                    "non_sensitive": true,
                }),
                now_ms,
            );
            jsonrpc_ok(
                id,
                json!({
                    "resolved": resolved_obj,
                    "count": validated_bindings.len(),
                }),
            )
}

/// Wave V26-03 · `coding_shield/seal_from_command` 盲封收件箱：
/// 仅 Coding Shield 最小权限专用客户端可调用；将子进程 stdout 盲封为待审提案（HITL，绝不直写主库），
/// 审计、响应与回执全链路零明文，仅暴露不可逆 SHA-256 短指纹。
pub(super) fn handle_coding_shield_seal_from_command<P: McpVaultProvider>(
    manager: &McpHostManager,
    provider: &P,
    session_client: &mut Option<AuthenticatedMcpClient>,
    id: Value,
    params: Value,
    now_ms: i64,
) -> Value {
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
    if !manager.is_coding_shield_only_client(&client.client_id) {
        manager.record_audit(
            now_ms,
            &client.client_id,
            "coding_shield/seal_from_command",
            "blocked",
            "MCP_PROFILE_FORBIDDEN",
        );
        let err = IpcError {
            code: IpcErrorCode::Forbidden,
            message: format!(
                "coding_shield/seal_from_command 仅允许 Coding Shield 最小权限专用客户端: {}",
                client.client_id
            ),
            detail: Some("MCP_PROFILE_FORBIDDEN".to_string()),
        };
        return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
    }

    let title = params
        .get("title")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default();
    if title.is_empty() || title.chars().count() > 160 {
        let err = IpcError::invalid_argument("coding_shield/seal_from_command title 必须为 1..=160 字符");
        return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
    }
    let field = params
        .get("field")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if !matches!(field.as_str(), "password" | "api_key" | "token" | "secret") {
        let err = IpcError::invalid_argument(
            "coding_shield/seal_from_command field 必须为 password|api_key|token|secret",
        );
        return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
    }
    let service = params
        .get("service")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(svc) = service {
        if svc.chars().count() > 160 {
            let err = IpcError::invalid_argument("coding_shield/seal_from_command service 不得超过 160 字符");
            return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
        }
    }

    let secret_value = match params.get("secret_value").and_then(Value::as_str) {
        Some(raw) if !raw.is_empty() && raw.len() <= 65_536 => Zeroizing::new(raw.to_string()),
        _ => {
            let err = IpcError::invalid_argument(
                "coding_shield/seal_from_command secret_value 必须非空且不超过 65,536 字节",
            );
            return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
        }
    };

    let Some(argv_arr) = params.get("source_argv").and_then(Value::as_array) else {
        let err = IpcError::invalid_argument("coding_shield/seal_from_command 缺少 source_argv 数组");
        return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
    };
    if argv_arr.is_empty() || argv_arr.len() > 129 {
        let err = IpcError::invalid_argument("source_argv 数量必须在 1..=129 之间");
        return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
    }
    let mut source_argv: Vec<String> = Vec::with_capacity(argv_arr.len());
    for item in argv_arr {
        let Some(text) = item.as_str() else {
            let err = IpcError::invalid_argument("source_argv 必须为字符串数组");
            return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
        };
        source_argv.push(text.to_string());
    }
    if let Err(prog_err) = anchor_shield_core::validate_allowed_program(&source_argv[0]) {
        manager.record_audit(
            now_ms,
            &client.client_id,
            "coding_shield/seal_from_command",
            "blocked",
            "SHELL_INTERPRETER_FORBIDDEN",
        );
        let err = IpcError {
            code: IpcErrorCode::Forbidden,
            message: format!("coding_shield/seal_from_command 硬阻断 Shell 解释器: {prog_err}"),
            detail: Some("SHELL_INTERPRETER_FORBIDDEN".to_string()),
        };
        return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
    }
    let argv_sha = match blind_exec::argv_sha256_from_array(&source_argv) {
        Ok(v) => v,
        Err(err) => return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err),
    };

    let request_key = params
        .get("request_key")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default();
    if request_key.is_empty() || request_key.len() > 128 {
        let err = IpcError::invalid_argument("request_key 必须为 1..=128 字符");
        return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
    }

    let fingerprint_full = crate::core::crypto::sha256_hex(secret_value.as_bytes());
    let fingerprint_prefix: String = fingerprint_full.chars().take(12).collect();
    let service_label = service.unwrap_or(title);
    let item_id = format!(
        "seal_{}",
        &crate::core::crypto::sha256_hex(
            format!("{}:{}:{}", client.client_id, request_key, fingerprint_prefix).as_bytes()
        )[..16]
    );

    let attributes = json!({
        "kind": "platform_account",
        "platform_name": service_label,
        "service_type": "dev_ops",
        "handle": title,
        "password_hint": format!("sealed via --seal-from-command ({fingerprint_prefix})"),
        "notes": format!(
            "coding_shield_seal_from_command field={field} fingerprint_prefix={fingerprint_prefix} source_argv_sha256={argv_sha} sealed_secret={}",
            secret_value.as_str()
        )
    });
    let proposal = json!({
        "source": "coding_shield",
        "actor": "system",
        "action": "create",
        "payload": {
            "entity_items": [{
                "item_id": item_id,
                "action": "create",
                "entity_type": "platform_account",
                "display_name": title,
                "tags": [
                    "coding_shield",
                    "seal_from_command",
                    format!("field:{field}"),
                    format!("issuer:{service_label}")
                ],
                "attributes": attributes,
                "field_patches": [],
                "cold_blob_refs": []
            }],
            "edge_items": [],
            "note": format!("coding_shield_seal_from_command:{field}:{fingerprint_prefix}")
        }
    });
    let stage_args = json!({
        "source": "coding_shield",
        "request_key": request_key,
        "client_id": client.client_id,
        "proposal": proposal,
    });
    let staged = match provider.vault_stage(&stage_args) {
        Ok(v) => v,
        Err(err) => {
            manager.record_audit(
                now_ms,
                &client.client_id,
                "coding_shield/seal_from_command",
                "blocked",
                err.detail
                    .as_deref()
                    .unwrap_or("STAGE_FAILED"),
            );
            return jsonrpc_err(id, map_ipc_error_to_rpc_code(&err), &err);
        }
    };

    let proposal_id = staged
        .get("proposal_id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let deduplicated = staged
        .get("deduplicated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let staged_result = json!({
        "proposal_id": proposal_id,
        "status": staged.get("status").cloned().unwrap_or(Value::Null),
        "source": staged.get("source").cloned().unwrap_or(Value::Null),
        "action": staged.get("action").cloned().unwrap_or(Value::Null),
        "deduplicated": deduplicated,
        "request_key": staged.get("request_key").cloned().unwrap_or(Value::Null),
    });

    manager.record_audit(
        now_ms,
        &client.client_id,
        "coding_shield/seal_from_command",
        "ok",
        &format!(
            "零明文盲封进待审箱 proposal_id={proposal_id} field={field} fingerprint_prefix={fingerprint_prefix}"
        ),
    );
    append_audit_via_provider(
        provider,
        client.profile,
        &client.client_id,
        "coding_shield_seal_from_command",
        None,
        json!({
            "proposal_id": proposal_id,
            "title": title,
            "field": field,
            "service": service_label,
            "fingerprint_prefix": fingerprint_prefix,
            "source_argv_sha256": argv_sha,
            "deduplicated": deduplicated,
            "non_sensitive": true,
        }),
        now_ms,
    );

    jsonrpc_ok(
        id,
        json!({
            "status": "staged_pending_approval",
            "proposal_id": proposal_id,
            "title": title,
            "field": field,
            "fingerprint_prefix": fingerprint_prefix,
            "deduplicated": deduplicated,
            "staged_result": staged_result,
            "message": "已通过 --seal-from-command 盲封进待审箱（HITL 人工确认后方可入库，零明文回传）",
        }),
    )
}
