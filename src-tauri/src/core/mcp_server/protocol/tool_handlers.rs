//! MCP `tools/call` 工具执行分发与 `coding_shield/resolve_env` 专用解析通道。

use super::*;
use super::catalog::{effective_client_profile, is_tool_allowed_for_profile, mcp_tools_catalog};
use super::dispatch::{boundary_locked_profile_id, ensure_argument_entities_visible_in_locked_profile, ensure_entity_visible_in_locked_profile, session_scoped_entities_summary};
use crate::core::storage::sqlcipher::enter_query_only_scope;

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

            // DB-27：MCP L0 只读路径（vault.query）与 ReadonlyAudit Profile（policy.query 除外）统一切入
            // 首句 PRAGMA query_only = ON 的只读连接句柄，SQLCipher 引擎层阻断任何写语句。
            // 说明：policy.query（含只读 action）目前会无条件执行 policy_engine 的
            // `ensure_baseline_seeded`（INSERT OR IGNORE 写基线种子），在只读连接上会被 query_only
            // 拒绝；需在后续切片把基线种子下沉到迁移/显式写入路径后再纳入只读句柄。
            let l0_readonly = tool_name != "policy.query"
                && (effective_profile == McpClientProfile::ReadonlyAudit
                    || tool_name == "vault.query");
            let _l0_readonly_guard = l0_readonly.then(enter_query_only_scope);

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
                    let secret_kind_val = tool_args
                        .get("secret_kind")
                        .cloned()
                        .unwrap_or(Value::Null);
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
                            let label = provider.resolve_entity_label_for_blind_handle(entity_id)?;
                            let pending = manager.enqueue_pending_auth(
                                &client.client_id,
                                &client.client_name,
                                entity_id,
                                &label,
                                kind,
                                env_var_name,
                                allowed_program,
                                action_summary,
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
                }
                "exec.cli" => {
                    let handle_token = tool_args
                        .get("handle_token")
                        .and_then(|v| v.as_str())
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
                    manager
                        .consume_blind_handle(handle_token, &client.client_id, program, now_ms)
                        .and_then(|record| {
                            let secret = provider.resolve_secret_for_blind_exec(
                                &record.entity_id,
                                &record.secret_kind,
                            )?;
                            let cred_fp = compute_credential_sha256_12(secret.as_str());
                            let exec_res = blind_exec::execute_blind_command(
                                program,
                                &args,
                                &record.env_var_name,
                                &secret,
                                &active_otps,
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
                            serde_json::to_value(out).map_err(|e| {
                                IpcError::storage(format!("序列化 exec.cli 结果失败: {e}"))
                            })
                        })
                }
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
                            let mut acl_policy = match provider
                                .resolve_http_acl_policy(&client.client_id, entity_id)?
                            {
                                Some(policy) => policy,
                                None => http_proxy::extract_http_acl_policy(&attr_val),
                            };
                            acl_policy.allowed_domains = allowed_domains;
                            let cred_fp = compute_credential_sha256_12(secret.as_str());
                            let resp = http_proxy::execute_domain_locked_http_with_acl(
                                method,
                                url,
                                &acl_policy,
                                header_name,
                                header_prefix,
                                &secret,
                                body,
                                &active_otps,
                                explicit_write_approved,
                            )?;
                            let target_host = http_proxy::normalize_host_from_url_or_domain(url)
                                .unwrap_or_else(|| "<unknown>".to_string());
                            manager.record_audit(
                                now_ms,
                                &client.client_id,
                                "exec.http",
                                "ok",
                                &format!(
                                    "域锁定代理完成 (host={target_host}, cred_sha256={cred_fp})"
                                ),
                            );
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
                "vault.stage" => provider.vault_stage(&tool_args),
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

            match result {
                Ok(payload) => {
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

            let mut resolved_obj = serde_json::Map::new();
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
                let secret = match provider
                    .resolve_secret_for_blind_exec_for_client(
                        &parsed.entity_id,
                        &primary_kind,
                        Some(&client.client_id),
                    )
                {
                    Ok(s) => s,
                    Err(_) if !matches!(primary_kind, SecretKind::Password) => {
                        match provider.resolve_secret_for_blind_exec_for_client(
                            &parsed.entity_id,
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
                    env_var.to_string(),
                    Value::String(secret.as_str().to_string()),
                );
            }

            manager.record_audit(
                now_ms,
                &client.client_id,
                "coding_shield/resolve_env",
                "ok",
                "按需内存环境变量注入解析完成（零明文落盘）",
            );
            jsonrpc_ok(
                id,
                json!({
                    "resolved": resolved_obj,
                    "count": bindings.len(),
                }),
            )
}
