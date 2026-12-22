//! `VaultRuntimeMcpProvider`：把锁外/短持锁 MCP 协议回调桥接到 `VaultRuntime` 的核心实现。

use super::*;

static PROPOSE_CHANGE_QUEUE_MUTEX: Mutex<()> = Mutex::new(());

pub struct VaultRuntimeMcpProvider<'a> {
    runtime: &'a VaultRuntime,
}

impl<'a> VaultRuntimeMcpProvider<'a> {
    pub fn new(runtime: &'a VaultRuntime) -> Self {
        Self { runtime }
    }
}

impl<'a> McpVaultProvider for VaultRuntimeMcpProvider<'a> {
    fn is_unlocked(&self) -> bool {
        !self.runtime.is_locked()
    }

    fn assert_not_full_masking(&self) -> Result<(), IpcError> {
        crate::commands_ch02::assert_sensitive_action_allowed(self.runtime, "mcp_server_access")
    }

    fn list_entities_summary(&self, limit: u32) -> Result<Value, IpcError> {
        let capped = limit.clamp(1, 200) as i64;
        self.runtime.with_session(|session| {
            let mut stmt = session
                .db
                .conn()
                .prepare(
                    "SELECT id, entity_type, display_name, tags_json, lifecycle_status, updated_at \
                     FROM entities \
                     WHERE archived_at IS NULL \
                     ORDER BY updated_at DESC LIMIT ?1;",
                )
                .map_err(|e| IpcError::storage(format!("查询实体摘要失败: {e}")))?;
            let rows = stmt
                .query_map([capped], |row| {
                    let tags_raw: String = row.get(3)?;
                    let tags: Vec<String> = serde_json::from_str(&tags_raw).unwrap_or_default();
                    Ok(json!({
                        "id": row.get::<_, String>(0)?,
                        "entity_type": row.get::<_, String>(1)?,
                        "display_name": row.get::<_, String>(2)?,
                        "tags": tags,
                        "lifecycle_status": row.get::<_, String>(4)?,
                        "updated_at": row.get::<_, i64>(5)?,
                    }))
                })
                .map_err(|e| IpcError::storage(format!("读取实体摘要行失败: {e}")))?;
            let mut items = Vec::new();
            for item in rows.flatten() {
                items.push(item);
            }
            Ok(json!({ "items": items, "count": items.len() }))
        })
    }

    fn get_entity_metadata(&self, entity_id: &str) -> Result<Value, IpcError> {
        let trimmed = entity_id.trim();
        if trimmed.is_empty() {
            return Err(IpcError::invalid_argument("entity_id 不能为空"));
        }
        self.runtime.with_session(|session| {
            let detail = repo::get_entity(&session.db, trimmed)?;
            let mut attr_val = serde_json::to_value(&detail.entity.attributes)
                .map_err(|e| IpcError::storage(format!("序列化实体元数据失败: {e}")))?;
            strip_sensitive_fields(&mut attr_val);
            Ok(json!({
                "id": detail.entity.id,
                "entity_type": detail.entity.entity_type,
                "display_name": detail.entity.display_name,
                "region_code": detail.entity.region_code,
                "status": detail.entity.status,
                "tags": detail.entity.tags,
                "group_ids": detail.entity.group_ids,
                "updated_at": detail.entity.updated_at,
                "attributes": attr_val,
                "edge_count": detail.edges.len(),
                "risk_max_weight": detail.risk.max_weight,
            }))
        })
    }

    fn check_risk_propagation(&self, entity_id: &str) -> Result<Value, IpcError> {
        self.runtime.with_session(|session| {
            let report = risk::compute_risk_propagation(&session.db, entity_id)?;
            serde_json::to_value(&report)
                .map_err(|e| IpcError::storage(format!("序列化风险传导报告失败: {e}")))
        })
    }

    fn propose_change(&self, mut request: CreateStagingProposalRequest) -> Result<Value, IpcError> {
        // 单队列互斥锁：确保外部 MCP 写提案严格串行落入 staging_proposals，绝不直写业务表。
        let _queue_guard = PROPOSE_CHANGE_QUEUE_MUTEX
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        request.source = StagingSource::Mcp;
        self.runtime.with_session(|session| {
            let proposal = staging::create_staging_proposal(&session.db, &session.cold, &request)?;
            Ok(json!({
                "proposal_id": proposal.id,
                "source": proposal.source,
                "status": proposal.status,
                "action": proposal.action,
                "created_at": proposal.created_at,
            }))
        })
    }

    fn resolve_entity_label_for_blind_handle(&self, entity_id: &str) -> Result<String, IpcError> {
        let trimmed = entity_id.trim();
        if trimmed.is_empty() {
            return Err(IpcError::invalid_argument("entity_id 不能为空"));
        }
        self.runtime.with_session(|session| {
            let detail = repo::get_entity(&session.db, trimmed)?;
            if detail.entity.entity_type == EntityType::Email {
                return Err(IpcError {
                    code: IpcErrorCode::Forbidden,
                    message: "禁止对邮箱实体申请 MCP 盲句柄".to_string(),
                    detail: Some("MCP_MAIL_ZERO_PERMISSION".to_string()),
                });
            }
            Ok(detail.entity.display_name)
        })
    }

    fn active_mail_otps(&self) -> Vec<Zeroizing<String>> {
        let now_ms = crate::mail::parser::now_millis();
        self.runtime
            .with_session(|session| Ok(airlock::collect_active_mail_otps(session, now_ms)))
            .unwrap_or_default()
    }

    fn vault_overview(&self) -> Result<Value, IpcError> {
        self.runtime.with_session(|session| {
            let mut stmt = session
                .db
                .conn()
                .prepare(
                    "SELECT entity_type, COUNT(*) FROM entities \
                     WHERE archived_at IS NULL GROUP BY entity_type;",
                )
                .map_err(|e| IpcError::storage(format!("查询金库概览失败: {e}")))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                })
                .map_err(|e| IpcError::storage(format!("读取金库概览行失败: {e}")))?;
            let mut by_type = serde_json::Map::new();
            let mut total: i64 = 0;
            for (kind, count) in rows.flatten() {
                total = total.saturating_add(count);
                by_type.insert(kind, json!(count));
            }
            let edges_total: i64 = session
                .db
                .conn()
                .query_row("SELECT COUNT(*) FROM edges;", [], |r| r.get(0))
                .unwrap_or(0);
            let pending_proposals: i64 = session
                .db
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM staging_proposals WHERE status = 'pending';",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            Ok(json!({
                "entities_total": total,
                "by_type": Value::Object(by_type),
                "edges_total": edges_total,
                "pending_proposals": pending_proposals,
            }))
        })
    }

    fn env_bindings_summary(&self) -> Result<Value, IpcError> {
        self.runtime
            .with_session(|session| asset_tools::env_bindings_summary_scoped(&session.db, None))
    }

    fn resolve_secret_for_blind_exec_for_client(
        &self,
        entity_id: &str,
        secret_kind: &SecretKind,
        client_id: Option<&str>,
    ) -> Result<Zeroizing<String>, IpcError> {
        self.runtime.with_session(|session| {
            let secret = blind_exec::resolve_entity_secret_for_blind_exec(
                &session.db,
                &session.cold,
                entity_id,
                secret_kind,
            )?;
            let now_ms = crate::core::storage::envelope::now_millis();
            let (channel, actor, observed_scope) = match client_id
                .map(str::trim)
                .filter(|cid| !cid.is_empty())
            {
                Some(cid) => ("inject_env", cid, "exec:inject_env"),
                None => ("blind_exec", "mcp_blind_exec", "exec:blind"),
            };
            let _ = crate::core::nhi::record_secretless_observation(
                session.db.conn(),
                entity_id,
                channel,
                actor,
                Some(observed_scope),
                now_ms,
            );
            Ok(secret)
        })
    }

    fn resolve_secret_for_blind_exec(
        &self,
        entity_id: &str,
        secret_kind: &SecretKind,
    ) -> Result<Zeroizing<String>, IpcError> {
        self.resolve_secret_for_blind_exec_for_client(entity_id, secret_kind, None)
    }

    fn resolve_secret_and_domains_for_http(
        &self,
        entity_id: &str,
        secret_kind: &SecretKind,
    ) -> Result<(Zeroizing<String>, Vec<String>), IpcError> {
        let trimmed = entity_id.trim();
        if trimmed.is_empty() {
            return Err(IpcError::invalid_argument("entity_id 不能为空"));
        }
        self.runtime.with_session(|session| {
            let detail = repo::get_entity(&session.db, trimmed)?;
            if detail.entity.entity_type == EntityType::Email {
                return Err(IpcError {
                    code: IpcErrorCode::Forbidden,
                    message: "禁止对邮箱实体使用 exec.http 注入".to_string(),
                    detail: Some("MCP_MAIL_ZERO_PERMISSION".to_string()),
                });
            }
            let attr_val = serde_json::to_value(&detail.entity.attributes)
                .map_err(|e| IpcError::storage(format!("序列化实体属性失败: {e}")))?;
            let allowed_domains = http_proxy::extract_entity_allowed_domains(&attr_val);
            let secret = blind_exec::resolve_entity_secret_for_blind_exec(
                &session.db,
                &session.cold,
                trimmed,
                secret_kind,
            )?;
            let now_ms = crate::core::storage::envelope::now_millis();
            let _ = crate::core::nhi::record_secretless_observation(
                session.db.conn(),
                trimmed,
                "http_proxy",
                "mcp_http_proxy",
                Some("http:domain_locked"),
                now_ms,
            );
            Ok((secret, allowed_domains))
        })
    }

    fn resolve_http_acl_policy(
        &self,
        client_id: &str,
        entity_id: &str,
    ) -> Result<Option<http_proxy::HttpProxyAclPolicy>, IpcError> {
        let cid = client_id.trim();
        let eid = entity_id.trim();
        if cid.is_empty() || eid.is_empty() {
            return Ok(None);
        }
        self.runtime.with_session(|session| {
            let Some(rule) =
                repo::find_http_acl_rule_for_client_entity(&session.db, cid, eid)?
            else {
                return Ok(None);
            };
            let detail = repo::get_entity(&session.db, eid)?;
            let attr_val = serde_json::to_value(&detail.entity.attributes)
                .map_err(|err| IpcError::storage(format!("序列化实体属性失败: {err}")))?;
            let allowed_domains = http_proxy::extract_entity_allowed_domains(&attr_val);
            let approval_mode =
                http_proxy::HttpApprovalMode::from_db_str_or_each(&rule.approval_mode);
            Ok(Some(http_proxy::HttpProxyAclPolicy {
                allowed_domains,
                allowed_methods: rule.allowed_methods,
                allowed_path_prefixes: rule.allowed_path_prefixes,
                approval_mode,
            }))
        })
    }

    fn derive_ephemeral_totp(&self, entity_id: &str, now_ms: i64) -> Result<Value, IpcError> {
        let trimmed = entity_id.trim();
        if trimmed.is_empty() {
            return Err(IpcError::invalid_argument("entity_id 不能为空"));
        }
        self.runtime.with_session(|session| {
            let detail = repo::get_entity(&session.db, trimmed)?;
            if detail.entity.entity_type == EntityType::Email {
                return Err(IpcError {
                    code: IpcErrorCode::Forbidden,
                    message: "禁止对邮箱实体派生瞬时凭证".to_string(),
                    detail: Some("MCP_MAIL_ZERO_PERMISSION".to_string()),
                });
            }
            let attr_val = serde_json::to_value(&detail.entity.attributes)
                .map_err(|e| IpcError::storage(format!("序列化实体属性失败: {e}")))?;
            let blob_id = attr_val
                .get("totp_secret_ref")
                .and_then(|r| r.get("cold_blob_id"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| IpcError::not_found("目标实体未绑定 TOTP 种子"))?;
            let raw_bytes = session
                .cold
                .get(blob_id)
                .map_err(|e| IpcError::storage(format!("读取 TOTP 种子冷库失败: {e}")))?;
            let seed = Zeroizing::new(
                String::from_utf8(raw_bytes)
                    .map_err(|e| IpcError::storage(format!("TOTP 种子编码异常: {e}")))?,
            );
            let unix_secs = (now_ms / 1000).max(0) as u64;
            let code = totp::derive_totp_sha1_6(seed.as_str(), unix_secs)?;
            let remaining_secs = 30 - (unix_secs % 30);
            Ok(json!({
                "entity_id": trimmed,
                "kind": "totp",
                "delivery_level": "L3",
                "code": code.as_str(),
                "step_secs": 30,
                "valid_for_secs": remaining_secs,
            }))
        })
    }

    fn register_prepare(
        &self,
        manager: &McpHostManager,
        input: register_session::RegisterPrepareInput<'_>,
    ) -> Result<Value, IpcError> {
        self.runtime
            .with_session(|session| manager.register_sessions().prepare(&session.db, &session.cold, input))
    }

    fn register_wait_otp(
        &self,
        manager: &McpHostManager,
        client_id: &str,
        session_id: &str,
        burn_on_miss: bool,
        now_ms: i64,
    ) -> Result<Value, IpcError> {
        self.runtime.with_session(|session| {
            manager.register_sessions().wait_otp(
                &session.db,
                &session.cold,
                client_id,
                session_id,
                burn_on_miss,
                now_ms,
            )
        })
    }

    fn register_backfill(
        &self,
        manager: &McpHostManager,
        input: register_session::RegisterBackfillInput<'_>,
    ) -> Result<Value, IpcError> {
        self.runtime
            .with_session(|session| manager.register_sessions().backfill(&session.db, &session.cold, input))
    }

    fn register_abort(
        &self,
        manager: &McpHostManager,
        client_id: &str,
        session_id: &str,
    ) -> Result<Value, IpcError> {
        self.runtime.with_session(|session| {
            manager
                .register_sessions()
                .abort(&session.db, &session.cold, client_id, session_id)
        })
    }

    fn vault_query(&self, args: &Value, now_ms: i64) -> Result<Value, IpcError> {
        let otps = self.active_mail_otps();
        self.runtime
            .with_session(|session| asset_tools::vault_query(&session.db, args, &otps, now_ms))
    }

    fn vault_query_scoped(
        &self,
        args: &Value,
        boundary: Option<&crate::core::mcp_server::McpSessionBoundary>,
        now_ms: i64,
    ) -> Result<Value, IpcError> {
        let otps = self.active_mail_otps();
        self.runtime.with_session(|session| {
            asset_tools::vault_query_scoped(&session.db, args, &otps, now_ms, boundary)
        })
    }

    fn vault_scan(&self, args: &Value, now_ms: i64) -> Result<Value, IpcError> {
        let mode = args
            .get("mode")
            .and_then(|v| v.as_str())
            .unwrap_or("project_secrets");
        if mode.eq_ignore_ascii_case("project_secrets") {
            self.assert_not_full_masking()?;
        }
        let otps = self.active_mail_otps();
        self.runtime
            .with_session(|session| asset_tools::vault_scan(&session.db, args, &otps, now_ms))
    }

    fn vault_probe(&self, args: &Value, now_ms: i64) -> Result<Value, IpcError> {
        let mode = args
            .get("mode")
            .and_then(|v| v.as_str())
            .unwrap_or("network_health");
        if matches!(
            mode.to_ascii_lowercase().as_str(),
            "network_health" | "credential_health"
        ) {
            self.assert_not_full_masking()?;
        }
        let otps = self.active_mail_otps();
        self.runtime
            .with_session(|session| asset_tools::vault_probe(session, args, &otps, now_ms))
    }

    fn vault_stage(&self, args: &Value) -> Result<Value, IpcError> {
        self.runtime.with_session(|session| {
            asset_tools::vault_stage(&session.db, &session.cold, args, StagingSource::Mcp)
        })
    }

    fn vault_compile(&self, args: &Value) -> Result<Value, IpcError> {
        self.runtime
            .with_session(|session| asset_tools::vault_compile(&session.db, args))
    }

    fn control_provider(
        &self,
        profile: McpClientProfile,
        args: &Value,
        now_ms: i64,
    ) -> Result<Value, IpcError> {
        let action = args
            .get("action")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        // WO-P0-03 · 内部管道接缝（仅持有进程内随机令牌的 tool_handlers 可调用；外部 MCP 客户端伪造一律拒绝）。
        if action.starts_with("__mcp_") {
            let token = args
                .get("__mcp_internal_token")
                .and_then(Value::as_str)
                .unwrap_or("");
            if token != http_proxy::internal_control_hook_token() {
                return Err(IpcError {
                    code: IpcErrorCode::Forbidden,
                    message: "内部 MCP 控制面接缝禁止外部客户端直接调用".to_string(),
                    detail: Some("MCP_INTERNAL_HOOK_FORBIDDEN".to_string()),
                });
            }
            match action {
                "__mcp_payment_spend_request" => {
                    if profile != McpClientProfile::AdminCurator {
                        return Err(IpcError {
                            code: IpcErrorCode::Forbidden,
                            message: "仅 admin_curator Profile 允许调用 payment.spend_request".to_string(),
                            detail: Some("MCP_PROFILE_FORBIDDEN".to_string()),
                        });
                    }
                    let client_id = args
                        .get("__mcp_client_id")
                        .and_then(Value::as_str)
                        .unwrap_or("mcp_client");
                    let gate = crate::core::spend_guard::SpendGateContext {
                        vault_locked: self.runtime.is_locked(),
                        privacy_mask_full: matches!(
                            crate::commands_ch02::current_masking_mode(),
                            crate::commands_ch02::V6MaskingMode::Full
                        ),
                    };
                    return self.runtime.with_session(|session| {
                        crate::core::spend_guard::handle_mcp_spend_request(
                            &session.db,
                            client_id,
                            args,
                            &gate,
                            now_ms,
                        )
                    });
                }
                "__mcp_audit_append" => {
                    let audit_action = args
                        .get("audit_action")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("mcp_audit");
                    let actor = args
                        .get("actor")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("mcp_client");
                    let target = args
                        .get("entity_id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let detail = args.get("detail").cloned().unwrap_or_else(|| json!({}));
                    return self.runtime.with_session(|session| {
                        crate::core::audit_chain::append_audit_event(
                            session.db.conn(),
                            audit_action,
                            actor,
                            target,
                            &detail,
                            now_ms,
                        )
                        .map(|entry| {
                            json!({
                                "audited": true,
                                "audit_seq": entry.seq,
                                "entry_hash": entry.entry_hash,
                            })
                        })
                    });
                }
                _ => {
                    return Err(IpcError::invalid_argument(format!(
                        "未知内部 MCP 控制面动作: {action}"
                    )));
                }
            }
        }
        self.runtime
            .with_session(|session| asset_tools::control_provider(&session.db, profile, args, now_ms))
    }

    fn policies_summary(&self, now_ms: i64) -> Result<Value, IpcError> {
        self.runtime
            .with_session(|session| crate::core::policy_engine::policies_resource_summary(&session.db, now_ms))
    }

    fn policy_query(
        &self,
        profile: McpClientProfile,
        args: &Value,
        now_ms: i64,
    ) -> Result<Value, IpcError> {
        let action = args
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("list")
            .trim()
            .to_ascii_lowercase();
        if action == "refresh_diff" {
            if profile == McpClientProfile::ReadonlyAudit {
                return Err(IpcError {
                    code: IpcErrorCode::Forbidden,
                    message: "readonly_audit Profile 禁止触发外部平台政策刷新".to_string(),
                    detail: Some("MCP_PROFILE_FORBIDDEN".to_string()),
                });
            }
            crate::core::policy_engine::assert_privacy_mask_allows_external_refresh()?;
            let platform = args
                .get("platform_id")
                .or_else(|| args.get("platform"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    IpcError::invalid_argument("policy.query(refresh_diff) 缺少 platform_id")
                })?;
            let explicit: Option<Vec<crate::ipc::PolicyCandidateChangeDto>> = args
                .get("candidates")
                .map(|v| serde_json::from_value(v.clone()))
                .transpose()
                .map_err(|e| IpcError::invalid_argument(format!("candidates 格式非法: {e}")))?;
            let otps = self.active_mail_otps();
            let rec = self.runtime.with_session(|session| {
                crate::core::policy_engine::load_policy_record_for_refresh(
                    &session.db,
                    platform,
                    now_ms,
                )
            })?;
            let diff = crate::core::policy_engine::refresh_policy_diff_for_record(
                &rec,
                explicit.as_deref(),
                &otps,
                now_ms,
            )?;
            return Ok(json!({
                "action": "refresh_diff",
                "diff": diff,
            }));
        }
        let otps = self.active_mail_otps();
        self.runtime.with_session(|session| {
            crate::core::policy_engine::execute_policy_query_tool(
                &session.db,
                profile,
                args,
                &otps,
                now_ms,
            )
        })
    }

    fn prepare_browser_autofill(
        &self,
        client_id: &str,
        client_name: &str,
        args: &Value,
        boundary: Option<&crate::core::mcp_server::McpSessionBoundary>,
    ) -> Result<
        (
            crate::core::agentic_autofill::AgenticAutofillApprovalDto,
            std::sync::mpsc::Receiver<
                Result<crate::core::agentic_autofill::AgenticAutofillResultDto, IpcError>,
            >,
        ),
        IpcError,
    > {
        let target_url = args
            .get("target_url")
            .and_then(|v| v.as_str())
            .ok_or_else(|| IpcError::invalid_argument("vault.browser_autofill 缺少 target_url"))?;
        let intent_str = args
            .get("intent")
            .and_then(|v| v.as_str())
            .unwrap_or("login");
        let intent: crate::core::agentic_autofill::AutofillIntent =
            serde_json::from_value(Value::String(intent_str.to_string()))
                .map_err(|_| IpcError::invalid_argument("intent 非法"))?;
        let entity_id_hint = args.get("entity_id").and_then(|v| v.as_str());
        let page_probe_override: Option<crate::core::agentic_autofill::BrowserPageProbe> = args
            .get("page_probe")
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| IpcError::invalid_argument(format!("page_probe 格式非法: {e}")))?;
        let default_boundary = crate::core::mcp_server::McpSessionBoundary::default();
        let effective_boundary = boundary.unwrap_or(&default_boundary);
        crate::core::agentic_autofill::prepare_agentic_autofill_with_waiter(
            self.runtime,
            client_id,
            client_name,
            target_url,
            intent,
            entity_id_hint,
            effective_boundary,
            page_probe_override,
        )
    }

    fn cancel_browser_autofill(&self, request_id: &str, reason: &str) {
        crate::core::agentic_autofill::reject_autofill(self.runtime, request_id, Some(reason));
    }
}
