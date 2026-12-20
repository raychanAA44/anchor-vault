//! Wave R4-2 · 纯本地 JSON-RPC 2.0 + MCP 协议路由、单队列写提案与 `mail_messages` 零权限隔离。
//!
//! 严格 5 工具白名单：
//! 1. `vault.list_entities_summary`
//! 2. `vault.get_entity_metadata`
//! 3. `vault.check_risk_propagation`
//! 4. `vault.propose_change`（模块级单队列 Mutex -> `core::staging::create_staging_proposal`，强制 `source = StagingSource::Mcp`）
//! 5. `vault.request_blind_handle`（挂起人工审批队列，绝不直接返回密料）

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

pub const MAX_MCP_FRAME_BYTES: usize = 128 * 1024;
pub const MCP_PROTOCOL_VERSION: &str = "2026-07-28";
pub const MCP_LEGACY_PROTOCOL_VERSION: &str = "2024-11-05";

const MAIL_ZERO_PERMISSION_TOKENS: &[&str] = &[
    "mail_messages",
    "mail_channels",
    "mail_message",
    "mail_otp",
    "verification_code",
    "raw_mime",
    "raw_eml",
];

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

static PROPOSE_CHANGE_QUEUE_MUTEX: Mutex<()> = Mutex::new(());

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
        boundary: Option<&super::McpSessionBoundary>,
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
        boundary: Option<&super::McpSessionBoundary>,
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
        let default_boundary = super::McpSessionBoundary::default();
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

/// 检查任意文本是否触及 `mail_messages` / `mail_otp` 等零权限禁区。
pub fn contains_mail_zero_permission_token(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    MAIL_ZERO_PERMISSION_TOKENS
        .iter()
        .any(|tok| lower.contains(tok))
}

/// 递归检查工具名与参数对象，命中邮件零权限禁区直接返回 `Forbidden(MCP_MAIL_ZERO_PERMISSION)`。
pub fn assert_no_mail_zero_permission(tool_name: &str, args: &Value) -> Result<(), IpcError> {
    if contains_mail_zero_permission_token(tool_name) || json_contains_mail_forbidden(args) {
        return Err(IpcError {
            code: IpcErrorCode::Forbidden,
            message: "外部 MCP 对 mail_messages、mail_channels 与动态 mail_otp 零权限隔离".to_string(),
            detail: Some("MCP_MAIL_ZERO_PERMISSION".to_string()),
        });
    }
    Ok(())
}

fn json_contains_mail_forbidden(node: &Value) -> bool {
    match node {
        Value::String(s) => contains_mail_zero_permission_token(s),
        Value::Array(arr) => arr.iter().any(json_contains_mail_forbidden),
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| contains_mail_zero_permission_token(k) || json_contains_mail_forbidden(v)),
        _ => false,
    }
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

fn map_ipc_error_to_rpc_code(err: &IpcError) -> i32 {
    match err.code {
        IpcErrorCode::InvalidArgument | IpcErrorCode::ValidationFailed => -32602,
        IpcErrorCode::NotFound => -32601,
        IpcErrorCode::Forbidden | IpcErrorCode::CryptoLocked => -32001,
        _ => -32000,
    }
}

fn profile_rank(profile: McpClientProfile) -> u8 {
    match profile {
        McpClientProfile::ReadonlyAudit => 0,
        McpClientProfile::DevBlindExec => 1,
        McpClientProfile::AdminCurator => 2,
    }
}

fn effective_client_profile(
    session_profile: McpClientProfile,
    active_profile: McpClientProfile,
) -> McpClientProfile {
    if profile_rank(session_profile) <= profile_rank(active_profile) {
        session_profile
    } else {
        active_profile
    }
}

fn is_tool_allowed_for_profile(tool_name: &str, profile: McpClientProfile) -> bool {
    match profile {
        McpClientProfile::ReadonlyAudit => matches!(
            tool_name,
            "vault.list_entities_summary"
                | "vault.get_entity_metadata"
                | "vault.check_risk_propagation"
                | "vault.query"
                | "vault.compile"
                | "policy.query"
                | "control.provider"
                | "control.capabilities"
        ),
        McpClientProfile::DevBlindExec => matches!(
            tool_name,
            "vault.list_entities_summary"
                | "vault.get_entity_metadata"
                | "vault.check_risk_propagation"
                | "vault.propose_change"
                | "vault.request_blind_handle"
                | "vault.browser_autofill"
                | "vault.query"
                | "vault.compile"
                | "vault.scan"
                | "vault.probe"
                | "vault.stage"
                | "exec.cli"
                | "exec.http"
                | "auth.ephemeral"
                | "control.lease"
                | "policy.query"
                | "control.provider"
                | "control.capabilities"
        ),
        McpClientProfile::AdminCurator => matches!(
            tool_name,
            "vault.list_entities_summary"
                | "vault.get_entity_metadata"
                | "vault.check_risk_propagation"
                | "vault.propose_change"
                | "vault.request_blind_handle"
                | "vault.browser_autofill"
                | "vault.query"
                | "vault.compile"
                | "vault.scan"
                | "vault.probe"
                | "vault.stage"
                | "exec.cli"
                | "exec.http"
                | "session.register"
                | "auth.ephemeral"
                | "control.lease"
                | "policy.query"
                | "control.provider"
                | "control.capabilities"
        ),
    }
}

fn mcp_tools_catalog(profile: McpClientProfile) -> Value {
    let mut tools = vec![
        json!({
            "name": "vault.list_entities_summary",
            "description": "只读列出非敏实体摘要（零密料、排除 mail_messages）",
            "annotations": {
                "title": "List Vault Entities Summary",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": { "limit": { "type": "integer", "minimum": 1, "maximum": 200 } }
            }
        }),
        json!({
            "name": "vault.get_entity_metadata",
            "description": "只读获取单实体脱敏元数据（经 airlock 过滤动态 OTP 与静态密料）",
            "annotations": {
                "title": "Get Entity Metadata",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["entity_id"],
                "properties": { "entity_id": { "type": "string" } }
            }
        }),
        json!({
            "name": "vault.check_risk_propagation",
            "description": "只读分析单实体关联风险传导报告",
            "annotations": {
                "title": "Check Risk Propagation",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["entity_id"],
                "properties": { "entity_id": { "type": "string" } }
            }
        }),
    ];

    if matches!(
        profile,
        McpClientProfile::DevBlindExec | McpClientProfile::AdminCurator
    ) {
        tools.push(json!({
            "name": "vault.propose_change",
            "description": "单队列提交变更提案至 staging_proposals（source=mcp），严禁直写主表",
            "annotations": {
                "title": "Propose Vault Change",
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["proposal"],
                "properties": { "proposal": { "type": "object" } }
            }
        }));
        tools.push(json!({
            "name": "vault.request_blind_handle",
            "description": "申请 60s 一次性 av exec 盲句柄（挂起等待桌面端人工审批）",
            "annotations": {
                "title": "Request 60s Blind Exec Handle",
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "required": ["entity_id", "secret_kind", "env_var_name", "allowed_program"],
                "properties": {
                    "entity_id": { "type": "string" },
                    "secret_kind": { "type": "string", "enum": ["password", "api_key", "oauth_token"] },
                    "env_var_name": { "type": "string" },
                    "allowed_program": { "type": "string" },
                    "action_summary": { "type": "string" },
                    "wait_for_approval": { "type": "boolean" },
                    "wait_timeout_secs": { "type": "integer", "minimum": 1, "maximum": 120 }
                }
            }
        }));
    }

    tools.push(json!({
        "name": "vault.query",
        "description": "统一多维只读查询（entities / topology / audit / billing / recovery / rotation_impact，零密料）",
        "annotations": {
            "title": "Unified Vault Query",
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": { "type": "string", "enum": ["entities", "topology", "audit", "billing", "recovery", "rotation_impact"] },
                "entity_id": { "type": "string" },
                "query": { "type": "string" },
                "entity_type": { "type": "string" },
                "tag": { "type": "string" },
                "status": { "type": "string" },
                "depth": { "type": "integer", "minimum": 1, "maximum": 2 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
            }
        }
    }));

    tools.push(json!({
        "name": "vault.compile",
        "description": "编译零明文多语言接入代码片段、.anchorvault.json 指针模板与应急轮换清单",
        "annotations": {
            "title": "Compile Zero-Plaintext Snippets",
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": { "type": "string", "enum": ["node", "python", "rust", "go", "shell", "docker_compose", "anchorvault_json", "rotation_checklist"] },
                "entity_id": { "type": "string" },
                "entity_ids": { "type": "array", "items": { "type": "string" } },
                "project_name": { "type": "string" }
            }
        }
    }));

    if matches!(
        profile,
        McpClientProfile::DevBlindExec | McpClientProfile::AdminCurator
    ) {
        tools.push(json!({
            "name": "vault.scan",
            "description": "白名单项目密钥扫描与 .anchorvault.json 差异检查，或 Airlock 脱敏文本解析（严禁浏览器/系统目录）",
            "annotations": {
                "title": "Scan Project Secrets or Parse Text",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "mode": { "type": "string", "enum": ["project_secrets", "parse_text"] },
                    "path": { "type": "string" },
                    "root_ids": { "type": "array", "items": { "type": "string" } },
                    "text": { "type": "string" }
                }
            }
        }));
        tools.push(json!({
            "name": "vault.probe",
            "description": "网络健康探测、AI Provider 连通性测试或域锁定只读凭据探活（零新增网络出口）",
            "annotations": {
                "title": "Probe Network, AI Provider, or Credential Health",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "mode": { "type": "string", "enum": ["network_health", "ai_provider", "credential_health"] },
                    "url": { "type": "string" },
                    "provider_id": { "type": "string" },
                    "entity_id": { "type": "string" },
                    "secret_kind": { "type": "string", "enum": ["password", "api_key", "oauth_token"] },
                    "method": { "type": "string", "enum": ["GET", "HEAD"] },
                    "timeout_ms": { "type": "integer", "minimum": 1000, "maximum": 15000 }
                }
            }
        }));
        tools.push(json!({
            "name": "vault.stage",
            "description": "幂等暂存变更提案（支持 idempotency_key 防重放，强制标定 mcp/ide 来源，严禁直写主表）",
            "annotations": {
                "title": "Idempotent Stage Proposal",
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["proposal"],
                "properties": {
                    "idempotency_key": { "type": "string" },
                    "source": { "type": "string", "enum": ["mcp", "ide"] },
                    "proposal": { "type": "object" }
                }
            }
        }));
        tools.push(json!({
            "name": "exec.cli",
            "description": "消费已批准 60s 盲句柄执行受控子进程（4 编码反回显清洗 + 锁屏强杀）",
            "annotations": {
                "title": "Execute Blind CLI",
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "required": ["handle_token", "program"],
                "properties": {
                    "handle_token": { "type": "string" },
                    "program": { "type": "string" },
                    "args": { "type": "array", "items": { "type": "string" } },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 30 }
                }
            }
        }));
        tools.push(json!({
            "name": "exec.http",
            "description": "域锁定 HTTPS 凭据注入代理（反 SSRF、禁 3xx、256 KiB 上限与 4 编码反回显）",
            "annotations": {
                "title": "Domain-Locked HTTP Proxy",
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "required": ["entity_id", "secret_kind", "url"],
                "properties": {
                    "entity_id": { "type": "string" },
                    "secret_kind": { "type": "string", "enum": ["password", "api_key", "oauth_token"] },
                    "method": { "type": "string" },
                    "url": { "type": "string" },
                    "header_name": { "type": "string" },
                    "header_prefix": { "type": "string" },
                    "body": { "type": "string" }
                }
            }
        }));
        tools.push(json!({
            "name": "auth.ephemeral",
            "description": "签发受限瞬时凭证（L3 仅返回当前 30s 6 位 TOTP 绝不暴露种子；L2 返回内存 dev_env 租约）",
            "annotations": {
                "title": "Issue Ephemeral Auth",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["kind"],
                "properties": {
                    "kind": { "type": "string", "enum": ["totp", "dev_env"] },
                    "entity_id": { "type": "string" },
                    "scope": { "type": "string" },
                    "ttl_secs": { "type": "integer", "minimum": 30, "maximum": 3600 }
                }
            }
        }));
        tools.push(json!({
            "name": "control.lease",
            "description": "多客户端隔离租约管理（issue / verify / list / revoke）",
            "annotations": {
                "title": "Manage Client Scoped Lease",
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["issue", "verify", "list", "revoke"] },
                    "lease_id": { "type": "string" },
                    "scope": { "type": "string" },
                    "delivery_level": { "type": "string", "enum": ["L1", "L2", "L3", "dev_env"] },
                    "ttl_secs": { "type": "integer", "minimum": 30, "maximum": 3600 }
                }
            }
        }));
        tools.push(json!({
            "name": "vault.browser_autofill",
            "description": "零暴露 AI 浏览器代登：经桌面端人工显式审批与真域名防钓鱼核验后，由伴生扩展直接填入浏览器，AI 永不接触明文凭据",
            "annotations": {
                "title": "Zero-Exposure Browser Autofill",
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "required": ["target_url"],
                "properties": {
                    "target_url": { "type": "string" },
                    "intent": { "type": "string", "enum": ["login", "username_only", "password_only", "totp_only"] },
                    "entity_id": { "type": "string" },
                    "wait_timeout_secs": { "type": "integer", "minimum": 1, "maximum": 120 }
                }
            }
        }));
    }

    if profile == McpClientProfile::AdminCurator {
        tools.push(json!({
            "name": "session.register",
            "description": "四阶段自动化注册与补档事务机（prepare / wait_otp / backfill / abort）",
            "annotations": {
                "title": "Automated Registration Session",
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["prepare", "wait_otp", "backfill", "abort"] },
                    "session_id": { "type": "string" },
                    "platform_name": { "type": "string" },
                    "platform_domain": { "type": "string" },
                    "email_entity_id": { "type": "string" },
                    "burn_on_miss": { "type": "boolean" },
                    "account_handle": { "type": "string" },
                    "totp_secret": { "type": "string" },
                    "recovery_codes": { "type": "string" },
                    "api_key": { "type": "string" },
                    "expires_at": { "type": "string" },
                    "notes": { "type": "string" }
                }
            }
        }));
    }

    tools.push(json!({
        "name": "policy.query",
        "description": "查询平台安全/轮换/注册政策合并视图（list/get/list_impacted/refresh_diff/set_user_override），官方事实与用户覆写物理分层",
        "annotations": {
            "title": "Query or Update Platform Policies",
            "readOnlyHint": false,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": true
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["list", "get", "list_impacted", "refresh_diff", "set_user_override"]
                },
                "platform_id": { "type": "string" },
                "domain": { "type": "string" },
                "overrides": { "type": "object" },
                "merge": { "type": "boolean" },
                "candidates": { "type": "array" }
            }
        }
    }));

    tools.push(json!({
        "name": "control.provider",
        "description": "查询 AI Provider 状态、今日 Token 预算余量与最近 ai_traces；仅 admin_curator 可切换默认 Provider",
        "annotations": {
            "title": "Inspect or Switch AI Provider",
            "readOnlyHint": false,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": { "type": "string", "enum": ["list", "status", "set_default"] },
                "provider_id": { "type": "string" },
                "trace_limit": { "type": "integer", "minimum": 1, "maximum": 50 }
            }
        }
    }));

    tools.push(json!({
        "name": "control.capabilities",
        "description": "查询当前客户端有效 Profile、可用工具集、交付等级与宿主控制面状态",
        "annotations": {
            "title": "Inspect Client Capabilities",
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        },
        "inputSchema": {
            "type": "object",
            "properties": {}
        }
    }));

    json!({ "tools": tools })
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

fn boundary_locked_profile_id(boundary: Option<&super::McpSessionBoundary>) -> Option<&str> {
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
    boundary: Option<&super::McpSessionBoundary>,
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
fn ensure_entity_visible_in_locked_profile<P: McpVaultProvider>(
    provider: &P,
    boundary: Option<&super::McpSessionBoundary>,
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

fn ensure_argument_entities_visible_in_locked_profile<P: McpVaultProvider>(
    provider: &P,
    boundary: Option<&super::McpSessionBoundary>,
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

fn session_scoped_entities_summary<P: McpVaultProvider>(
    provider: &P,
    boundary: Option<&super::McpSessionBoundary>,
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
        "tools/call" => {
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
                            let cred_fp = compute_credential_sha256_12(secret.as_str());
                            let resp = http_proxy::execute_domain_locked_http(
                                method,
                                url,
                                &allowed_domains,
                                header_name,
                                header_prefix,
                                &secret,
                                body,
                                &active_otps,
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
        "coding_shield/resolve_env" => {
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
                let parsed = match super::parse_av_pointer(pointer_raw) {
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
        _ => jsonrpc_err(
            id,
            -32601,
            &IpcError::invalid_argument(format!("不支持的 MCP 方法: {method}")),
        ),
    }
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

fn parse_wait_for_approval_blind_handle_request(line: &str) -> Option<(Value, Value)> {
    let req: Value = serde_json::from_str(line).ok()?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::entities::{
        Actor, EntityAttributes, PlatformAccountAttributes, PlatformAccountStatus, SecretRef,
        ServiceType,
    };
    use crate::core::storage::keys::VaultKeys;
    use crate::ipc::{
        AllowedMetadataFieldPath, MetadataPatchValue, StagingAction, StagingEntityItem,
        StagingFieldPatch, StagingFieldPatchOp, StagingPayload, UpsertEntityRequest,
    };

    struct MaskingResetGuard;
    impl Drop for MaskingResetGuard {
        fn drop(&mut self) {
            let _ = crate::commands_ch02::set_masking_mode_inner(
                crate::commands_ch02::V6MaskingMode::Balanced,
            );
        }
    }

    fn temp_vault_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_mcp_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    fn seed_platform_account(runtime: &VaultRuntime, display_name: &str, password_plain: &str) -> String {
        runtime
            .with_session(|session| {
                let pwd_blob = session
                    .cold
                    .put(password_plain.as_bytes(), Some("text/plain"))
                    .map_err(IpcError::storage)?;
                let ent = repo::upsert_entity_with_pwd_hmac(
                    &session.db,
                    &session.cold,
                    &UpsertEntityRequest {
                        id: None,
                        display_name: display_name.to_string(),
                        region_code: None,
                        group_ids: Vec::new(),
                        status: None,
                        tags: vec!["prod".to_string()],
                        attributes: EntityAttributes::PlatformAccount(PlatformAccountAttributes {
                            platform_name: "ExampleCloud".to_string(),
                            service_type: ServiceType::SocialCustom,
                            login_url: Some("https://login.example.com".to_string()),
                            login_method: None,
                            primary_email_id: None,
                            handle: Some("ops@example.com".to_string()),
                            password_ref: Some(SecretRef {
                                kind: SecretKind::Password,
                                cold_blob_id: pwd_blob.blob_id,
                                hint: Some("prod".to_string()),
                            }),
                            password_hint: Some("prod".to_string()),
                            totp_secret_ref: None,
                            backup_codes_ref: None,
                            security_questions: Vec::new(),
                            registration_identity_id: None,
                            registration_address_snapshot: None,
                            registration_postal_code: None,
                            registration_ip_snapshot_id: None,
                            registered_at: None,
                            container_id: None,
                            status: Some(PlatformAccountStatus::Active),
                            subscription: None,
                            session_state_ref: None,
                            cookie_ttl_summary: None,
                            notes: Some("password is InlineLeakSecret#99 and otp 618294".to_string()),
                        }),
                        change_source: None,
                        note: None,
                    },
                    &session.pwd_hmac,
                )?;
                Ok(ent.id)
            })
            .unwrap()
    }

    #[test]
    fn mcp_default_disabled_whitelist_locked_and_full_masking_gates() {
        let dir = temp_vault_dir("gates");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let mgr = McpHostManager::new();
        let provider = VaultRuntimeMcpProvider::new(&runtime);
        let now_ms = 1_762_000_000_000;

        // 1) 默认关闭态拒绝 initialize
        let mut session = None;
        let disabled_resp = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"client_id":"c1","handshake_token":"bad"}}"#,
            now_ms,
        );
        assert_eq!(disabled_resp["error"]["data"]["detail"], "MCP_HOST_DISABLED");

        // 2) 启用后未白名单客户端返 MCP_CLIENT_NOT_WHITELISTED
        mgr.set_enabled(true, now_ms);
        let unauth_resp = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"client_id":"rogue","handshake_token":"nope"}}"#,
            now_ms,
        );
        assert_eq!(
            unauth_resp["error"]["data"]["detail"],
            "MCP_CLIENT_NOT_WHITELISTED"
        );

        // 3) V6MaskingMode::Full 下拦截并返 PRIVACY_MASK_BLOCKED
        let (_, token) = mgr
            .add_whitelisted_client("claude-code", "Claude Code Local", now_ms)
            .unwrap();
        {
            let _reset = MaskingResetGuard;
            crate::commands_ch02::set_masking_mode_inner(
                crate::commands_ch02::V6MaskingMode::Full,
            )
            .unwrap();
            let req = json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "initialize",
                "params": { "client_id": "claude-code", "handshake_token": token.as_str() }
            })
            .to_string();
            let mask_resp = handle_mcp_jsonrpc_line(&mgr, &provider, &mut session, &req, now_ms);
            assert_eq!(mask_resp["error"]["data"]["ipc_code"], "validation_failed");
            assert!(mask_resp["error"]["data"]["detail"]
                .as_str()
                .unwrap_or_default()
                .contains("PRIVACY_MASK_BLOCKED"));
        }

        // 4) 锁态返 crypto_locked
        runtime.lock();
        let req = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "initialize",
            "params": { "client_id": "claude-code", "handshake_token": token.as_str() }
        })
        .to_string();
        let locked_resp = handle_mcp_jsonrpc_line(&mgr, &provider, &mut session, &req, now_ms);
        assert_eq!(locked_resp["error"]["data"]["ipc_code"], "crypto_locked");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_mail_zero_permission_and_propose_change_single_queue_and_stdio_loop() {
        let dir = temp_vault_dir("mail_and_propose");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let entity_id = seed_platform_account(&runtime, "ProdCloud", "VaultMasterSecret!2026");

        let mgr = McpHostManager::new();
        let now_ms = 1_762_000_000_000;
        mgr.set_enabled(true, now_ms);
        let (_, token) = mgr
            .add_whitelisted_client("local-agent", "Local Agent", now_ms)
            .unwrap();

        struct OtpInjectingProvider<'a> {
            inner: VaultRuntimeMcpProvider<'a>,
        }
        impl<'a> McpVaultProvider for OtpInjectingProvider<'a> {
            fn is_unlocked(&self) -> bool {
                self.inner.is_unlocked()
            }
            fn assert_not_full_masking(&self) -> Result<(), IpcError> {
                self.inner.assert_not_full_masking()
            }
            fn list_entities_summary(&self, limit: u32) -> Result<Value, IpcError> {
                self.inner.list_entities_summary(limit)
            }
            fn get_entity_metadata(&self, entity_id: &str) -> Result<Value, IpcError> {
                self.inner.get_entity_metadata(entity_id)
            }
            fn check_risk_propagation(&self, entity_id: &str) -> Result<Value, IpcError> {
                self.inner.check_risk_propagation(entity_id)
            }
            fn propose_change(&self, request: CreateStagingProposalRequest) -> Result<Value, IpcError> {
                self.inner.propose_change(request)
            }
            fn resolve_entity_label_for_blind_handle(&self, entity_id: &str) -> Result<String, IpcError> {
                self.inner.resolve_entity_label_for_blind_handle(entity_id)
            }
            fn active_mail_otps(&self) -> Vec<Zeroizing<String>> {
                vec![Zeroizing::new("618294".to_string())]
            }
        }

        let provider = OtpInjectingProvider {
            inner: VaultRuntimeMcpProvider::new(&runtime),
        };

        // 通过 run_mcp_stdio_loop 执行多帧往返（initialize + tools/list + mail 零权限拦截 + get_entity_metadata + propose_change）
        let proposal = CreateStagingProposalRequest {
            source: StagingSource::Ide, // 故意传 Ide，内核必须强制覆盖为 Mcp
            actor: Actor::Agent,
            action: StagingAction::Update,
            target_entity_id: None,
            expected_target_revision: None,
            diff_summary: None,
            payload: StagingPayload {
                entity_items: vec![StagingEntityItem {
                    item_id: "mcp_item_1".to_string(),
                    action: StagingAction::Update,
                    target_entity_id: Some(entity_id.clone()),
                    expected_target_revision: Some("rev_1".to_string()),
                    entity_type: EntityType::PlatformAccount,
                    display_name: None,
                    region_code: None,
                    group_ids: Vec::new(),
                    status: None,
                    tags: Vec::new(),
                    attributes: None,
                    field_patches: vec![StagingFieldPatch {
                        field_path: AllowedMetadataFieldPath::AttributesNotes,
                        op: StagingFieldPatchOp::Set,
                        value: Some(MetadataPatchValue::Text(
                            "Updated via staging queue only".to_string(),
                        )),
                    }],
                    cold_blob_refs: Vec::new(),
                }],
                edge_items: Vec::new(),
                note: Some("MCP 建议更新备注".to_string()),
            },
        };

        let frames = [
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "client_id": "local-agent", "handshake_token": token.as_str() }
            }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "vault.get_entity_metadata", "arguments": { "table": "mail_messages", "entity_id": "m1" } }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "vault.get_entity_metadata", "arguments": { "entity_id": entity_id } }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "vault.propose_change", "arguments": { "proposal": proposal } }
            }),
        ];
        let mut input = String::new();
        for f in &frames {
            input.push_str(&f.to_string());
            input.push('\n');
        }
        let mut cursor = std::io::Cursor::new(input.into_bytes());
        let mut out = Vec::new();
        let count = run_mcp_stdio_loop(&mut cursor, &mut out, &mgr, &provider).unwrap();
        assert_eq!(count, 5);

        let lines: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 5);
        assert_eq!(lines[0]["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
        assert_eq!(lines[1]["result"]["tools"].as_array().unwrap().len(), 18);
        // 帧 3：mail_messages 零权限硬拦截
        assert_eq!(lines[2]["error"]["data"]["detail"], "MCP_MAIL_ZERO_PERMISSION");
        // 帧 4：元数据返回且活跃 OTP 618294 与内联密料 InlineLeakSecret#99 均被气闸抹除
        let meta_str = lines[3]["result"].to_string();
        assert!(!meta_str.contains("618294"));
        assert!(!meta_str.contains("InlineLeakSecret#99"));
        assert!(!meta_str.contains("VaultMasterSecret!2026"));
        assert!(meta_str.contains("[REDACTED:MAIL_OTP]"));
        // 帧 5：propose_change 强制 source = "mcp" 入队，且主表 entities 未被直改
        assert_eq!(lines[4]["result"]["content"][0]["json"]["source"], "mcp");
        assert_eq!(lines[4]["result"]["content"][0]["json"]["status"], "pending");

        let detail = runtime
            .with_session(|session| Ok(repo::get_entity(&session.db, &entity_id)?))
            .unwrap();
        assert_eq!(detail.entity.display_name, "ProdCloud");
        let detail_json = serde_json::to_string(&detail.entity.attributes).unwrap();
        assert!(!detail_json.contains("Updated via staging queue only"));

        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_blind_handle_lifecycle_airlock_redaction_replay_expiry_lock_and_shell_block() {
        let dir = temp_vault_dir("blind_exec");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let secret_plain = "SuperBlindSecret-Token-778899!";
        let entity_id = seed_platform_account(&runtime, "ApiTarget", secret_plain);

        let mgr = McpHostManager::new();
        let now_ms = 1_762_000_000_000;
        mgr.set_enabled(true, now_ms);
        let (_, client_token) = mgr
            .add_whitelisted_client("cli-agent", "CLI Agent", now_ms)
            .unwrap();
        let provider = VaultRuntimeMcpProvider::new(&runtime);

        // 1) Shell 解释器（cmd.exe / powershell / sh）必被硬拒
        for shell in ["cmd.exe", "powershell.exe", "/bin/sh", "C:\\Windows\\System32\\cmd.exe"] {
            let err = blind_exec::validate_allowed_program(shell).unwrap_err();
            assert_eq!(err.code, IpcErrorCode::Forbidden);
            assert_eq!(err.detail.as_deref(), Some("MCP_BLIND_EXEC_SHELL_FORBIDDEN"));
        }

        // 2) 未经人工批准的伪造句柄必被拒
        let fake_handle = format!("avh_{}", "a".repeat(64));
        let unapproved = mgr.consume_blind_handle(&fake_handle, "cli-agent", "node", now_ms);
        assert_eq!(unapproved.unwrap_err().code, IpcErrorCode::Forbidden);

        // 3) 经 MCP 协议申请盲句柄 -> 桌面端人工批准 -> 执行非 Shell 子进程故意打印环境变量 -> 回显被 airlock 抹除
        let mut session = None;
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "client_id": "cli-agent", "handshake_token": client_token.as_str() }
        })
        .to_string();
        let init_resp = handle_mcp_jsonrpc_line(&mgr, &provider, &mut session, &init_req, now_ms);
        assert!(init_resp.get("result").is_some());

        let req_blind = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "vault.request_blind_handle",
                "arguments": {
                    "entity_id": entity_id,
                    "secret_kind": "password",
                    "env_var_name": "AV_TEST_BLIND_SECRET",
                    "allowed_program": "node",
                    "action_summary": "测试盲句柄环境变量注入"
                }
            }
        })
        .to_string();
        let pending_resp = handle_mcp_jsonrpc_line(&mgr, &provider, &mut session, &req_blind, now_ms);
        let request_id = pending_resp["result"]["content"][0]["json"]["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(
            pending_resp["result"]["content"][0]["json"]["status"],
            "pending_approval"
        );

        let approved = mgr
            .resolve_pending_auth(&request_id, true, Some(60), now_ms)
            .unwrap();
        assert!(approved.approved);
        let receipt = approved.blind_handle.unwrap();
        assert!(receipt.handle_token.starts_with("avh_"));

        // 消费并执行 node 子进程故意回显环境变量
        let record = mgr
            .consume_blind_handle(&receipt.handle_token, "cli-agent", "node", now_ms + 1_000)
            .unwrap();
        let secret_val = runtime
            .with_session(|session| {
                blind_exec::resolve_entity_secret_for_blind_exec(
                    &session.db,
                    &session.cold,
                    &record.entity_id,
                    &record.secret_kind,
                )
            })
            .unwrap();
        let exec_res = blind_exec::execute_blind_command(
            &record.allowed_program,
            &[
                "-e".to_string(),
                "process.stdout.write('LEAK=' + process.env.AV_TEST_BLIND_SECRET)".to_string(),
            ],
            &record.env_var_name,
            &secret_val,
            &[],
            10,
            now_ms + 1_000,
        )
        .unwrap();
        assert_eq!(exec_res.exit_code, 0);
        assert!(!exec_res.stdout.contains(secret_plain));
        assert!(
            exec_res.stdout.contains("[REDACTED:SECRET]"),
            "stdout 应把故意打印的密料抹除为 [REDACTED:SECRET]，实际: {}",
            exec_res.stdout
        );
        assert!(exec_res.redacted_count >= 1);

        // 4) 二次重放必拒
        let replay_err = mgr
            .consume_blind_handle(&receipt.handle_token, "cli-agent", "node", now_ms + 2_000)
            .unwrap_err();
        assert_eq!(replay_err.code, IpcErrorCode::Forbidden);

        // 5) 超 60s 过期必拒
        let pending2 = mgr
            .enqueue_pending_auth(
                "cli-agent",
                "CLI Agent",
                &entity_id,
                "ApiTarget",
                SecretKind::Password,
                "AV_TEST_BLIND_SECRET",
                "node",
                "测试过期",
                now_ms,
            )
            .unwrap();
        let approved2 = mgr
            .resolve_pending_auth(&pending2.request_id, true, Some(60), now_ms)
            .unwrap();
        let handle2 = approved2.blind_handle.unwrap().handle_token;
        let expired_err = mgr
            .consume_blind_handle(&handle2, "cli-agent", "node", now_ms + 61_000)
            .unwrap_err();
        assert_eq!(expired_err.code, IpcErrorCode::Forbidden);

        // 6) VaultRuntime::lock() 联动全局停止后句柄即刻失效
        let global_mgr = crate::core::mcp_server::global_mcp_host_manager();
        global_mgr.set_enabled(true, now_ms);
        let pending3 = global_mgr
            .enqueue_pending_auth(
                "cli-agent",
                "CLI Agent",
                &entity_id,
                "ApiTarget",
                SecretKind::Password,
                "AV_TEST_BLIND_SECRET",
                "node",
                "测试锁屏销毁",
                now_ms,
            )
            .unwrap();
        let handle3 = global_mgr
            .resolve_pending_auth(&pending3.request_id, true, Some(60), now_ms)
            .unwrap()
            .blind_handle
            .unwrap()
            .handle_token;
        runtime.lock();
        assert!(!global_mgr.is_enabled());
        let after_lock_err = global_mgr
            .consume_blind_handle(&handle3, "cli-agent", "node", now_ms + 1_000)
            .unwrap_err();
        assert_eq!(after_lock_err.code, IpcErrorCode::Forbidden);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_2026_tool_annotations_and_profile_least_privilege() {
        let dir = temp_vault_dir("r4_7_annotations_profile");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let entity_id = seed_platform_account(&runtime, "AuditTarget", "AuditSecret!2026");

        let mgr = McpHostManager::new();
        let now_ms = 1_762_000_000_000;
        mgr.set_enabled(true, now_ms);

        let (dev_dto, dev_token) = mgr
            .add_whitelisted_client_with_profile(
                "dev-client",
                "Dev Client",
                McpClientProfile::DevBlindExec,
                now_ms,
            )
            .unwrap();
        assert_eq!(dev_dto.profile, McpClientProfile::DevBlindExec);

        let (ro_dto, ro_token) = mgr
            .add_whitelisted_client_with_profile(
                "audit-client",
                "Audit Client",
                McpClientProfile::ReadonlyAudit,
                now_ms,
            )
            .unwrap();
        assert_eq!(ro_dto.profile, McpClientProfile::ReadonlyAudit);

        let provider = VaultRuntimeMcpProvider::new(&runtime);

        // 1) DevBlindExec 看到全部 5 工具且精确携带 MCP 2026 ToolAnnotations 四维布尔值
        let mut dev_session = None;
        let dev_init = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut dev_session,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "client_id": "dev-client", "handshake_token": dev_token.as_str() }
            })
            .to_string(),
            now_ms,
        );
        assert_eq!(
            dev_init["result"]["authenticatedClient"]["profile"],
            "dev_blind_exec"
        );

        let dev_list = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut dev_session,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            now_ms,
        );
        let dev_tools = dev_list["result"]["tools"].as_array().unwrap();
        assert_eq!(dev_tools.len(), 18);

        let expected_annotations: &[(&str, bool, bool, bool, bool)] = &[
            ("vault.list_entities_summary", true, false, true, false),
            ("vault.get_entity_metadata", true, false, true, false),
            ("vault.check_risk_propagation", true, false, true, false),
            ("vault.propose_change", false, false, false, false),
            ("vault.request_blind_handle", false, true, false, true),
        ];
        for (idx, (name, ro, destr, idemp, open_w)) in expected_annotations.iter().enumerate() {
            let tool = &dev_tools[idx];
            assert_eq!(tool["name"], *name);
            let ann = &tool["annotations"];
            assert!(ann["title"].as_str().map(|s| !s.is_empty()).unwrap_or(false));
            assert_eq!(ann["readOnlyHint"], *ro, "readOnlyHint mismatch for {name}");
            assert_eq!(
                ann["destructiveHint"], *destr,
                "destructiveHint mismatch for {name}"
            );
            assert_eq!(
                ann["idempotentHint"], *idemp,
                "idempotentHint mismatch for {name}"
            );
            assert_eq!(
                ann["openWorldHint"], *open_w,
                "openWorldHint mismatch for {name}"
            );
        }

        // 2) ReadonlyAudit 客户端 tools/list 仅返回 4 个只读工具（含 control.capabilities）
        let mut ro_session = None;
        let ro_init = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut ro_session,
            &json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "initialize",
                "params": { "client_id": "audit-client", "handshake_token": ro_token.as_str() }
            })
            .to_string(),
            now_ms,
        );
        assert_eq!(
            ro_init["result"]["authenticatedClient"]["profile"],
            "readonly_audit"
        );

        let ro_list = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut ro_session,
            r#"{"jsonrpc":"2.0","id":11,"method":"tools/list"}"#,
            now_ms,
        );
        let ro_names: Vec<&str> = ro_list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(
            ro_names,
            vec![
                "vault.list_entities_summary",
                "vault.get_entity_metadata",
                "vault.check_risk_propagation",
                "vault.query",
                "vault.compile",
                "policy.query",
                "control.provider",
                "control.capabilities",
            ]
        );

        // 3) ReadonlyAudit 强行调用 propose_change / request_blind_handle 均返 Forbidden(MCP_PROFILE_FORBIDDEN)
        let forbidden_propose = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut ro_session,
            &json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": { "name": "vault.propose_change", "arguments": { "proposal": {} } }
            })
            .to_string(),
            now_ms,
        );
        assert_eq!(forbidden_propose["error"]["data"]["ipc_code"], "forbidden");
        assert_eq!(
            forbidden_propose["error"]["data"]["detail"],
            "MCP_PROFILE_FORBIDDEN"
        );

        let forbidden_blind = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut ro_session,
            &json!({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "vault.request_blind_handle",
                    "arguments": {
                        "entity_id": entity_id,
                        "secret_kind": "password",
                        "env_var_name": "AV_RO_FORBIDDEN",
                        "allowed_program": "node"
                    }
                }
            })
            .to_string(),
            now_ms,
        );
        assert_eq!(forbidden_blind["error"]["data"]["ipc_code"], "forbidden");
        assert_eq!(
            forbidden_blind["error"]["data"]["detail"],
            "MCP_PROFILE_FORBIDDEN"
        );

        // 3b) R4-11 P0 回归：ReadonlyAudit 直接调用 vault.stage / vault.scan / vault.probe 必须全部返回 MCP_PROFILE_FORBIDDEN
        for (idx, forbidden_tool) in ["vault.stage", "vault.scan", "vault.probe"].iter().enumerate() {
            let resp = handle_mcp_jsonrpc_line(
                &mgr,
                &provider,
                &mut ro_session,
                &json!({
                    "jsonrpc": "2.0",
                    "id": 14 + idx,
                    "method": "tools/call",
                    "params": { "name": forbidden_tool, "arguments": {} }
                })
                .to_string(),
                now_ms,
            );
            assert_eq!(
                resp["error"]["data"]["ipc_code"], "forbidden",
                "expected forbidden for {forbidden_tool}"
            );
            assert_eq!(
                resp["error"]["data"]["detail"], "MCP_PROFILE_FORBIDDEN",
                "expected MCP_PROFILE_FORBIDDEN for {forbidden_tool}"
            );
        }

        // 4) ReadonlyAudit 正常调用只读工具仍放行
        let allowed_summary = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut ro_session,
            r#"{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"vault.list_entities_summary","arguments":{"limit":10}}}"#,
            now_ms,
        );
        assert!(allowed_summary.get("error").is_none());
        assert_eq!(allowed_summary["result"]["isError"], false);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_remove_client_revokes_pending_auth_and_active_blind_handles() {
        let mgr = McpHostManager::new();
        let now_ms = 1_762_000_000_000;
        mgr.set_enabled(true, now_ms);

        mgr.add_whitelisted_client_with_profile(
            "victim-agent",
            "Victim Agent",
            McpClientProfile::DevBlindExec,
            now_ms,
        )
        .unwrap();
        mgr.add_whitelisted_client_with_profile(
            "survivor-agent",
            "Survivor Agent",
            McpClientProfile::DevBlindExec,
            now_ms,
        )
        .unwrap();

        // 为 victim-agent 入队 2 条待审：1 条保持挂起，1 条批准签发 60s 盲句柄
        let victim_pending_kept = mgr
            .enqueue_pending_auth(
                "victim-agent",
                "Victim Agent",
                "ent-1",
                "Target 1",
                SecretKind::ApiKey,
                "AV_VICTIM_PENDING",
                "node",
                "挂起待吊销",
                now_ms,
            )
            .unwrap();
        let victim_to_approve = mgr
            .enqueue_pending_auth(
                "victim-agent",
                "Victim Agent",
                "ent-1",
                "Target 1",
                SecretKind::ApiKey,
                "AV_VICTIM_HANDLE",
                "node",
                "活跃句柄待吊销",
                now_ms,
            )
            .unwrap();
        let victim_handle = mgr
            .resolve_pending_auth(&victim_to_approve.request_id, true, Some(60), now_ms)
            .unwrap()
            .blind_handle
            .unwrap()
            .handle_token;

        // 为 survivor-agent 也签发 1 条活跃句柄，确保移除 victim 不会误伤其他客户端
        let survivor_to_approve = mgr
            .enqueue_pending_auth(
                "survivor-agent",
                "Survivor Agent",
                "ent-2",
                "Target 2",
                SecretKind::ApiKey,
                "AV_SURVIVOR_HANDLE",
                "node",
                "幸存客户端句柄",
                now_ms,
            )
            .unwrap();
        let survivor_handle = mgr
            .resolve_pending_auth(&survivor_to_approve.request_id, true, Some(60), now_ms)
            .unwrap()
            .blind_handle
            .unwrap()
            .handle_token;

        assert_eq!(mgr.list_pending_auth(now_ms).len(), 1);
        assert_eq!(mgr.status(false, now_ms).active_blind_handles_count, 2);

        // 移除 victim-agent：瞬间同步吊销其挂起授权与活跃盲句柄
        mgr.remove_whitelisted_client("victim-agent", now_ms + 500)
            .unwrap();

        assert!(
            mgr.list_pending_auth(now_ms + 500)
                .iter()
                .all(|p| p.request_id != victim_pending_kept.request_id),
            "victim pending auth must be revoked"
        );
        assert_eq!(mgr.status(false, now_ms + 500).active_blind_handles_count, 1);

        let revoked_err = mgr
            .consume_blind_handle(&victim_handle, "victim-agent", "node", now_ms + 600)
            .unwrap_err();
        assert_eq!(revoked_err.code, IpcErrorCode::Forbidden);
        assert_eq!(
            revoked_err.detail.as_deref(),
            Some("MCP_BLIND_HANDLE_INVALID_OR_EXPIRED")
        );

        // 审计日志记录了同步吊销计数
        let status = mgr.status(false, now_ms + 600);
        assert!(
            status.recent_audit.iter().any(|e| {
                e.action == "whitelist_remove"
                    && e.client_id == "victim-agent"
                    && e.detail.contains("pending_auth=1")
                    && e.detail.contains("blind_handles=1")
            }),
            "audit should record lifecycle revocation counts"
        );

        // survivor-agent 的句柄依然完好可消费
        let survivor_rec = mgr
            .consume_blind_handle(&survivor_handle, "survivor-agent", "node", now_ms + 700)
            .unwrap();
        assert_eq!(survivor_rec.client_id, "survivor-agent");
    }

    #[test]
    fn mcp_2026_07_28_governance_and_token_passthrough_block() {
        struct GovProvider;
        impl McpVaultProvider for GovProvider {
            fn is_unlocked(&self) -> bool { true }
            fn assert_not_full_masking(&self) -> Result<(), IpcError> { Ok(()) }
            fn list_entities_summary(&self, _limit: u32) -> Result<Value, IpcError> { Ok(json!([])) }
            fn get_entity_metadata(&self, _entity_id: &str) -> Result<Value, IpcError> { Ok(json!({})) }
            fn check_risk_propagation(&self, _entity_id: &str) -> Result<Value, IpcError> { Ok(json!({})) }
            fn propose_change(&self, _req: CreateStagingProposalRequest) -> Result<Value, IpcError> { Ok(json!({})) }
            fn resolve_entity_label_for_blind_handle(&self, _entity_id: &str) -> Result<String, IpcError> { Ok("demo".into()) }
            fn active_mail_otps(&self) -> Vec<Zeroizing<String>> { Vec::new() }
        }

        let mgr = McpHostManager::new();
        let now_ms = 1_790_000_000_000i64;
        mgr.set_enabled(true, now_ms);
        let (_dto, token) = mgr
            .add_whitelisted_client("gov-agent", "Governance Agent", now_ms)
            .unwrap();
        let provider = GovProvider;

        let req_lines = format!(
            "{}\n{}\n",
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "client_id": "gov-agent",
                    "handshake_token": token.as_str()
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "vault.list_entities_summary",
                    "arguments": {
                        "headers": { "Authorization": "Bearer upstream-leaked-jwt" }
                    }
                }
            })
        );
        let mut cursor = std::io::Cursor::new(req_lines.as_bytes());
        let mut out = Vec::new();
        run_mcp_stdio_loop(&mut cursor, &mut out, &mgr, &provider).unwrap();
        let lines: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["result"]["protocolVersion"], "2026-07-28");
        assert_eq!(
            lines[0]["result"]["securityGovernance"]["tokenPassthroughForbidden"],
            true
        );
        assert_eq!(
            lines[1]["error"]["data"]["detail"],
            "MCP_TOKEN_PASSTHROUGH_FORBIDDEN"
        );
    }

    #[test]
    fn mcp_adv14_bound_session_isolates_six_query_modes_summary_and_metadata() {
        let dir = temp_vault_dir("adv14_bound_scope");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let now_ms = 1_800_000_000_000i64;
        let stale_ms = now_ms - 200 * 86_400_000i64;
        let a_id = seed_platform_account(&runtime, "Work Alpha", "AlphaSecret!2026");
        let b_id = seed_platform_account(&runtime, "Personal SecretBank", "BetaSecret!2026");
        runtime
            .with_session(|session| {
                let conn = session.db.conn();
                conn.execute(
                    "UPDATE entities SET profile_id = 'prf_work', status = 'banned', \
                     attributes_json = json_set(attributes_json, \
                       '$.subscription', json('{\"plan\":\"Pro\",\"amount_minor\":1250,\"currency\":\"USD\",\"cycle\":\"monthly\"}'), \
                       '$.totp_secret_ref', json('{\"kind\":\"totp_secret\",\"cold_blob_id\":\"blob_a_totp\"}'), \
                       '$.backup_codes_ref', json('{\"kind\":\"backup_codes\",\"cold_blob_id\":\"blob_a_backup\"}')) \
                     WHERE id = ?1;",
                    rusqlite::params![a_id.as_str()],
                )
                .map_err(|e| IpcError::storage(e.to_string()))?;
                conn.execute(
                    "UPDATE entities SET profile_id = 'prf_personal', updated_at = ?1, \
                     attributes_json = json_set(attributes_json, \
                       '$.subscription', json('{\"plan\":\"PrivateBankPlan\",\"amount_minor\":9900,\"currency\":\"EUR\",\"cycle\":\"yearly\"}')) \
                     WHERE id = ?2;",
                    rusqlite::params![stale_ms, b_id.as_str()],
                )
                .map_err(|e| IpcError::storage(e.to_string()))?;
                conn.execute(
                    "INSERT INTO edges (id, from_entity_id, to_entity_id, relation, created_at) \
                     VALUES ('edge_adv14_cross', ?1, ?2, 'owns', ?3);",
                    rusqlite::params![a_id.as_str(), b_id.as_str(), now_ms],
                )
                .map_err(|e| IpcError::storage(e.to_string()))?;
                Ok(())
            })
            .unwrap();

        let mgr = McpHostManager::new();
        mgr.set_enabled(true, now_ms);
        let (_dto, token) = mgr
            .add_whitelisted_client_with_profile(
                "bound-a",
                "Bound A",
                McpClientProfile::DevBlindExec,
                now_ms,
            )
            .unwrap();
        mgr.bind_client_session_boundary("bound-a", Some("prf_work".to_string()), None)
            .unwrap();
        let provider = VaultRuntimeMcpProvider::new(&runtime);
        let mut session = None;
        let init = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "client_id": "bound-a", "handshake_token": token.as_str() }
            })
            .to_string(),
            now_ms,
        );
        assert_eq!(init["result"]["authenticatedClient"]["profile"], "dev_blind_exec");

        let call_tool = |session: &mut Option<AuthenticatedMcpClient>,
                         id: i64,
                         name: &str,
                         arguments: Value| {
            handle_mcp_jsonrpc_line(
                &mgr,
                &provider,
                session,
                &json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": arguments }
                })
                .to_string(),
                now_ms,
            )
        };

        let query_cases: Vec<(&str, Value)> = vec![
            ("entities", json!({ "mode": "entities" })),
            ("topology", json!({ "mode": "topology", "entity_id": a_id, "depth": 2 })),
            ("audit", json!({ "mode": "audit" })),
            ("billing", json!({ "mode": "billing" })),
            ("recovery", json!({ "mode": "recovery" })),
            (
                "rotation_impact",
                json!({ "mode": "rotation_impact", "entity_id": a_id }),
            ),
        ];
        for (idx, (mode, arguments)) in query_cases.into_iter().enumerate() {
            let resp = call_tool(&mut session, 10 + idx as i64, "vault.query", arguments);
            assert!(resp.get("error").is_none(), "mode={mode} resp={resp}");
            assert_eq!(resp["result"]["isError"], false, "mode={mode} resp={resp}");
            let payload = &resp["result"]["content"][0]["json"];
            let text = payload.to_string();
            assert!(
                !text.contains("Personal SecretBank") && !text.contains(&b_id),
                "mode={mode} leaked cross-profile metadata: {text}"
            );
            match mode {
                "entities" => {
                    assert_eq!(payload["count"], 1, "entities={payload}");
                    assert_eq!(payload["items"][0]["id"], a_id.as_str());
                }
                "topology" => {
                    assert_eq!(payload["entity_id"], a_id.as_str(), "topology={payload}");
                    assert_eq!(payload["node_count"], 1, "topology={payload}");
                }
                "audit" => {
                    assert_eq!(payload["total_entities"], 1, "audit={payload}");
                    assert_eq!(payload["stale_count"], 0, "audit={payload}");
                }
                "billing" => {
                    assert_eq!(payload["total_count"], 1, "billing={payload}");
                    assert!(text.contains("USD") && !text.contains("EUR"), "billing={payload}");
                }
                "recovery" => {
                    assert_eq!(payload["total_checked"], 1, "recovery={payload}");
                    assert_eq!(payload["gap_count"], 0, "recovery={payload}");
                }
                "rotation_impact" => {
                    assert_eq!(payload["entity_id"], a_id.as_str(), "rotation={payload}");
                    assert!(
                        payload["impacted_entities"]
                            .as_array()
                            .is_some_and(|ids| ids.iter().all(|id| id != &json!(b_id))),
                        "rotation={payload}"
                    );
                }
                _ => {}
            }
        }

        // 显式跨档案探测与跨档案实体查询均 fail-closed，不泄露 B 名称。
        let probe_profile = call_tool(
            &mut session,
            30,
            "vault.query",
            json!({ "mode": "entities", "profile_id": "prf_personal" }),
        );
        assert!(probe_profile.get("error").is_some(), "probe={probe_profile}");
        assert!(
            probe_profile["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .contains("SCOPE_VIOLATION"),
            "probe={probe_profile}"
        );
        let probe_topology = call_tool(
            &mut session,
            31,
            "vault.query",
            json!({ "mode": "topology", "entity_id": b_id }),
        );
        assert!(probe_topology.get("error").is_some(), "probe={probe_topology}");
        assert!(!probe_topology.to_string().contains("Personal SecretBank"));

        // 实体摘要：仅包含绑定档案 A 的实体
        let summary = call_tool(
            &mut session,
            40,
            "vault.list_entities_summary",
            json!({ "limit": 10 }),
        );
        assert!(summary.get("error").is_none(), "summary={summary}");
        let summary_payload = &summary["result"]["content"][0]["json"];
        assert_eq!(summary_payload["count"], 1, "summary={summary_payload}");
        assert_eq!(summary_payload["items"][0]["id"], a_id.as_str());
        assert!(!summary_payload.to_string().contains("Personal SecretBank"));

        // 实体元数据：A 可见，B 拒绝
        let meta_a = call_tool(
            &mut session,
            41,
            "vault.get_entity_metadata",
            json!({ "entity_id": a_id }),
        );
        assert!(meta_a.get("error").is_none(), "meta_a={meta_a}");
        assert_eq!(
            meta_a["result"]["content"][0]["json"]["display_name"],
            "Work Alpha"
        );
        let meta_b = call_tool(
            &mut session,
            42,
            "vault.get_entity_metadata",
            json!({ "entity_id": b_id }),
        );
        assert!(meta_b.get("error").is_some(), "meta_b should fail: {meta_b}");
        assert!(!meta_b.to_string().contains("Personal SecretBank"));

        // 风险传导：A 的报告过滤跨档案来源/受影响实体，B 本身不可查询
        let risk_a = call_tool(
            &mut session,
            43,
            "vault.check_risk_propagation",
            json!({ "entity_id": a_id }),
        );
        assert!(risk_a.get("error").is_none(), "risk_a={risk_a}");
        let risk_payload = &risk_a["result"]["content"][0]["json"];
        assert!(!risk_payload.to_string().contains(&b_id), "risk_a={risk_payload}");
        assert!(!risk_payload.to_string().contains("Personal SecretBank"));
        let risk_b = call_tool(
            &mut session,
            44,
            "vault.check_risk_propagation",
            json!({ "entity_id": b_id }),
        );
        assert!(risk_b.get("error").is_some(), "risk_b should fail: {risk_b}");
        assert!(!risk_b.to_string().contains("Personal SecretBank"));

        // 资源 av://env/bindings 的实体摘要同样按绑定档案过滤
        let env_res = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 45,
                "method": "resources/read",
                "params": { "uri": "av://env/bindings" }
            })
            .to_string(),
            now_ms,
        );
        assert!(env_res.get("error").is_none(), "env_res={env_res}");
        let env_text = env_res["result"]["contents"][0]["text"]
            .as_str()
            .unwrap_or_default();
        assert!(env_text.contains(&a_id), "env_bindings should include A: {env_text}");
        assert!(
            !env_text.contains("Personal SecretBank") && !env_text.contains(&b_id),
            "env_bindings leaked B: {env_text}"
        );

        let overview_res = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 46,
                "method": "resources/read",
                "params": { "uri": "av://vault/overview" }
            })
            .to_string(),
            now_ms,
        );
        assert!(overview_res.get("error").is_none(), "overview_res={overview_res}");
        let overview_text = overview_res["result"]["contents"][0]["text"]
            .as_str()
            .unwrap_or_default();
        let overview: Value = serde_json::from_str(overview_text).expect("overview json");
        assert_eq!(overview["entities_total"], 1, "overview={overview}");
        assert_eq!(overview["edges_total"], 0, "overview={overview}");
        assert_eq!(overview["pending_proposals"], 0, "overview={overview}");
        assert!(!overview_text.contains("Personal"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_coding_shield_resolve_env_rejects_ordinary_clients_and_missing_whitelist() {
        let dir = temp_vault_dir("p0b_resolve_env");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let entity_id = seed_platform_account(&runtime, "ShieldTarget", "ShieldSecret!2026");
        let now_ms = 1_800_000_000_500i64;
        let mgr = McpHostManager::new();
        mgr.set_enabled(true, now_ms);
        let provider = VaultRuntimeMcpProvider::new(&runtime);
        let pointer = format!("av://entity/{entity_id}/password");
        let resolve_frame = |id: i64| {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "coding_shield/resolve_env",
                "params": {
                    "bindings": [
                        { "env_var": "TARGET_SECRET", "pointer": pointer }
                    ]
                }
            })
            .to_string()
        };

        // 普通白名单客户端（只读审计 / 盲执行等）一律 MCP_PROFILE_FORBIDDEN + 审计
        for (idx, (client_id, profile)) in [
            ("ordinary-ro", McpClientProfile::ReadonlyAudit),
            ("ordinary-dev", McpClientProfile::DevBlindExec),
        ]
        .into_iter()
        .enumerate()
        {
            let (_dto, token) = mgr
                .add_whitelisted_client_with_profile(client_id, "Ordinary Client", profile, now_ms)
                .unwrap();
            let mut session = None;
            let init = handle_mcp_jsonrpc_line(
                &mgr,
                &provider,
                &mut session,
                &json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": { "client_id": client_id, "handshake_token": token.as_str() }
                })
                .to_string(),
                now_ms,
            );
            assert!(init.get("error").is_none(), "init={init}");
            let resp = handle_mcp_jsonrpc_line(
                &mgr,
                &provider,
                &mut session,
                &resolve_frame(2 + idx as i64),
                now_ms,
            );
            assert_eq!(
                resp["error"]["data"]["detail"], "MCP_PROFILE_FORBIDDEN",
                "resp={resp}"
            );
            assert_eq!(resp["error"]["code"], -32001, "resp={resp}");
            assert!(!resp.to_string().contains("ShieldSecret"));
            let status = mgr.status(false, now_ms + 5);
            assert!(
                status.recent_audit.iter().any(|e| {
                    e.client_id == client_id
                        && e.action == "coding_shield/resolve_env"
                        && e.outcome == "blocked"
                        && e.detail == "MCP_PROFILE_FORBIDDEN"
                }),
                "missing audit for {client_id}: {:?}",
                status.recent_audit
            );
        }

        // 专用 coding_shield:<tool_id> 客户端保留正常解析路径
        let (_dto, shield_token) = mgr
            .upsert_coding_shield_client("cursor", &[entity_id.clone()], now_ms)
            .unwrap();
        let mut shield_session = None;
        let shield_init = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut shield_session,
            &json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "initialize",
                "params": { "client_id": "coding_shield:cursor", "handshake_token": shield_token.as_str() }
            })
            .to_string(),
            now_ms,
        );
        assert!(shield_init.get("error").is_none(), "shield_init={shield_init}");
        let ok = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut shield_session,
            &resolve_frame(11),
            now_ms,
        );
        assert!(ok.get("error").is_none(), "dedicated resolve failed: {ok}");
        assert_eq!(ok["result"]["resolved"]["TARGET_SECRET"], "ShieldSecret!2026");
        assert_eq!(ok["result"]["count"], 1);

        // 多 tool 合并白名单 + 重启恢复后仍可正常解析
        let entity2 = seed_platform_account(&runtime, "ShieldTargetTwo", "ShieldSecretTwo!2026");
        let (_dto, rotated_token) = mgr
            .upsert_coding_shield_client("cursor", &[entity2.clone()], now_ms + 1)
            .unwrap();
        let merged = mgr
            .client_allowed_entity_ids("coding_shield:cursor")
            .expect("merged whitelist");
        assert!(
            merged.contains(&entity_id) && merged.contains(&entity2),
            "merged={merged:?}"
        );
        let persisted = mgr.export_persisted_whitelist();
        let restored = McpHostManager::new();
        restored.set_enabled(true, now_ms + 2);
        assert!(restored.load_persisted_whitelist(persisted) >= 1);
        assert!(restored.is_coding_shield_only_client("coding_shield:cursor"));
        assert_eq!(
            restored.client_allowed_entity_ids("coding_shield:cursor"),
            Some(merged)
        );
        let mut restored_session = None;
        let restored_init = handle_mcp_jsonrpc_line(
            &restored,
            &provider,
            &mut restored_session,
            &json!({
                "jsonrpc": "2.0",
                "id": 20,
                "method": "initialize",
                "params": { "client_id": "coding_shield:cursor", "handshake_token": rotated_token.as_str() }
            })
            .to_string(),
            now_ms + 2,
        );
        assert!(restored_init.get("error").is_none(), "restored_init={restored_init}");
        let multi_bindings = json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "coding_shield/resolve_env",
            "params": {
                "bindings": [
                    { "env_var": "ENTITY_ONE", "pointer": pointer },
                    { "env_var": "ENTITY_TWO", "pointer": format!("av://entity/{entity2}/password") }
                ]
            }
        })
        .to_string();
        let multi = handle_mcp_jsonrpc_line(
            &restored,
            &provider,
            &mut restored_session,
            &multi_bindings,
            now_ms + 2,
        );
        assert!(multi.get("error").is_none(), "multi resolve failed: {multi}");
        assert_eq!(multi["result"]["resolved"]["ENTITY_ONE"], "ShieldSecret!2026");
        assert_eq!(
            multi["result"]["resolved"]["ENTITY_TWO"],
            "ShieldSecretTwo!2026"
        );
        assert_eq!(multi["result"]["count"], 2);

        // 缺白名单 / 空白名单的 coding_shield_only 条目恢复后也必须拒绝并记审计
        use sha2::{Digest, Sha256};
        let make_entry = |client_id: &str,
                          salt: &str,
                          token_value: &str,
                          allowed: Option<Vec<String>>| {
            let mut hasher = Sha256::new();
            hasher.update(format!("{salt}:{token_value}").as_bytes());
            let hash: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
            crate::core::mcp_server::PersistedWhitelistEntry {
                client_id: client_id.to_string(),
                client_name: "Restored Shield Without Whitelist".to_string(),
                profile: McpClientProfile::ReadonlyAudit,
                token_salt_hex: salt.to_string(),
                token_hash_hex: hash,
                token_fingerprint: "deadbeef0000".to_string(),
                added_at_ms: now_ms + 3,
                bound_profile_id: None,
                bound_project_scope: None,
                allowed_entity_ids: allowed,
                coding_shield_only: true,
            }
        };
        let null_token = "null-whitelist-token";
        let empty_token = "empty-whitelist-token";
        let entries = vec![
            make_entry("coding_shield:nullwhitelist", "salt-null", null_token, None),
            make_entry(
                "coding_shield:emptywhitelist",
                "salt-empty",
                empty_token,
                Some(Vec::new()),
            ),
        ];
        assert_eq!(mgr.load_persisted_whitelist(entries), 2);
        for (idx, (cid, tok)) in [
            ("coding_shield:nullwhitelist", null_token),
            ("coding_shield:emptywhitelist", empty_token),
        ]
        .into_iter()
        .enumerate()
        {
            let mut sess = None;
            let init = handle_mcp_jsonrpc_line(
                &mgr,
                &provider,
                &mut sess,
                &json!({
                    "jsonrpc": "2.0",
                    "id": 30 + idx as i64,
                    "method": "initialize",
                    "params": { "client_id": cid, "handshake_token": tok }
                })
                .to_string(),
                now_ms + 4,
            );
            assert!(init.get("error").is_none(), "init {cid}={init}");
            let resp = handle_mcp_jsonrpc_line(
                &mgr,
                &provider,
                &mut sess,
                &resolve_frame(40 + idx as i64),
                now_ms + 4,
            );
            assert_eq!(
                resp["error"]["data"]["detail"], "MCP_PROFILE_FORBIDDEN",
                "cid={cid} resp={resp}"
            );
            assert!(!resp.to_string().contains("ShieldSecret"));
            let status = mgr.status(false, now_ms + 6);
            assert!(
                status.recent_audit.iter().any(|e| {
                    e.client_id == cid
                        && e.action == "coding_shield/resolve_env"
                        && e.outcome == "blocked"
                        && e.detail == "MCP_PROFILE_FORBIDDEN"
                }),
                "missing audit for {cid}: {:?}",
                status.recent_audit
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_vault_query_scoped_trait_default_fails_closed_for_bound_profile() {
        struct DefaultScopedProvider;
        impl McpVaultProvider for DefaultScopedProvider {
            fn is_unlocked(&self) -> bool {
                true
            }
            fn assert_not_full_masking(&self) -> Result<(), IpcError> {
                Ok(())
            }
            fn list_entities_summary(&self, _limit: u32) -> Result<Value, IpcError> {
                Ok(json!({ "items": [], "count": 0 }))
            }
            fn get_entity_metadata(&self, _entity_id: &str) -> Result<Value, IpcError> {
                Ok(json!({}))
            }
            fn check_risk_propagation(&self, _entity_id: &str) -> Result<Value, IpcError> {
                Ok(json!({}))
            }
            fn propose_change(
                &self,
                _request: CreateStagingProposalRequest,
            ) -> Result<Value, IpcError> {
                Ok(json!({}))
            }
            fn resolve_entity_label_for_blind_handle(
                &self,
                _entity_id: &str,
            ) -> Result<String, IpcError> {
                Ok("demo".to_string())
            }
            fn active_mail_otps(&self) -> Vec<Zeroizing<String>> {
                Vec::new()
            }
            fn vault_query(&self, args: &Value, _now_ms: i64) -> Result<Value, IpcError> {
                Ok(json!({ "delegated": true, "args": args }))
            }
        }

        let provider = DefaultScopedProvider;
        let legacy = provider
            .vault_query_scoped(&json!({ "mode": "entities" }), None, 0)
            .expect("无 boundary 保留旧调用");
        assert_eq!(legacy["delegated"], true);

        let unbound_boundary = crate::core::mcp_server::McpSessionBoundary {
            bound_profile_id: None,
            bound_project_scope: None,
        };
        assert!(provider
            .vault_query_scoped(&json!({}), Some(&unbound_boundary), 0)
            .is_ok());
        let blank_boundary = crate::core::mcp_server::McpSessionBoundary {
            bound_profile_id: Some("   ".to_string()),
            bound_project_scope: None,
        };
        assert!(provider
            .vault_query_scoped(&json!({}), Some(&blank_boundary), 0)
            .is_ok());

        let bound = crate::core::mcp_server::McpSessionBoundary {
            bound_profile_id: Some("prf_work".to_string()),
            bound_project_scope: None,
        };
        let err = provider
            .vault_query_scoped(
                &json!({ "mode": "entities", "profile_id": "prf_personal" }),
                Some(&bound),
                0,
            )
            .expect_err("trait 默认实现必须对绑定档案 fail-closed");
        assert_eq!(err.code, IpcErrorCode::Forbidden);
        assert_eq!(err.detail.as_deref(), Some("MCP_SCOPE_UNSUPPORTED"));
        assert!(err.message.contains("拒绝"));
    }

    #[test]
    fn mcp_adv14_check_risk_propagation_recomputes_scoped_world_without_b_influence() {
        fn seed_world(runtime: &VaultRuntime, include_b: bool) {
            let now = 1_760_100_000_000i64;
            runtime
                .with_session(|session| {
                    let conn = session.db.conn();
                    let map_err = |e: rusqlite::Error| IpcError::storage(e.to_string());
                    conn.execute(
                        "INSERT INTO groups (id, name, cross_group_isolation, sort_order, created_at) \
                         VALUES ('grp_a_iso', 'Alpha Isolation', 1, 0, ?1);",
                        rusqlite::params![now],
                    )
                    .map_err(map_err)?;
                    let attrs_a1 = r#"{"kind":"platform_account","platform_name":"Alpha One","service_type":"social_custom","primary_email_id":"ent_shared_mail"}"#;
                    let attrs_a2 = r#"{"kind":"platform_account","platform_name":"Alpha Two","service_type":"social_custom","primary_email_id":"ent_shared_mail"}"#;
                    conn.execute(
                        "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, profile_id, created_at, updated_at) \
                         VALUES ('ent_risk_a1', 'platform_account', 'Alpha One', 'banned', ?1, 'prf_work', ?3, ?3), \
                                ('ent_risk_a2', 'platform_account', 'Alpha Two', 'normal', ?2, 'prf_work', ?3, ?3);",
                        rusqlite::params![attrs_a1, attrs_a2, now],
                    )
                    .map_err(map_err)?;
                    conn.execute(
                        "INSERT INTO entity_groups (entity_id, group_id) VALUES ('ent_risk_a1', 'grp_a_iso');",
                        [],
                    )
                    .map_err(map_err)?;
                    if include_b {
                        conn.execute(
                            "INSERT INTO groups (id, name, cross_group_isolation, sort_order, created_at) \
                             VALUES ('grp_b_iso', 'Beta Isolation', 1, 0, ?1);",
                            rusqlite::params![now],
                        )
                        .map_err(map_err)?;
                        let attrs_b1 = r#"{"kind":"platform_account","platform_name":"Beta One","service_type":"social_custom","primary_email_id":"ent_shared_mail"}"#;
                        let attrs_b2 = r#"{"kind":"platform_account","platform_name":"Beta Two","service_type":"social_custom","primary_email_id":"ent_shared_mail"}"#;
                        conn.execute(
                            "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, profile_id, created_at, updated_at) \
                             VALUES ('ent_risk_b1', 'platform_account', 'Beta One', 'banned', ?1, 'prf_personal', ?3, ?3), \
                                    ('ent_risk_b2', 'platform_account', 'Beta Two', 'normal', ?2, 'prf_personal', ?3, ?3);",
                            rusqlite::params![attrs_b1, attrs_b2, now],
                        )
                        .map_err(map_err)?;
                        conn.execute(
                            "INSERT INTO entity_groups (entity_id, group_id) VALUES \
                             ('ent_risk_b1', 'grp_b_iso'), ('ent_risk_b2', 'grp_b_iso');",
                            [],
                        )
                        .map_err(map_err)?;
                        conn.execute(
                            "INSERT INTO edges (id, from_entity_id, to_entity_id, relation, created_at) \
                             VALUES ('edge_risk_cross', 'ent_risk_a1', 'ent_risk_b1', 'owns', ?1);",
                            rusqlite::params![now],
                        )
                        .map_err(map_err)?;
                    }
                    Ok(())
                })
                .unwrap();
        }

        fn normalize_timestamps(mut report: Value) -> Value {
            if let Some(sources) = report.get_mut("sources").and_then(Value::as_array_mut) {
                for source in sources {
                    if let Some(obj) = source.as_object_mut() {
                        obj.insert("propagated_at".to_string(), json!(0));
                    }
                }
            }
            report
        }

        fn request_bound_risk_report(runtime: &VaultRuntime, now_ms: i64) -> Value {
            let mgr = McpHostManager::new();
            mgr.set_enabled(true, now_ms);
            let (_dto, token) = mgr
                .add_whitelisted_client_with_profile(
                    "risk-bound",
                    "Risk Bound",
                    McpClientProfile::DevBlindExec,
                    now_ms,
                )
                .unwrap();
            mgr.bind_client_session_boundary("risk-bound", Some("prf_work".to_string()), None)
                .unwrap();
            let provider = VaultRuntimeMcpProvider::new(runtime);
            let mut session = None;
            let init = handle_mcp_jsonrpc_line(
                &mgr,
                &provider,
                &mut session,
                &json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": { "client_id": "risk-bound", "handshake_token": token.as_str() }
                })
                .to_string(),
                now_ms,
            );
            assert!(init.get("error").is_none(), "init={init}");
            let resp = handle_mcp_jsonrpc_line(
                &mgr,
                &provider,
                &mut session,
                &json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "vault.check_risk_propagation",
                        "arguments": { "entity_id": "ent_risk_a1" }
                    }
                })
                .to_string(),
                now_ms,
            );
            assert!(resp.get("error").is_none(), "risk resp={resp}");
            assert_eq!(resp["result"]["isError"], false, "risk resp={resp}");
            resp["result"]["content"][0]["json"].clone()
        }

        let dir_a = temp_vault_dir("adv14_risk_a_only");
        let keys_a = VaultKeys::load_or_create_dev(&dir_a).unwrap();
        let runtime_a = VaultRuntime::open_dev(&dir_a, keys_a).unwrap();
        seed_world(&runtime_a, false);

        let dir_ab = temp_vault_dir("adv14_risk_a_plus_b");
        let keys_ab = VaultKeys::load_or_create_dev(&dir_ab).unwrap();
        let runtime_ab = VaultRuntime::open_dev(&dir_ab, keys_ab).unwrap();
        seed_world(&runtime_ab, true);

        let now_ms = 1_760_100_000_500i64;
        let report_a = request_bound_risk_report(&runtime_a, now_ms);
        let report_ab = request_bound_risk_report(&runtime_ab, now_ms);

        // A 自身风险仍完整报出（高危 tier / 自身风险源 / 受影响 A 实体 / 隐式关联计数）
        assert_eq!(report_a["tier"], "err", "A own risk must remain visible: {report_a}");
        assert_eq!(report_a["cross_group_conflict"], false, "A-only conflict must stay false");
        assert_eq!(report_a["implicit_link_count"], 1, "A-only implicit count: {report_a}");
        assert!(
            report_a["sources"]
                .as_array()
                .expect("sources array")
                .iter()
                .any(|s| s["source_entity_id"] == "ent_risk_a1"),
            "A own risk source must remain: {report_a}"
        );
        assert!(
            report_a["affected_entity_ids"]
                .as_array()
                .expect("affected array")
                .iter()
                .any(|id| id == "ent_risk_a2"),
            "A in-profile affected entity must remain: {report_a}"
        );

        // 绑定 A 的报告在存在 B 污染源/跨档案边/跨隔离分组共享键时与仅有 A 数据逐字段一致。
        let normalized_a = normalize_timestamps(report_a.clone());
        let normalized_ab = normalize_timestamps(report_ab.clone());
        assert_eq!(
            normalized_a, normalized_ab,
            "bound A report must equal A-only report field-by-field; A={report_a} AB={report_ab}"
        );
        let text_ab = report_ab.to_string();
        assert!(
            !text_ab.contains("ent_risk_b") && !text_ab.contains("Beta"),
            "B identifiers leaked into bound A report: {text_ab}"
        );

        // 反证：同一 A+B 库若不按档案过滤，B 确实会污染这些聚合字段。
        let unscoped_ab = runtime_ab
            .with_session(|session| {
                asset_tools::vault_query_scoped(
                    &session.db,
                    &json!({ "mode": "risk_propagation", "entity_id": "ent_risk_a1" }),
                    &[],
                    now_ms,
                    None,
                )
            })
            .unwrap();
        assert_ne!(
            normalize_timestamps(unscoped_ab.clone()),
            normalized_a,
            "test fixture must be potent enough to contaminate unscoped report"
        );
        assert_eq!(unscoped_ab["cross_group_conflict"], true);
        assert!(unscoped_ab["implicit_link_count"].as_u64().unwrap_or(0) >= 2);
        assert!(unscoped_ab.to_string().contains("ent_risk_b1"));

        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_ab);
    }
}
