//! Wave R4-2 · 外向 MCP Server 管理与人工授权 IPC 命令（为 R4-3 前端面板与 38px 授权条铺平契约）。

use std::sync::Arc;

use serde::Serialize;
use serde_json::Value;
use tauri::{Emitter, Manager, State};
use zeroize::Zeroizing;

use crate::core::mcp_server::{
    blind_exec, global_mcp_host_manager,
    protocol::{McpVaultProvider, VaultRuntimeMcpProvider},
    transport::{self, McpManagerRef},
    McpHostManager,
};
use crate::ipc::{
    CreateStagingProposalRequest, ExecBlindHandleRequest, ExecBlindHandleResponse, IpcError,
    ManageMcpWhitelistRequest, ManageMcpWhitelistResponse, McpHostStatusDto, McpLeaseDto,
    McpPendingAuthDto, McpWhitelistAction, ResolveMcpAuthRequest, ResolveMcpAuthResponse,
    RevokeMcpLeasesResponse, SetMcpEnabledRequest,
};
use crate::local_engine::airlock;
use crate::runtime::VaultRuntime;

pub const EVENT_MCP_STATUS_CHANGED: &str = "vault://mcp-status-changed";
pub const EVENT_MCP_AUTH_REQUESTED: &str = "vault://mcp-auth-requested";

#[derive(Debug, Clone, Serialize)]
struct McpAuthRequestedPayload {
    request_id: String,
    client_name: String,
    action_summary: String,
    target_entity_label: String,
    expires_at_ms: i64,
}

struct AppHandleMcpProvider {
    app: tauri::AppHandle,
}

impl McpVaultProvider for AppHandleMcpProvider {
    fn is_unlocked(&self) -> bool {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).is_unlocked()
    }

    fn assert_not_full_masking(&self) -> Result<(), IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).assert_not_full_masking()
    }

    fn list_entities_summary(&self, limit: u32) -> Result<Value, IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).list_entities_summary(limit)
    }

    fn get_entity_metadata(&self, entity_id: &str) -> Result<Value, IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).get_entity_metadata(entity_id)
    }

    fn check_risk_propagation(&self, entity_id: &str) -> Result<Value, IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).check_risk_propagation(entity_id)
    }

    fn propose_change(&self, request: CreateStagingProposalRequest) -> Result<Value, IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).propose_change(request)
    }

    fn vault_query_scoped(
        &self,
        args: &Value,
        boundary: Option<&crate::core::mcp_server::McpSessionBoundary>,
        now_ms: i64,
    ) -> Result<Value, IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).vault_query_scoped(args, boundary, now_ms)
    }

    fn resolve_entity_label_for_blind_handle(&self, entity_id: &str) -> Result<String, IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).resolve_entity_label_for_blind_handle(entity_id)
    }

    fn active_mail_otps(&self) -> Vec<Zeroizing<String>> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).active_mail_otps()
    }

    fn vault_overview(&self) -> Result<Value, IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).vault_overview()
    }

    fn env_bindings_summary(&self) -> Result<Value, IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).env_bindings_summary()
    }

    fn resolve_secret_for_blind_exec(
        &self,
        entity_id: &str,
        secret_kind: &crate::core::entities::SecretKind,
    ) -> Result<Zeroizing<String>, IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner())
            .resolve_secret_for_blind_exec(entity_id, secret_kind)
    }

    fn resolve_secret_for_blind_exec_for_client(
        &self,
        entity_id: &str,
        secret_kind: &crate::core::entities::SecretKind,
        client_id: Option<&str>,
    ) -> Result<Zeroizing<String>, IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner())
            .resolve_secret_for_blind_exec_for_client(entity_id, secret_kind, client_id)
    }

    fn resolve_secret_and_domains_for_http(
        &self,
        entity_id: &str,
        secret_kind: &crate::core::entities::SecretKind,
    ) -> Result<(Zeroizing<String>, Vec<String>), IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner())
            .resolve_secret_and_domains_for_http(entity_id, secret_kind)
    }

    fn derive_ephemeral_totp(&self, entity_id: &str, now_ms: i64) -> Result<Value, IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).derive_ephemeral_totp(entity_id, now_ms)
    }

    fn register_prepare(
        &self,
        manager: &crate::core::mcp_server::McpHostManager,
        input: crate::core::mcp_server::register_session::RegisterPrepareInput<'_>,
    ) -> Result<Value, IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).register_prepare(manager, input)
    }

    fn register_wait_otp(
        &self,
        manager: &crate::core::mcp_server::McpHostManager,
        client_id: &str,
        session_id: &str,
        burn_on_miss: bool,
        now_ms: i64,
    ) -> Result<Value, IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).register_wait_otp(
            manager,
            client_id,
            session_id,
            burn_on_miss,
            now_ms,
        )
    }

    fn register_backfill(
        &self,
        manager: &crate::core::mcp_server::McpHostManager,
        input: crate::core::mcp_server::register_session::RegisterBackfillInput<'_>,
    ) -> Result<Value, IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).register_backfill(manager, input)
    }

    fn register_abort(
        &self,
        manager: &crate::core::mcp_server::McpHostManager,
        client_id: &str,
        session_id: &str,
    ) -> Result<Value, IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).register_abort(manager, client_id, session_id)
    }

    fn vault_query(&self, args: &Value, now_ms: i64) -> Result<Value, IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).vault_query(args, now_ms)
    }

    fn vault_scan(&self, args: &Value, now_ms: i64) -> Result<Value, IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).vault_scan(args, now_ms)
    }

    fn vault_probe(&self, args: &Value, now_ms: i64) -> Result<Value, IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).vault_probe(args, now_ms)
    }

    fn vault_stage(&self, args: &Value) -> Result<Value, IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).vault_stage(args)
    }

    fn vault_compile(&self, args: &Value) -> Result<Value, IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).vault_compile(args)
    }

    fn control_provider(
        &self,
        profile: crate::ipc::McpClientProfile,
        args: &Value,
        now_ms: i64,
    ) -> Result<Value, IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).control_provider(profile, args, now_ms)
    }

    fn policies_summary(&self, now_ms: i64) -> Result<Value, IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).policies_summary(now_ms)
    }

    fn policy_query(
        &self,
        profile: crate::ipc::McpClientProfile,
        args: &Value,
        now_ms: i64,
    ) -> Result<Value, IpcError> {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).policy_query(profile, args, now_ms)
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
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).prepare_browser_autofill(
            client_id,
            client_name,
            args,
            boundary,
        )
    }

    fn on_browser_autofill_requested(
        &self,
        approval: &crate::core::agentic_autofill::AgenticAutofillApprovalDto,
    ) {
        let _ = self.app.emit(
            crate::core::agentic_autofill::EVENT_AGENTIC_AUTOFILL_REQUESTED,
            approval,
        );
    }

    fn cancel_browser_autofill(&self, request_id: &str, reason: &str) {
        let state = self.app.state::<VaultRuntime>();
        VaultRuntimeMcpProvider::new(state.inner()).cancel_browser_autofill(request_id, reason);
    }
}

fn validate_mcp_sensitive_preconditions(
    runtime: &VaultRuntime,
    action: &str,
) -> Result<(), IpcError> {
    if runtime.is_locked() {
        return Err(IpcError::crypto_locked(
            "金库已锁定，禁止操作外向 MCP 宿主或盲句柄",
        ));
    }
    super::assert_sensitive_action_allowed(runtime, action)?;
    Ok(())
}

fn emit_mcp_status_changed(app: &tauri::AppHandle, status: &McpHostStatusDto) {
    let _ = app.emit(EVENT_MCP_STATUS_CHANGED, status);
}

/// Wave R4-12 / v1.0 Gate · 解析同目录下 `anchor-mcp-bridge` 可执行文件真实路径（剥离 Windows `\\?\` 前缀，供前端一键生成 `mcp.json`）。
pub fn resolve_bridge_executable_path() -> String {
    let bin_name = if cfg!(windows) {
        "anchor-mcp-bridge.exe"
    } else {
        "anchor-mcp-bridge"
    };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if let Ok(resolved) =
                crate::mail::bridge::resolve_named_sidecar_in_dir(dir, "anchor-mcp-bridge")
            {
                return crate::mail::bridge::strip_windows_verbatim_prefix(
                    &resolved.to_string_lossy(),
                );
            }
            return crate::mail::bridge::strip_windows_verbatim_prefix(
                &dir.join(bin_name).to_string_lossy(),
            );
        }
    }
    bin_name.to_string()
}

/// PRD-V1-DAY1-BE 支撑 4：外向 MCP 30 秒开箱配对四态连通性诊断（纯离线本地确定性判定）。
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct McpDiagnosticDto {
    /// `ready` | `vault_locked` | `host_disabled` | `sidecar_missing` | `sidecar_dacl_blocked`
    pub state: String,
    pub bridge_executable_path: String,
    pub sidecar_status: String,
    pub endpoint: String,
    pub vault_locked: bool,
    pub host_enabled: bool,
    pub whitelisted_clients: usize,
    pub hint: String,
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_mcp_diagnose(
    state: tauri::State<'_, VaultRuntime>,
) -> Result<McpDiagnosticDto, IpcError> {
    let locked = state.is_locked();
    let mgr = global_mcp_host_manager();
    let host_enabled = mgr.is_enabled();
    let integrity = crate::mail::bridge::probe_sidecar_integrity();
    let sidecar_status = integrity.mcp_bridge.status.clone();
    let bridge_path = integrity
        .mcp_bridge
        .path
        .clone()
        .unwrap_or_else(resolve_bridge_executable_path);
    let endpoint = crate::core::mcp_server::transport::default_mcp_endpoint();
    let whitelisted_clients = mgr
        .status(locked, crate::core::storage::envelope::now_millis())
        .whitelisted_clients_count as usize;

    let (diag_state, hint) = if sidecar_status == "sidecar_missing" {
        (
            "sidecar_missing",
            "未找到同目录 anchor-mcp-bridge 侧车组件，可能被安全软件误删或安装不完整，请恢复组件后重试。",
        )
    } else if sidecar_status == "sidecar_dacl_blocked" {
        (
            "sidecar_dacl_blocked",
            "安装目录权限受限，请将 Anchor Vault 安装在 Program Files 或当前用户专属目录。",
        )
    } else if locked {
        (
            "vault_locked",
            "金库当前处于锁定状态，请先解锁 Anchor Vault 后再开启 MCP 宿主。",
        )
    } else if !host_enabled {
        (
            "host_disabled",
            "MCP 本地宿主尚未开启，请在界面中打开“外向 MCP 宿主”开关即可立即配对。",
        )
    } else {
        (
            "ready",
            "本地 MCP 命名管道与桥接侧车已全部就绪，可直接复制配置到 Claude Desktop / Cursor / Windsurf。",
        )
    };

    Ok(McpDiagnosticDto {
        state: diag_state.to_string(),
        bridge_executable_path: bridge_path,
        sidecar_status,
        endpoint,
        vault_locked: locked,
        host_enabled,
        whitelisted_clients,
        hint: hint.to_string(),
    })
}

/// PRD-V1-DAY1-BE 支撑 1：随包侧车完整性自检命令（锁定态亦可调用）。
#[tauri::command(rename_all = "snake_case")]
pub fn vault_sidecar_health() -> Result<crate::mail::bridge::SidecarIntegrityDto, IpcError> {
    Ok(crate::mail::bridge::probe_sidecar_integrity())
}

/// Wave R4-12 · 将内存白名单加盐哈希快照持久化到 SQLCipher 加密库 `_meta`（严禁写明文令牌）。
pub fn persist_whitelist_to_meta(
    runtime: &VaultRuntime,
    mgr: &McpHostManager,
) -> Result<(), IpcError> {
    runtime.with_session(|session| {
        crate::core::mcp_server::persist_whitelist_snapshot_to_conn(session.db.conn(), mgr)
    })
}

/// Wave R4-12 · 解锁态下从 SQLCipher `_meta` 自动恢复持久化白名单（零明文、幂等不覆盖同 ID 内存项）。
pub fn restore_whitelist_from_meta_if_needed(
    runtime: &VaultRuntime,
    mgr: &McpHostManager,
) -> Result<usize, IpcError> {
    if runtime.is_locked() {
        return Ok(0);
    }
    runtime.with_session(|session| {
        crate::core::mcp_server::restore_whitelist_snapshot_from_conn(session.db.conn(), mgr)
    })
}

fn build_mcp_status_dto(
    runtime: &VaultRuntime,
    mgr: &McpHostManager,
    now_ms: i64,
) -> McpHostStatusDto {
    let _ = restore_whitelist_from_meta_if_needed(runtime, mgr);
    let mut status = mgr.status(runtime.is_locked(), now_ms);
    status.bridge_executable_path = resolve_bridge_executable_path();
    status
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_mcp_status(state: State<'_, VaultRuntime>) -> McpHostStatusDto {
    let now_ms = crate::mail::parser::now_millis();
    build_mcp_status_dto(state.inner(), global_mcp_host_manager(), now_ms)
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_mcp_set_enabled(
    app: tauri::AppHandle,
    state: State<'_, VaultRuntime>,
    request: SetMcpEnabledRequest,
) -> Result<McpHostStatusDto, IpcError> {
    let now_ms = crate::mail::parser::now_millis();
    let mgr = global_mcp_host_manager();
    if request.enabled {
        validate_mcp_sensitive_preconditions(state.inner(), "mcp_host_enable")?;
        let _ = restore_whitelist_from_meta_if_needed(state.inner(), mgr);
        let app_for_hook = app.clone();
        mgr.set_auth_requested_hook(Some(Arc::new(move |pending: &McpPendingAuthDto| {
            let payload = McpAuthRequestedPayload {
                request_id: pending.request_id.clone(),
                client_name: pending.client_name.clone(),
                action_summary: pending.action_summary.clone(),
                target_entity_label: pending.target_entity_label.clone(),
                expires_at_ms: pending.expires_at_ms,
            };
            let _ = app_for_hook.emit(EVENT_MCP_AUTH_REQUESTED, &payload);
            let locked = app_for_hook
                .try_state::<VaultRuntime>()
                .map(|rt| rt.is_locked())
                .unwrap_or(false);
            let mut st =
                global_mcp_host_manager().status(locked, crate::mail::parser::now_millis());
            st.bridge_executable_path = resolve_bridge_executable_path();
            emit_mcp_status_changed(&app_for_hook, &st);
        })));
        mgr.set_enabled(true, now_ms);
        let provider = Arc::new(AppHandleMcpProvider { app: app.clone() });
        if let Err(err) = transport::global_mcp_transport().start_with_endpoint(
            transport::default_mcp_endpoint(),
            McpManagerRef::Static(mgr),
            provider,
        ) {
            mgr.stop(now_ms);
            return Err(err);
        }
    } else {
        mgr.stop(now_ms);
        transport::stop_global_mcp_transport();
    }
    let status = build_mcp_status_dto(state.inner(), mgr, now_ms);
    emit_mcp_status_changed(&app, &status);
    Ok(status)
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_mcp_manage_whitelist(
    app: tauri::AppHandle,
    state: State<'_, VaultRuntime>,
    request: ManageMcpWhitelistRequest,
) -> Result<ManageMcpWhitelistResponse, IpcError> {
    let now_ms = crate::mail::parser::now_millis();
    let mgr = global_mcp_host_manager();
    let _ = restore_whitelist_from_meta_if_needed(state.inner(), mgr);
    let issued_token = match request.action {
        McpWhitelistAction::List => None,
        McpWhitelistAction::Add => {
            validate_mcp_sensitive_preconditions(state.inner(), "mcp_whitelist_add")?;
            let client_id = request
                .client_id
                .as_deref()
                .ok_or_else(|| IpcError::invalid_argument("新增白名单客户端缺少 client_id"))?;
            let client_name = request
                .client_name
                .as_deref()
                .ok_or_else(|| IpcError::invalid_argument("新增白名单客户端缺少 client_name"))?;
            let (_, token) = mgr.add_whitelisted_client_with_profile(
                client_id,
                client_name,
                request.profile,
                now_ms,
            )?;
            persist_whitelist_to_meta(state.inner(), mgr)?;
            let status = build_mcp_status_dto(state.inner(), mgr, now_ms);
            emit_mcp_status_changed(&app, &status);
            Some(token.as_str().to_string())
        }
        McpWhitelistAction::Remove => {
            validate_mcp_sensitive_preconditions(state.inner(), "mcp_whitelist_remove")?;
            let client_id = request
                .client_id
                .as_deref()
                .ok_or_else(|| IpcError::invalid_argument("移除白名单客户端缺少 client_id"))?;
            mgr.remove_whitelisted_client(client_id, now_ms)?;
            persist_whitelist_to_meta(state.inner(), mgr)?;
            let status = build_mcp_status_dto(state.inner(), mgr, now_ms);
            emit_mcp_status_changed(&app, &status);
            None
        }
    };
    Ok(ManageMcpWhitelistResponse {
        clients: mgr.list_whitelisted_clients(),
        issued_handshake_token: issued_token,
    })
}

fn list_pending_auth_readonly(now_ms: i64) -> Vec<McpPendingAuthDto> {
    global_mcp_host_manager().list_pending_auth(now_ms)
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_mcp_list_pending_auth(_state: State<'_, VaultRuntime>) -> Vec<McpPendingAuthDto> {
    let now_ms = crate::mail::parser::now_millis();
    list_pending_auth_readonly(now_ms)
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_mcp_resolve_auth(
    app: tauri::AppHandle,
    state: State<'_, VaultRuntime>,
    request: ResolveMcpAuthRequest,
) -> Result<ResolveMcpAuthResponse, IpcError> {
    let now_ms = crate::mail::parser::now_millis();
    if request.approve {
        validate_mcp_sensitive_preconditions(state.inner(), "mcp_auth_approve")?;
    }
    let mgr = global_mcp_host_manager();
    let resp = mgr.resolve_pending_auth_with_lease(
        &request.request_id,
        request.approve,
        request.ttl_secs,
        request.grant_lease_minutes,
        now_ms,
    )?;
    let status = build_mcp_status_dto(state.inner(), mgr, now_ms);
    emit_mcp_status_changed(&app, &status);
    Ok(resp)
}

async fn run_blind_command_blocking(
    program: String,
    args: Vec<String>,
    env_var_name: String,
    secret: zeroize::Zeroizing<String>,
    active_mail_otps: Vec<zeroize::Zeroizing<String>>,
    timeout_secs: u64,
    now_ms: i64,
) -> Result<ExecBlindHandleResponse, IpcError> {
    tauri::async_runtime::spawn_blocking(move || {
        blind_exec::execute_blind_command(
            &program,
            &args,
            &env_var_name,
            &secret,
            &active_mail_otps,
            timeout_secs,
            now_ms,
        )
    })
    .await
    .map_err(|e| IpcError::new(crate::ipc::IpcErrorCode::Internal, format!("盲句柄执行任务调度失败: {e}")))?
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_mcp_exec_blind_handle(
    app: tauri::AppHandle,
    state: State<'_, VaultRuntime>,
    request: ExecBlindHandleRequest,
) -> Result<ExecBlindHandleResponse, IpcError> {
    validate_mcp_sensitive_preconditions(state.inner(), "mcp_exec_blind_handle")?;
    let now_ms = crate::mail::parser::now_millis();
    let mgr = global_mcp_host_manager();

    let record = mgr.consume_blind_handle(
        &request.handle_token,
        &request.client_id,
        &request.program,
        now_ms,
    )?;

    let (secret, active_mail_otps) = state.with_session(|session| {
        let secret = blind_exec::resolve_entity_secret_for_blind_exec(
            &session.db,
            &session.cold,
            &record.entity_id,
            &record.secret_kind,
        )?;
        let otps = airlock::collect_active_mail_otps(session, now_ms);
        Ok((secret, otps))
    })?;

    let cred_sha256_12 = crate::core::mcp_server::compute_credential_sha256_12(secret.as_str());
    let timeout = request
        .timeout_secs
        .unwrap_or(blind_exec::MAX_BLIND_EXEC_TIMEOUT_SECS);
    let program_for_audit = request.program.clone();
    let exec_outcome = run_blind_command_blocking(
        request.program,
        request.args,
        record.env_var_name,
        secret,
        active_mail_otps,
        timeout,
        now_ms,
    )
    .await;

    match &exec_outcome {
        Ok(res) => mgr.record_blind_handle_execution_audit(
            now_ms,
            &request.client_id,
            "ok",
            &cred_sha256_12,
            &program_for_audit,
            Some(res.exit_code),
        ),
        Err(_) => mgr.record_blind_handle_execution_audit(
            now_ms,
            &request.client_id,
            "error",
            &cred_sha256_12,
            &program_for_audit,
            None,
        ),
    }

    let exec_result = exec_outcome?;
    let status = build_mcp_status_dto(state.inner(), mgr, now_ms);
    emit_mcp_status_changed(&app, &status);
    Ok(exec_result)
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_mcp_list_leases(state: State<'_, VaultRuntime>) -> Vec<McpLeaseDto> {
    if state.is_locked() {
        return Vec::new();
    }
    let now_ms = crate::mail::parser::now_millis();
    global_mcp_host_manager().list_all_leases(now_ms)
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_mcp_revoke_lease(
    app: tauri::AppHandle,
    state: State<'_, VaultRuntime>,
    lease_id: String,
) -> Result<McpHostStatusDto, IpcError> {
    if state.is_locked() {
        return Err(IpcError::crypto_locked("金库已锁定，无法吊销 MCP 租约"));
    }
    let now_ms = crate::mail::parser::now_millis();
    let mgr = global_mcp_host_manager();
    mgr.revoke_lease_by_id(&lease_id, now_ms)?;
    let status = build_mcp_status_dto(state.inner(), mgr, now_ms);
    emit_mcp_status_changed(&app, &status);
    Ok(status)
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_mcp_revoke_all_leases(
    app: tauri::AppHandle,
    state: State<'_, VaultRuntime>,
) -> Result<RevokeMcpLeasesResponse, IpcError> {
    if state.is_locked() {
        return Err(IpcError::crypto_locked("金库已锁定，无法操作 MCP 租约"));
    }
    let now_ms = crate::mail::parser::now_millis();
    let mgr = global_mcp_host_manager();
    let res = mgr.revoke_all_leases_and_sessions(now_ms);
    let status = build_mcp_status_dto(state.inner(), mgr, now_ms);
    emit_mcp_status_changed(&app, &status);
    Ok(res)
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindMcpClientBoundaryRequest {
    pub client_id: String,
    #[serde(default)]
    pub bound_profile_id: Option<String>,
    #[serde(default)]
    pub bound_project_scope: Option<String>,
}

/// HOTFIX-v1.5-JUDGE-BE-01 · P1-9：边界变更必须同步落 `_meta`，失败时回滚内存并返回真实错误。
pub fn bind_client_session_boundary_persisted(
    runtime: &VaultRuntime,
    mgr: &McpHostManager,
    client_id: &str,
    bound_profile_id: Option<String>,
    bound_project_scope: Option<String>,
) -> Result<crate::core::mcp_server::McpSessionBoundary, IpcError> {
    let previous = mgr.client_session_boundary(client_id);
    let boundary = mgr.bind_client_session_boundary(
        client_id,
        bound_profile_id,
        bound_project_scope,
    )?;
    if let Err(persist_err) = persist_whitelist_to_meta(runtime, mgr) {
        if let Some(prev) = previous {
            if let Err(rollback_err) = mgr.bind_client_session_boundary(
                client_id,
                prev.bound_profile_id,
                prev.bound_project_scope,
            ) {
                return Err(IpcError::storage(format!(
                    "MCP 客户端会话边界持久化失败: {}；内存边界回滚失败: {}",
                    persist_err.message, rollback_err.message
                )));
            }
        }
        return Err(persist_err);
    }
    Ok(boundary)
}

/// Wave R5-1 · 为外部 AI 客户端锁死会话档案/项目隔离边界，并同步持久化至加密白名单。
#[tauri::command(rename_all = "snake_case")]
pub fn vault_mcp_bind_client_boundary(
    state: State<'_, VaultRuntime>,
    request: BindMcpClientBoundaryRequest,
) -> Result<crate::core::mcp_server::McpSessionBoundary, IpcError> {
    if state.is_locked() {
        return Err(IpcError::crypto_locked("金库已锁定，无法绑定 MCP 会话边界"));
    }
    let mgr = global_mcp_host_manager();
    bind_client_session_boundary_persisted(
        state.inner(),
        mgr,
        &request.client_id,
        request.bound_profile_id,
        request.bound_project_scope,
    )
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_agentic_autofill_list(
    state: State<'_, VaultRuntime>,
) -> Result<Vec<crate::core::agentic_autofill::AgenticAutofillApprovalDto>, IpcError> {
    if state.is_locked() {
        return Err(IpcError::crypto_locked("金库已锁定，无法查看代登审批列表"));
    }
    Ok(crate::core::agentic_autofill::list_pending_autofills())
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_agentic_autofill_resolve(
    app: tauri::AppHandle,
    state: State<'_, VaultRuntime>,
    request_id: String,
    approved: bool,
    reason: Option<String>,
    reauth: Option<crate::ipc::VerifyReauthRequest>,
) -> Result<Option<crate::core::agentic_autofill::AgenticAutofillResultDto>, IpcError> {
    if state.is_locked() {
        return Err(IpcError::crypto_locked("金库已锁定，拒绝审批 AI 浏览器代登"));
    }
    if !approved {
        crate::core::agentic_autofill::reject_autofill(
            state.inner(),
            &request_id,
            reason.as_deref(),
        );
        return Ok(None);
    }
    if let Some(pending) = crate::core::agentic_autofill::get_pending_autofill(&request_id) {
        if pending.requires_reauth {
            let req = reauth.ok_or_else(|| {
                IpcError::new(
                    crate::ipc::IpcErrorCode::Forbidden,
                    "该域名为高危或 Punycode 域名，请先完成二次身份核验",
                )
            })?;
            let hwnd = super::v6::extract_main_window_hwnd(&app);
            state.verify_reauth(&req, hwnd)?;
        }
    }
    let res = crate::core::agentic_autofill::execute_approved_autofill(state.inner(), &request_id)?;
    Ok(Some(res))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::storage::keys::VaultKeys;

    struct MaskingResetGuard;
    impl Drop for MaskingResetGuard {
        fn drop(&mut self) {
            let _ = super::super::set_masking_mode_inner(super::super::V6MaskingMode::Balanced);
        }
    }

    #[test]
    fn mcp_commands_preconditions_block_locked_and_full_masking() {
        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_mcp_cmd_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();

        {
            let _reset = MaskingResetGuard;
            super::super::set_masking_mode_inner(super::super::V6MaskingMode::Full).unwrap();
            let err = validate_mcp_sensitive_preconditions(&runtime, "mcp_host_enable").unwrap_err();
            assert_eq!(err.code, crate::ipc::IpcErrorCode::ValidationFailed);
            assert!(err
                .detail
                .as_deref()
                .unwrap_or_default()
                .contains("PRIVACY_MASK_BLOCKED"));
        }

        runtime.lock();
        let err = validate_mcp_sensitive_preconditions(&runtime, "mcp_host_enable").unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::CryptoLocked);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn list_pending_auth_readonly_is_pure_and_idempotent() {
        let now_ms = crate::mail::parser::now_millis();
        let first = list_pending_auth_readonly(now_ms);
        let second = list_pending_auth_readonly(now_ms);
        assert_eq!(first, second);
    }

    #[test]
    fn run_blind_command_blocking_dispatches_via_spawn_blocking() {
        let now_ms = crate::mail::parser::now_millis();
        let secret = zeroize::Zeroizing::new("secret_probe_value_9988".to_string());
        let otps = vec![zeroize::Zeroizing::new("123456".to_string())];
        let err = tauri::async_runtime::block_on(run_blind_command_blocking(
            "".to_string(),
            vec![],
            "AV_TEST_SECRET".to_string(),
            secret,
            otps,
            5,
            now_ms,
        ))
        .unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::ValidationFailed);
    }

    #[test]
    fn whitelist_request_defaults_to_readonly_audit_and_blind_audit_uses_sha256_prefix() {
        let req: ManageMcpWhitelistRequest = serde_json::from_str(
            r#"{"action":"add","client_id":"auditor-1","client_name":"Auditor"}"#,
        )
        .unwrap();
        assert_eq!(req.profile, crate::ipc::McpClientProfile::ReadonlyAudit);

        let mgr = crate::core::mcp_server::McpHostManager::new();
        let plain = "TopSecret-Blind-Cred-2026!";
        let fp = crate::core::mcp_server::compute_credential_sha256_12(plain);
        assert_eq!(fp.len(), 12);
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

        mgr.record_blind_handle_execution_audit(
            1_762_000_000_000,
            "dev-1",
            "ok",
            &fp,
            "node",
            Some(0),
        );
        let status = mgr.status(false, 1_762_000_000_000);
        let latest = status.recent_audit.first().expect("audit entry");
        assert!(latest.detail.contains(&format!("cred_sha256={fp}")));
        assert!(!latest.detail.contains(plain));
    }

    #[test]
    fn whitelist_meta_persistence_roundtrip_stores_salted_hash_only_and_restores_auth() {
        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_mcp_whitelist_persist_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let now_ms = 1_762_100_000_000;

        let mgr1 = McpHostManager::new();
        let (dto, plain_token) = mgr1
            .add_whitelisted_client_with_profile(
                "cursor-main",
                "Cursor Desktop",
                crate::ipc::McpClientProfile::DevBlindExec,
                now_ms,
            )
            .expect("add client");
        assert_eq!(dto.client_id, "cursor-main");
        persist_whitelist_to_meta(&runtime, &mgr1).expect("persist to _meta");

        // 断言 _meta 存储层绝不含明文令牌，仅存加盐哈希与指纹
        let raw_meta = runtime
            .with_session(|session| {
                session
                    .db
                    .query_optional_text("SELECT value FROM _meta WHERE key = 'mcp_whitelist_v1';")
                    .map_err(|e| IpcError::storage(e.to_string()))
            })
            .expect("read _meta")
            .expect("meta value exists");
        assert!(!raw_meta.contains(plain_token.as_str()));
        assert!(raw_meta.contains("token_salt_hex"));
        assert!(raw_meta.contains("token_hash_hex"));
        assert!(raw_meta.contains(&dto.token_fingerprint));

        // 模拟应用重启：全新 McpHostManager 自动从 _meta 恢复并验证原令牌
        let mgr2 = McpHostManager::new();
        let restored = restore_whitelist_from_meta_if_needed(&runtime, &mgr2).expect("restore");
        assert_eq!(restored, 1);
        let (name, profile) = mgr2
            .authenticate_client("cursor-main", plain_token.as_str(), now_ms + 1000)
            .expect("auth with restored salted hash");
        assert_eq!(name, "Cursor Desktop");
        assert_eq!(profile, crate::ipc::McpClientProfile::DevBlindExec);
        assert!(mgr2
            .authenticate_client("cursor-main", "avm_wrong_token", now_ms + 1000)
            .is_err());

        let bridge_path = resolve_bridge_executable_path();
        if cfg!(windows) {
            assert!(bridge_path.ends_with("anchor-mcp-bridge.exe"));
        } else {
            assert!(bridge_path.ends_with("anchor-mcp-bridge"));
        }

        drop(runtime);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_auth_with_grant_lease_minutes_issues_scoped_lease_and_single_revoke_works() {
        let mgr = McpHostManager::new();
        let now_ms = 1_762_300_000_000;
        let pending = mgr
            .enqueue_pending_auth(
                "cursor-1",
                "Cursor IDE",
                "ent-gh-01",
                "GitHub Prod",
                crate::core::entities::SecretKind::ApiKey,
                "GH_TOKEN",
                "gh",
                "批准盲执行 gh [av:tier=session] [av:session_scope=exec_cli] [av:session_hash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef]",
                now_ms,
            )
            .expect("enqueue pending");

        let resp = mgr
            .resolve_pending_auth_with_lease(&pending.request_id, true, Some(60), Some(15), now_ms)
            .expect("resolve with 15m lease");
        assert!(resp.approved);
        assert!(resp.blind_handle.is_some());

        let leases = mgr.list_all_leases(now_ms);
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].client_id, "cursor-1");
        assert_eq!(leases[0].scope, "blind_exec:ent-gh-01:gh");
        assert_eq!(leases[0].delivery_level, "L2");
        assert_eq!(leases[0].expires_at_ms - leases[0].created_at_ms, 15 * 60 * 1000);

        mgr.revoke_lease_by_id(&leases[0].lease_id, now_ms + 1000)
            .expect("revoke single lease");
        assert!(mgr.list_all_leases(now_ms + 1000).is_empty());
        assert!(mgr
            .revoke_lease_by_id(&leases[0].lease_id, now_ms + 1000)
            .is_err());
    }

    #[test]
    fn boundary_persist_failure_returns_error_rolls_back_memory_and_recovers_after_retry() {
        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_mcp_boundary_persist_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let mgr = McpHostManager::new();
        let now_ms = 1_762_200_000_000;
        mgr.add_whitelisted_client_with_profile(
            "boundary-client",
            "Boundary Client",
            crate::ipc::McpClientProfile::DevBlindExec,
            now_ms,
        )
        .expect("add client");
        let before = mgr.client_session_boundary("boundary-client");
        assert_eq!(before, Some(Default::default()));

        runtime
            .with_session(|session| {
                session
                    .db
                    .execute_batch(
                        "CREATE TRIGGER hotfix_v15_fail_meta_persist \
                         BEFORE INSERT ON _meta \
                         WHEN NEW.key = 'mcp_whitelist_v1' \
                         BEGIN SELECT RAISE(ABORT, 'forced_meta_persist_failure'); END;",
                    )
                    .map_err(|e| IpcError::storage(e.to_string()))
            })
            .expect("install failure trigger");

        let err = bind_client_session_boundary_persisted(
            &runtime,
            &mgr,
            "boundary-client",
            Some("profile-a".to_string()),
            Some("project-a".to_string()),
        )
        .expect_err("persistence failure must propagate");
        assert_eq!(err.code, crate::ipc::IpcErrorCode::Storage);
        assert!(
            err.message.contains("forced_meta_persist_failure"),
            "unexpected persistence error: {}",
            err.message
        );
        assert_eq!(mgr.client_session_boundary("boundary-client"), before);
        let missing = runtime
            .with_session(|session| {
                session
                    .db
                    .query_optional_text("SELECT value FROM _meta WHERE key = 'mcp_whitelist_v1';")
                    .map_err(|e| IpcError::storage(e.to_string()))
            })
            .expect("read meta");
        assert!(missing.is_none());

        runtime
            .with_session(|session| {
                session
                    .db
                    .execute_batch("DROP TRIGGER hotfix_v15_fail_meta_persist;")
                    .map_err(|e| IpcError::storage(e.to_string()))
            })
            .expect("remove failure trigger");
        let bound = bind_client_session_boundary_persisted(
            &runtime,
            &mgr,
            "boundary-client",
            Some("profile-a".to_string()),
            Some("project-a".to_string()),
        )
        .expect("retry persists");
        assert_eq!(bound.bound_profile_id.as_deref(), Some("profile-a"));
        assert_eq!(bound.bound_project_scope.as_deref(), Some("project-a"));
        let restored = McpHostManager::new();
        assert_eq!(
            restore_whitelist_from_meta_if_needed(&runtime, &restored).unwrap(),
            1
        );
        assert_eq!(
            restored.client_session_boundary("boundary-client"),
            Some(bound)
        );
        drop(runtime);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
