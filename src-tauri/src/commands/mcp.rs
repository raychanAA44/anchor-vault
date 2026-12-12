//! Wave R4-2 · 外向 MCP Server 管理与人工授权 IPC 命令（为 R4-3 前端面板与 38px 授权条铺平契约）。

use tauri::{Emitter, State};

use crate::core::mcp_server::{blind_exec, global_mcp_host_manager};
use crate::ipc::{
    ExecBlindHandleRequest, ExecBlindHandleResponse, IpcError, ManageMcpWhitelistRequest,
    ManageMcpWhitelistResponse, McpAuthRequestedEvent, McpHostStatusDto, McpPendingAuthDto,
    McpWhitelistAction, ResolveMcpAuthRequest, ResolveMcpAuthResponse, SetMcpEnabledRequest,
};
use crate::local_engine::airlock;
use crate::runtime::VaultRuntime;

pub const EVENT_MCP_AUTH_REQUESTED: &str = "vault://mcp-auth-requested";
pub const EVENT_MCP_STATUS_CHANGED: &str = "vault://mcp-status-changed";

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

pub(crate) fn emit_mcp_auth_requested(app: &tauri::AppHandle, pending: &McpPendingAuthDto) {
    let payload = McpAuthRequestedEvent {
        request_id: pending.request_id.clone(),
        client_name: pending.client_name.clone(),
        action_summary: pending.action_summary.clone(),
        target_entity_label: pending.target_entity_label.clone(),
        expires_at_ms: pending.expires_at_ms,
    };
    let _ = app.emit(EVENT_MCP_AUTH_REQUESTED, payload);
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_mcp_status(state: State<'_, VaultRuntime>) -> McpHostStatusDto {
    let now_ms = crate::mail::parser::now_millis();
    global_mcp_host_manager().status(state.is_locked(), now_ms)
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
        mgr.set_enabled(true, now_ms);
    } else {
        mgr.stop(now_ms);
    }
    let status = mgr.status(state.is_locked(), now_ms);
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
            let (_, token) = mgr.add_whitelisted_client(client_id, client_name, now_ms)?;
            let status = mgr.status(state.is_locked(), now_ms);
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
            let status = mgr.status(state.is_locked(), now_ms);
            emit_mcp_status_changed(&app, &status);
            None
        }
    };
    Ok(ManageMcpWhitelistResponse {
        clients: mgr.list_whitelisted_clients(),
        issued_handshake_token: issued_token,
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_mcp_list_pending_auth(
    app: tauri::AppHandle,
    _state: State<'_, VaultRuntime>,
) -> Vec<McpPendingAuthDto> {
    let now_ms = crate::mail::parser::now_millis();
    let items = global_mcp_host_manager().list_pending_auth(now_ms);
    if let Some(first) = items.first() {
        emit_mcp_auth_requested(&app, first);
    }
    items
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
    let resp = mgr.resolve_pending_auth(&request.request_id, request.approve, request.ttl_secs, now_ms)?;
    let status = mgr.status(state.is_locked(), now_ms);
    emit_mcp_status_changed(&app, &status);
    Ok(resp)
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_mcp_exec_blind_handle(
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

    let timeout = request
        .timeout_secs
        .unwrap_or(blind_exec::MAX_BLIND_EXEC_TIMEOUT_SECS);
    let exec_result = blind_exec::execute_blind_command(
        &request.program,
        &request.args,
        &record.env_var_name,
        &secret,
        &active_mail_otps,
        timeout,
        now_ms,
    )?;

    let status = mgr.status(state.is_locked(), now_ms);
    emit_mcp_status_changed(&app, &status);
    Ok(exec_result)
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
}
