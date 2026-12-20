//! Wave R4-4 · 内向受控 Search MCP 客户端 IPC 命令（默认关闭 + 锁屏/`PRIVACY_MASK_BLOCKED` + Airlock 气闸 + `spawn_blocking`）。

use tauri::State;

use crate::core::inward_search::{
    execute_inward_search, global_inward_search_manager, sanitize_and_validate_search_query,
};
use crate::local_engine::airlock;
use crate::core::net_probe::validate_public_https_url;
use crate::ipc::{
    InwardSearchQueryRequest, InwardSearchQueryResponse, InwardSearchStatusDto, IpcError,
    IpcErrorCode, SetInwardSearchEnabledRequest,
};
use crate::runtime::VaultRuntime;

fn validate_inward_search_preconditions(
    runtime: &VaultRuntime,
    action: &str,
) -> Result<(), IpcError> {
    if runtime.is_locked() {
        return Err(IpcError::crypto_locked(
            "金库已锁定，禁止启用或调用内向受控 Search MCP",
        ));
    }
    super::assert_sensitive_action_allowed(runtime, action)?;
    Ok(())
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_inward_search_status(state: State<'_, VaultRuntime>) -> InwardSearchStatusDto {
    global_inward_search_manager().status(state.is_locked())
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_inward_search_set_enabled(
    state: State<'_, VaultRuntime>,
    request: SetInwardSearchEnabledRequest,
) -> Result<InwardSearchStatusDto, IpcError> {
    let mgr = global_inward_search_manager();
    if request.enabled {
        validate_inward_search_preconditions(state.inner(), "inward_search_enable")?;
        mgr.set_enabled(true, request.endpoint_url.as_deref())?;
    } else {
        mgr.stop();
    }
    Ok(mgr.status(state.is_locked()))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_inward_search_query(
    state: State<'_, VaultRuntime>,
    request: InwardSearchQueryRequest,
) -> Result<InwardSearchQueryResponse, IpcError> {
    validate_inward_search_preconditions(state.inner(), "inward_search_query")?;
    let mgr = global_inward_search_manager();
    if !mgr.is_enabled() {
        return Err(IpcError::validation_failed(
            "内向受控 Search MCP 默认关闭，请先显式开启后再发起检索",
        ));
    }

    let endpoint_url = match request.endpoint_url {
        Some(ref ep) if !ep.trim().is_empty() => validate_public_https_url(ep)?.normalized_url,
        _ => mgr.endpoint_url(),
    };

    let now_ms = crate::mail::parser::now_millis();
    let active_mail_otps = state
        .inner()
        .with_session(|session| Ok(airlock::collect_active_mail_otps(session, now_ms)))?;

    let sanitized_query = sanitize_and_validate_search_query(&request.query, &active_mail_otps)?;
    let limit = request.limit.unwrap_or(5).clamp(1, 20);

    let res = tauri::async_runtime::spawn_blocking(move || {
        execute_inward_search(&endpoint_url, &sanitized_query, limit, now_ms)
    })
    .await
    .map_err(|err| IpcError::new(IpcErrorCode::Internal, format!("Search MCP 后台任务失败: {err}")))??;

    mgr.record_query(res.queried_at_ms);
    Ok(res)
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
    fn inward_search_preconditions_block_locked_and_full_mask() {
        let dir = std::env::temp_dir().join(format!(
            "anchor_inward_search_cmd_test_{}_{}",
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
            let mask_err =
                validate_inward_search_preconditions(&runtime, "inward_search_query").unwrap_err();
            assert_eq!(mask_err.code, IpcErrorCode::ValidationFailed);
            assert!(mask_err
                .detail
                .as_deref()
                .unwrap_or_default()
                .contains("PRIVACY_MASK_BLOCKED"));
        }

        assert!(validate_inward_search_preconditions(&runtime, "inward_search_query").is_ok());

        runtime.lock();
        let locked_err =
            validate_inward_search_preconditions(&runtime, "inward_search_query").unwrap_err();
        assert_eq!(locked_err.code, IpcErrorCode::CryptoLocked);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
