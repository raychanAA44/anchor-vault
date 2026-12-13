//! Wave R4-4 · 独立 IP 健康探测沙盒 IPC 命令（默认关闭 + 锁屏/`PRIVACY_MASK_BLOCKED` 门控 + `spawn_blocking`）。

use tauri::State;

use crate::core::net_probe::{global_net_probe_manager, run_public_https_probe};
use crate::ipc::{
    IpcError, IpcErrorCode, NetProbeRunRequest, NetProbeRunResponse, NetProbeStatusDto,
    SetNetProbeEnabledRequest,
};
use crate::runtime::VaultRuntime;

fn validate_net_probe_preconditions(runtime: &VaultRuntime, action: &str) -> Result<(), IpcError> {
    if runtime.is_locked() {
        return Err(IpcError::crypto_locked(
            "金库已锁定，禁止启用或运行独立 IP 健康探测沙盒",
        ));
    }
    super::assert_sensitive_action_allowed(runtime, action)?;
    Ok(())
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_net_probe_status(state: State<'_, VaultRuntime>) -> NetProbeStatusDto {
    global_net_probe_manager().status(state.is_locked())
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_net_probe_set_enabled(
    state: State<'_, VaultRuntime>,
    request: SetNetProbeEnabledRequest,
) -> Result<NetProbeStatusDto, IpcError> {
    let mgr = global_net_probe_manager();
    if request.enabled {
        validate_net_probe_preconditions(state.inner(), "net_probe_enable")?;
        mgr.set_enabled(true);
    } else {
        mgr.stop();
    }
    Ok(mgr.status(state.is_locked()))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_net_probe_run(
    state: State<'_, VaultRuntime>,
    request: NetProbeRunRequest,
) -> Result<NetProbeRunResponse, IpcError> {
    validate_net_probe_preconditions(state.inner(), "net_probe_run")?;
    let mgr = global_net_probe_manager();
    if !mgr.is_enabled() {
        return Err(IpcError::validation_failed(
            "独立 IP 健康探测沙盒默认关闭，请先显式开启后再执行探测",
        ));
    }

    let now_ms = crate::mail::parser::now_millis();
    let url = request.url;
    let timeout_ms = request.timeout_ms;

    let res = tauri::async_runtime::spawn_blocking(move || {
        run_public_https_probe(&url, timeout_ms, now_ms)
    })
    .await
    .map_err(|err| IpcError::new(IpcErrorCode::Internal, format!("探测后台任务失败: {err}")))??;

    mgr.record_probe(res.probed_at_ms, res.status_code);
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
    fn net_probe_preconditions_block_locked_full_mask_and_default_disabled() {
        let dir = std::env::temp_dir().join(format!(
            "anchor_net_probe_cmd_test_{}_{}",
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
            let mask_err = validate_net_probe_preconditions(&runtime, "net_probe_run").unwrap_err();
            assert_eq!(mask_err.code, IpcErrorCode::ValidationFailed);
            assert!(mask_err
                .detail
                .as_deref()
                .unwrap_or_default()
                .contains("PRIVACY_MASK_BLOCKED"));
        }

        assert!(validate_net_probe_preconditions(&runtime, "net_probe_run").is_ok());

        runtime.lock();
        let locked_err = validate_net_probe_preconditions(&runtime, "net_probe_run").unwrap_err();
        assert_eq!(locked_err.code, IpcErrorCode::CryptoLocked);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
