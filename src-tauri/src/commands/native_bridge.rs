//! Wave R5-2 · 真实浏览器伴生扩展桥接管理与一键注册 IPC。

use tauri::State;

use crate::core::native_bridge::{
    get_browser_bridge_status, register_native_messaging_host, resolve_extension_dir,
    BrowserBridgeStatusDto,
};
use crate::ipc::IpcError;
use crate::runtime::VaultRuntime;

#[tauri::command(rename_all = "snake_case")]
pub fn vault_browser_bridge_status(
    state: State<'_, VaultRuntime>,
) -> Result<BrowserBridgeStatusDto, IpcError> {
    Ok(get_browser_bridge_status(state.inner(), None))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_browser_bridge_register(
    state: State<'_, VaultRuntime>,
    extension_ids: Option<Vec<String>>,
) -> Result<BrowserBridgeStatusDto, IpcError> {
    register_native_messaging_host(state.inner(), extension_ids, None)
}

pub(crate) fn open_extension_dir_guarded(state: &VaultRuntime) -> Result<String, IpcError> {
    if state.is_locked() {
        return Err(IpcError::crypto_locked(
            "金库已锁定，禁止打开浏览器扩展目录",
        ));
    }
    let dir = resolve_extension_dir();
    if !dir.exists() {
        return Err(IpcError::not_found(format!(
            "未找到浏览器扩展目录: {}",
            dir.to_string_lossy()
        )));
    }
    let dir_str = crate::mail::bridge::strip_windows_verbatim_prefix(&dir.to_string_lossy());
    #[cfg(windows)]
    {
        std::process::Command::new("explorer.exe")
            .arg(&dir_str)
            .spawn()
            .map_err(|e| IpcError::storage(format!("打开扩展目录失败: {e}")))?;
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(&dir_str)
            .spawn()
            .map_err(|e| IpcError::storage(format!("打开扩展目录失败: {e}")))?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(&dir_str)
            .spawn()
            .map_err(|e| IpcError::storage(format!("打开扩展目录失败: {e}")))?;
    }
    Ok(dir_str)
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_browser_bridge_open_extension_dir(
    state: State<'_, VaultRuntime>,
) -> Result<String, IpcError> {
    open_extension_dir_guarded(state.inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::IpcErrorCode;

    #[test]
    fn open_extension_dir_rejects_when_vault_locked() {
        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_nb_dir_guard_{}",
            std::process::id()
        ));
        let rt = VaultRuntime::new_locked(&dir, true);
        let err = open_extension_dir_guarded(&rt)
            .expect_err("open_extension_dir must fail when locked");
        assert_eq!(err.code, IpcErrorCode::CryptoLocked);
    }
}
