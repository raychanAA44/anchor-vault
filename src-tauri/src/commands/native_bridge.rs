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

#[tauri::command(rename_all = "snake_case")]
pub fn vault_browser_bridge_open_extension_dir() -> Result<String, IpcError> {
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
