//! 原生系统文件/目录选择器与资源管理器定位命令（0 新 crate）。
//!
//! 所有阻塞 Win32 模态框与进程拉起均在 `tauri::async_runtime::spawn_blocking`
//! 中执行，避免阻塞 Tauri 主事件循环。

use super::*;
use crate::core::os_dialog;
use crate::ipc::{
    PickFileRequest, PickFolderRequest, PickPathResponse, RevealInFolderRequest,
    RevealInFolderResponse, SaveFileRequest,
};

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_pick_file(request: PickFileRequest) -> Result<PickPathResponse, IpcError> {
    tauri::async_runtime::spawn_blocking(move || {
        os_dialog::pick_file(&request).map_err(IpcError::from)
    })
    .await
    .map_err(join_error)?
}

fn require_dialog_unlocked(state: &VaultRuntime, action: &str) -> Result<(), IpcError> {
    if state.is_locked() {
        return Err(IpcError::crypto_locked(format!(
            "金库已锁定，禁止执行 {action}"
        )));
    }
    Ok(())
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_save_file(
    state: State<'_, VaultRuntime>,
    request: SaveFileRequest,
) -> Result<PickPathResponse, IpcError> {
    require_dialog_unlocked(state.inner(), "vault_save_file")?;
    tauri::async_runtime::spawn_blocking(move || {
        os_dialog::save_file(&request).map_err(IpcError::from)
    })
    .await
    .map_err(join_error)?
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_pick_folder(request: PickFolderRequest) -> Result<PickPathResponse, IpcError> {
    tauri::async_runtime::spawn_blocking(move || {
        os_dialog::pick_folder(&request).map_err(IpcError::from)
    })
    .await
    .map_err(join_error)?
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_reveal_in_folder(
    state: State<'_, VaultRuntime>,
    request: RevealInFolderRequest,
) -> Result<RevealInFolderResponse, IpcError> {
    require_dialog_unlocked(state.inner(), "vault_reveal_in_folder")?;
    tauri::async_runtime::spawn_blocking(move || {
        os_dialog::reveal_in_folder(&request).map_err(IpcError::from)
    })
    .await
    .map_err(join_error)?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dialog_sensitive_actions_reject_when_vault_locked() {
        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_dialog_guard_{}",
            std::process::id()
        ));
        let rt = VaultRuntime::new_locked(&dir, true);
        let err_reveal = require_dialog_unlocked(&rt, "vault_reveal_in_folder")
            .expect_err("reveal_in_folder must fail when locked");
        assert_eq!(err_reveal.code, IpcErrorCode::CryptoLocked);
        let err_save = require_dialog_unlocked(&rt, "vault_save_file")
            .expect_err("save_file must fail when locked");
        assert_eq!(err_save.code, IpcErrorCode::CryptoLocked);
    }
}
