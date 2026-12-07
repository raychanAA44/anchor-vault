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

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_save_file(request: SaveFileRequest) -> Result<PickPathResponse, IpcError> {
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
    request: RevealInFolderRequest,
) -> Result<RevealInFolderResponse, IpcError> {
    tauri::async_runtime::spawn_blocking(move || {
        os_dialog::reveal_in_folder(&request).map_err(IpcError::from)
    })
    .await
    .map_err(join_error)?
}
