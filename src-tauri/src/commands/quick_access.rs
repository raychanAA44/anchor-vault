//! Wave R5-2 · Req 1: 全局悬浮快取条（Quick Access）Tauri IPC 命令

use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder};

use crate::core::quick_access::{
    self, QuickAccessCopyKind, QuickAccessCopyResultDto, QuickAccessItemDto,
    QuickAccessStateDto, QuickAccessTotpPreviewDto, EVENT_QUICK_ACCESS_STATE_CHANGED,
    QUICK_ACCESS_WINDOW_LABEL,
};
use crate::ipc::IpcError;
use crate::runtime::VaultRuntime;

fn ensure_quick_access_window(app: &AppHandle) -> Result<tauri::WebviewWindow, IpcError> {
    if let Some(existing) = app.get_webview_window(QUICK_ACCESS_WINDOW_LABEL) {
        return Ok(existing);
    }
    WebviewWindowBuilder::new(
        app,
        QUICK_ACCESS_WINDOW_LABEL,
        WebviewUrl::App("index.html?mode=quick-access".into()),
    )
    .title("Anchor Vault Quick Access")
    .inner_size(560.0, 420.0)
    .resizable(false)
    .decorations(false)
    .transparent(true)
    .always_on_top(true)
    .skip_taskbar(true)
    .visible(false)
    .center()
    .build()
    .map_err(|err| IpcError::storage(format!("创建悬浮快取窗口失败：{err}")))
}

#[tauri::command]
pub fn vault_quick_access_state(state: State<'_, VaultRuntime>) -> QuickAccessStateDto {
    quick_access::get_quick_access_state(state.inner())
}

#[tauri::command]
pub fn vault_quick_access_show(app: AppHandle) -> Result<QuickAccessStateDto, IpcError> {
    quick_access::capture_foreground_hwnd();
    let win = ensure_quick_access_window(&app)?;
    let _ = win.center();
    let _ = win.show();
    let _ = win.set_focus();
    quick_access::set_ephemeral_visible(true);
    let _ = app.emit(EVENT_QUICK_ACCESS_STATE_CHANGED, "shown");
    let state = app.state::<VaultRuntime>();
    Ok(quick_access::get_quick_access_state(state.inner()))
}

#[tauri::command]
pub fn vault_quick_access_hide(app: AppHandle, restore_focus: Option<bool>) -> Result<bool, IpcError> {
    if let Some(win) = app.get_webview_window(QUICK_ACCESS_WINDOW_LABEL) {
        let _ = win.hide();
    }
    quick_access::set_ephemeral_visible(false);
    let restored = if restore_focus.unwrap_or(true) {
        quick_access::restore_foreground_hwnd()
    } else {
        false
    };
    let _ = app.emit(EVENT_QUICK_ACCESS_STATE_CHANGED, "hidden");
    Ok(restored)
}

#[tauri::command]
pub fn vault_quick_access_search(
    state: State<'_, VaultRuntime>,
    query: String,
    limit: Option<usize>,
) -> Result<Vec<QuickAccessItemDto>, IpcError> {
    quick_access::search_quick_access(state.inner(), &query, limit)
}

#[tauri::command]
pub fn vault_quick_access_copy(
    app: AppHandle,
    state: State<'_, VaultRuntime>,
    entity_id: String,
    kind: QuickAccessCopyKind,
) -> Result<QuickAccessCopyResultDto, IpcError> {
    let res = quick_access::copy_quick_access_item(state.inner(), &entity_id, kind, None)?;
    let _ = app.emit(EVENT_QUICK_ACCESS_STATE_CHANGED, "copied");
    Ok(res)
}

#[tauri::command]
pub fn vault_quick_access_totp_preview(
    state: State<'_, VaultRuntime>,
    entity_id: String,
) -> Result<QuickAccessTotpPreviewDto, IpcError> {
    quick_access::totp_preview_status(state.inner(), &entity_id)
}

#[tauri::command]
pub fn vault_quick_access_set_hotkey(
    app: AppHandle,
    state: State<'_, VaultRuntime>,
    hotkey: String,
) -> Result<QuickAccessStateDto, IpcError> {
    let canonical = quick_access::save_hotkey(state.inner(), &hotkey)?;
    let _ = quick_access::start_hotkey_listener(app.clone(), Some(canonical));
    let _ = app.emit(EVENT_QUICK_ACCESS_STATE_CHANGED, "hotkey_updated");
    Ok(quick_access::get_quick_access_state(state.inner()))
}