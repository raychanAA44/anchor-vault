//! Wave R5-2 · Req 1: 全局悬浮快取条（Quick Access）Tauri IPC 命令

use tauri::{AppHandle, Emitter, Manager, State};

use crate::commands_ch02::{current_masking_mode, V6MaskingMode};
use crate::core::quick_access::{
    self, QuickAccessAutoTypeMode, QuickAccessAutoTypeResultDto, QuickAccessCopyKind,
    QuickAccessCopyResultDto, QuickAccessItemDto, QuickAccessStateDto,
    QuickAccessTotpPreviewDto, EVENT_QUICK_ACCESS_STATE_CHANGED, QUICK_ACCESS_WINDOW_LABEL,
};
use crate::ipc::IpcError;
use crate::runtime::VaultRuntime;

#[tauri::command]
pub fn vault_quick_access_state(state: State<'_, VaultRuntime>) -> QuickAccessStateDto {
    quick_access::get_quick_access_state(state.inner())
}

#[tauri::command]
pub async fn vault_quick_access_show(app: AppHandle) -> Result<QuickAccessStateDto, IpcError> {
    quick_access::capture_foreground_hwnd();
    let win = quick_access::ensure_quick_access_window(&app)?;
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
    if res.ttl_secs > 0 {
        let label = match kind {
            QuickAccessCopyKind::Password => "密码",
            QuickAccessCopyKind::Totp => "动态验证码",
            QuickAccessCopyKind::AvPointer => "安全指针",
        };
        let _ = app.emit(
            "vault://clipboard-lease-changed",
            serde_json::json!({
                "active": true,
                "cleared": false,
                "ttl_secs": res.ttl_secs,
                "label": label,
            }),
        );
    }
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

#[tauri::command]
pub async fn vault_quick_access_auto_type(
    app: AppHandle,
    state: State<'_, VaultRuntime>,
    entity_id: String,
    mode: QuickAccessAutoTypeMode,
    submit_enter: Option<bool>,
) -> Result<QuickAccessAutoTypeResultDto, IpcError> {
    let runtime = state.inner();
    if runtime.is_locked() {
        return Err(IpcError::crypto_locked("金库已锁定，请先解锁"));
    }
    if current_masking_mode() == V6MaskingMode::Full {
        return Err(IpcError::validation_failed(
            "公共防窥模式已开启，已屏蔽自动键入，请先解除防窥",
        ));
    }
    if quick_access::precheck_auto_type_target().is_ok() {
        if let Some(win) = app.get_webview_window(QUICK_ACCESS_WINDOW_LABEL) {
            let _ = win.hide();
        }
        quick_access::set_ephemeral_visible(false);
    }
    // 同步 SendInput/焦点恢复迁至 spawn_blocking，避免堵死 Tauri IPC 通道；
    // 闭包经 AppHandle 取 State 以满足 'static + Send。
    let app_blocking = app.clone();
    let submit = submit_enter.unwrap_or(false);
    let res = tauri::async_runtime::spawn_blocking(move || {
        let runtime = app_blocking.state::<VaultRuntime>();
        quick_access::auto_type_quick_access_item(runtime.inner(), &entity_id, mode, submit)
    })
    .await
    .map_err(|err| {
        IpcError::new(
            crate::ipc::IpcErrorCode::Internal,
            format!("自动键入任务失败: {err}"),
        )
    })??;
    let event = if res.ok {
        "auto_typed"
    } else {
        "auto_type_blocked"
    };
    let _ = app.emit(EVENT_QUICK_ACCESS_STATE_CHANGED, event);
    Ok(res)
}
