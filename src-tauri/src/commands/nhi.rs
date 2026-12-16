//! Wave R5-4 · S5 非人类身份（NHI）一等治理、体检第 7 维与零停机轮换 Tauri IPC 命令。
//! 所有命令严格标注 `#[tauri::command(rename_all = "snake_case")]`。

use tauri::{AppHandle, State};

use crate::commands::v6::assert_sensitive_action_allowed;
use crate::core::nhi::{
    self, NhiAuditReportDto, NhiIdentityDetailDto, NhiRotationPlaybookDto,
    RotateNhiSecretRequest, RotateNhiSecretResultDto,
};
use crate::core::storage::envelope;
use crate::ipc::IpcError;
use crate::runtime::VaultRuntime;

fn extract_main_hwnd_for_nhi(app: &AppHandle) -> Option<isize> {
    #[cfg(windows)]
    {
        use tauri::Manager;
        app.get_webview_window("main")
            .and_then(|win| win.hwnd().ok())
            .map(|h| h.0 as isize)
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        None
    }
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_nhi_ledger_list(
    state: State<'_, VaultRuntime>,
) -> Result<Vec<NhiIdentityDetailDto>, IpcError> {
    state.with_session(|session| nhi::list_nhi_ledger(session.db.conn(), envelope::now_millis()))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_nhi_detail(
    state: State<'_, VaultRuntime>,
    identity_id: String,
) -> Result<NhiIdentityDetailDto, IpcError> {
    state.with_session(|session| {
        nhi::get_nhi_detail(session.db.conn(), &identity_id, envelope::now_millis())
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_nhi_audit_check(
    state: State<'_, VaultRuntime>,
) -> Result<NhiAuditReportDto, IpcError> {
    state.with_session(|session| nhi::audit_nhi_governance(session.db.conn(), envelope::now_millis()))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_nhi_rotation_playbook(
    state: State<'_, VaultRuntime>,
    identity_id: String,
) -> Result<NhiRotationPlaybookDto, IpcError> {
    state.with_session(|session| {
        nhi::build_rotation_playbook(
            session.db.conn(),
            &session.cold,
            &identity_id,
            envelope::now_millis(),
        )
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_nhi_rotate_secret(
    app: AppHandle,
    state: State<'_, VaultRuntime>,
    request: RotateNhiSecretRequest,
) -> Result<RotateNhiSecretResultDto, IpcError> {
    if state.is_locked() {
        return Err(IpcError::crypto_locked("金库已锁定，禁止执行机器凭据零停机轮换"));
    }
    assert_sensitive_action_allowed(state.inner(), "nhi_rotate_secret")?;
    if let Some(reauth) = request.reauth.as_ref() {
        let hwnd = extract_main_hwnd_for_nhi(&app);
        state.verify_reauth(reauth, hwnd)?;
    }
    state.with_session(|session| {
        nhi::rotate_nhi_secret(
            session.db.conn(),
            &session.cold,
            &request,
            envelope::now_millis(),
        )
    })
}
