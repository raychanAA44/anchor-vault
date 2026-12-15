//! Wave R4-11 · 平台政策动态更新引擎（Platform Policy Engine）IPC 命令层。
//!
//! 7 个标准命令：
//! 1. `vault_policy_list`
//! 2. `vault_policy_get`
//! 3. `vault_policy_set_user_override`
//! 4. `vault_policy_apply_diff`
//! 5. `vault_policy_list_impacted`
//! 6. `vault_policy_import_pack`
//! 7. `vault_policy_export_pack`

use tauri::State;

use crate::core::policy_engine;
use crate::ipc::{
    ApplyPolicyDiffRequest, ApplyPolicyDiffResponse, ExportPolicyPackRequest,
    ExportPolicyPackResponse, GetPlatformPolicyRequest, ImportPolicyPackRequest,
    ImportPolicyPackResponse, IpcError, ListPolicyImpactedQuery, PlatformPolicyViewDto,
    PolicyImpactedEntityDto, SetPolicyUserOverrideRequest,
};
use crate::runtime::VaultRuntime;

#[tauri::command(rename_all = "snake_case")]
pub fn vault_policy_list(
    state: State<'_, VaultRuntime>,
) -> Result<Vec<PlatformPolicyViewDto>, IpcError> {
    let now_ms = crate::mail::parser::now_millis();
    state.with_session(|session| policy_engine::list_policies(&session.db, now_ms))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_policy_get(
    state: State<'_, VaultRuntime>,
    request: GetPlatformPolicyRequest,
) -> Result<PlatformPolicyViewDto, IpcError> {
    let now_ms = crate::mail::parser::now_millis();
    state.with_session(|session| policy_engine::get_policy(&session.db, &request.platform_id, now_ms))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_policy_set_user_override(
    state: State<'_, VaultRuntime>,
    request: SetPolicyUserOverrideRequest,
) -> Result<PlatformPolicyViewDto, IpcError> {
    let now_ms = crate::mail::parser::now_millis();
    state.with_session(|session| policy_engine::set_user_override(&session.db, &request, now_ms))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_policy_apply_diff(
    state: State<'_, VaultRuntime>,
    request: ApplyPolicyDiffRequest,
) -> Result<ApplyPolicyDiffResponse, IpcError> {
    let now_ms = crate::mail::parser::now_millis();
    state.with_session(|session| policy_engine::apply_policy_diff(&session.db, &request, now_ms))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_policy_list_impacted(
    state: State<'_, VaultRuntime>,
    query: Option<ListPolicyImpactedQuery>,
) -> Result<Vec<PolicyImpactedEntityDto>, IpcError> {
    let now_ms = crate::mail::parser::now_millis();
    let platform_id = query.and_then(|q| q.platform_id);
    state.with_session(|session| {
        policy_engine::list_impacted_entities(&session.db, platform_id.as_deref(), now_ms)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_policy_import_pack(
    state: State<'_, VaultRuntime>,
    request: ImportPolicyPackRequest,
) -> Result<ImportPolicyPackResponse, IpcError> {
    let now_ms = crate::mail::parser::now_millis();
    state.with_session(|session| policy_engine::import_policy_pack(&session.db, &request, now_ms))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_policy_export_pack(
    state: State<'_, VaultRuntime>,
    request: Option<ExportPolicyPackRequest>,
) -> Result<ExportPolicyPackResponse, IpcError> {
    let now_ms = crate::mail::parser::now_millis();
    let req = request.unwrap_or_default();
    state.with_session(|session| policy_engine::export_policy_pack(&session.db, &req, now_ms))
}
