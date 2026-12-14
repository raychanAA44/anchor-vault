//! Wave R4-8 · 统一 AI Provider 管理、连通性测试与脱敏会话/Trace 查询 IPC 命令。
//!
//! 铁律：
//! * `vault_ai_upsert_provider` 仅接受 `credential_entity_id` 指针或 `None`，严禁接收任何明文 API Key；
//! * 全防窥态下禁止新增/编辑或测试 L2 外部 Provider（返回 `PRIVACY_MASK_BLOCKED`），L1 回环允许。

use tauri::State;

use crate::core::ai_provider;
use crate::core::storage::sqlcipher::repo::ai_provider as repo_ai;
use crate::ipc::{
    AiProviderDto, AiSessionDto, AiTraceDto, DeleteAiProviderRequest, DeleteAiProviderResponse,
    IpcError, ListAiSessionsQuery, ListAiTracesQuery, TestAiProviderRequest,
    TestAiProviderResponse, UpsertAiProviderRequest,
};
use crate::runtime::VaultRuntime;

#[tauri::command(rename_all = "snake_case")]
pub fn vault_ai_list_providers(state: State<'_, VaultRuntime>) -> Result<Vec<AiProviderDto>, IpcError> {
    state.with_session(|session| Ok(repo_ai::list_ai_providers(&session.db)?))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_ai_upsert_provider(
    state: State<'_, VaultRuntime>,
    request: UpsertAiProviderRequest,
) -> Result<AiProviderDto, IpcError> {
    ai_provider::assert_privacy_mask_allows_provider(request.protocol, &request.base_url)?;
    ai_provider::parse_and_validate_endpoint(request.protocol, &request.base_url)?;
    let now_ms = crate::mail::parser::now_millis();
    state.with_session(|session| Ok(repo_ai::upsert_ai_provider(&session.db, &request, now_ms)?))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_ai_delete_provider(
    state: State<'_, VaultRuntime>,
    request: DeleteAiProviderRequest,
) -> Result<DeleteAiProviderResponse, IpcError> {
    state.with_session(|session| {
        if let Some(provider) = repo_ai::get_ai_provider(&session.db, &request.id)? {
            ai_provider::assert_privacy_mask_allows_provider(
                provider.protocol,
                &provider.base_url,
            )?;
        }
        let deleted = repo_ai::delete_ai_provider(&session.db, &request.id)?;
        Ok(DeleteAiProviderResponse {
            id: request.id,
            deleted,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_ai_test_provider(
    state: State<'_, VaultRuntime>,
    request: TestAiProviderRequest,
) -> Result<TestAiProviderResponse, IpcError> {
    let now_ms = crate::mail::parser::now_millis();
    state.with_session(|session| {
        let provider = repo_ai::get_ai_provider(&session.db, &request.id)?
            .ok_or_else(|| IpcError::not_found(format!("未找到 AI Provider: {}", request.id)))?;
        ai_provider::test_provider_connection(session, &provider, now_ms)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_ai_list_sessions(
    state: State<'_, VaultRuntime>,
    query: Option<ListAiSessionsQuery>,
) -> Result<Vec<AiSessionDto>, IpcError> {
    let limit = query.and_then(|q| q.limit).unwrap_or(20);
    state.with_session(|session| Ok(repo_ai::list_ai_sessions(&session.db, limit)?))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_ai_list_traces(
    state: State<'_, VaultRuntime>,
    query: Option<ListAiTracesQuery>,
) -> Result<Vec<AiTraceDto>, IpcError> {
    let (provider_id, limit) = match query {
        Some(q) => (q.provider_id, q.limit.unwrap_or(50)),
        None => (None, 50),
    };
    state.with_session(|session| {
        Ok(repo_ai::list_ai_traces(
            &session.db,
            provider_id.as_deref(),
            limit,
        )?)
    })
}
