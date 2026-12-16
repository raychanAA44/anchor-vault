//! 暂存闸与风险域命令：提案审批 / 风险传播 / 预检评分 / 图谱投影。

use super::*;

// ---------------------------------------------------------------------------
// 批 2 P1A-BE-RISK 真实入口
// ---------------------------------------------------------------------------

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_staging_proposals(
    state: State<'_, VaultRuntime>,
    query: ListStagingQuery,
) -> Result<Page<StagingProposal>, IpcError> {
    state.with_session(|session| staging::list_staging_proposals(&session.db, &query))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_create_staging_proposal(
    state: State<'_, VaultRuntime>,
    request: CreateStagingProposalRequest,
) -> Result<StagingProposal, IpcError> {
    state.with_session(|session| {
        staging::create_staging_proposal_with_tombstone(
            &session.db,
            &session.cold,
            &session.pwd_hmac,
            &request,
        )
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_resolve_staging_proposal(
    state: State<'_, VaultRuntime>,
    request: ResolveStagingRequest,
) -> Result<ResolveStagingResponse, IpcError> {
    state.with_session(|session| {
        let response = staging::resolve_staging_proposal_with_pwd_hmac(
            &session.db,
            &session.cold,
            Some(&session.pwd_hmac),
            &request,
        )?;
        refresh_index(session)?;
        Ok(response)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_get_risk_propagation(
    state: State<'_, VaultRuntime>,
    entity_id: String,
) -> Result<RiskPropagationReport, IpcError> {
    state.with_session(|session| risk::compute_risk_propagation(&session.db, &entity_id))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_preflight_score(
    state: State<'_, VaultRuntime>,
    request: PreflightScoreRequest,
) -> Result<PreflightScoreResponse, IpcError> {
    state.with_session(|session| risk::preflight_score(&session.db, &session.index, &request))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_get_graph_projection(
    state: State<'_, VaultRuntime>,
) -> Result<GraphProjectionResponse, IpcError> {
    state.with_session(|session| risk::project_graph(&session.db, &session.index))
}
