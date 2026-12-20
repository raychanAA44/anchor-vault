//! 资产库域命令：实体 / 边 / 历史 / 注册草稿 / 群组 / 取用事件 / 密料 / 总览。

use super::*;

// ---------------------------------------------------------------------------
// 12 项读查询
// ---------------------------------------------------------------------------

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_entities(
    state: State<'_, VaultRuntime>,
    query: EntityQuery,
) -> Result<Page<EntitySummary>, IpcError> {
    state.with_session(|session| repo::list_entities(&session.db, &query).map_err(Into::into))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_get_entity(
    state: State<'_, VaultRuntime>,
    entity_id: String,
) -> Result<EntityDetail, IpcError> {
    state.with_session(|session| repo::get_entity(&session.db, &entity_id).map_err(Into::into))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_query_edges(
    state: State<'_, VaultRuntime>,
    query: EdgeQuery,
) -> Result<EdgeNeighborhood, IpcError> {
    state.with_session(|session| repo::query_edges(&session.db, &query).map_err(Into::into))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_ip_snapshots(
    state: State<'_, VaultRuntime>,
    query: IpSnapshotQuery,
) -> Result<Page<IpSnapshot>, IpcError> {
    state.with_session(|session| repo::list_ip_snapshots(&session.db, &query).map_err(Into::into))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_usage_events(
    state: State<'_, VaultRuntime>,
    query: UsageEventQuery,
) -> Result<Page<UsageEvent>, IpcError> {
    state.with_session(|session| repo::list_usage_events(&session.db, &query).map_err(Into::into))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_field_history(
    state: State<'_, VaultRuntime>,
    query: FieldHistoryQuery,
) -> Result<Page<FieldHistoryEntry>, IpcError> {
    state.with_session(|session| repo::list_field_history(&session.db, &query).map_err(Into::into))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_registration_drafts(
    state: State<'_, VaultRuntime>,
    query: RegistrationDraftQuery,
) -> Result<Page<RegistrationDraft>, IpcError> {
    state.with_session(|session| {
        repo::list_registration_drafts(&session.db, &query).map_err(Into::into)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_get_registration_draft(
    state: State<'_, VaultRuntime>,
    draft_id: String,
) -> Result<RegistrationDraft, IpcError> {
    state.with_session(|session| {
        repo::get_registration_draft(&session.db, &draft_id).map_err(Into::into)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_get_overview_snapshot(
    state: State<'_, VaultRuntime>,
) -> Result<OverviewSnapshot, IpcError> {
    state.with_session(|session| repo::overview_snapshot(&session.db).map_err(Into::into))
}

// ---------------------------------------------------------------------------
// 核心写命令
// ---------------------------------------------------------------------------

#[tauri::command(rename_all = "snake_case")]
pub fn vault_upsert_entity(
    state: State<'_, VaultRuntime>,
    request: UpsertEntityRequest,
) -> Result<crate::core::entities::Entity, IpcError> {
    state.with_session(|session| {
        let entity = repo::upsert_entity_with_pwd_hmac(
            &session.db,
            &session.cold,
            &request,
            &session.pwd_hmac,
        )?;
        refresh_index(session)?;
        Ok(entity)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_delete_entity(
    state: State<'_, VaultRuntime>,
    request: DeleteEntityRequest,
) -> Result<DeleteEntityResponse, IpcError> {
    state.with_session(|session| {
        let mut response = repo::delete_entity(&session.db, &request)?;
        response.receipt = Some(build_mutation_receipt(
            session,
            vec![
                MutationDomain::Entities,
                MutationDomain::Overview,
                MutationDomain::Graph,
                MutationDomain::Risk,
            ],
            vec![response.entity_id.clone()],
            Some(response.entity_id.clone()),
        )?);
        refresh_index(session)?;
        Ok(response)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_restore_entity(
    state: State<'_, VaultRuntime>,
    request: RestoreEntityRequest,
) -> Result<crate::core::entities::Entity, IpcError> {
    state.with_session(|session| {
        let entity = repo::restore_entity(&session.db, &request)?;
        refresh_index(session)?;
        Ok(entity)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_upsert_edge(
    state: State<'_, VaultRuntime>,
    request: UpsertEdgeRequest,
) -> Result<crate::core::entities::Edge, IpcError> {
    state.with_session(|session| {
        let edge = repo::upsert_edge(&session.db, &request)?;
        refresh_index(session)?;
        Ok(edge)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_delete_edge(
    state: State<'_, VaultRuntime>,
    request: DeleteEdgeRequest,
) -> Result<DeleteEdgeResponse, IpcError> {
    state.with_session(|session| {
        let mut response = repo::delete_edge(&session.db, &request)?;
        response.receipt = Some(build_mutation_receipt(
            session,
            vec![
                MutationDomain::Graph,
                MutationDomain::Risk,
                MutationDomain::Overview,
            ],
            Vec::new(),
            None,
        )?);
        refresh_index(session)?;
        Ok(response)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_rebind_edge(
    state: State<'_, VaultRuntime>,
    request: RebindEdgeRequest,
) -> Result<RebindEdgeResponse, IpcError> {
    state.with_session(|session| {
        let mut response = repo::rebind_edge(&session.db, &request)?;
        response.receipt = Some(build_mutation_receipt(
            session,
            vec![
                MutationDomain::Graph,
                MutationDomain::Risk,
                MutationDomain::Overview,
                MutationDomain::Entities,
            ],
            vec![
                response.edge.from_entity_id.clone(),
                response.edge.to_entity_id.clone(),
            ],
            None,
        )?);
        refresh_index(session)?;
        Ok(response)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_rollback_field(
    state: State<'_, VaultRuntime>,
    request: RollbackFieldRequest,
) -> Result<RollbackFieldResponse, IpcError> {
    state.with_session(|session| {
        let mut response = repo::rollback_field(&session.db, &request)?;
        response.receipt = Some(build_mutation_receipt(
            session,
            vec![
                MutationDomain::Entities,
                MutationDomain::Overview,
                MutationDomain::Graph,
                MutationDomain::Risk,
            ],
            vec![response.entity.id.clone()],
            Some(response.entity.id.clone()),
        )?);
        refresh_index(session)?;
        Ok(response)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_save_registration_draft(
    state: State<'_, VaultRuntime>,
    request: SaveRegistrationDraftRequest,
) -> Result<RegistrationDraft, IpcError> {
    state.with_session(|session| {
        repo::save_registration_draft(&session.db, &session.cold, &request).map_err(Into::into)
    })
}

pub(crate) fn commit_registration_command_inner(
    state: &VaultRuntime,
    request: CommitRegistrationRequest,
) -> Result<CommitRegistrationResponse, IpcError> {
    state.with_session(|session| {
        let mut response = repo::commit_registration_for_ipc(
            &session.db,
            &session.cold,
            &request,
            &session.pwd_hmac,
        )?;
        let primary_entity_id = response.platform_entity.id.clone();
        let mut affected_entity_ids = vec![primary_entity_id.clone()];
        for edge in &response.created_edges {
            affected_entity_ids.push(edge.from_entity_id.clone());
            affected_entity_ids.push(edge.to_entity_id.clone());
        }
        affected_entity_ids.extend(response.archived_temp_entity_ids.iter().cloned());
        let mut seen = std::collections::BTreeSet::new();
        affected_entity_ids.retain(|id| seen.insert(id.clone()));
        response.receipt = Some(build_mutation_receipt(
            session,
            vec![
                MutationDomain::Entities,
                MutationDomain::Overview,
                MutationDomain::Graph,
                MutationDomain::Risk,
            ],
            affected_entity_ids,
            Some(primary_entity_id),
        )?);
        refresh_index(session)?;
        Ok(response)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_commit_registration(
    state: State<'_, VaultRuntime>,
    request: CommitRegistrationRequest,
) -> Result<CommitRegistrationResponse, IpcError> {
    commit_registration_command_inner(state.inner(), request)
}

// ---------------------------------------------------------------------------
// 增量命令：取用事件 / 密料 / 分组
// ---------------------------------------------------------------------------

#[tauri::command(rename_all = "snake_case")]
pub fn vault_record_usage_event(
    state: State<'_, VaultRuntime>,
    request: RecordUsageEventRequest,
) -> Result<UsageEvent, IpcError> {
    state
        .with_session(|session| repo::record_usage_event(&session.db, &request).map_err(Into::into))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_seal_secret(
    state: State<'_, VaultRuntime>,
    request: SealSecretRequest,
) -> Result<SecretRef, IpcError> {
    state.with_session(|session| repo::seal_secret(&session.cold, &request).map_err(Into::into))
}

pub(crate) fn reveal_secret_session_inner(
    state: &VaultRuntime,
    request: RevealSecretRequest,
) -> Result<RevealSecretResponse, IpcError> {
    state.with_session(|session| {
        repo::reveal_secret(&session.db, &session.cold, &request).map_err(Into::into)
    })
}

#[cfg(test)]
pub(crate) fn reveal_secret_command_inner(
    state: &VaultRuntime,
    request: RevealSecretRequest,
) -> Result<RevealSecretResponse, IpcError> {
    super::v6::assert_sensitive_action_allowed(state, "reveal_secret")?;
    reveal_secret_session_inner(state, request)
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_reveal_secret(
    state: State<'_, VaultRuntime>,
    request: RevealSecretRequest,
) -> Result<RevealSecretResponse, IpcError> {
    super::v6::assert_sensitive_action_allowed(state.inner(), "reveal_secret")?;
    reveal_secret_session_inner(state.inner(), request)
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_groups(state: State<'_, VaultRuntime>) -> Result<Vec<Group>, IpcError> {
    state.with_session(|session| repo::list_groups(&session.db).map_err(Into::into))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_upsert_group(
    state: State<'_, VaultRuntime>,
    request: UpsertGroupRequest,
) -> Result<Group, IpcError> {
    state.with_session(|session| {
        let group = repo::upsert_group(&session.db, &request)?;
        refresh_index(session)?;
        Ok(group)
    })
}
