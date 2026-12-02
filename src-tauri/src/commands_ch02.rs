//! CH-02 IPC 命令层：薄封装，所有真相读写下沉到 `core::storage::sqlcipher::repo`。
//!
//! * 查询与写入命令在 `Locked` 态统一返回 `crypto_locked`，绝不触达 SQLCipher；
//! * 批 2 `P1A-BE-RISK` 暂存/风险/图谱入口已全部接入真实 SQLCipher 实现；
//! * 命令层不持有任何 SQL 字符串，仅做 DTO 映射与邻接索引刷新。

use tauri::State;

use crate::core::entities::{SecretRef, CONTRACT_VERSION};
use crate::core::fingerprint;
use crate::core::risk;
use crate::core::staging;
use crate::core::storage::sqlcipher::linked_sqlite_version;
use crate::core::storage::sqlcipher::repo;
use crate::ipc::{
    AddressFingerprintRequest, AddressFingerprintResponse, AppealLog, AppealLogQuery,
    CommitRegistrationRequest, CommitRegistrationResponse, CreateStagingProposalRequest,
    DatabaseInitResult, DeleteEdgeRequest, DeleteEdgeResponse, DeleteEntityRequest,
    DeleteEntityResponse, EdgeNeighborhood, EdgeQuery, EntityDetail, EntityQuery, EntitySummary,
    EnvelopeStatus, FieldHistoryEntry, FieldHistoryQuery, GraphProjectionResponse, Group, IpSnapshot,
    IpSnapshotQuery, IpcError, ListStagingQuery, MailHubSnapshot, MailMessage, MailMessageQuery,
    OverviewSnapshot, Page, PreflightScoreRequest, PreflightScoreResponse, RebindEdgeRequest,
    RebindEdgeResponse, RecordUsageEventRequest, RegistrationDraft, RegistrationDraftQuery,
    ResolveStagingRequest, ResolveStagingResponse, RestoreEntityRequest, RevealSecretRequest,
    RevealSecretResponse, RiskPropagationReport, RollbackFieldRequest, RollbackFieldResponse,
    SaveRegistrationDraftRequest, SealSecretRequest, StagingProposal, UpsertEdgeRequest,
    UpsertEntityRequest, UpsertGroupRequest, UsageEvent, UsageEventQuery, VaultSecurityStatus,
};
use crate::runtime::{VaultRuntime, VaultSession};

fn refresh_index(session: &mut VaultSession) -> Result<(), IpcError> {
    session
        .index
        .rebuild(&session.db)
        .map_err(|err| IpcError::storage(err.to_string()))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_initialize_database(
    state: State<'_, VaultRuntime>,
) -> Result<DatabaseInitResult, IpcError> {
    state.with_session(|session| {
        let schema_version = session
            .db
            .query_i64(
                "SELECT COALESCE(MAX(CAST(value AS INTEGER)), 0) FROM _meta WHERE key = 'schema_version';",
            )
            .map_err(|err| IpcError::storage(err.to_string()))?;
        let sqlcipher_version = session
            .db
            .cipher_version()
            .map_err(|err| IpcError::storage(err.to_string()))?;
        Ok(DatabaseInitResult {
            schema_version,
            sqlcipher_version,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_security_status(
    state: State<'_, VaultRuntime>,
) -> Result<VaultSecurityStatus, IpcError> {
    security_status(&state)
}

fn security_status(state: &VaultRuntime) -> Result<VaultSecurityStatus, IpcError> {
    if state.is_locked() {
        return Ok(VaultSecurityStatus {
            contract_version: CONTRACT_VERSION.to_string(),
            schema_version: None,
            sqlcipher_version: None,
            sqlite_version: linked_sqlite_version(),
            cipher_integrity: None,
            hot_store: "sqlcipher_single_source".to_string(),
            cold_store: "sha256+zstd+xchacha20poly1305".to_string(),
            locked: true,
            dev_mode: state.dev_mode(),
            sqlcipher_wal: false,
            envelope_version: None,
            argon2_params: None,
            outbound_connections: 0,
            envelope_status: EnvelopeStatus::IntegrityUnchecked,
            csp_connect_src: "none".to_string(),
            network_policy: "zero_outbound".to_string(),
        });
    }
    state.with_session(|session| {
        let schema_version = session
            .db
            .query_i64(
                "SELECT COALESCE(MAX(CAST(value AS INTEGER)), 0) FROM _meta WHERE key = 'schema_version';",
            )
            .map_err(|err| IpcError::storage(err.to_string()))?;
        let sqlcipher_version = session
            .db
            .cipher_version()
            .map_err(|err| IpcError::storage(err.to_string()))?;
        let cipher_integrity = session
            .db
            .cipher_integrity_ok()
            .map_err(|err| IpcError::storage(err.to_string()))?;
        let journal_mode = session
            .db
            .query_text("PRAGMA journal_mode;")
            .map_err(|err| IpcError::storage(err.to_string()))?;
        Ok(VaultSecurityStatus {
            contract_version: CONTRACT_VERSION.to_string(),
            schema_version: Some(schema_version),
            sqlcipher_version: Some(sqlcipher_version),
            sqlite_version: linked_sqlite_version(),
            cipher_integrity: Some(cipher_integrity),
            hot_store: "sqlcipher_single_source".to_string(),
            cold_store: "sha256+zstd+xchacha20poly1305".to_string(),
            locked: false,
            dev_mode: state.dev_mode(),
            sqlcipher_wal: journal_mode.eq_ignore_ascii_case("wal"),
            envelope_version: None,
            argon2_params: None,
            outbound_connections: 0,
            envelope_status: EnvelopeStatus::Unlocked,
            csp_connect_src: "none".to_string(),
            network_policy: "zero_outbound".to_string(),
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_address_fingerprint(
    request: AddressFingerprintRequest,
) -> Result<AddressFingerprintResponse, IpcError> {
    if request.country_code.trim().is_empty() {
        return Err(IpcError::invalid_argument("country_code 不得为空"));
    }
    if request.address.trim().is_empty() {
        return Err(IpcError::invalid_argument("address 不得为空"));
    }

    let (algo, normalized, fingerprint) =
        fingerprint::fingerprint_address(&request.country_code, &request.address);
    Ok(AddressFingerprintResponse {
        algo: algo.as_str().to_string(),
        normalized,
        fingerprint,
    })
}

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
pub fn vault_list_mail_messages(
    state: State<'_, VaultRuntime>,
    query: MailMessageQuery,
) -> Result<Page<MailMessage>, IpcError> {
    state.with_session(|session| {
        repo::list_mail_messages(&session.db, &query).map_err(Into::into)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_ip_snapshots(
    state: State<'_, VaultRuntime>,
    query: IpSnapshotQuery,
) -> Result<Page<IpSnapshot>, IpcError> {
    state.with_session(|session| {
        repo::list_ip_snapshots(&session.db, &query).map_err(Into::into)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_usage_events(
    state: State<'_, VaultRuntime>,
    query: UsageEventQuery,
) -> Result<Page<UsageEvent>, IpcError> {
    state.with_session(|session| {
        repo::list_usage_events(&session.db, &query).map_err(Into::into)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_field_history(
    state: State<'_, VaultRuntime>,
    query: FieldHistoryQuery,
) -> Result<Page<FieldHistoryEntry>, IpcError> {
    state.with_session(|session| {
        repo::list_field_history(&session.db, &query).map_err(Into::into)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_appeal_logs(
    state: State<'_, VaultRuntime>,
    query: AppealLogQuery,
) -> Result<Page<AppealLog>, IpcError> {
    state.with_session(|session| {
        repo::list_appeal_logs(&session.db, &query).map_err(Into::into)
    })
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

#[tauri::command(rename_all = "snake_case")]
pub fn vault_get_mail_hub_snapshot(
    state: State<'_, VaultRuntime>,
) -> Result<MailHubSnapshot, IpcError> {
    state.with_session(|session| repo::mail_hub_snapshot(&session.db).map_err(Into::into))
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
        let entity = repo::upsert_entity(&session.db, &session.cold, &request)?;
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
        let response = repo::delete_entity(&session.db, &request)?;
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
        let response = repo::delete_edge(&session.db, &request)?;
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
        let response = repo::rebind_edge(&session.db, &request)?;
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
        let response = repo::rollback_field(&session.db, &request)?;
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

#[tauri::command(rename_all = "snake_case")]
pub fn vault_commit_registration(
    state: State<'_, VaultRuntime>,
    request: CommitRegistrationRequest,
) -> Result<CommitRegistrationResponse, IpcError> {
    state.with_session(|session| {
        let response = repo::commit_registration(&session.db, &session.cold, &request)?;
        refresh_index(session)?;
        Ok(response)
    })
}

// ---------------------------------------------------------------------------
// 增量命令：取用事件 / 密料 / 分组
// ---------------------------------------------------------------------------

#[tauri::command(rename_all = "snake_case")]
pub fn vault_record_usage_event(
    state: State<'_, VaultRuntime>,
    request: RecordUsageEventRequest,
) -> Result<UsageEvent, IpcError> {
    state.with_session(|session| {
        repo::record_usage_event(&session.db, &request).map_err(Into::into)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_seal_secret(
    state: State<'_, VaultRuntime>,
    request: SealSecretRequest,
) -> Result<SecretRef, IpcError> {
    state.with_session(|session| repo::seal_secret(&session.cold, &request).map_err(Into::into))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_reveal_secret(
    state: State<'_, VaultRuntime>,
    request: RevealSecretRequest,
) -> Result<RevealSecretResponse, IpcError> {
    state.with_session(|session| {
        repo::reveal_secret(&session.db, &session.cold, &request).map_err(Into::into)
    })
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
    state.with_session(|session| staging::create_staging_proposal(&session.db, &session.cold, &request))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_resolve_staging_proposal(
    state: State<'_, VaultRuntime>,
    request: ResolveStagingRequest,
) -> Result<ResolveStagingResponse, IpcError> {
    state.with_session(|session| {
        let response =
            staging::resolve_staging_proposal(&session.db, &session.cold, &request)?;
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
    state.with_session(|session| {
        risk::preflight_score(&session.db, &session.index, &request)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_get_graph_projection(
    state: State<'_, VaultRuntime>,
) -> Result<GraphProjectionResponse, IpcError> {
    state.with_session(|session| risk::project_graph(&session.db, &session.index))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-status-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn locked_security_status_never_opens_database() {
        let dir = temp_dir("locked");
        let runtime = VaultRuntime::new_locked(&dir, true);
        let status = security_status(&runtime).unwrap();
        assert!(status.locked);
        assert_eq!(status.schema_version, None);
        assert_eq!(status.sqlcipher_version, None);
        assert_eq!(status.cipher_integrity, None);
        assert!(!status.sqlcipher_wal);
        assert_eq!(status.envelope_status, EnvelopeStatus::IntegrityUnchecked);
        assert_eq!(status.outbound_connections, 0);
        assert_eq!(status.hot_store, "sqlcipher_single_source");
        assert!(!dir.join("vault.db").exists(), "锁态不得创建/打开数据库文件");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unlocked_security_status_reports_live_sqlcipher_facts() {
        let dir = temp_dir("unlocked");
        let keys = crate::core::storage::VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let status = security_status(&runtime).unwrap();
        assert!(!status.locked);
        assert_eq!(status.schema_version, Some(3));
        assert!(status
            .sqlcipher_version
            .as_deref()
            .is_some_and(|version| !version.is_empty()));
        assert_eq!(status.cipher_integrity, Some(true));
        assert!(status.sqlcipher_wal);
        assert_eq!(status.envelope_status, EnvelopeStatus::Unlocked);
        assert_eq!(status.hot_store, "sqlcipher_single_source");
        assert_eq!(status.outbound_connections, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
