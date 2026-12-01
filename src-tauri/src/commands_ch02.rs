//! CH-02 IPC 命令骨架（15 个）。
//!
//! * `vault_address_fingerprint` / `vault_initialize_database` / `vault_security_status`
//!   为 Phase 1 已落地能力；
//! * 其余查询命令按 CH-02 字段表冻结请求/响应类型，当前返回
//!   `IpcErrorCode::NotImplemented`，不伪造空数据冒充真实查询。

use tauri::State;

use crate::core::entities::CONTRACT_VERSION;
use crate::core::fingerprint;
use crate::core::storage::sqlcipher::linked_sqlite_version;
use crate::ipc::{
    AddressFingerprintRequest, AddressFingerprintResponse, AppealLog, AppealLogQuery,
    DatabaseInitResult, EdgeNeighborhood, EdgeQuery, EntityDetail, EntityQuery, EntitySummary,
    FieldHistoryEntry, FieldHistoryQuery, IpSnapshot, IpSnapshotQuery, IpcError, MailHubSnapshot,
    MailMessage, MailMessageQuery, OverviewSnapshot, Page, RegistrationDraft,
    RegistrationDraftQuery, UsageEvent, UsageEventQuery, VaultSecurityStatus,
};
use crate::runtime::VaultRuntime;

#[tauri::command(rename_all = "snake_case")]
pub fn vault_initialize_database(
    state: State<'_, VaultRuntime>,
) -> Result<DatabaseInitResult, IpcError> {
    let (schema_version, sqlcipher_version) = state
        .initialize_database()
        .map_err(|err| IpcError::storage(err.to_string()))?;
    Ok(DatabaseInitResult {
        schema_version,
        sqlcipher_version,
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_security_status(
    state: State<'_, VaultRuntime>,
) -> Result<VaultSecurityStatus, IpcError> {
    let (schema_version, sqlcipher_version, cipher_integrity) = state
        .security_status()
        .map_err(|err| IpcError::storage(err.to_string()))?;

    Ok(VaultSecurityStatus {
        contract_version: CONTRACT_VERSION.to_string(),
        schema_version: Some(schema_version),
        sqlcipher_version: Some(sqlcipher_version),
        sqlite_version: linked_sqlite_version(),
        cipher_integrity: Some(cipher_integrity),
        hot_store: "messagepack+zstd+xchacha20poly1305".to_string(),
        cold_store: "sha256+zstd+xchacha20poly1305".to_string(),
        locked: false,
        dev_mode: state.dev_key_mode(),
        sqlcipher_wal: true,
        envelope_version: None,
        argon2_params: None,
        outbound_connections: 0,
        envelope_status: crate::ipc::EnvelopeStatus::Unlocked,
        csp_connect_src: "none".to_string(),
        network_policy: "zero_outbound".to_string(),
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

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_entities(query: EntityQuery) -> Result<Page<EntitySummary>, IpcError> {
    let _ = query;
    Err(IpcError::not_implemented("vault_list_entities"))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_get_entity(entity_id: String) -> Result<EntityDetail, IpcError> {
    let _ = entity_id;
    Err(IpcError::not_implemented("vault_get_entity"))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_query_edges(query: EdgeQuery) -> Result<EdgeNeighborhood, IpcError> {
    let _ = query;
    Err(IpcError::not_implemented("vault_query_edges"))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_mail_messages(query: MailMessageQuery) -> Result<Page<MailMessage>, IpcError> {
    let _ = query;
    Err(IpcError::not_implemented("vault_list_mail_messages"))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_ip_snapshots(query: IpSnapshotQuery) -> Result<Page<IpSnapshot>, IpcError> {
    let _ = query;
    Err(IpcError::not_implemented("vault_list_ip_snapshots"))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_usage_events(query: UsageEventQuery) -> Result<Page<UsageEvent>, IpcError> {
    let _ = query;
    Err(IpcError::not_implemented("vault_list_usage_events"))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_field_history(
    query: FieldHistoryQuery,
) -> Result<Page<FieldHistoryEntry>, IpcError> {
    let _ = query;
    Err(IpcError::not_implemented("vault_list_field_history"))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_appeal_logs(query: AppealLogQuery) -> Result<Page<AppealLog>, IpcError> {
    let _ = query;
    Err(IpcError::not_implemented("vault_list_appeal_logs"))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_registration_drafts(
    query: RegistrationDraftQuery,
) -> Result<Page<RegistrationDraft>, IpcError> {
    let _ = query;
    Err(IpcError::not_implemented("vault_list_registration_drafts"))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_get_registration_draft(draft_id: String) -> Result<RegistrationDraft, IpcError> {
    let _ = draft_id;
    Err(IpcError::not_implemented("vault_get_registration_draft"))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_get_overview_snapshot() -> Result<OverviewSnapshot, IpcError> {
    Err(IpcError::not_implemented("vault_get_overview_snapshot"))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_get_mail_hub_snapshot() -> Result<MailHubSnapshot, IpcError> {
    Err(IpcError::not_implemented("vault_get_mail_hub_snapshot"))
}
