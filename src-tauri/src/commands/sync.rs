//! Phase 3B / Wave R3-2 · `.avdelta` 增量同步 IPC 命令（本地目录默认，可选受控 WebDAV 密文传输）。
//!
//! 所有命令均经 `state.with_session` 锁态门控，从当前已解锁会话派生 `HKDF_DOMAIN_SYNC` 子密钥与 `vault_id`。
//! 默认 `webdav_enabled = false` 时仅操作本地目录与 SQLCipher，不发起任何网络请求；启用 WebDAV 后仅通过白名单通道传输密文分片。

use super::*;

use crate::core::storage::envelope;
use crate::core::sync::engine::{self, SyncEnvironment};
use crate::ipc::{
    ListSyncPeersResponse, SyncConfigDto, SyncConflictEntityIdsResponse, SyncDeltaExportResponse,
    SyncPeerDto, SyncScanApplyResponse, TrustSyncPeerRequest, UpdateSyncConfigRequest,
};

#[tauri::command(rename_all = "snake_case")]
pub fn vault_sync_get_config(
    state: State<'_, VaultRuntime>,
) -> Result<SyncConfigDto, IpcError> {
    state.with_session(|session| {
        let (sync_key, vault_id) = state.derive_sync_context(&session.db)?;
        let env = SyncEnvironment {
            db: &session.db,
            cold: &session.cold,
            pwd_hmac: &session.pwd_hmac,
            sync_key: &sync_key,
            vault_id: &vault_id,
            data_dir: state.data_dir(),
            now_ms: envelope::now_millis(),
        };
        engine::get_config(&env)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_sync_update_config(
    state: State<'_, VaultRuntime>,
    request: UpdateSyncConfigRequest,
) -> Result<SyncConfigDto, IpcError> {
    state.with_session(|session| {
        let (sync_key, vault_id) = state.derive_sync_context(&session.db)?;
        let env = SyncEnvironment {
            db: &session.db,
            cold: &session.cold,
            pwd_hmac: &session.pwd_hmac,
            sync_key: &sync_key,
            vault_id: &vault_id,
            data_dir: state.data_dir(),
            now_ms: envelope::now_millis(),
        };
        engine::update_config(&env, request)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_sync_list_peers(
    state: State<'_, VaultRuntime>,
) -> Result<ListSyncPeersResponse, IpcError> {
    state.with_session(|session| {
        let (sync_key, vault_id) = state.derive_sync_context(&session.db)?;
        let env = SyncEnvironment {
            db: &session.db,
            cold: &session.cold,
            pwd_hmac: &session.pwd_hmac,
            sync_key: &sync_key,
            vault_id: &vault_id,
            data_dir: state.data_dir(),
            now_ms: envelope::now_millis(),
        };
        engine::list_peers(&env)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_sync_trust_peer(
    state: State<'_, VaultRuntime>,
    request: TrustSyncPeerRequest,
) -> Result<SyncPeerDto, IpcError> {
    state.with_session(|session| {
        let (sync_key, vault_id) = state.derive_sync_context(&session.db)?;
        let env = SyncEnvironment {
            db: &session.db,
            cold: &session.cold,
            pwd_hmac: &session.pwd_hmac,
            sync_key: &sync_key,
            vault_id: &vault_id,
            data_dir: state.data_dir(),
            now_ms: envelope::now_millis(),
        };
        engine::trust_peer(&env, request)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_sync_export_delta(
    state: State<'_, VaultRuntime>,
) -> Result<SyncDeltaExportResponse, IpcError> {
    state.with_session(|session| {
        let (sync_key, vault_id) = state.derive_sync_context(&session.db)?;
        let env = SyncEnvironment {
            db: &session.db,
            cold: &session.cold,
            pwd_hmac: &session.pwd_hmac,
            sync_key: &sync_key,
            vault_id: &vault_id,
            data_dir: state.data_dir(),
            now_ms: envelope::now_millis(),
        };
        engine::export_delta(&env)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_sync_scan_and_apply(
    state: State<'_, VaultRuntime>,
) -> Result<SyncScanApplyResponse, IpcError> {
    state.with_session(|session| {
        let (sync_key, vault_id) = state.derive_sync_context(&session.db)?;
        let env = SyncEnvironment {
            db: &session.db,
            cold: &session.cold,
            pwd_hmac: &session.pwd_hmac,
            sync_key: &sync_key,
            vault_id: &vault_id,
            data_dir: state.data_dir(),
            now_ms: envelope::now_millis(),
        };
        let response = engine::scan_and_apply(&env)?;
        if response.applied_ops > 0 || response.conflicts_staged > 0 {
            refresh_index(session)?;
        }
        Ok(response)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_sync_list_conflict_entity_ids(
    state: State<'_, VaultRuntime>,
) -> Result<SyncConflictEntityIdsResponse, IpcError> {
    state.with_session(|session| {
        let (sync_key, vault_id) = state.derive_sync_context(&session.db)?;
        let env = SyncEnvironment {
            db: &session.db,
            cold: &session.cold,
            pwd_hmac: &session.pwd_hmac,
            sync_key: &sync_key,
            vault_id: &vault_id,
            data_dir: state.data_dir(),
            now_ms: envelope::now_millis(),
        };
        engine::list_conflict_entity_ids(&env)
    })
}
