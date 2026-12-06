//! Phase 3A · 快照 / `.avbackup` / 冷块 GC / 便携与离线胶囊命令。
//!
//! 所有重活（快照复制、Argon2id、Scrypt、ZIP/deflate）均在
//! `tauri::async_runtime::spawn_blocking` 中执行，避免阻塞 UI 线程。

use super::*;
use crate::core::storage::envelope;
use crate::ipc::{
    CreateSnapshotRequest, CreateSnapshotResponse, ExportAvBackupRequest, ExportAvBackupResponse,
    ExportOfflineCapsuleRequest, ExportOfflineCapsuleResponse, ExportPortableArchiveRequest,
    ExportPortableArchiveResponse, ListSnapshotsResponse, RestoreAvBackupRequest,
    RestoreAvBackupResponse, RollbackSnapshotRequest, RollbackSnapshotResponse, RunColdGcResponse,
};
use crate::runtime::VaultRuntime;

const COLD_GC_GRACE_24H_MS: u64 = 24 * 60 * 60 * 1000;

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_create_snapshot(
    app: tauri::AppHandle,
    request: CreateSnapshotRequest,
) -> Result<CreateSnapshotResponse, IpcError> {
    let now_ms = envelope::now_millis();
    tauri::async_runtime::spawn_blocking(move || {
        let runtime = app.state::<VaultRuntime>();
        runtime.inner().create_snapshot(request, now_ms)
    })
    .await
    .map_err(join_error)?
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_list_snapshots(
    app: tauri::AppHandle,
) -> Result<ListSnapshotsResponse, IpcError> {
    tauri::async_runtime::spawn_blocking(move || {
        let runtime = app.state::<VaultRuntime>();
        runtime.inner().list_snapshots()
    })
    .await
    .map_err(join_error)?
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_rollback_snapshot(
    app: tauri::AppHandle,
    request: RollbackSnapshotRequest,
) -> Result<RollbackSnapshotResponse, IpcError> {
    let now_ms = envelope::now_millis();
    tauri::async_runtime::spawn_blocking(move || {
        let runtime = app.state::<VaultRuntime>();
        runtime.inner().rollback_snapshot(request, now_ms)
    })
    .await
    .map_err(join_error)?
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_export_avbackup(
    app: tauri::AppHandle,
    request: ExportAvBackupRequest,
) -> Result<ExportAvBackupResponse, IpcError> {
    let now_ms = envelope::now_millis();
    tauri::async_runtime::spawn_blocking(move || {
        let runtime = app.state::<VaultRuntime>();
        runtime.inner().export_avbackup(request, now_ms)
    })
    .await
    .map_err(join_error)?
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_restore_avbackup(
    app: tauri::AppHandle,
    request: RestoreAvBackupRequest,
) -> Result<RestoreAvBackupResponse, IpcError> {
    let now_ms = envelope::now_millis();
    tauri::async_runtime::spawn_blocking(move || {
        let runtime = app.state::<VaultRuntime>();
        runtime.inner().restore_avbackup(request, now_ms)
    })
    .await
    .map_err(join_error)?
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_run_cold_gc(
    app: tauri::AppHandle,
) -> Result<RunColdGcResponse, IpcError> {
    let now_ms = envelope::now_millis();
    tauri::async_runtime::spawn_blocking(move || {
        let runtime = app.state::<VaultRuntime>();
        runtime
            .inner()
            .run_cold_gc(COLD_GC_GRACE_24H_MS, now_ms)
    })
    .await
    .map_err(join_error)?
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_export_portable_archive(
    app: tauri::AppHandle,
    request: ExportPortableArchiveRequest,
) -> Result<ExportPortableArchiveResponse, IpcError> {
    let now_ms = envelope::now_millis();
    tauri::async_runtime::spawn_blocking(move || {
        let runtime = app.state::<VaultRuntime>();
        runtime.inner().export_portable_archive(request, now_ms)
    })
    .await
    .map_err(join_error)?
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_export_offline_capsule(
    app: tauri::AppHandle,
    request: ExportOfflineCapsuleRequest,
) -> Result<ExportOfflineCapsuleResponse, IpcError> {
    let now_ms = envelope::now_millis();
    tauri::async_runtime::spawn_blocking(move || {
        let runtime = app.state::<VaultRuntime>();
        runtime.inner().export_offline_capsule(request, now_ms)
    })
    .await
    .map_err(join_error)?
}
