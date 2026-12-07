//! Phase 3B · 导入向导 IPC 命令（7 条冻结契约）。

use tauri::State;

use crate::core::import::{commit_rollback, disambiguate, parsers};
use crate::core::storage::sqlcipher::repo;
use crate::ipc::{
    ExportFailedImportCsvRequest, ExportFailedImportCsvResponse, ImportBatchStatus,
    ImportBatchSummaryDto, ImportCommitRequest, ImportCommitResponse, ImportPreviewRequest,
    ImportPreviewResponse, ImportProbeRequest, ImportProbeResponse,
    ImportRollbackBatchRequest, ImportRollbackBatchResponse, ImportSourceFormat,
    ListImportBatchesResponse, WriteImportTemplateRequest, WriteImportTemplateResponse, IpcError,
};
use crate::runtime::VaultRuntime;

use super::refresh_index;

#[tauri::command(rename_all = "snake_case")]
pub fn vault_import_probe_file(
    state: State<'_, VaultRuntime>,
    request: ImportProbeRequest,
) -> Result<ImportProbeResponse, IpcError> {
    let data_dir = state.data_dir().to_path_buf();
    parsers::probe_file(&request.file_path, request.format_hint, &data_dir)
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_import_preview(
    state: State<'_, VaultRuntime>,
    request: ImportPreviewRequest,
) -> Result<ImportPreviewResponse, IpcError> {
    let data_dir = state.data_dir().to_path_buf();
    let parsed = parsers::parse_import(
        &request.file_path,
        request.format,
        &request.column_mappings,
        &data_dir,
    )?;
    state.with_session(|session| {
        let disambiguation =
            disambiguate::disambiguate(&session.db, &session.pwd_hmac, &parsed.records)?;
        commit_rollback::build_preview(&session.db, &parsed, &disambiguation, &request)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_import_commit(
    state: State<'_, VaultRuntime>,
    request: ImportCommitRequest,
) -> Result<ImportCommitResponse, IpcError> {
    let data_dir = state.data_dir().to_path_buf();
    let parsed = parsers::parse_import(
        &request.file_path,
        request.format,
        &request.column_mappings,
        &data_dir,
    )?;
    state.with_session(|session| {
        let response = commit_rollback::commit_parsed_import(
            &session.db,
            &session.cold,
            &session.pwd_hmac,
            &data_dir,
            parsed,
            &request,
            now_millis(),
        )?;
        refresh_index(session)?;
        Ok(response)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_import_list_batches(
    state: State<'_, VaultRuntime>,
) -> Result<ListImportBatchesResponse, IpcError> {
    state.with_session(|session| {
        let batches = repo::import_batches::list_import_batches(&session.db)?;
        let batches = batches
            .into_iter()
            .map(|batch| {
                let (created_count, updated_count, skipped_count, failed_count) =
                    repo::import_batches::batch_counts(&batch);
                ImportBatchSummaryDto {
                    id: batch.id.clone(),
                    source_format: source_format_from_db(&batch.source_format),
                    status: status_from_db(&batch.status),
                    created_count,
                    updated_count,
                    skipped_count,
                    failed_count,
                    created_at: batch.created_at,
                    rolled_back_at: batch.rolled_back_at,
                    can_rollback: batch.status != "rolled_back",
                }
            })
            .collect();
        Ok(ListImportBatchesResponse { batches })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_import_rollback_batch(
    state: State<'_, VaultRuntime>,
    request: ImportRollbackBatchRequest,
) -> Result<ImportRollbackBatchResponse, IpcError> {
    state.with_session(|session| {
        let response = commit_rollback::rollback_import_batch(
            &session.db,
            &session.cold,
            &request.batch_id,
            now_millis(),
        )?;
        refresh_index(session)?;
        Ok(response)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_import_export_failed_csv(
    state: State<'_, VaultRuntime>,
    request: ExportFailedImportCsvRequest,
) -> Result<ExportFailedImportCsvResponse, IpcError> {
    let output = state.validate_export_output_path(&request.output_path)?;
    let failures = if let Some(batch_id) = &request.batch_id {
        state.with_session(|session| {
            commit_rollback::failed_rows_for_batch(&session.db, batch_id)
        })?
    } else {
        request.failed_rows
    };
    let (row_count, size_bytes) = commit_rollback::export_failed_csv(&output, &failures)?;
    Ok(ExportFailedImportCsvResponse {
        output_path: output.to_string_lossy().to_string(),
        row_count,
        size_bytes,
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_import_write_template(
    state: State<'_, VaultRuntime>,
    request: WriteImportTemplateRequest,
) -> Result<WriteImportTemplateResponse, IpcError> {
    let output = state.validate_export_output_path(&request.output_path)?;
    commit_rollback::write_template(&output)
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

fn source_format_from_db(value: &str) -> ImportSourceFormat {
    match value {
        "onepassword_1pux" => ImportSourceFormat::Onepassword1pux,
        "bitwarden_json" => ImportSourceFormat::BitwardenJson,
        "chrome_csv" => ImportSourceFormat::ChromeCsv,
        _ => ImportSourceFormat::Csv,
    }
}

fn status_from_db(value: &str) -> ImportBatchStatus {
    match value {
        "rolled_back" => ImportBatchStatus::RolledBack,
        "partial_rollback" => ImportBatchStatus::PartialRollback,
        _ => ImportBatchStatus::Committed,
    }
}
