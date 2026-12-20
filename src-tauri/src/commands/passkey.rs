//! Wave R6-2A · 原生 Passkey / FIDO CXF v1.0 IPC 命令层。

use tauri::State;

use crate::core::passkey::{
    self, cxf, CreatePasskeyInput, DeletePasskeyResult, PasskeyRecord, SignAssertionInput,
    SignAssertionResult,
};
use crate::ipc::{
    CxfExportRequest, CxfExportResponse, CxfImportRequest, CxfImportResponse, IpcError,
    PasskeyAssertionDto, PasskeyCreateRequest, PasskeyDeleteRequest, PasskeyDeleteResponse,
    PasskeyDto, PasskeyListRequest, PasskeySignAssertionRequest,
};
use crate::runtime::VaultRuntime;

fn now_ms() -> i64 {
    passkey::now_ms()
}

fn map_record(record: PasskeyRecord) -> PasskeyDto {
    PasskeyDto {
        id: record.id,
        entity_id: record.entity_id,
        credential_id_b64u: record.credential_id_b64u,
        rp_id: record.rp_id,
        rp_name: record.rp_name,
        user_handle_b64u: record.user_handle_b64u,
        user_name: record.user_name,
        cose_alg: record.cose_alg,
        sign_count: record.sign_count,
        backup_eligible: record.backup_eligible,
        backup_state: record.backup_state,
        aaguid: record.aaguid,
        transports: record.transports,
        last_used_at: record.last_used_at,
        created_at: record.created_at,
        updated_at: record.updated_at,
    }
}

fn map_assertion(result: SignAssertionResult) -> PasskeyAssertionDto {
    PasskeyAssertionDto {
        passkey_id: result.passkey_id,
        credential_id_b64u: result.credential_id_b64u,
        rp_id: result.rp_id,
        authenticator_data_b64u: result.authenticator_data_b64u,
        client_data_json_b64u: result.client_data_json_b64u,
        signature_b64u: result.signature_b64u,
        sign_count: result.sign_count,
        cose_alg: result.cose_alg,
        flags: result.flags,
        signed_at: result.signed_at,
        audit_seq: result.audit_seq,
        audit_entry_hash: result.audit_entry_hash,
    }
}

fn map_delete(result: DeletePasskeyResult) -> PasskeyDeleteResponse {
    PasskeyDeleteResponse {
        passkey_id: result.passkey_id,
        deleted: result.deleted,
        audit_seq: result.audit_seq,
        audit_entry_hash: result.audit_entry_hash,
    }
}

fn to_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

/// 导出前防窥 + 锁定态硬阻断：full 掩码模式返回 `ValidationFailed` + `PRIVACY_MASK_BLOCKED`。
pub(crate) fn cxf_export_allowed(state: &VaultRuntime) -> Result<(), IpcError> {
    if state.is_locked() {
        return Err(IpcError::crypto_locked("金库已锁定，禁止导出 CXF 归档"));
    }
    super::v6::assert_sensitive_action_allowed(state, "cxf_export")
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_passkey_create(
    state: State<'_, VaultRuntime>,
    request: PasskeyCreateRequest,
) -> Result<PasskeyDto, IpcError> {
    let now = now_ms();
    let input = CreatePasskeyInput {
        entity_id: request.entity_id,
        rp_id: request.rp_id,
        rp_name: request.rp_name,
        user_handle_b64u: request.user_handle_b64u,
        user_name: request.user_name,
        cose_alg: request.cose_alg.unwrap_or(passkey::crypto::COSE_ALG_ES256),
        backup_eligible: request.backup_eligible.unwrap_or(true),
        backup_state: request.backup_state.unwrap_or(false),
        aaguid: request.aaguid,
        transports: request.transports,
        origin: request.origin,
    };
    state.with_session(|session| {
        let record = passkey::create_passkey(&session.db, &session.cold, &input, now)?;
        Ok(map_record(record))
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_passkey_list(
    state: State<'_, VaultRuntime>,
    request: PasskeyListRequest,
) -> Result<Vec<PasskeyDto>, IpcError> {
    state.with_session(|session| {
        let records = passkey::list_passkeys(
            &session.db,
            request.entity_id.as_deref(),
            request.rp_id.as_deref(),
        )?;
        Ok(records.into_iter().map(map_record).collect())
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_passkey_sign_assertion(
    state: State<'_, VaultRuntime>,
    request: PasskeySignAssertionRequest,
) -> Result<PasskeyAssertionDto, IpcError> {
    let now = now_ms();
    let input = SignAssertionInput {
        passkey_id: request.passkey_id,
        origin: request.origin,
        rp_id: request.rp_id,
        challenge: request.challenge,
        user_present: request.user_present.unwrap_or(true),
        user_verified: request.user_verified.unwrap_or(true),
    };
    state.with_session(|session| {
        let result =
            passkey::sign_assertion_for_passkey(&session.db, &session.cold, &input, now)?;
        Ok(map_assertion(result))
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_passkey_delete(
    state: State<'_, VaultRuntime>,
    request: PasskeyDeleteRequest,
) -> Result<PasskeyDeleteResponse, IpcError> {
    let now = now_ms();
    state.with_session(|session| {
        let result = passkey::delete_passkey(&session.db, &session.cold, &request.passkey_id, now)?;
        Ok(map_delete(result))
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_cxf_export(
    state: State<'_, VaultRuntime>,
    request: CxfExportRequest,
) -> Result<CxfExportResponse, IpcError> {
    cxf_export_allowed(state.inner())?;
    let now = now_ms();
    state.with_session(|session| {
        let outcome = cxf::export_cxf(&session.db, &session.cold, &request.passphrase, now)?;
        Ok(CxfExportResponse {
            encrypted_archive: outcome.encrypted_archive,
            accounts_exported: to_u32(outcome.accounts_exported),
            items_exported: to_u32(outcome.items_exported),
            passkeys_exported: to_u32(outcome.passkeys_exported),
            audit_seq: outcome.audit_seq,
            audit_entry_hash: outcome.audit_entry_hash,
            generated_at: outcome.generated_at,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_cxf_import(
    state: State<'_, VaultRuntime>,
    request: CxfImportRequest,
) -> Result<CxfImportResponse, IpcError> {
    let now = now_ms();
    state.with_session(|session| {
        let outcome = cxf::import_cxf(
            &session.db,
            &session.cold,
            &request.payload,
            request.passphrase.as_deref(),
            now,
        )?;
        Ok(CxfImportResponse {
            accounts_imported: to_u32(outcome.accounts_imported),
            items_imported: to_u32(outcome.items_imported),
            passkeys_imported: to_u32(outcome.passkeys_imported),
            passwords_imported: to_u32(outcome.passwords_imported),
            totp_imported: to_u32(outcome.totp_imported),
            notes_imported: to_u32(outcome.notes_imported),
            custom_fields_imported: to_u32(outcome.custom_fields_imported),
            entities_created: to_u32(outcome.entities_created),
            audit_seq: outcome.audit_seq,
            audit_entry_hash: outcome.audit_entry_hash,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::v6::{set_masking_mode_for_test, V6MaskingMode};
    use crate::core::storage::keys::VaultKeys;
    use crate::ipc::IpcErrorCode;

    #[test]
    fn full_masking_blocks_cxf_export_with_privacy_mask_blocked() {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-passkey-mask-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        set_masking_mode_for_test(V6MaskingMode::Full);
        let err = cxf_export_allowed(&runtime).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::ValidationFailed);
        assert!(err
            .detail
            .as_deref()
            .unwrap_or("")
            .contains("PRIVACY_MASK_BLOCKED"));
        set_masking_mode_for_test(V6MaskingMode::Balanced);
        assert!(cxf_export_allowed(&runtime).is_ok());
        runtime.lock();
        let locked_err = cxf_export_allowed(&runtime).unwrap_err();
        assert_eq!(locked_err.code, IpcErrorCode::CryptoLocked);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
