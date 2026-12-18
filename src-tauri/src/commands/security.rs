//! 安全域命令：锁屏 / 信封 / 口令轮换 / 隐私剪贴板 / 安全偏好 / 指纹。

use super::*;
use super::v6::assert_sensitive_action_allowed;
use zeroize::{Zeroize, ZeroizeOnDrop};
use crate::core::storage::envelope;
use crate::ipc::{
    PrepareRotationChallengeResponse, VaultEnvelopeInfo, VaultRotateMasterKeyRequest,
    VaultRotateMasterKeyResponse, VaultUnlockWithRecoveryRequest,
};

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

pub(crate) fn emit_audit_integrity_if_broken(app: &tauri::AppHandle, state: &VaultRuntime) {
    if let Some(alert) = state.last_audit_integrity() {
        if alert.status == "broken" {
            let _ = app.emit("vault://audit-integrity-alert", &alert);
        }
    }
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_audit_chain_status(
    state: State<'_, VaultRuntime>,
) -> Result<crate::core::audit_chain::AuditIntegrityAlertDto, IpcError> {
    let now_ms = envelope::now_millis();
    state.with_session(|session| {
        Ok(
            crate::core::audit_chain::verify_audit_chain(session.db.conn(), now_ms)
                .unwrap_or_else(|_| crate::core::audit_chain::verification_error_alert(now_ms)),
        )
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_audit_chain_list(
    state: State<'_, VaultRuntime>,
    limit: Option<usize>,
) -> Result<Vec<crate::core::audit_chain::AuditChainEntryDto>, IpcError> {
    state.with_session(|session| {
        crate::core::audit_chain::list_audit_chain_events(session.db.conn(), limit.unwrap_or(100))
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_machine_identity_upsert(
    state: State<'_, VaultRuntime>,
    request: crate::core::audit_chain::UpsertMachineIdentityRequest,
) -> Result<crate::core::audit_chain::MachineIdentityDto, IpcError> {
    state.with_session(|session| {
        crate::core::audit_chain::upsert_machine_identity(
            session.db.conn(),
            &request,
            envelope::now_millis(),
        )
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_machine_identity_list(
    state: State<'_, VaultRuntime>,
) -> Result<Vec<crate::core::audit_chain::MachineIdentityDto>, IpcError> {
    state.with_session(|session| crate::core::audit_chain::list_machine_identities(session.db.conn()))
}

#[derive(Debug, Clone, serde::Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct ExportEmergencyKitPdfRequest {
    pub output_path: String,
    pub recovery_phrase_words: Vec<String>,
    /// 非敏纸张规格枚举（无秘密载荷），不参与擦除。
    #[serde(default)]
    #[zeroize(skip)]
    pub paper_size: crate::core::emergency_kit_pdf::EmergencyKitPaperSize,
    pub reauth: crate::ipc::VerifyReauthRequest,
    #[serde(default)]
    pub confirm_verified: Option<bool>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ExportEmergencyKitPdfResponse {
    pub output_path: String,
    pub size_bytes: u64,
    pub vault_fingerprint: String,
    pub paper_size: String,
    pub audit_seq: u64,
    pub exported_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at_ms: Option<i64>,
}

fn extract_main_hwnd_for_security(app: &tauri::AppHandle) -> Option<isize> {
    #[cfg(windows)]
    {
        use tauri::Manager;
        app.get_webview_window("main")
            .and_then(|win| win.hwnd().ok())
            .map(|h| h.0 as isize)
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        None
    }
}

/// Wave R5-1 需求 2：纯离线导出单页矢量 PDF 急救卡（强制防窥阻断 + 二次人类鉴权 + 零临时明文 + 审计链落盘）。
#[tauri::command(rename_all = "snake_case")]
pub fn vault_export_emergency_kit_pdf(
    app: tauri::AppHandle,
    state: State<'_, VaultRuntime>,
    request: ExportEmergencyKitPdfRequest,
) -> Result<ExportEmergencyKitPdfResponse, IpcError> {
    // 1. 锁屏态硬阻断
    if state.is_locked() {
        return Err(IpcError::crypto_locked("金库已锁定，禁止导出急救卡"));
    }
    // 2. 公共防窥模式硬阻断（PRIVACY_MASK_BLOCKED）
    assert_sensitive_action_allowed(state.inner(), "emergency_kit_export")?;
    // 3. 强制二次人类鉴权（主口令或 Windows Hello）
    let hwnd = extract_main_hwnd_for_security(&app);
    state.verify_reauth(&request.reauth, hwnd)?;
    let _ = app.emit(
        "vault://emergency-kit-progress",
        serde_json::json!({ "stage": "reauth_verified", "percent": 25 }),
    );

    // 4. 校验用户指定的目标路径（绝不写入临时目录）
    let output_path = state.validate_export_output_path(&request.output_path)?;
    let now_ms = envelope::now_millis();
    let exported_date_iso = format_utc_date_from_ms(now_ms);

    let vault_id = state
        .envelope_snapshot()?
        .and_then(|env| env.vault_id.clone())
        .unwrap_or_else(|| "offline-vault".to_string());

    let _ = app.emit(
        "vault://emergency-kit-progress",
        serde_json::json!({ "stage": "rendering_vector_pdf", "percent": 55 }),
    );
    let (pdf_bytes, vault_fingerprint) = crate::core::emergency_kit_pdf::render_emergency_kit_pdf(
        &vault_id,
        &request.recovery_phrase_words,
        request.paper_size,
        &exported_date_iso,
    )?;

    // 5. 直接写入目标路径（不落系统临时目录明文）
    let _ = app.emit(
        "vault://emergency-kit-progress",
        serde_json::json!({ "stage": "writing_atomic", "percent": 80 }),
    );
    std::fs::write(&output_path, pdf_bytes.as_slice())
        .map_err(|e| IpcError::storage(format!("写入矢量 PDF 急救卡失败: {e}")))?;
    let size_bytes = pdf_bytes.len() as u64;

    // 6. 写入防篡改审计链并同步灾备状态
    let (audit_seq, verified_at_ms) = state.with_session(|session| {
        let receipt = crate::core::audit_chain::append_audit_event(
            session.db.conn(),
            "emergency_kit_export",
            "human",
            None,
            &serde_json::json!({
                "paper_size": request.paper_size.label(),
                "size_bytes": size_bytes,
                "vault_fingerprint": vault_fingerprint,
            }),
            now_ms,
        )?;
        session
            .db
            .conn()
            .execute(
                "INSERT INTO _meta (key, value) VALUES ('emergency_kit_exported_at_ms', ?1) \
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
                rusqlite::params![now_ms.to_string()],
            )
            .map_err(|e| IpcError::storage(format!("写入急救卡导出时间戳失败: {e}")))?;
        let verified = if request.confirm_verified.unwrap_or(false) {
            session
                .db
                .conn()
                .execute(
                    "INSERT INTO _meta (key, value) VALUES ('emergency_kit_verified_at_ms', ?1) \
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
                    rusqlite::params![now_ms.to_string()],
                )
                .map_err(|e| IpcError::storage(format!("写入灾备核验状态失败: {e}")))?;
            Some(now_ms)
        } else {
            None
        };
        Ok((receipt.seq, verified))
    })?;

    let _ = app.emit(
        "vault://emergency-kit-progress",
        serde_json::json!({ "stage": "done", "percent": 100 }),
    );
    Ok(ExportEmergencyKitPdfResponse {
        output_path: crate::mail::bridge::strip_windows_verbatim_prefix(
            &output_path.to_string_lossy(),
        ),
        size_bytes,
        vault_fingerprint,
        paper_size: request.paper_size.label().to_string(),
        audit_seq,
        exported_at_ms: now_ms,
        verified_at_ms,
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_confirm_emergency_kit_verified(
    state: State<'_, VaultRuntime>,
) -> Result<crate::core::emergency_kit_pdf::EmergencyKitStatusDto, IpcError> {
    let now_ms = envelope::now_millis();
    state.with_session(|session| {
        session
            .db
            .conn()
            .execute(
                "INSERT INTO _meta (key, value) VALUES ('emergency_kit_verified_at_ms', ?1) \
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
                rusqlite::params![now_ms.to_string()],
            )
            .map_err(|e| IpcError::storage(format!("写入灾备核验时间戳失败: {e}")))?;
        let _ = crate::core::audit_chain::append_audit_event(
            session.db.conn(),
            "emergency_kit_verified",
            "human",
            None,
            &serde_json::json!({ "verified": true }),
            now_ms,
        );
        read_emergency_kit_status(session.db.conn())
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_emergency_kit_status(
    state: State<'_, VaultRuntime>,
) -> Result<crate::core::emergency_kit_pdf::EmergencyKitStatusDto, IpcError> {
    state.with_session(|session| read_emergency_kit_status(session.db.conn()))
}

fn read_emergency_kit_status(
    conn: &rusqlite::Connection,
) -> Result<crate::core::emergency_kit_pdf::EmergencyKitStatusDto, IpcError> {
    use rusqlite::OptionalExtension;
    let exported_at_ms: Option<i64> = conn
        .query_row(
            "SELECT value FROM _meta WHERE key = 'emergency_kit_exported_at_ms';",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| IpcError::storage(format!("读取急救卡导出状态失败: {e}")))?
        .and_then(|s| s.parse::<i64>().ok());
    let verified_at_ms: Option<i64> = conn
        .query_row(
            "SELECT value FROM _meta WHERE key = 'emergency_kit_verified_at_ms';",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| IpcError::storage(format!("读取灾备核验状态失败: {e}")))?
        .and_then(|s| s.parse::<i64>().ok());
    Ok(crate::core::emergency_kit_pdf::EmergencyKitStatusDto {
        exported_at_ms,
        verified_at_ms,
    })
}

fn format_utc_date_from_ms(ms: i64) -> String {
    let days = ms.div_euclid(86_400_000);
    // Howard Hinnant civil_from_days algorithm (zero external crate)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}")
}

// ---------------------------------------------------------------------------
// P1B：锁屏 / 信封 / 口令轮换 / 隐私剪贴板 / 空闲安全偏好
// ---------------------------------------------------------------------------

fn strength_report(assessment: crypto::PassphraseAssessment) -> PassphraseStrengthReport {
    let level = match assessment.level {
        crypto::PassphraseLevel::Weak => PassphraseStrengthLevel::Weak,
        crypto::PassphraseLevel::Medium => PassphraseStrengthLevel::Medium,
        crypto::PassphraseLevel::Strong => PassphraseStrengthLevel::Strong,
        crypto::PassphraseLevel::VeryStrong => PassphraseStrengthLevel::VeryStrong,
    };
    PassphraseStrengthReport {
        level,
        score: assessment.score,
        length: assessment.length,
        char_classes: assessment.char_classes,
        meets_minimum: assessment.meets_minimum,
        warnings: assessment.warnings,
    }
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_probe_envelope(
    state: State<'_, VaultRuntime>,
) -> Result<VaultEnvelopeProbeResponse, IpcError> {
    state.probe_envelope()
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_check_passphrase_strength(
    request: CheckPassphraseStrengthRequest,
) -> Result<CheckPassphraseStrengthResponse, IpcError> {
    let report = strength_report(crypto::assess_passphrase(&request.passphrase));
    Ok(CheckPassphraseStrengthResponse {
        requires_weak_ack: !report.meets_minimum,
        min_length_met: report.length >= 12,
        report,
    })
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_forge_master_key(
    app: tauri::AppHandle,
    state: State<'_, VaultRuntime>,
    request: ForgeMasterKeyRequest,
) -> Result<ForgeMasterKeyResponse, IpcError> {
    VaultRuntime::enforce_passphrase_strength(&request.passphrase, request.confirm_weak_ack)?;
    let params = request
        .argon2_params
        .unwrap_or_else(VaultRuntime::default_argon2_params);
    let slots = request.recovery_slot.iter().cloned().collect::<Vec<_>>();
    let migrate_dev_vault = request.migrate_dev_vault;
    let confirm_weak_ack = request.confirm_weak_ack;
    let data_dir = state.data_dir().to_path_buf();
    let passphrase = Zeroizing::new(request.passphrase.clone());
    let response_slots = slots.clone();
    let epoch_before = state.session_epoch();
    let envelope_io_lock = state.envelope_io_lock();

    let prepared = tauri::async_runtime::spawn_blocking(move || {
        let _guard = envelope_io_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        VaultRuntime::prepare_forge(
            &data_dir,
            passphrase.as_str(),
            params,
            &slots,
            migrate_dev_vault,
            confirm_weak_ack,
        )
    })
    .await
    .map_err(join_error)??;

    let envelope_version = prepared.envelope().version;
    let argon2_params = prepared.envelope().argon2_params;
    let recovery_phrase_words = prepared.recovery_phrase_words().to_vec();
    state.install_unlocked(epoch_before, prepared)?;
    let _ = app.emit("vault://unlocked", serde_json::json!({ "method": "recovery" }));
    emit_audit_integrity_if_broken(&app, state.inner());
    VaultRuntime::spawn_background_cold_gc(app, state.session_epoch());
    Ok(ForgeMasterKeyResponse {
        forged: true,
        envelope_version,
        envelope_status: EnvelopeStatus::Unlocked,
        argon2_params,
        migrated_from_dev: migrate_dev_vault,
        recovery_phrase_words,
        recovery_slots: response_slots,
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_envelope_info(
    state: State<'_, VaultRuntime>,
) -> Result<VaultEnvelopeInfo, IpcError> {
    state.envelope_info()
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_prepare_rotation_challenge(
    state: State<'_, VaultRuntime>,
) -> Result<PrepareRotationChallengeResponse, IpcError> {
    state.prepare_rotation_challenge(envelope::now_millis())
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_rotate_master_key(
    app: tauri::AppHandle,
    request: VaultRotateMasterKeyRequest,
) -> Result<VaultRotateMasterKeyResponse, IpcError> {
    let now_ms = envelope::now_millis();
    tauri::async_runtime::spawn_blocking(move || {
        let runtime = app.state::<VaultRuntime>();
        runtime
            .inner()
            .rotate_master_key_with_clock(request, now_ms, None)
    })
    .await
    .map_err(join_error)?
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_unlock_with_recovery(
    app: tauri::AppHandle,
    state: State<'_, VaultRuntime>,
    request: VaultUnlockWithRecoveryRequest,
) -> Result<UnlockVaultResult, IpcError> {
    let data_dir = state.data_dir().to_path_buf();
    let epoch_before = state.session_epoch();
    let envelope_io_lock = state.envelope_io_lock();
    let prepared = tauri::async_runtime::spawn_blocking(move || {
        let _guard = envelope_io_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        VaultRuntime::unlock_with_recovery(&data_dir, &request)
    })
    .await
    .map_err(join_error)??;
    state.install_unlocked(epoch_before, prepared)?;
    emit_audit_integrity_if_broken(&app, state.inner());
    VaultRuntime::spawn_background_cold_gc(app.clone(), state.session_epoch());
    Ok(UnlockVaultResult {
        unlocked: true,
        envelope_status: EnvelopeStatus::Unlocked,
        failed_attempts: 0,
        retry_after_secs: 0,
        message: None,
    })
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_unlock(
    app: tauri::AppHandle,
    state: State<'_, VaultRuntime>,
    request: UnlockVaultRequest,
) -> Result<UnlockVaultResult, IpcError> {
    let data_dir = state.data_dir().to_path_buf();
    let passphrase = Zeroizing::new(request.passphrase.clone());
    let epoch_before = state.session_epoch();
    let envelope_io_lock = state.envelope_io_lock();
    let prepared = tauri::async_runtime::spawn_blocking(move || {
        let _guard = envelope_io_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        VaultRuntime::prepare_unlock(&data_dir, passphrase.as_str())
    })
    .await
    .map_err(join_error)??;
    state.install_unlocked(epoch_before, prepared)?;
    let _ = app.emit("vault://unlocked", serde_json::json!({ "method": "passphrase" }));
    emit_audit_integrity_if_broken(&app, state.inner());
    VaultRuntime::spawn_background_cold_gc(app, state.session_epoch());
    Ok(UnlockVaultResult {
        unlocked: true,
        envelope_status: EnvelopeStatus::Unlocked,
        failed_attempts: 0,
        retry_after_secs: 0,
        message: None,
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_lock(
    app: tauri::AppHandle,
    state: State<'_, VaultRuntime>,
) -> Result<LockVaultResult, IpcError> {
    let result = state.lock();
    crate::core::quick_access::on_vault_locked_or_full_mask();
    crate::core::agentic_autofill::on_vault_locked_or_full_mask();
    if let Some(qa_win) = app.get_webview_window(crate::core::quick_access::QUICK_ACCESS_WINDOW_LABEL) {
        let _ = qa_win.hide();
    }
    let _ = app.emit("vault://locked", result.clone());
    let _ = app.emit(
        "vault://clipboard-lease-changed",
        serde_json::json!({
            "active": false,
            "cleared": true,
            "ttl_secs": 0,
        }),
    );
    Ok(result)
}

/// A-B8：旧 `vault_rotate_passphrase` 入口的只读 v2 前置门。
///
/// 必须在任何口令校验、失败计数、`.pending` / `.bak` 写入之前调用；只读取
/// `vault.envelope`，绝不改动磁盘。
pub(crate) fn preflight_rotate_passphrase_v2_guard(
    state: &VaultRuntime,
) -> Result<(), IpcError> {
    let envelope_path = envelope::envelope_path(state.data_dir());
    let io_lock = state.envelope_io_lock();
    let _guard = io_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let version = envelope::with_path_lock(&envelope_path, || {
        envelope::VaultEnvelope::load_optional_with_recovery_locked(&envelope_path)
    })
    .map_err(|err| IpcError::storage(err.to_string()))?;
    if let Some(current) = version {
        if current.version == envelope::ENVELOPE_VERSION_V2 {
            return Err(IpcError::invalid_argument(
                "当前为 v2 双槽信封：请使用两阶段 vault_rotate_master_key 完成换钥与 24 词确认，旧 vault_rotate_passphrase 入口已禁用",
            ));
        }
    }
    Ok(())
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_rotate_passphrase(
    state: State<'_, VaultRuntime>,
    request: RotatePassphraseRequest,
) -> Result<RotatePassphraseResponse, IpcError> {
    // A-B8：v2 双槽信封必须走两阶段 `vault_rotate_master_key`；旧入口在
    // 任何口令校验/失败计数/文件改动之前直接拒绝。
    preflight_rotate_passphrase_v2_guard(state.inner())?;
    if state.is_locked() {
        return Err(IpcError::crypto_locked("口令轮换要求金库处于已解锁状态"));
    }
    VaultRuntime::enforce_passphrase_strength(&request.new_passphrase, request.confirm_weak_ack)?;
    let data_dir = state.data_dir().to_path_buf();
    let current_passphrase = Zeroizing::new(request.current_passphrase.clone());
    let new_passphrase = Zeroizing::new(request.new_passphrase.clone());
    let confirm_weak_ack = request.confirm_weak_ack;
    let epoch_before = state.session_epoch();
    let envelope_io_lock = state.envelope_io_lock();

    let envelope = tauri::async_runtime::spawn_blocking(move || {
        let _guard = envelope_io_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        VaultRuntime::rotate_envelope(
            &data_dir,
            current_passphrase.as_str(),
            new_passphrase.as_str(),
            confirm_weak_ack,
        )
    })
    .await
    .map_err(join_error)??;

    let envelope_version = envelope.version;
    state.replace_envelope(epoch_before, envelope)?;
    let _ = state.touch_activity();
    Ok(RotatePassphraseResponse {
        rotated: true,
        envelope_version,
        envelope_status: EnvelopeStatus::Unlocked,
        failed_attempts: 0,
        retry_after_secs: 0,
    })
}

fn salted_copy_receipt(
    domain: &str,
    cold_blob_id: &str,
    scope_id: &str,
    session_epoch: u64,
) -> Result<String, IpcError> {
    let salt = crypto::random_bytes::<16>()
        .map_err(|err| IpcError::storage(format!("生成隐私复制回执盐失败: {err}")))?;
    let material = format!(
        "{domain}:{}:{cold_blob_id}:{scope_id}:{session_epoch}",
        crypto::hex_encode(&salt)
    );
    Ok(crypto::sha256_hex(material.as_bytes()))
}

/// OTP 私拷回执：随机盐 + 会话代次 + 冷块/邮件标识的不可逆摘要。
/// 绝不把 6 位验证码的无盐 SHA-256 回传给前端。
pub(crate) fn otp_copy_receipt(
    cold_blob_id: &str,
    message_id: &str,
    session_epoch: u64,
) -> Result<String, IpcError> {
    salted_copy_receipt("anchor-vault:otp-copy-receipt:v1", cold_blob_id, message_id, session_epoch)
}

/// TOTP 私拷回执：随机盐 + 会话代次 + 冷块/实体标识的不可逆摘要。
/// 绝不回传种子明文或 6 位验证码的无盐 SHA-256。
pub(crate) fn totp_copy_receipt(
    cold_blob_id: &str,
    entity_id: &str,
    session_epoch: u64,
) -> Result<String, IpcError> {
    salted_copy_receipt("anchor-vault:totp-copy-receipt:v1", cold_blob_id, entity_id, session_epoch)
}

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|dur| dur.as_secs())
        .unwrap_or(0)
}

pub(crate) fn execute_private_copy<F>(
    state: &VaultRuntime,
    mut request: PrivateCopyRequest,
    unix_secs: u64,
    write_clipboard: F,
) -> Result<PrivateCopyResponse, IpcError>
where
    F: FnOnce(&str, u64) -> Result<String, IpcError>,
{
    assert_sensitive_action_allowed(state, "private_copy")?;
    let ttl_secs = match request.ttl_secs {
        Some(ttl) if crate::runtime::CLIPBOARD_TTL_SECS_CHOICES.contains(&ttl) => ttl,
        Some(_) => {
            return Err(IpcError::invalid_argument(
                "ttl_secs 必须是 15 / 30 / 60 秒",
            ))
        }
        None => state.security_prefs().clipboard_ttl_secs,
    };
    let expected_epoch = state.session_epoch();
    let target_entity_id = request.target_entity_id.clone();
    let target_field = request.target_field.clone();
    let cold_blob_id = request.cold_blob_id.clone();
    let action = request.action.unwrap_or(UsageAction::PrivateCopy);
    let kind = match (request.kind, action) {
        (Some(kind), _) => kind,
        (None, UsageAction::TotpCopy) => UsageKind::TotpCopy,
        (None, _) => UsageKind::PrivateCopy,
    };
    let context = request.context.unwrap_or(UsageContext::Vault);
    if kind == UsageKind::OtpCopy && cold_blob_id.is_none() {
        return Err(IpcError::new(
            IpcErrorCode::Forbidden,
            "OTP 私拷仅允许已验证的 OTP 冷块，禁止直接传入明文",
        ));
    }
    if kind == UsageKind::TotpCopy {
        if request.text.is_some() {
            return Err(IpcError::new(
                IpcErrorCode::Forbidden,
                "TOTP 私拷禁止前端传入明文，必须由 Rust 侧通过冷块实时派生",
            ));
        }
        if cold_blob_id
            .as_deref()
            .is_none_or(|id| id.trim().is_empty())
            || target_entity_id
                .as_deref()
                .is_none_or(|id| id.trim().is_empty())
        {
            return Err(IpcError::new(
                IpcErrorCode::Forbidden,
                "TOTP 私拷必须同时提供 cold_blob_id 与 target_entity_id",
            ));
        }
    }

    let (sha256, usage_event_id) = state.with_session(|session| {
        state.ensure_session_epoch(expected_epoch)?;

        // Phase 3B P3B-FIX (B3)：TOTP 种子全程留驻 Rust 内存 Zeroizing 解封并实时派生 6 位码。
        if kind == UsageKind::TotpCopy {
            let blob_id = cold_blob_id.as_deref().ok_or_else(|| {
                IpcError::new(IpcErrorCode::Forbidden, "TOTP 私拷缺少 cold_blob_id")
            })?;
            let entity_id = target_entity_id.as_deref().ok_or_else(|| {
                IpcError::new(IpcErrorCode::Forbidden, "TOTP 私拷缺少 target_entity_id")
            })?;
            if repo::cold_blob_is_mail_otp(&session.db, blob_id)? {
                return Err(IpcError::new(
                    IpcErrorCode::Forbidden,
                    "邮件 OTP 冷块禁止用于 TOTP 种子派生，请走 OTP 专用通道",
                ));
            }
            let now = crate::mail::parser::now_millis();
            repo::authorize_generic_mail_blob(&session.db, blob_id, Some(entity_id), now)?;

            let detail = repo::get_entity(&session.db, entity_id).map_err(IpcError::from)?;
            let active_totp_ref = match &detail.entity.attributes {
                EntityAttributes::PlatformAccount(account) => account.totp_secret_ref.as_ref(),
                EntityAttributes::Email(email) => email.totp_secret_ref.as_ref(),
                _ => None,
            };
            let Some(totp_ref) = active_totp_ref else {
                return Err(IpcError::new(
                    IpcErrorCode::Forbidden,
                    "目标实体当前未绑定活跃 TOTP 种子",
                ));
            };
            if totp_ref.kind != SecretKind::TotpSecret || totp_ref.cold_blob_id != blob_id {
                return Err(IpcError::new(
                    IpcErrorCode::Forbidden,
                    "请求冷块不是目标实体当前活跃的 totp_secret_ref，禁止派生 TOTP",
                ));
            }

            let seed_bytes = Zeroizing::new(session.cold.get(blob_id).map_err(IpcError::storage)?);
            let seed_text = std::str::from_utf8(&seed_bytes)
                .map_err(|_| IpcError::invalid_argument("TOTP 冷块内容不是合法 UTF-8 明文"))?;
            let code = crate::core::totp::derive_totp_sha1_6(seed_text, unix_secs)?;

            let record = RecordUsageEventRequest {
                action: Some(UsageAction::TotpCopy),
                kind: Some(UsageKind::TotpCopy),
                target_entity_id: entity_id.to_string(),
                target_field: Some(
                    target_field.unwrap_or_else(|| "attributes.totp_secret_ref".to_string()),
                ),
                platform_id: None,
                group_id: None,
                context,
                occurred_at: None,
                session_id: None,
                detail: Some(format!("totp_copy ttl={ttl_secs}s step={}", unix_secs / 30)),
            };
            let event = repo::record_usage_event(&session.db, &record).map_err(IpcError::from)?;
            state.ensure_session_epoch(expected_epoch)?;
            let _internal_sha256 = write_clipboard(code.as_str(), ttl_secs)?;
            let receipt = totp_copy_receipt(blob_id, entity_id, expected_epoch)?;
            return Ok((receipt, Some(event.id)));
        }

        // Phase 2A：OTP 冷块专用复制通道（禁止明文 reveal，仅允许未过期复制）。
        if let Some(blob_id) = cold_blob_id.as_deref() {
            let now = crate::mail::parser::now_millis();
            if let Some(otp) = ingest::authorize_otp_copy(&session.db, &session.cold, blob_id, now)?
            {
                if let Some(target) = target_entity_id.as_deref() {
                    if target != otp.mailbox_entity_id {
                        return Err(IpcError::new(
                            IpcErrorCode::Forbidden,
                            "OTP 冷块归属邮箱与请求实体不一致，禁止私拷",
                        ));
                    }
                }
                let record = RecordUsageEventRequest {
                    action: Some(UsageAction::PrivateCopy),
                    kind: Some(UsageKind::OtpCopy),
                    target_entity_id: otp.mailbox_entity_id.clone(),
                    target_field: Some("verification_code".to_string()),
                    platform_id: None,
                    group_id: None,
                    context: UsageContext::MailHub,
                    occurred_at: None,
                    session_id: None,
                    detail: Some(format!(
                        "otp_copy msg={} ttl={ttl_secs}s chver={}",
                        otp.message_id,
                        otp.channel_version.unwrap_or(0)
                    )),
                };
                let event =
                    repo::record_usage_event(&session.db, &record).map_err(IpcError::from)?;
                // 提交点 2：剪贴板写入前再次复核会话代次。
                state.ensure_session_epoch(expected_epoch)?;
                // 内部定时器仍以明文哈希做清空比对；返回给前端的回执必须与
                // 6 位验证码的无盐 SHA-256 无关，避免 JS 侧离线爆破。
                let _internal_sha256 = write_clipboard(otp.plaintext.as_str(), ttl_secs)?;
                let receipt = otp_copy_receipt(blob_id, &otp.message_id, expected_epoch)?;
                return Ok((receipt, Some(event.id)));
            }
            if kind == UsageKind::OtpCopy {
                return Err(IpcError::new(
                    IpcErrorCode::Forbidden,
                    "冷块不是经校验的未过期 OTP，禁止以 OTP 私拷语义复制",
                ));
            }
            repo::authorize_generic_mail_blob(
                &session.db,
                blob_id,
                target_entity_id.as_deref(),
                now,
            )?;
        }

        let plaintext: Zeroizing<String> = match cold_blob_id.as_deref() {
            Some(blob_id) => {
                let bytes = session.cold.get(blob_id).map_err(IpcError::storage)?;
                let text = String::from_utf8(bytes)
                    .map_err(|_| IpcError::invalid_argument("冷块内容不是 UTF-8 明文"))?;
                Zeroizing::new(text)
            }
            None => match request.text.take() {
                Some(text) if !text.is_empty() => Zeroizing::new(text),
                _ => {
                    return Err(IpcError::invalid_argument(
                        "text 与 cold_blob_id 至少提供一个非空值",
                    ))
                }
            },
        };

        let usage_event_id = if let Some(entity_id) = target_entity_id {
            let record = RecordUsageEventRequest {
                action: Some(action),
                kind: Some(kind),
                target_entity_id: entity_id,
                target_field,
                platform_id: None,
                group_id: None,
                context,
                occurred_at: None,
                session_id: None,
                detail: Some(format!("private_clipboard ttl={ttl_secs}s")),
            };
            let event = repo::record_usage_event(&session.db, &record).map_err(IpcError::from)?;
            Some(event.id)
        } else {
            None
        };

        state.ensure_session_epoch(expected_epoch)?;
        let sha256 = write_clipboard(plaintext.as_str(), ttl_secs)?;
        Ok((sha256, usage_event_id))
    })?;

    Ok(PrivateCopyResponse {
        copied: true,
        sha256,
        ttl_secs,
        usage_event_id,
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_private_copy(
    app: tauri::AppHandle,
    state: State<'_, VaultRuntime>,
    request: PrivateCopyRequest,
) -> Result<PrivateCopyResponse, IpcError> {
    let res = execute_private_copy(state.inner(), request, now_unix_secs(), |text, ttl| {
        clipboard::copy_private(text, ttl)
            .map_err(|err| IpcError::storage(format!("隐私剪贴板写入失败: {err}")))
    })?;
    let _ = app.emit(
        "vault://clipboard-lease-changed",
        serde_json::json!({
            "active": true,
            "cleared": false,
            "ttl_secs": res.ttl_secs,
        }),
    );
    Ok(res)
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_get_security_prefs(state: State<'_, VaultRuntime>) -> Result<SecurityPrefs, IpcError> {
    Ok(state.security_prefs())
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_update_security_prefs(
    state: State<'_, VaultRuntime>,
    request: SecurityPrefs,
) -> Result<SecurityPrefs, IpcError> {
    state.update_security_prefs(request)
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_touch_activity(
    state: State<'_, VaultRuntime>,
) -> Result<ActivityHeartbeatResponse, IpcError> {
    let last_activity_ms = state.touch_activity();
    Ok(ActivityHeartbeatResponse {
        last_activity_ms,
        idle_lock_minutes: state.security_prefs().idle_lock_minutes,
        locked: state.is_locked(),
    })
}

pub(crate) fn security_status(state: &VaultRuntime) -> Result<VaultSecurityStatus, IpcError> {
    // 只读信封 JSON，不打开 SQLCipher；锁定态也能报告真实版本与参数。
    let envelope = state.envelope_snapshot()?;
    let envelope_version = envelope.as_ref().map(|value| value.version);
    let argon2_params = envelope.as_ref().map(|value| value.argon2_params);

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
            envelope_version,
            argon2_params,
            outbound_connections: 0,
            envelope_status: EnvelopeStatus::IntegrityUnchecked,
            csp_connect_src: "none".to_string(),
            network_policy: "zero_outbound".to_string(),
            close_action: None,
            background_blur_shield: None,
            lock_on_minimize: None,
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
        let lifecycle_prefs: Option<(String, bool, bool)> = session
            .db
            .conn()
            .query_row(
                "SELECT close_action, background_blur_shield, lock_on_minimize \
                 FROM vault_settings WHERE id = 1;",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)? != 0,
                        row.get::<_, i64>(2)? != 0,
                    ))
                },
            )
            .ok();
        let (close_action, background_blur_shield, lock_on_minimize) = match lifecycle_prefs {
            Some((close_action, blur_shield, lock_min)) => {
                (Some(close_action), Some(blur_shield), Some(lock_min))
            }
            None => (None, None, None),
        };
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
            envelope_version,
            argon2_params,
            outbound_connections: 0,
            envelope_status: EnvelopeStatus::Unlocked,
            csp_connect_src: "none".to_string(),
            network_policy: "zero_outbound".to_string(),
            close_action,
            background_blur_shield,
            lock_on_minimize,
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    use crate::core::crypto::{VaultMasterKeys, KEY_LEN, SALT_LEN};
    use crate::core::storage::envelope::VaultEnvelope;
    use crate::ipc::{Argon2Params, IpcErrorCode};
    use crate::runtime::VaultRuntime;

    #[test]
    fn p1_11_emergency_kit_request_zeroizes_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<ExportEmergencyKitPdfRequest>();
    }

    const PASS: &str = "Security Preflight Pass 9!";

    fn test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-security-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A-B8：v2 前置门必须只读拒绝，且反复调用不得累计失败计数或改动任何信封文件。
    #[test]
    fn v2_rotate_passphrase_preflight_rejects_without_counting_or_mutating_files() {
        let dir = test_dir("v2-preflight");
        let master = VaultMasterKeys::from_parts([0x21u8; KEY_LEN], [0x22u8; KEY_LEN]);
        let hkdf_salt = [0x23u8; SALT_LEN];
        let words = crate::core::bip39::generate_mnemonic_24().unwrap();
        let refs: Vec<&str> = words.iter().map(String::as_str).collect();
        let envelope = VaultEnvelope::forge_v2_with_test_params(
            PASS.as_bytes(),
            Some(&refs),
            Argon2Params {
                memory_kib: 8 * 1024,
                iterations: 1,
                parallelism: 1,
            },
            &master,
            &hkdf_salt,
            1,
            Some("2f1a6c3e-9d4b-4e2a-8c1d-6b3f5a7c9e02".to_string()),
        )
        .unwrap();
        let primary = envelope::envelope_path(&dir);
        envelope.save_atomic(&primary).unwrap();
        fs::copy(&primary, envelope::envelope_backup_path(&dir)).unwrap();
        envelope.save_pending_synced(&dir).unwrap();

        let runtime = VaultRuntime::new_locked(&dir, true);
        let files = [
            primary.clone(),
            envelope::envelope_backup_path(&dir),
            envelope::pending_envelope_path(&dir),
        ];
        let before: Vec<Vec<u8>> = files.iter().map(|path| fs::read(path).unwrap()).collect();
        for _ in 0..5 {
            let error = preflight_rotate_passphrase_v2_guard(&runtime).unwrap_err();
            assert_eq!(error.code, IpcErrorCode::InvalidArgument);
        }
        let after: Vec<Vec<u8>> = files.iter().map(|path| fs::read(path).unwrap()).collect();
        assert_eq!(before, after, "前置检查绝不允许改动信封/.bak/.pending");
        let loaded = VaultEnvelope::load(&primary).unwrap();
        assert_eq!(loaded.failed_attempts, 0, "前置检查不得累计失败次数");
        assert!(loaded
            .open_master_keys_with_passphrase(PASS.as_bytes())
            .is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    /// B3：TOTP 私拷必须拒明文/拒非归属冷块，并在 Rust 侧解封种子直算 6 位码且回执不含明文/无盐哈希。
    #[test]
    fn totp_private_copy_derives_in_rust_rejects_plaintext_and_foreign_blobs() {
        use crate::core::entities::{
            PlatformAccountAttributes, PlatformAccountStatus, RiskStatus, ServiceType,
        };
        use crate::core::storage::keys::VaultKeys;
        use crate::ipc::UpsertEntityRequest;

        let dir = test_dir("totp-copy");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();

        let (acc_id, totp_blob_id, pwd_blob_id, other_totp_blob_id) = runtime
            .with_session(|session| {
                let totp_blob = session
                    .cold
                    .put(b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", None)
                    .unwrap();
                let pwd_blob = session.cold.put(b"MySuperPassword!", None).unwrap();
                let other_totp_blob = session.cold.put(b"JBSWY3DPEHPK3PXP", None).unwrap();

                let acc = repo::upsert_entity(
                    &session.db,
                    &session.cold,
                    &UpsertEntityRequest {
                        id: None,
                        display_name: "GitHub Ops".to_string(),
                        region_code: None,
                        group_ids: Vec::new(),
                        status: Some(RiskStatus::Normal),
                        tags: Vec::new(),
                        attributes: EntityAttributes::PlatformAccount(PlatformAccountAttributes {
                            platform_name: "GitHub".to_string(),
                            service_type: ServiceType::DevOps,
                            login_url: None,
                            login_method: None,
                            primary_email_id: None,
                            handle: Some("ops@example.com".to_string()),
                            password_ref: Some(SecretRef {
                                kind: SecretKind::Password,
                                cold_blob_id: pwd_blob.blob_id.clone(),
                                hint: None,
                            }),
                            password_hint: None,
                            totp_secret_ref: Some(SecretRef {
                                kind: SecretKind::TotpSecret,
                                cold_blob_id: totp_blob.blob_id.clone(),
                                hint: None,
                            }),
                            backup_codes_ref: None,
                            security_questions: Vec::new(),
                            registration_identity_id: None,
                            registration_address_snapshot: None,
                            registration_postal_code: None,
                            registration_ip_snapshot_id: None,
                            registered_at: None,
                            container_id: None,
                            status: Some(PlatformAccountStatus::Active),
                            subscription: None,
                            session_state_ref: None,
                            cookie_ttl_summary: None,
                            notes: None,
                        }),
                        change_source: None,
                        note: None,
                    },
                )
                .unwrap();

                let _other = repo::upsert_entity(
                    &session.db,
                    &session.cold,
                    &UpsertEntityRequest {
                        id: None,
                        display_name: "Other Ops".to_string(),
                        region_code: None,
                        group_ids: Vec::new(),
                        status: Some(RiskStatus::Normal),
                        tags: Vec::new(),
                        attributes: EntityAttributes::PlatformAccount(PlatformAccountAttributes {
                            platform_name: "Other".to_string(),
                            service_type: ServiceType::DevOps,
                            login_url: None,
                            login_method: None,
                            primary_email_id: None,
                            handle: Some("other@example.com".to_string()),
                            password_ref: None,
                            password_hint: None,
                            totp_secret_ref: Some(SecretRef {
                                kind: SecretKind::TotpSecret,
                                cold_blob_id: other_totp_blob.blob_id.clone(),
                                hint: None,
                            }),
                            backup_codes_ref: None,
                            security_questions: Vec::new(),
                            registration_identity_id: None,
                            registration_address_snapshot: None,
                            registration_postal_code: None,
                            registration_ip_snapshot_id: None,
                            registered_at: None,
                            container_id: None,
                            status: Some(PlatformAccountStatus::Active),
                            subscription: None,
                            session_state_ref: None,
                            cookie_ttl_summary: None,
                            notes: None,
                        }),
                        change_source: None,
                        note: None,
                    },
                )
                .unwrap();

                Ok((acc.id, totp_blob.blob_id, pwd_blob.blob_id, other_totp_blob.blob_id))
            })
            .unwrap();

        // 1) 拒收前端传入明文 text。
        let plaintext_err = execute_private_copy(
            &runtime,
            PrivateCopyRequest {
                text: Some("287082".to_string()),
                cold_blob_id: Some(totp_blob_id.clone()),
                target_entity_id: Some(acc_id.clone()),
                target_field: Some("attributes.totp_secret_ref".to_string()),
                action: Some(UsageAction::TotpCopy),
                kind: Some(UsageKind::TotpCopy),
                context: Some(UsageContext::Vault),
                ttl_secs: Some(30),
            },
            59,
            |_, _| panic!("must not touch clipboard on rejected plaintext"),
        )
        .unwrap_err();
        assert_eq!(plaintext_err.code, IpcErrorCode::Forbidden);

        // 2) 拒缺 target_entity_id 或缺 cold_blob_id。
        let missing_entity_err = execute_private_copy(
            &runtime,
            PrivateCopyRequest {
                text: None,
                cold_blob_id: Some(totp_blob_id.clone()),
                target_entity_id: None,
                target_field: None,
                action: Some(UsageAction::TotpCopy),
                kind: Some(UsageKind::TotpCopy),
                context: Some(UsageContext::Vault),
                ttl_secs: Some(30),
            },
            59,
            |_, _| panic!("must not touch clipboard"),
        )
        .unwrap_err();
        assert_eq!(missing_entity_err.code, IpcErrorCode::Forbidden);

        // 3) 拒非归属冷块（同实体的密码冷块、或另一实体的 TOTP 冷块）。
        for wrong_blob in [&pwd_blob_id, &other_totp_blob_id] {
            let err = execute_private_copy(
                &runtime,
                PrivateCopyRequest {
                    text: None,
                    cold_blob_id: Some(wrong_blob.clone()),
                    target_entity_id: Some(acc_id.clone()),
                    target_field: Some("attributes.totp_secret_ref".to_string()),
                    action: Some(UsageAction::TotpCopy),
                    kind: Some(UsageKind::TotpCopy),
                    context: Some(UsageContext::Vault),
                    ttl_secs: Some(30),
                },
                59,
                |_, _| panic!("must not touch clipboard on non-owned blob"),
            )
            .unwrap_err();
            assert_eq!(err.code, IpcErrorCode::Forbidden);
        }

        // 4) 合法调用：仅将 6 位验证码写入剪贴板，返回加盐不可逆回执（非明文、非无盐哈希）。
        let mut copied_value: Option<String> = None;
        let res = execute_private_copy(
            &runtime,
            PrivateCopyRequest {
                text: None,
                cold_blob_id: Some(totp_blob_id.clone()),
                target_entity_id: Some(acc_id.clone()),
                target_field: Some("attributes.totp_secret_ref".to_string()),
                action: Some(UsageAction::TotpCopy),
                kind: Some(UsageKind::TotpCopy),
                context: Some(UsageContext::Vault),
                ttl_secs: Some(30),
            },
            59,
            |text, ttl| {
                assert_eq!(ttl, 30);
                copied_value = Some(text.to_string());
                Ok(crypto::sha256_hex(text.as_bytes()))
            },
        )
        .unwrap();

        assert!(res.copied);
        assert!(res.usage_event_id.is_some());
        assert_eq!(copied_value.as_deref(), Some("287082"));
        assert!(!res.sha256.contains("287082"));
        assert!(!res.sha256.contains("GEZDGNBV"));
        assert_ne!(res.sha256, crypto::sha256_hex(b"287082"));
        assert_ne!(
            res.sha256,
            crypto::sha256_hex(b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
