//! 安全域命令：锁屏 / 信封 / 口令轮换 / 隐私剪贴板 / 安全偏好 / 指纹。

use super::*;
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
    let _ = app.emit("vault://locked", result.clone());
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

/// OTP 私拷回执：随机盐 + 会话代次 + 冷块/邮件标识的不可逆摘要。
/// 绝不把 6 位验证码的无盐 SHA-256 回传给前端。
pub(crate) fn otp_copy_receipt(
    cold_blob_id: &str,
    message_id: &str,
    session_epoch: u64,
) -> Result<String, IpcError> {
    let salt = crypto::random_bytes::<16>()
        .map_err(|err| IpcError::storage(format!("生成 OTP 回执盐失败: {err}")))?;
    let material = format!(
        "anchor-vault:otp-copy-receipt:v1:{}:{cold_blob_id}:{message_id}:{session_epoch}",
        crypto::hex_encode(&salt)
    );
    Ok(crypto::sha256_hex(material.as_bytes()))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_private_copy(
    state: State<'_, VaultRuntime>,
    mut request: PrivateCopyRequest,
) -> Result<PrivateCopyResponse, IpcError> {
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
    let kind = request.kind.unwrap_or(UsageKind::PrivateCopy);
    let context = request.context.unwrap_or(UsageContext::Vault);
    if kind == UsageKind::OtpCopy && cold_blob_id.is_none() {
        return Err(IpcError::new(
            IpcErrorCode::Forbidden,
            "OTP 私拷仅允许已验证的 OTP 冷块，禁止直接传入明文",
        ));
    }

    let (sha256, usage_event_id) = state.with_session(|session| {
        state.ensure_session_epoch(expected_epoch)?;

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
                let _internal_sha256 = clipboard::copy_private(otp.plaintext.as_str(), ttl_secs)
                    .map_err(|err| IpcError::storage(format!("隐私剪贴板写入失败: {err}")))?;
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
        let sha256 = clipboard::copy_private(plaintext.as_str(), ttl_secs)
            .map_err(|err| IpcError::storage(format!("隐私剪贴板写入失败: {err}")))?;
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
            envelope_version,
            argon2_params,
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    use crate::core::crypto::{VaultMasterKeys, KEY_LEN, SALT_LEN};
    use crate::core::storage::envelope::VaultEnvelope;
    use crate::ipc::{Argon2Params, IpcErrorCode};
    use crate::runtime::VaultRuntime;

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
}
