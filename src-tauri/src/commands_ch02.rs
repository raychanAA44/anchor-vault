//! CH-02 IPC 命令层：薄封装，所有真相读写下沉到 `core::storage::sqlcipher::repo`。
//!
//! * 查询与写入命令在 `Locked` 态统一返回 `crypto_locked`，绝不触达 SQLCipher；
//! * 批 2 `P1A-BE-RISK` 暂存/风险/图谱入口已全部接入真实 SQLCipher 实现；
//! * 命令层不持有任何 SQL 字符串，仅做 DTO 映射与邻接索引刷新。

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Mutex, OnceLock};

use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager, State};
use zeroize::Zeroizing;

use crate::core::entities::{
    BrowserContainerAttributes, ChangeSource, CloudAccountAttributes, CloudApiExportFormat,
    ColdBlobRef, ContainerKind, ContainerStatus, EntityAttributes, EntityType, MailChannelProtocol,
    MailChannelRecord, MailChannelTlsMode, ScanWhitelistRoot, SecretKind, SecretRef, ShredReceipt,
    ShredReceiptStatus, SshKeyAttributes, UsageAction, UsageContext, UsageKind, CONTRACT_VERSION,
};
use crate::core::fingerprint;
use crate::core::risk;
use crate::core::staging;
use crate::core::{paste_compiler, shred_scanner, ssh_workshop};
use crate::core::storage::sqlcipher::linked_sqlite_version;
use crate::core::storage::sqlcipher::repo;
use crate::core::{clipboard, crypto};
use crate::ipc::{
    ActivityHeartbeatResponse, AddressFingerprintRequest, AddressFingerprintResponse, AppealLog,
    AppealLogQuery, BackfillPasswordHmacResponse, CheckPassphraseStrengthRequest,
    CheckPassphraseStrengthResponse, CheckPasswordCollisionRequest, CheckPasswordCollisionResponse,
    CommitRegistrationRequest, CommitRegistrationResponse, ConsoleRunRequest, ConsoleRunResponse,
    CreateAppealFromMailRequest,
    CreateStagingProposalRequest, DatabaseInitResult, DeleteEdgeRequest, DeleteEdgeResponse,
    DeleteEntityRequest, DeleteEntityResponse, DeleteMailChannelRequest, DeleteMailChannelResponse,
    DiscoverUnmanagedMailRequest, DiscoverUnmanagedMailResponse, EdgeNeighborhood, EdgeQuery,
    EntityDetail, EntityQuery, EntitySummary, EnvelopeStatus, FieldHistoryEntry, FieldHistoryQuery,
    ForgeMasterKeyRequest, ForgeMasterKeyResponse, GeneratePatternPasswordRequest,
    GeneratePatternPasswordResponse, GetActiveMailOtpRequest, GetMailSanitizedBodyRequest,
    GraphProjectionResponse, Group, ImportEmlRequest, ImportEmlResponse, IpSnapshot,
    IpSnapshotQuery, IpcError, IpcErrorCode, ListMailboxAccountsRequest, ListStagingQuery,
    LocalToolRequest, LocalToolResponse, LockVaultResult, MailChannelView, MailHubSnapshot,
    MailMessage, MailMessageQuery, MailOtpBannerDto, MailSanitizedBodyResponse, MailSearchQuery,
    FetchMailRemoteImagesRequest, FetchMailRemoteImagesResponse, FetchedMailRemoteImage,
    MailRemoteImageFailure, MailOAuthCompleteRequest, MailOAuthCompleteResponse,
    MailOAuthLoopbackStatusRequest, MailOAuthLoopbackStatusResponse, MailOAuthRefreshRequest,
    MailOAuthRefreshResponse, MailOAuthStartRequest, MailOAuthStartResponse,
    MarkMailReadRequest, OverviewSnapshot, Page, PassphraseStrengthLevel, PassphraseStrengthReport,
    PasswordPatternSummary, PreflightScoreRequest, PreflightScoreResponse, PrivateCopyRequest,
    PrivateCopyResponse, ProbeOllamaResponse, RebindEdgeRequest, RebindEdgeResponse,
    RecordUsageEventRequest,
    RegistrationDraft, RegistrationDraftQuery, ResolveStagingRequest, ResolveStagingResponse,
    RestoreEntityRequest, RevealSecretRequest, RevealSecretResponse, RiskPropagationReport,
    RollbackFieldRequest, RollbackFieldResponse, RotatePassphraseRequest, RotatePassphraseResponse,
    SaveRegistrationDraftRequest, SealSecretRequest, SecurityPrefs, SoftDeleteMailRequest,
    SoftDeleteMailResponse, StagingProposal, SyncMailChannelRequest, SyncMailChannelResponse,
    UnlockVaultRequest, UnlockVaultResult, UpsertEdgeRequest, UpsertEntityRequest,
    UpsertGroupRequest, UpsertMailChannelRequest, UpsertPasswordPatternRequest, UsageEvent,
    UsageEventQuery, VaultEnvelopeProbeResponse, VaultSecurityStatus,
};
use crate::ipc::{
    AddScanWhitelistRootRequest, CommitPasteSlotRequest, CommitPasteSlotResponse,
    CompilePasteRequest, CompilePasteResponse, ExecuteShredRequest, ExecuteShredResponse,
    GenerateSshKeyRequest, GenerateSshKeyResponse, ListShredReceiptsQuery,
    RemoveScanWhitelistRootRequest, RemoveScanWhitelistRootResponse, ScanCredentialFinding,
    ScanWhitelistRequest, ScanWhitelistResponse, SshSignRequest, SshSignResponse, StagingAction,
    StagingEntityItem, StagingPayload, StagingSource, StageScannedFilesRequest,
    StageScannedFilesResponse,
};
use crate::mail::{bridge, ingest};
use crate::runtime::{OAuthPendingEntry, VaultRuntime, VaultSession};
use crate::{local_engine, ollama, password_pattern};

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

fn join_error(err: tauri::Error) -> IpcError {
    IpcError::new(
        IpcErrorCode::Internal,
        format!("后台 Argon2id 任务失败: {err}"),
    )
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
    state.install_unlocked(epoch_before, prepared)?;
    Ok(ForgeMasterKeyResponse {
        forged: true,
        envelope_version,
        envelope_status: EnvelopeStatus::Unlocked,
        argon2_params,
        migrated_from_dev: migrate_dev_vault,
        recovery_phrase_words: Vec::new(),
        recovery_slots: response_slots,
    })
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_unlock(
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

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_rotate_passphrase(
    state: State<'_, VaultRuntime>,
    request: RotatePassphraseRequest,
) -> Result<RotatePassphraseResponse, IpcError> {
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

fn security_status(state: &VaultRuntime) -> Result<VaultSecurityStatus, IpcError> {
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
    state.with_session(|session| repo::list_mail_messages(&session.db, &query).map_err(Into::into))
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
pub fn vault_list_appeal_logs(
    state: State<'_, VaultRuntime>,
    query: AppealLogQuery,
) -> Result<Page<AppealLog>, IpcError> {
    state.with_session(|session| repo::list_appeal_logs(&session.db, &query).map_err(Into::into))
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
        let response = repo::commit_registration_with_pwd_hmac(
            &session.db,
            &session.cold,
            &request,
            &session.pwd_hmac,
        )?;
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
    state.with_session(|session| {
        staging::create_staging_proposal(&session.db, &session.cold, &request)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_resolve_staging_proposal(
    state: State<'_, VaultRuntime>,
    request: ResolveStagingRequest,
) -> Result<ResolveStagingResponse, IpcError> {
    state.with_session(|session| {
        let response = staging::resolve_staging_proposal(&session.db, &session.cold, &request)?;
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

// ---------------------------------------------------------------------------
// Phase 2A：邮箱中枢 13 条命令（通道 / 同步 / 阅读 / OTP / 发现）
// ---------------------------------------------------------------------------

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_mail_channels(
    state: State<'_, VaultRuntime>,
) -> Result<Vec<MailChannelView>, IpcError> {
    state.with_session(|session| repo::list_mail_channels(&session.db).map_err(Into::into))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_upsert_mail_channel(
    state: State<'_, VaultRuntime>,
    request: UpsertMailChannelRequest,
) -> Result<MailChannelView, IpcError> {
    state.with_session(|session| {
        let mut request = request;
        let mut patch = None;
        if !matches!(request.protocol, MailChannelProtocol::EmlImport)
            && (request.secret_plaintext.is_some() || request.oauth_client_secret.is_some())
        {
            let channel_id = match request.id.clone() {
                Some(id) => id,
                None => {
                    let id = new_mail_channel_id()?;
                    request.id = Some(id.clone());
                    id
                }
            };
            let mut bundle = match request.secret_plaintext.take() {
                Some(secret) => bundle_from_request_secret(request.protocol, &secret),
                None => MailCredentialBundle::default(),
            };
            if let Some(client_secret) = request.oauth_client_secret.take() {
                if client_secret.trim().is_empty() {
                    return Err(IpcError::validation_failed(
                        "oauth_client_secret 不得为空白",
                    ));
                }
                bundle.client_secret = Some(client_secret);
            }
            let reference =
                seal_mail_bundle(session, &channel_id, request.protocol, &bundle)?;
            let oauth_protocol = matches!(
                request.protocol,
                MailChannelProtocol::GmailOauth2 | MailChannelProtocol::OutlookOauth2
            );
            let has_tokens = bundle.access_token.is_some() || bundle.refresh_token.is_some();
            patch = Some(repo::MailCredentialPatch {
                reference,
                format_version: crypto::MAIL_CRED_FORMAT_V1_AEAD,
                reauth_required: oauth_protocol.then_some(!has_tokens),
            });
        }
        match patch {
            Some(patch) => repo::upsert_mail_channel_with_credential(
                &session.db,
                &session.cold,
                &request,
                patch,
            )
            .map_err(Into::into),
            None => repo::upsert_mail_channel(&session.db, &session.cold, &request)
                .map_err(Into::into),
        }
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_delete_mail_channel(
    state: State<'_, VaultRuntime>,
    request: DeleteMailChannelRequest,
) -> Result<DeleteMailChannelResponse, IpcError> {
    state.with_session(|session| {
        repo::delete_mail_channel(&session.db, &request).map_err(Into::into)
    })
}

const MAIL_CREDENTIAL_PURPOSE: &str = "mail_credential_bundle";

#[derive(Clone, Default, Serialize, Deserialize)]
struct MailCredentialBundle {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    expires_at: Option<i64>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    bearer_token: Option<String>,
}

impl std::fmt::Debug for MailCredentialBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailCredentialBundle")
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("token_type", &self.token_type)
            .field("expires_at", &self.expires_at)
            .field("scope", &self.scope)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl Drop for MailCredentialBundle {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let Some(value) = self.access_token.as_mut() {
            value.zeroize();
        }
        if let Some(value) = self.refresh_token.as_mut() {
            value.zeroize();
        }
        if let Some(value) = self.client_secret.as_mut() {
            value.zeroize();
        }
        if let Some(value) = self.password.as_mut() {
            value.zeroize();
        }
        if let Some(value) = self.bearer_token.as_mut() {
            value.zeroize();
        }
    }
}

fn mail_protocol_key(protocol: MailChannelProtocol) -> Result<String, IpcError> {
    serde_json::to_value(protocol)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .ok_or_else(|| IpcError::storage("邮箱协议序列化失败"))
}

fn new_mail_channel_id() -> Result<String, IpcError> {
    let bytes = crypto::random_bytes::<16>()
        .map_err(|err| IpcError::storage(format!("安全随机数不可用: {err}")))?;
    Ok(format!("mch_{}", crypto::hex_encode(&bytes)))
}

fn read_mail_bundle(
    session: &VaultSession,
    record: &MailChannelRecord,
) -> Result<Option<MailCredentialBundle>, IpcError> {
    let Some(reference) = record.credential_ref.as_ref() else {
        return Ok(None);
    };
    let sealed = session
        .cold
        .get(&reference.cold_blob_id)
        .map_err(IpcError::storage)?;
    let protocol = mail_protocol_key(record.protocol)?;
    let plaintext = crypto::open_mail_credential_by_format(
        &session.mail_key,
        record.cred_format_version,
        &record.id,
        &protocol,
        MAIL_CREDENTIAL_PURPOSE,
        &sealed,
    )
    .map_err(|_| IpcError::storage("邮箱凭据解封失败（AAD 或密钥不匹配）"))?;
    if record.cred_format_version == crypto::MAIL_CRED_FORMAT_V0_LEGACY {
        let text = String::from_utf8(plaintext.to_vec())
            .map_err(|_| IpcError::storage("邮箱凭据不是 UTF-8"))?;
        if let Ok(bundle) = serde_json::from_str::<MailCredentialBundle>(&text) {
            return Ok(Some(bundle));
        }
        let mut bundle = MailCredentialBundle::default();
        match record.protocol {
            MailChannelProtocol::GmailOauth2 | MailChannelProtocol::OutlookOauth2 => {
                bundle.refresh_token = Some(text)
            }
            MailChannelProtocol::CloudflareWorker => bundle.bearer_token = Some(text),
            _ => bundle.password = Some(text),
        }
        return Ok(Some(bundle));
    }
    let bundle = serde_json::from_slice::<MailCredentialBundle>(&plaintext)
        .map_err(|_| IpcError::storage("邮箱凭据 bundle 损坏"))?;
    Ok(Some(bundle))
}

fn seal_mail_bundle(
    session: &VaultSession,
    channel_id: &str,
    protocol: MailChannelProtocol,
    bundle: &MailCredentialBundle,
) -> Result<SecretRef, IpcError> {
    let json = serde_json::to_vec(bundle)
        .map_err(|err| IpcError::storage(format!("凭据 bundle 序列化失败: {err}")))?;
    let protocol_key = mail_protocol_key(protocol)?;
    let sealed = crypto::seal_mail_credential_v1(
        &session.mail_key,
        channel_id,
        &protocol_key,
        MAIL_CREDENTIAL_PURPOSE,
        &json,
    )
    .map_err(|_| IpcError::storage("邮箱凭据封装失败"))?;
    let blob = session
        .cold
        .put(&sealed, Some("application/octet-stream"))
        .map_err(IpcError::storage)?;
    Ok(SecretRef {
        kind: crate::core::entities::SecretKind::Password,
        cold_blob_id: blob.blob_id,
        hint: Some("邮箱凭据（v1 AEAD）".to_string()),
    })
}

fn bundle_from_request_secret(
    protocol: MailChannelProtocol,
    secret: &str,
) -> MailCredentialBundle {
    let mut bundle = MailCredentialBundle::default();
    match protocol {
        MailChannelProtocol::GmailOauth2 | MailChannelProtocol::OutlookOauth2 => {
            bundle.refresh_token = Some(secret.to_string())
        }
        MailChannelProtocol::CloudflareWorker => bundle.bearer_token = Some(secret.to_string()),
        _ => bundle.password = Some(secret.to_string()),
    }
    bundle
}

fn sync_channel_frame(
    state: &VaultRuntime,
    channel_id: &str,
    max_messages: u32,
) -> Result<(bridge::SyncChannelFrame, u64, String), IpcError> {
    state.with_session(|session| {
        let view = repo::get_mail_channel(&session.db, channel_id)?;
        let record = view.channel.clone();
        if matches!(record.protocol, MailChannelProtocol::EmlImport) {
            return Err(IpcError::invalid_argument(
                "eml_import 通道不需要网络同步，请使用 vault_import_eml",
            ));
        }
        if matches!(record.protocol, MailChannelProtocol::CloudflareWorker) {
            return Err(IpcError::invalid_argument(
                "cloudflare_worker 必须走 Worker 同步路径",
            ));
        }
        if record.reauth_required {
            return Err(IpcError::conflict("该邮箱通道需要重新授权"));
        }
        let host = record
            .host
            .clone()
            .ok_or_else(|| IpcError::validation_failed("邮箱通道缺少 host"))?;
        let port = record
            .port
            .ok_or_else(|| IpcError::validation_failed("邮箱通道缺少 port"))?;
        let proxy = match record.proxy_node_id.as_deref() {
            Some(proxy_id) => {
                repo::validate_mail_proxy(&session.db, proxy_id, false)?;
                let proxy = ingest::proxy_config(&session.db, &session.cold, proxy_id)?;
                Some(bridge::ProxyEndpointFrame {
                    host: proxy.host,
                    port: proxy.port,
                    username: proxy.username.map(|value| value.to_string()),
                    password: proxy.password.map(|value| value.to_string()),
                })
            }
            None => None,
        };
        let username = record
            .username
            .clone()
            .unwrap_or_else(|| view.mailbox_address.clone());
        let bundle = read_mail_bundle(session, &record)?;
        let (password, access_token, auth_mode) = match record.protocol {
            MailChannelProtocol::GmailOauth2 | MailChannelProtocol::OutlookOauth2 => {
                let access_token = bundle
                    .as_ref()
                    .and_then(|bundle| bundle.access_token.clone())
                    .ok_or_else(|| IpcError::conflict("OAuth 通道缺少 access_token，请重新授权"))?;
                (None, Some(access_token), bridge::MailAuthMode::Xoauth2)
            }
            _ => {
                let password = bundle
                    .as_ref()
                    .and_then(|bundle| bundle.password.clone())
                    .ok_or_else(|| IpcError::validation_failed("邮箱通道缺少凭据"))?;
                (Some(password), None, bridge::MailAuthMode::Password)
            }
        };
        let frame = bridge::SyncChannelFrame {
            channel_id: record.id.clone(),
            host,
            port,
            tls_mode: match record.tls_mode {
                MailChannelTlsMode::ImplicitTls => bridge::BridgeTlsMode::ImplicitTls,
                MailChannelTlsMode::Starttls => bridge::BridgeTlsMode::Starttls,
                MailChannelTlsMode::None => bridge::BridgeTlsMode::None,
            },
            username,
            password,
            access_token,
            auth_mode,
            proxy,
            folder: record.folder.clone(),
            uidvalidity: record
                .uidvalidity
                .map(|value| value.min(u32::MAX as u64) as u32),
            last_uid: record.last_uid.min(u32::MAX as u64) as u32,
            max_messages: max_messages.clamp(1, 200),
            is_proton_bridge: matches!(record.protocol, MailChannelProtocol::ProtonBridge),
            timeout_ms: 120_000,
        };
        Ok((frame, record.channel_version, view.mailbox_address))
    })
}

fn worker_channel_frame(
    state: &VaultRuntime,
    channel_id: &str,
    max_messages: u32,
) -> Result<(bridge::WorkerSyncFrame, u64, String, String), IpcError> {
    state.with_session(|session| {
        let view = repo::get_mail_channel(&session.db, channel_id)?;
        let record = view.channel.clone();
        if !matches!(record.protocol, MailChannelProtocol::CloudflareWorker) {
            return Err(IpcError::invalid_argument("通道不是 cloudflare_worker"));
        }
        let proxy_id = record.proxy_node_id.as_deref().ok_or_else(|| {
            IpcError::validation_failed("cloudflare_worker 通道缺少代理绑定")
        })?;
        repo::validate_mail_proxy(&session.db, proxy_id, true)?;
        let proxy = ingest::proxy_config(&session.db, &session.cold, proxy_id)?;
        let endpoint = record
            .worker_endpoint_url
            .clone()
            .ok_or_else(|| IpcError::validation_failed("Worker 通道缺少 endpoint"))?;
        let bundle = read_mail_bundle(session, &record)?
            .ok_or_else(|| IpcError::validation_failed("Worker 通道缺少 Bearer 凭据"))?;
        let bearer_token = bundle
            .bearer_token
            .clone()
            .or_else(|| bundle.access_token.clone())
            .ok_or_else(|| IpcError::validation_failed("Worker 通道缺少 Bearer 凭据"))?;
        let frame = bridge::WorkerSyncFrame {
            channel_id: record.id.clone(),
            endpoint_url: endpoint,
            bearer_token: Zeroizing::new(bearer_token),
            proxy: bridge::ProxyEndpointFrame {
                host: proxy.host,
                port: proxy.port,
                username: proxy.username.map(|value| value.to_string()),
                password: proxy.password.map(|value| value.to_string()),
            },
            last_uid: record.last_uid.min(u32::MAX as u64) as u32,
            max_messages: max_messages.clamp(1, 200),
            timeout_ms: 120_000,
        };
        Ok((
            frame,
            record.channel_version,
            view.mailbox_address,
            record.folder.clone(),
        ))
    })
}

fn run_bridge_flow<T>(
    state: &VaultRuntime,
    epoch: u64,
    flow: impl FnOnce(&mut bridge::BridgeIo) -> Result<T, IpcError>,
) -> Result<T, IpcError> {
    let (handle, mut io) = bridge::spawn_supervised(|handle| state.register_bridge(epoch, handle))?;
    let result = flow(&mut io);
    match &result {
        Ok(_) => handle.mark_finished(),
        Err(_) => handle.terminate_and_wait(),
    }
    state.unregister_bridge(handle.id());
    result
}

/// Async variant used by the exact `(state, request)` Tauri commands: the
/// sidecar is registered briefly, then all blocking pipe I/O runs in
/// `spawn_blocking` without holding the SQLCipher session lock.
async fn run_sidecar_rpc<T: Send + 'static>(
    state: &VaultRuntime,
    epoch: u64,
    flow: impl FnOnce(&mut bridge::BridgeIo) -> Result<T, IpcError> + Send + 'static,
) -> Result<T, IpcError> {
    let (handle, io) = bridge::spawn_supervised(|handle| state.register_bridge(epoch, handle))?;
    let result = tauri::async_runtime::spawn_blocking(move || {
        let mut io = io;
        flow(&mut io)
    })
    .await
    .map_err(join_error)?;
    match &result {
        Ok(_) => handle.mark_finished(),
        Err(_) => handle.terminate_and_wait(),
    }
    state.unregister_bridge(handle.id());
    result
}

fn oauth_access_token_state(
    session: &VaultSession,
    record: &MailChannelRecord,
) -> Result<(bool, bool), IpcError> {
    let bundle = read_mail_bundle(session, record)?;
    let has_access = bundle
        .as_ref()
        .and_then(|bundle| bundle.access_token.as_deref())
        .map(|token| !token.is_empty())
        .unwrap_or(false);
    let has_refresh = bundle
        .as_ref()
        .and_then(|bundle| bundle.refresh_token.as_deref())
        .map(|token| !token.is_empty())
        .unwrap_or(false);
    let now = crate::mail::parser::now_millis();
    let needs_refresh = match bundle.as_ref().and_then(|bundle| bundle.expires_at) {
        Some(expires_at) => expires_at <= now.saturating_add(60_000),
        None => !has_access,
    };
    Ok((needs_refresh, has_refresh))
}

fn ensure_oauth_access_token(
    app: &tauri::AppHandle,
    state: &VaultRuntime,
    channel_id: &str,
) -> Result<(), IpcError> {
    let (needs_refresh, has_refresh) = state.with_session(|session| {
        let record = repo::get_mail_channel_record(&session.db, channel_id)?;
        oauth_access_token_state(session, &record)
    })?;
    if !needs_refresh {
        return Ok(());
    }
    if !has_refresh {
        state.with_session(|session| {
            repo::mark_mail_channel_reauth_required(&session.db, channel_id).map_err(Into::into)
        })?;
        return Err(IpcError::conflict("OAuth refresh_token 缺失，请重新授权"));
    }
    let _ = app;
    oauth_refresh_blocking(app, channel_id)?;
    Ok(())
}

fn sync_mail_channel_blocking(
    app: &tauri::AppHandle,
    request: SyncMailChannelRequest,
) -> Result<SyncMailChannelResponse, IpcError> {
    let state = app.state::<VaultRuntime>();
    let epoch = state.session_epoch();
    let now = crate::mail::parser::now_millis();
    let max_messages = request.max_messages.unwrap_or(50).clamp(1, 200);
    let (protocol, mailbox_entity_id) = state.with_session(|session| {
        let view = repo::get_mail_channel(&session.db, &request.channel_id)?;
        Ok((view.channel.protocol, view.channel.mailbox_entity_id))
    })?;
    if matches!(protocol, MailChannelProtocol::EmlImport) {
        return Err(IpcError::invalid_argument(
            "eml_import 通道不需要网络同步，请使用 vault_import_eml",
        ));
    }

    let (fetched, folder, expected_version, mailbox_address) =
        if matches!(protocol, MailChannelProtocol::CloudflareWorker) {
            let (frame, expected_version, mailbox_address, folder) =
                worker_channel_frame(&state, &request.channel_id, max_messages)?;
            let fetched = run_bridge_flow(&state, epoch, |io| {
                io.handshake()?;
                let outcome = io.worker_sync(frame)?;
                io.shutdown()?;
                Ok(outcome)
            })?;
            (fetched, folder, expected_version, mailbox_address)
        } else {
            if matches!(
                protocol,
                MailChannelProtocol::GmailOauth2 | MailChannelProtocol::OutlookOauth2
            ) {
                ensure_oauth_access_token(app, &state, &request.channel_id)?;
            }
            let (frame, expected_version, mailbox_address) =
                sync_channel_frame(&state, &request.channel_id, max_messages)?;
            let folder = frame.folder.clone();
            let fetched = run_bridge_flow(&state, epoch, |io| {
                io.handshake()?;
                let outcome = io.sync(frame)?;
                io.shutdown()?;
                Ok(outcome)
            })?;
            (fetched, folder, expected_version, mailbox_address)
        };

    let pairs: Vec<(u32, Vec<u8>)> = fetched
        .messages
        .into_iter()
        .map(|message| (message.uid, message.raw_eml))
        .collect();
    let run = state.with_session(|session| {
        state.ensure_session_epoch(epoch)?;
        let outcome = ingest::sync_ingest(
            &session.db,
            &session.cold,
            &request.channel_id,
            expected_version,
            &mailbox_entity_id,
            &mailbox_address,
            &folder,
            fetched.uidvalidity,
            fetched.uidvalidity_reset,
            &pairs,
            now,
        )?;
        if let Some(pending) = outcome.pending_otp.as_ref() {
            let current = repo::get_mail_channel(&session.db, &request.channel_id)?;
            if current.channel.channel_version <= expected_version {
                return Err(IpcError::conflict(
                    "邮件通道版本失效，已拒绝推送 OTP 事件",
                ));
            }
            app.emit("vault://mail-otp", pending.banner(epoch))
                .map_err(join_error)?;
        }
        Ok(SyncMailChannelResponse {
            channel_id: request.channel_id.clone(),
            channel_version: outcome.channel_version,
            fetched_count: outcome.fetched_count,
            inserted_count: outcome.inserted_count,
            uidvalidity_reset: outcome.uidvalidity_reset,
            sync_status: crate::core::entities::MailChannelSyncStatus::Ok,
            last_sync_at: outcome.last_sync_at,
            last_error: None,
            receipt: None,
        })
    });
    if let Err(err) = &run {
        let _ = state.with_session(|session| {
            state.ensure_session_epoch(epoch)?;
            ingest::mark_channel_error(
                &session.db,
                &request.channel_id,
                expected_version,
                &err.message,
                crate::mail::parser::now_millis(),
            )
        });
    }
    run
}
#[tauri::command(rename_all = "snake_case")]
pub async fn vault_sync_mail_channel(
    app: tauri::AppHandle,
    request: SyncMailChannelRequest,
) -> Result<SyncMailChannelResponse, IpcError> {
    tauri::async_runtime::spawn_blocking(move || sync_mail_channel_blocking(&app, request))
        .await
        .map_err(join_error)?
}

// ---------------------------------------------------------------------------
// Phase 2B Batch 1：OAuth2 / Cloudflare Worker / 远程图片（单次、零落盘）
// ---------------------------------------------------------------------------

const GMAIL_TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
const OUTLOOK_TOKEN_ENDPOINT: &str =
    "https://login.microsoftonline.com/common/oauth2/v2.0/token";
const DEFAULT_OAUTH_REDIRECT: &str = "http://127.0.0.1:53682/callback";

#[derive(Clone, Debug)]
struct LoopbackCallback {
    epoch: u64,
    callback_url: Option<String>,
    error: Option<String>,
    created_at: i64,
}

fn oauth_loopback_store() -> &'static Mutex<HashMap<String, LoopbackCallback>> {
    static STORE: OnceLock<Mutex<HashMap<String, LoopbackCallback>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) = (
                (bytes[index + 1] as char).to_digit(16),
                (bytes[index + 2] as char).to_digit(16),
            ) {
                out.push(((high << 4) | low) as u8);
                index += 3;
                continue;
            }
        }
        out.push(if bytes[index] == b'+' { b' ' } else { bytes[index] });
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_params(value: &str) -> HashMap<String, String> {
    let mut params = HashMap::new();
    for pair in value.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        params.insert(percent_decode(key), percent_decode(value));
    }
    params
}

fn base64url(bytes: &[u8]) -> String {
    bridge::base64_encode(bytes)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

fn url_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_' | b'.' | b'~') {
            out.push(*byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{:02X}", byte));
        }
    }
    out
}


fn oauth_authorize_url(
    provider: MailChannelProtocol,
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    challenge: &str,
) -> String {
    let (base, scope, extra) = match provider {
        MailChannelProtocol::GmailOauth2 => (
            "https://accounts.google.com/o/oauth2/v2/auth",
            "https://mail.google.com/",
            "access_type=offline&prompt=consent",
        ),
        _ => (
            "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
            "offline_access https://outlook.office.com/IMAP.AccessAsUser.All",
            "response_mode=query",
        ),
    };
    format!(
        "{base}?client_id={}&redirect_uri={}&response_type=code&scope={}&state={}&code_challenge={}&code_challenge_method=S256&{extra}",
        url_encode(client_id),
        url_encode(redirect_uri),
        url_encode(scope),
        url_encode(state),
        url_encode(challenge),
    )
}

fn parse_oauth_callback(
    callback_url: &str,
    registered_redirect_uri: &str,
    expected_state: &str,
) -> Result<String, IpcError> {
    if callback_url.len() > 8192 || callback_url.contains('#') {
        return Err(IpcError::invalid_argument("callback_url 非法"));
    }
    if callback_url
        .bytes()
        .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return Err(IpcError::invalid_argument("callback_url 含非法字符"));
    }
    let (base, query) = callback_url
        .split_once('?')
        .ok_or_else(|| IpcError::invalid_argument("callback_url 必须包含查询参数"))?;
    if base != registered_redirect_uri {
        return Err(IpcError::invalid_argument(
            "callback_url 与已登记的 redirect_uri 不匹配",
        ));
    }
    let params = query_params(query);
    if params.get("state").map(String::as_str) != Some(expected_state) {
        return Err(IpcError::invalid_argument("OAuth state 不匹配或缺失"));
    }
    if let Some(error) = params.get("error") {
        let safe: String = error
            .chars()
            .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
            .take(64)
            .collect();
        return Err(IpcError::conflict(format!(
            "OAuth 授权被拒绝: {safe}"
        )));
    }
    params
        .get("code")
        .filter(|code| !code.is_empty())
        .cloned()
        .ok_or_else(|| IpcError::invalid_argument("callback_url 缺少 code"))
}

fn oauth_token_endpoint(provider: MailChannelProtocol) -> Result<&'static str, IpcError> {
    match provider {
        MailChannelProtocol::GmailOauth2 => Ok(GMAIL_TOKEN_ENDPOINT),
        MailChannelProtocol::OutlookOauth2 => Ok(OUTLOOK_TOKEN_ENDPOINT),
        _ => Err(IpcError::invalid_argument("协议不是 OAuth2 邮箱通道")),
    }
}

fn run_oauth_token(
    state: &VaultRuntime,
    epoch: u64,
    frame: bridge::OAuthTokenFrame,
) -> Result<bridge::OAuthTokenOutcome, IpcError> {
    run_bridge_flow(state, epoch, |io| {
        io.handshake()?;
        let outcome = io.oauth_token(frame)?;
        io.shutdown()?;
        Ok(outcome)
    })
}

fn spawn_loopback_listener(
    state_name: String,
    epoch: u64,
    expected_state: String,
    listener: TcpListener,
    port: u16,
    created_at: i64,
) {
    std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(600);
        let _ = listener.set_nonblocking(true);
        loop {
            if std::time::Instant::now() >= deadline {
                return;
            }
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                    let mut buffer = [0u8; 8192];
                    let read = match stream.read(&mut buffer) {
                        Ok(read) => read,
                        Err(_) => continue,
                    };
                    let request = String::from_utf8_lossy(&buffer[..read]);
                    let target = request
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");
                    if !target.starts_with('/') {
                        continue;
                    }
                    let callback_url = format!("http://127.0.0.1:{port}{target}");
                    let params = target
                        .split_once('?')
                        .map(|(_, query)| query_params(query))
                        .unwrap_or_default();
                    let valid_state =
                        params.get("state").map(String::as_str) == Some(expected_state.as_str());
                    if valid_state {
                        if let Ok(mut store) = oauth_loopback_store().lock() {
                            store.insert(
                                state_name.clone(),
                                LoopbackCallback {
                                    epoch,
                                    callback_url: Some(callback_url),
                                    error: None,
                                    created_at,
                                },
                            );
                        }
                    }
                    let body = "<!doctype html><meta charset=\"utf-8\"><title>Anchor Vault</title><p>Authorization received. You can close this window.</p>";
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.flush();
                    return;
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                Err(_) => return,
            }
        }
    });
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_mail_oauth_start(
    state: State<'_, VaultRuntime>,
    request: MailOAuthStartRequest,
) -> Result<MailOAuthStartResponse, IpcError> {
    if !matches!(
        request.protocol,
        MailChannelProtocol::GmailOauth2 | MailChannelProtocol::OutlookOauth2
    ) {
        return Err(IpcError::invalid_argument(
            "OAuth 仅支持 gmail_oauth2 / outlook_oauth2",
        ));
    }
    if request.client_id.trim().is_empty() {
        return Err(IpcError::invalid_argument("client_id 不得为空"));
    }
    let epoch = state.session_epoch();
    if state.is_locked() {
        return Err(IpcError::crypto_locked("金库已锁定，请先解锁"));
    }
    let now = crate::mail::parser::now_millis();
    let (mailbox_entity_id, proxy_node_id, client_id, redirect_uri) =
        state.with_session(|session| {
            let mut mailbox_entity_id = request.mailbox_entity_id.clone();
            let mut proxy_node_id = request.proxy_node_id.clone();
            let mut client_id = request.client_id.clone();
            let mut redirect_uri = request.redirect_uri.clone();
            if let Some(channel_id) = request.channel_id.as_deref() {
                let view = repo::get_mail_channel(&session.db, channel_id)?;
                let record = view.channel;
                if record.protocol != request.protocol {
                    return Err(IpcError::invalid_argument("通道协议与请求不一致"));
                }
                if record.mailbox_entity_id != request.mailbox_entity_id {
                    return Err(IpcError::invalid_argument("通道邮箱与请求不一致"));
                }
                mailbox_entity_id = record.mailbox_entity_id.clone();
                match record.proxy_node_id.as_deref() {
                    Some(bound) => {
                        if let Some(requested) = proxy_node_id.as_deref() {
                            if requested != bound {
                                return Err(IpcError::invalid_argument(
                                    "proxy_node_id 与已绑定通道代理不一致",
                                ));
                            }
                        }
                        proxy_node_id = Some(bound.to_string());
                    }
                    None => {}
                }
                if let Some(stored_client) = record.oauth_client_id.as_deref() {
                    if client_id.trim().is_empty() {
                        client_id = stored_client.to_string();
                    }
                }
                if redirect_uri.is_none() {
                    redirect_uri = record.oauth_redirect_uri.clone();
                }
            }
            let proxy_id = proxy_node_id.as_deref().ok_or_else(|| {
                IpcError::validation_failed("OAuth2 通道必须绑定 SOCKS5 代理节点")
            })?;
            repo::validate_mail_proxy(&session.db, proxy_id, false)?;
            Ok((
                mailbox_entity_id,
                proxy_id.to_string(),
                client_id,
                redirect_uri,
            ))
        })?;

    let mut listener_port = None;
    let listener = if request.use_loopback_listener {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .map_err(|err| IpcError::storage(format!("绑定 OAuth 回环监听失败: {err}")))?;
        listener_port = Some(
            listener
                .local_addr()
                .map_err(|err| IpcError::storage(format!("读取回环端口失败: {err}")))?
                .port(),
        );
        Some(listener)
    } else {
        None
    };
    let redirect_uri = match listener_port {
        Some(port) => format!("http://127.0.0.1:{port}/callback"),
        None => redirect_uri.unwrap_or_else(|| DEFAULT_OAUTH_REDIRECT.to_string()),
    };
    repo::validate_mail_oauth_redirect_uri(&redirect_uri)?;

    let state_bytes = crypto::random_bytes::<32>()
        .map_err(|err| IpcError::storage(format!("生成 OAuth state 失败: {err}")))?;
    let verifier_bytes = crypto::random_bytes::<32>()
        .map_err(|err| IpcError::storage(format!("生成 PKCE verifier 失败: {err}")))?;
    let oauth_state = crypto::hex_encode(&state_bytes);
    let verifier = base64url(&verifier_bytes);
    let challenge = base64url(&crypto::sha256(verifier.as_bytes()));
    let authorize_url = oauth_authorize_url(
        request.protocol,
        &client_id,
        &redirect_uri,
        &oauth_state,
        &challenge,
    );
    let entry = OAuthPendingEntry {
        redirect_uri: redirect_uri.clone(),
        pkce_verifier: Zeroizing::new(verifier),
        provider: request.protocol,
        channel_id: request.channel_id.clone(),
        mailbox_entity_id,
        client_id,
        client_secret: request.client_secret.clone().map(Zeroizing::new),
        proxy_node_id: Some(proxy_node_id),
        folder: request.folder.clone(),
        cache_days: request.cache_days,
        session_epoch: epoch,
        created_at: now,
        callback_url: None,
        loopback_error: None,
    };
    state.insert_oauth_pending(oauth_state.clone(), entry)?;
    if let Some(listener) = listener {
        spawn_loopback_listener(
            oauth_state.clone(),
            epoch,
            oauth_state.clone(),
            listener,
            listener_port.unwrap_or(0),
            now,
        );
    }
    Ok(MailOAuthStartResponse {
        session_epoch: epoch,
        state: oauth_state,
        authorize_url,
        redirect_uri,
        expires_at: now.saturating_add(crate::runtime::OAUTH_PENDING_TTL_MS),
        loopback_listening: listener_port.is_some(),
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_mail_oauth_loopback_status(
    state: State<'_, VaultRuntime>,
    request: MailOAuthLoopbackStatusRequest,
) -> Result<MailOAuthLoopbackStatusResponse, IpcError> {
    let now = crate::mail::parser::now_millis();
    if let Ok(mut store) = oauth_loopback_store().lock() {
        if let Some(entry) = store.remove(&request.state) {
            if now.saturating_sub(entry.created_at) <= crate::runtime::OAUTH_PENDING_TTL_MS {
                state.attach_oauth_loopback_callback(
                    &request.state,
                    entry.epoch,
                    entry.callback_url.clone(),
                    entry.error.clone(),
                    now,
                )?;
            }
        }
    }
    let (received, callback_url, error) =
        state.peek_oauth_loopback_status(&request.state, now)?;
    Ok(MailOAuthLoopbackStatusResponse {
        state: request.state,
        received,
        callback_url: callback_url.map(|value| value.to_string()),
        error,
    })
}

async fn oauth_complete_with_state(
    state: &VaultRuntime,
    epoch: u64,
    request: MailOAuthCompleteRequest,
    entry: OAuthPendingEntry,
    code: String,
) -> Result<MailOAuthCompleteResponse, IpcError> {
    let now = crate::mail::parser::now_millis();
    let proxy_id = entry
        .proxy_node_id
        .as_deref()
        .ok_or_else(|| IpcError::validation_failed("OAuth 挂起态缺少代理绑定"))?;
    let proxy = state.with_session(|session| {
        repo::validate_mail_proxy(&session.db, proxy_id, false)?;
        ingest::proxy_config(&session.db, &session.cold, proxy_id)
    })?;
    let proxy_frame = bridge::ProxyEndpointFrame {
        host: proxy.host,
        port: proxy.port,
        username: proxy.username.map(|value| value.to_string()),
        password: proxy.password.map(|value| value.to_string()),
    };
    let client_secret = request
        .client_secret
        .clone()
        .map(Zeroizing::new)
        .or_else(|| entry.client_secret.clone());
    let frame = bridge::OAuthTokenFrame {
        provider: mail_protocol_key(entry.provider)?,
        token_endpoint: oauth_token_endpoint(entry.provider)?.to_string(),
        client_id: entry.client_id.clone(),
        client_secret,
        redirect_uri: entry.redirect_uri.clone(),
        code: Some(Zeroizing::new(code)),
        code_verifier: Some(entry.pkce_verifier.clone()),
        refresh_token: None,
        grant_type: "authorization_code".to_string(),
        proxy: proxy_frame,
        timeout_ms: 60_000,
    };
    let token = run_sidecar_rpc(state, epoch, move |io| {
        io.handshake()?;
        let outcome = io.oauth_token(frame)?;
        io.shutdown()?;
        Ok(outcome)
    })
    .await?;
    state.ensure_session_epoch(epoch)?;

    let channel_id = request
        .channel_id
        .clone()
        .or_else(|| entry.channel_id.clone())
        .unwrap_or(new_mail_channel_id()?);
    let expires_at = token
        .expires_in
        .map(|seconds| now.saturating_add((seconds as i64).saturating_mul(1000)));
    let bundle = MailCredentialBundle {
        access_token: Some(token.access_token.to_string()),
        refresh_token: token.refresh_token.as_ref().map(|value| value.to_string()),
        client_secret: request
            .client_secret
            .clone()
            .or_else(|| entry.client_secret.as_ref().map(|value| value.to_string())),
        token_type: token.token_type.clone(),
        expires_at,
        scope: token.scope.clone(),
        password: None,
        bearer_token: None,
    };
    let response = state.with_session(|session| {
        if request
            .mailbox_entity_id
            .as_deref()
            .map(|value| value != entry.mailbox_entity_id)
            .unwrap_or(false)
        {
            return Err(IpcError::invalid_argument("OAuth 回调邮箱与挂起态不一致"));
        }
        let existing = if entry.channel_id.is_some() || request.channel_id.is_some() {
            Some(repo::get_mail_channel_record(&session.db, &channel_id)?)
        } else {
            None
        };
        let mut bundle = bundle.clone();
        if let Some(existing) = existing.as_ref() {
            if existing.protocol != entry.provider
                || existing.mailbox_entity_id != entry.mailbox_entity_id
            {
                return Err(IpcError::invalid_argument("OAuth 回调通道与挂起态不一致"));
            }
            if bundle.refresh_token.is_none() {
                if let Ok(Some(old)) = read_mail_bundle(session, existing) {
                    bundle.refresh_token = old.refresh_token.clone();
                }
            }
            let outcome = (|| -> Result<MailOAuthCompleteResponse, IpcError> {
                let reference = seal_mail_bundle(session, &channel_id, entry.provider, &bundle)?;
                let patch = repo::MailCredentialPatch {
                    reference,
                    format_version: crypto::MAIL_CRED_FORMAT_V1_AEAD,
                    reauth_required: Some(false),
                };
                let record = repo::commit_mail_oauth_credential(
                    &session.db,
                    &session.cold,
                    &channel_id,
                    existing.cred_version,
                    patch,
                    Some(entry.client_id.as_str()),
                    Some(entry.redirect_uri.as_str()),
                )?;
                let view = repo::get_mail_channel(&session.db, &channel_id)?;
                Ok(MailOAuthCompleteResponse {
                    channel: view,
                    session_epoch: epoch,
                    cred_version: record.cred_version,
                    receipt: None,
                })
            })();
            return match outcome {
                Ok(response) => Ok(response),
                Err(cause) => Err(mark_oauth_reauth_on_failure(
                    &session.db,
                    &channel_id,
                    existing.cred_version,
                    cause,
                )),
            };
        } else {
            let reference = seal_mail_bundle(session, &channel_id, entry.provider, &bundle)?;
            let patch = repo::MailCredentialPatch {
                reference,
                format_version: crypto::MAIL_CRED_FORMAT_V1_AEAD,
                reauth_required: Some(false),
            };
            let upsert = UpsertMailChannelRequest {
                id: Some(channel_id.clone()),
                mailbox_entity_id: entry.mailbox_entity_id.clone(),
                protocol: entry.provider,
                host: None,
                port: None,
                tls_mode: MailChannelTlsMode::ImplicitTls,
                username: None,
                secret_plaintext: None,
                credential_ref: None,
                proxy_node_id: entry.proxy_node_id.clone(),
                folder: request.folder.clone().or_else(|| entry.folder.clone()),
                cache_days: request.cache_days.or(entry.cache_days),
                expected_channel_version: None,
                oauth_client_id: Some(entry.client_id.clone()),
                oauth_client_secret: None,
                oauth_redirect_uri: Some(entry.redirect_uri.clone()),
                worker_endpoint_url: None,
            };
            let view = repo::upsert_mail_channel_with_credential(
                &session.db,
                &session.cold,
                &upsert,
                patch,
            )?;
            let cred_version = view.channel.cred_version;
            Ok(MailOAuthCompleteResponse {
                channel: view,
                session_epoch: epoch,
                cred_version,
                receipt: None,
            })
        }
    })?;
    Ok(response)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_mail_oauth_complete(
    state: State<'_, VaultRuntime>,
    request: MailOAuthCompleteRequest,
) -> Result<MailOAuthCompleteResponse, IpcError> {
    let now = crate::mail::parser::now_millis();
    let entry = state.take_oauth_pending(&request.state, now)?;
    if let Some(channel_id) = request.channel_id.as_deref() {
        if entry
            .channel_id
            .as_deref()
            .map(|expected| expected != channel_id)
            .unwrap_or(false)
        {
            return Err(IpcError::invalid_argument("channel_id 与 OAuth 挂起态不一致"));
        }
    }
    if let Some(mailbox) = request.mailbox_entity_id.as_deref() {
        if mailbox != entry.mailbox_entity_id {
            return Err(IpcError::invalid_argument("mailbox_entity_id 与 OAuth 挂起态不一致"));
        }
    }
    if let (Some(proxy_id), Some(expected)) = (
        request.proxy_node_id.as_deref(),
        entry.proxy_node_id.as_deref(),
    ) {
        if proxy_id != expected {
            return Err(IpcError::invalid_argument("proxy_node_id 与 OAuth 挂起态不一致"));
        }
    }
    if let Some(client_id) = request.client_id.as_deref() {
        if client_id != entry.client_id {
            return Err(IpcError::invalid_argument("client_id 与 OAuth 挂起态不一致"));
        }
    }
    let code = parse_oauth_callback(&request.callback_url, &entry.redirect_uri, &request.state)?;
    let epoch = entry.session_epoch;
    oauth_complete_with_state(&state, epoch, request, entry, code).await
}

fn oauth_refresh_blocking(
    app: &tauri::AppHandle,
    channel_id: &str,
) -> Result<MailOAuthRefreshResponse, IpcError> {
    let state = app.state::<VaultRuntime>();
    let epoch = state.session_epoch();
    let now = crate::mail::parser::now_millis();
    let snapshot = state.with_session(|session| {
        let record = repo::get_mail_channel_record(&session.db, channel_id)?;
        if !matches!(
            record.protocol,
            MailChannelProtocol::GmailOauth2 | MailChannelProtocol::OutlookOauth2
        ) {
            return Err(IpcError::invalid_argument("通道不是 OAuth2 邮箱通道"));
        }
        let proxy_id = record
            .proxy_node_id
            .as_deref()
            .ok_or_else(|| IpcError::validation_failed("OAuth 通道缺少代理绑定"))?;
        repo::validate_mail_proxy(&session.db, proxy_id, false)?;
        let proxy = ingest::proxy_config(&session.db, &session.cold, proxy_id)?;
        let bundle = read_mail_bundle(session, &record)?
            .ok_or_else(|| IpcError::validation_failed("OAuth 通道缺少凭据"))?;
        let refresh_token = bundle
            .refresh_token
            .clone()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| IpcError::conflict("OAuth refresh_token 缺失，请重新授权"))?;
        Ok((record, proxy, bundle, refresh_token))
    })?;
    let (record, proxy, old_bundle, refresh_token) = snapshot;
    let _guard = state.try_acquire_oauth_refresh(channel_id, record.cred_version)?;
    let client_secret = old_bundle.client_secret.clone().map(Zeroizing::new);
    let frame = bridge::OAuthTokenFrame {
        provider: mail_protocol_key(record.protocol)?,
        token_endpoint: oauth_token_endpoint(record.protocol)?.to_string(),
        client_id: record
            .oauth_client_id
            .clone()
            .ok_or_else(|| IpcError::validation_failed("OAuth 通道缺少 client_id"))?,
        client_secret,
        redirect_uri: record
            .oauth_redirect_uri
            .clone()
            .unwrap_or_else(|| DEFAULT_OAUTH_REDIRECT.to_string()),
        code: None,
        code_verifier: None,
        refresh_token: Some(Zeroizing::new(refresh_token)),
        grant_type: "refresh_token".to_string(),
        proxy: bridge::ProxyEndpointFrame {
            host: proxy.host,
            port: proxy.port,
            username: proxy.username.map(|value| value.to_string()),
            password: proxy.password.map(|value| value.to_string()),
        },
        timeout_ms: 60_000,
    };
    let token = match run_oauth_token(&state, epoch, frame) {
        Ok(token) => token,
        Err(cause) => {
            return state.with_session(|session| {
                match repo::mark_mail_channel_reauth_required_cas(
                    &session.db,
                    channel_id,
                    record.cred_version,
                ) {
                    Ok(_) => Err(cause),
                    Err(mark_err) => Err(merge_oauth_failure(cause, mark_err)),
                }
            });
        }
    };
    state.ensure_session_epoch(epoch)?;
    commit_oauth_refresh_result(&state, channel_id, &record, &old_bundle, &token, now)
}

/// OAuth 失败统一收口：按失败尝试所用的 `cred_version` CAS 标记 reauth；
/// 标记自身失败时绝不吞错，而是把两段错误上下文合并返回。
fn merge_oauth_failure(cause: IpcError, mark_err: repo::RepoError) -> IpcError {
    IpcError {
        code: cause.code,
        message: format!("{}；标记 reauth_required 失败: {mark_err}", cause.message),
        detail: cause.detail,
    }
}

fn mark_oauth_reauth_on_failure(
    db: &crate::core::storage::sqlcipher::SqlCipherDb,
    channel_id: &str,
    expected_cred_version: u64,
    cause: IpcError,
) -> IpcError {
    match repo::mark_mail_channel_reauth_required_cas(db, channel_id, expected_cred_version) {
        Ok(_) => cause,
        Err(mark_err) => merge_oauth_failure(cause, mark_err),
    }
}

fn commit_oauth_refresh_result(
    state: &VaultRuntime,
    channel_id: &str,
    record: &MailChannelRecord,
    old_bundle: &MailCredentialBundle,
    token: &bridge::OAuthTokenOutcome,
    now: i64,
) -> Result<MailOAuthRefreshResponse, IpcError> {
    let expires_at = token
        .expires_in
        .map(|seconds| now.saturating_add((seconds as i64).saturating_mul(1000)));
    let bundle = MailCredentialBundle {
        access_token: Some(token.access_token.to_string()),
        refresh_token: merge_refresh_token(
            token.refresh_token.as_ref().map(|value| value.as_str()),
            old_bundle.refresh_token.as_deref(),
        ),
        client_secret: old_bundle.client_secret.clone(),
        token_type: token.token_type.clone().or(old_bundle.token_type.clone()),
        expires_at,
        scope: token.scope.clone().or(old_bundle.scope.clone()),
        password: None,
        bearer_token: None,
    };
    let result = state.with_session(|session| {
        let outcome = (|| -> Result<MailChannelRecord, IpcError> {
            let reference = seal_mail_bundle(session, channel_id, record.protocol, &bundle)?;
            let patch = repo::MailCredentialPatch {
                reference,
                format_version: crypto::MAIL_CRED_FORMAT_V1_AEAD,
                reauth_required: Some(false),
            };
            repo::commit_mail_oauth_credential(
                &session.db,
                &session.cold,
                channel_id,
                record.cred_version,
                patch,
                record.oauth_client_id.as_deref(),
                record.oauth_redirect_uri.as_deref(),
            )
            .map_err(IpcError::from)
        })();
        match outcome {
            Ok(record) => Ok(record),
            Err(cause) => Err(mark_oauth_reauth_on_failure(
                &session.db,
                channel_id,
                record.cred_version,
                cause,
            )),
        }
    });
    match result {
        Ok(record) => Ok(MailOAuthRefreshResponse {
            channel_id: channel_id.to_string(),
            cred_version: record.cred_version,
            reauth_required: record.reauth_required,
            refreshed_at: now,
            receipt: None,
        }),
        Err(err) => Err(err),
    }
}

async fn oauth_refresh_with_state(
    state: &VaultRuntime,
    channel_id: &str,
) -> Result<MailOAuthRefreshResponse, IpcError> {
    let epoch = state.session_epoch();
    let now = crate::mail::parser::now_millis();
    let snapshot = state.with_session(|session| {
        let record = repo::get_mail_channel_record(&session.db, channel_id)?;
        if !matches!(
            record.protocol,
            MailChannelProtocol::GmailOauth2 | MailChannelProtocol::OutlookOauth2
        ) {
            return Err(IpcError::invalid_argument("通道不是 OAuth2 邮箱通道"));
        }
        let proxy_id = record
            .proxy_node_id
            .as_deref()
            .ok_or_else(|| IpcError::validation_failed("OAuth 通道缺少代理绑定"))?;
        repo::validate_mail_proxy(&session.db, proxy_id, false)?;
        let proxy = ingest::proxy_config(&session.db, &session.cold, proxy_id)?;
        let bundle = read_mail_bundle(session, &record)?
            .ok_or_else(|| IpcError::validation_failed("OAuth 通道缺少凭据"))?;
        let refresh_token = bundle
            .refresh_token
            .clone()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| IpcError::conflict("OAuth refresh_token 缺失，请重新授权"))?;
        Ok((record, proxy, bundle, refresh_token))
    })?;
    let (record, proxy, old_bundle, refresh_token) = snapshot;
    let _guard = state.try_acquire_oauth_refresh(channel_id, record.cred_version)?;
    let frame = bridge::OAuthTokenFrame {
        provider: mail_protocol_key(record.protocol)?,
        token_endpoint: oauth_token_endpoint(record.protocol)?.to_string(),
        client_id: record
            .oauth_client_id
            .clone()
            .ok_or_else(|| IpcError::validation_failed("OAuth 通道缺少 client_id"))?,
        client_secret: old_bundle.client_secret.clone().map(Zeroizing::new),
        redirect_uri: record
            .oauth_redirect_uri
            .clone()
            .unwrap_or_else(|| DEFAULT_OAUTH_REDIRECT.to_string()),
        code: None,
        code_verifier: None,
        refresh_token: Some(Zeroizing::new(refresh_token)),
        grant_type: "refresh_token".to_string(),
        proxy: bridge::ProxyEndpointFrame {
            host: proxy.host,
            port: proxy.port,
            username: proxy.username.map(|value| value.to_string()),
            password: proxy.password.map(|value| value.to_string()),
        },
        timeout_ms: 60_000,
    };
    let token = match run_sidecar_rpc(state, epoch, move |io| {
        io.handshake()?;
        let outcome = io.oauth_token(frame)?;
        io.shutdown()?;
        Ok(outcome)
    })
    .await
    {
        Ok(token) => token,
        Err(cause) => {
            return state.with_session(|session| {
                match repo::mark_mail_channel_reauth_required_cas(
                    &session.db,
                    channel_id,
                    record.cred_version,
                ) {
                    Ok(_) => Err(cause),
                    Err(mark_err) => Err(merge_oauth_failure(cause, mark_err)),
                }
            });
        }
    };
    state.ensure_session_epoch(epoch)?;
    commit_oauth_refresh_result(state, channel_id, &record, &old_bundle, &token, now)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_mail_oauth_refresh(
    state: State<'_, VaultRuntime>,
    request: MailOAuthRefreshRequest,
) -> Result<MailOAuthRefreshResponse, IpcError> {
    oauth_refresh_with_state(&state, &request.channel_id).await
}

fn choose_remote_image_proxy(
    bound_proxy: Option<&str>,
    requested_proxy: Option<&str>,
) -> Result<String, IpcError> {
    match bound_proxy {
        Some(bound) => {
            if let Some(requested) = requested_proxy {
                if requested != bound {
                    return Err(IpcError::new(
                        IpcErrorCode::Forbidden,
                        "消息所属通道已绑定代理，禁止覆盖 proxy_node_id",
                    ));
                }
            }
            Ok(bound.to_string())
        }
        None => requested_proxy
            .map(str::to_string)
            .ok_or_else(|| IpcError::validation_failed("拉取远程图片必须显式绑定代理节点")),
    }
}

fn merge_refresh_token(new_token: Option<&str>, old_token: Option<&str>) -> Option<String> {
    new_token
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(|| old_token.map(str::to_string))
}

async fn fetch_remote_images_with_state(
    state: &VaultRuntime,
    request: FetchMailRemoteImagesRequest,
) -> Result<FetchMailRemoteImagesResponse, IpcError> {
    let epoch = state.session_epoch();
    let (plan, proxy) = state.with_session(|session| {
        let plan = ingest::remote_image_plan(
            &session.db,
            &session.cold,
            &request.message_id,
            request.expected_sanitized_html_sha256.as_deref(),
        )?;
        let bound_proxy = match plan.channel_id.as_deref() {
            Some(channel_id) => {
                let record = repo::get_mail_channel_record(&session.db, channel_id)?;
                record.proxy_node_id
            }
            None => None,
        };
        let effective_proxy =
            choose_remote_image_proxy(bound_proxy.as_deref(), request.proxy_node_id.as_deref())?;
        repo::validate_mail_proxy(&session.db, &effective_proxy, true)?;
        let proxy = ingest::proxy_config(&session.db, &session.cold, &effective_proxy)?;
        Ok((plan, proxy))
    })?;
    if plan.slots.is_empty() {
        return Ok(FetchMailRemoteImagesResponse {
            session_epoch: epoch,
            message_id: request.message_id,
            sanitized_html_sha256: plan.sanitized_html_sha256,
            images: Vec::new(),
            failed_slots: Vec::new(),
            total_bytes: 0,
            total_frame_pixels: 0,
        });
    }
    let frame = bridge::RemoteImagesFrame {
        slots: plan.slots,
        proxy: bridge::ProxyEndpointFrame {
            host: proxy.host,
            port: proxy.port,
            username: proxy.username.map(|value| value.to_string()),
            password: proxy.password.map(|value| value.to_string()),
        },
        timeout_ms: 30_000,
    };
    let outcome = run_sidecar_rpc(state, epoch, move |io| {
        io.handshake()?;
        let outcome = io.fetch_remote_images(frame)?;
        io.shutdown()?;
        Ok(outcome)
    })
    .await?;
    state.ensure_session_epoch(epoch)?;
    Ok(FetchMailRemoteImagesResponse {
        session_epoch: epoch,
        message_id: request.message_id,
        sanitized_html_sha256: plan.sanitized_html_sha256,
        images: outcome
            .images
            .into_iter()
            .map(|image| FetchedMailRemoteImage {
                slot_index: image.slot_index,
                mime: image.mime,
                data_uri: image.data_uri,
                width: image.width,
                height: image.height,
                byte_len: image.byte_len,
                total_frame_pixels: image.total_frame_pixels,
            })
            .collect(),
        failed_slots: outcome
            .failed_slots
            .into_iter()
            .map(|failure| MailRemoteImageFailure {
                slot_index: failure.slot_index,
                reason: failure.reason,
            })
            .collect(),
        total_bytes: outcome.total_bytes,
        total_frame_pixels: outcome.total_frame_pixels,
    })
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_mail_fetch_remote_images(
    state: State<'_, VaultRuntime>,
    request: FetchMailRemoteImagesRequest,
) -> Result<FetchMailRemoteImagesResponse, IpcError> {
    fetch_remote_images_with_state(&state, request).await
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_import_eml(
    app: tauri::AppHandle,
    state: State<'_, VaultRuntime>,
    request: ImportEmlRequest,
) -> Result<ImportEmlResponse, IpcError> {
    let epoch = state.session_epoch();
    let now = crate::mail::parser::now_millis();
    let raw = match (
        request.raw_eml_text.as_deref(),
        request.raw_eml_base64.as_deref(),
    ) {
        (Some(text), _) if !text.trim().is_empty() => text.as_bytes().to_vec(),
        (_, Some(base64)) if !base64.trim().is_empty() => bridge::base64_decode(base64)?,
        _ => {
            return Err(IpcError::invalid_argument(
                "raw_eml_text 与 raw_eml_base64 至少提供一个非空值",
            ))
        }
    };
    let outcome = state.with_session(|session| {
        state.ensure_session_epoch(epoch)?;
        let outcome = ingest::ingest_eml(
            &session.db,
            &session.cold,
            &request.mailbox_entity_id,
            request.channel_id.as_deref(),
            &raw,
            now,
        )?;
        if let Some(pending) = outcome.pending_otp.as_ref() {
            if let Some(channel_id) = request.channel_id.as_deref() {
                let current = repo::get_mail_channel(&session.db, channel_id)?;
                if current.channel.channel_version < 1 {
                    return Err(IpcError::conflict("邮件通道版本失效，已拒绝推送 OTP 事件"));
                }
            }
            state.ensure_session_epoch(epoch)?;
            app.emit("vault://mail-otp", pending.banner(epoch))
                .map_err(join_error)?;
        }
        Ok(outcome)
    })?;
    Ok(ImportEmlResponse {
        has_otp: outcome.has_otp,
        duplicate: outcome.duplicate,
        blocked_resource_count: outcome.blocked_resource_count,
        message: outcome.message,
        receipt: None,
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_search_mail_messages(
    state: State<'_, VaultRuntime>,
    query: MailSearchQuery,
) -> Result<Page<crate::ipc::MailMessageListItem>, IpcError> {
    let now = crate::mail::parser::now_millis();
    state.with_session(|session| {
        repo::purge_expired_otp(
            &session.db,
            &session.cold,
            query.mailbox_entity_id.as_deref(),
            now,
        )?;
        repo::search_mail_messages(&session.db, &query, now).map_err(Into::into)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_get_mail_sanitized_body(
    state: State<'_, VaultRuntime>,
    request: GetMailSanitizedBodyRequest,
) -> Result<MailSanitizedBodyResponse, IpcError> {
    let now = crate::mail::parser::now_millis();
    state.with_session(|session| {
        let _ = repo::purge_expired_otp(&session.db, &session.cold, None, now);
        ingest::get_sanitized_body(&session.db, &session.cold, &request, now)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_mark_mail_read(
    state: State<'_, VaultRuntime>,
    request: MarkMailReadRequest,
) -> Result<MailMessage, IpcError> {
    state.with_session(|session| repo::mark_mail_read(&session.db, &request).map_err(Into::into))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_soft_delete_mail(
    state: State<'_, VaultRuntime>,
    request: SoftDeleteMailRequest,
) -> Result<SoftDeleteMailResponse, IpcError> {
    state.with_session(|session| repo::soft_delete_mail(&session.db, &request).map_err(Into::into))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_create_appeal_from_mail(
    state: State<'_, VaultRuntime>,
    request: CreateAppealFromMailRequest,
) -> Result<AppealLog, IpcError> {
    state.with_session(|session| {
        repo::create_appeal_from_mail(&session.db, &request).map_err(Into::into)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_discover_unmanaged_accounts(
    state: State<'_, VaultRuntime>,
    request: DiscoverUnmanagedMailRequest,
) -> Result<DiscoverUnmanagedMailResponse, IpcError> {
    state.with_session(|session| ingest::discover_unmanaged(&session.db, &session.cold, &request))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_get_active_mail_otp(
    state: State<'_, VaultRuntime>,
    request: GetActiveMailOtpRequest,
) -> Result<Option<MailOtpBannerDto>, IpcError> {
    let now = crate::mail::parser::now_millis();
    state.with_session(|session| {
        let epoch = state.session_epoch();
        ingest::active_otp_banner(
            &session.db,
            &session.cold,
            request.mailbox_entity_id.as_deref(),
            epoch,
            now,
        )
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_mailbox_accounts(
    state: State<'_, VaultRuntime>,
    request: ListMailboxAccountsRequest,
) -> Result<Vec<crate::ipc::MailboxBoundAccountSummary>, IpcError> {
    state.with_session(|session| {
        repo::list_mailbox_accounts(&session.db, request.mailbox_entity_id.as_deref())
            .map_err(Into::into)
    })
}

// ---------------------------------------------------------------------------
// Phase 2A · 批 2：本地确定性引擎 / Ollama 探活 / 习惯公式与抗撞库
// ---------------------------------------------------------------------------

#[tauri::command(rename_all = "snake_case")]
pub fn vault_run_local_tool(
    state: State<'_, VaultRuntime>,
    request: LocalToolRequest,
) -> Result<LocalToolResponse, IpcError> {
    state.with_session(|session| local_engine::run_local_tool(session, &request))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_probe_ollama() -> Result<ProbeOllamaResponse, IpcError> {
    tauri::async_runtime::spawn_blocking(ollama::probe_ollama)
        .await
        .map_err(join_error)
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_run_console_command(
    state: State<'_, VaultRuntime>,
    request: ConsoleRunRequest,
) -> Result<ConsoleRunResponse, IpcError> {
    state.with_session(|session| local_engine::run_console_command(session, &request))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_password_patterns(
    state: State<'_, VaultRuntime>,
) -> Result<Vec<PasswordPatternSummary>, IpcError> {
    state.with_session(|session| {
        password_pattern::list_password_patterns(&session.db).map_err(Into::into)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_upsert_password_pattern(
    state: State<'_, VaultRuntime>,
    request: UpsertPasswordPatternRequest,
) -> Result<PasswordPatternSummary, IpcError> {
    state.with_session(|session| {
        password_pattern::upsert_password_pattern(&session.db, &session.cold, &request)
            .map_err(Into::into)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_generate_pattern_password(
    state: State<'_, VaultRuntime>,
    request: GeneratePatternPasswordRequest,
) -> Result<GeneratePatternPasswordResponse, IpcError> {
    state.with_session(|session| {
        password_pattern::generate_pattern_password(
            &session.db,
            &session.cold,
            &session.pwd_hmac,
            &request,
        )
        .map_err(Into::into)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_check_password_collision(
    state: State<'_, VaultRuntime>,
    request: CheckPasswordCollisionRequest,
) -> Result<CheckPasswordCollisionResponse, IpcError> {
    state.with_session(|session| {
        password_pattern::check_password_collision(
            &session.db,
            &session.cold,
            &session.pwd_hmac,
            &request,
        )
        .map_err(Into::into)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_backfill_password_hmac(
    state: State<'_, VaultRuntime>,
) -> Result<BackfillPasswordHmacResponse, IpcError> {
    state.with_session(|session| {
        password_pattern::backfill_password_hmac(&session.db, &session.cold, &session.pwd_hmac)
            .map_err(Into::into)
    })
}

// ---------------------------------------------------------------------------
// Phase 2B · Batch 2：无盘 SSH / 白名单扫盘与粉碎 / 全局粘贴编译
// ---------------------------------------------------------------------------

fn batch2_id(prefix: &str) -> Result<String, IpcError> {
    let bytes = crypto::random_bytes::<16>()
        .map_err(|err| IpcError::storage(format!("安全随机数不可用: {err}")))?;
    Ok(format!("{prefix}_{}", crypto::hex_encode(&bytes)))
}

fn persist_generated_ssh_key(
    state: &VaultRuntime,
    epoch: u64,
    request: &GenerateSshKeyRequest,
    generated: ssh_workshop::GeneratedSshKey,
) -> Result<GenerateSshKeyResponse, IpcError> {
    // 生成可能跨越锁屏：触碰 ColdStore / SQLCipher 前必须复核会话代次。
    state.ensure_session_epoch(epoch)?;
    let display_name = request.display_name.trim();
    if display_name.is_empty() || display_name.chars().count() > 256 {
        return Err(IpcError::invalid_argument(
            "display_name 必须为 1..=256 个字符",
        ));
    }

    state.with_session(|session| {
        state.ensure_session_epoch(epoch)?;
        let blob = session
            .cold
            .put(
                generated.private_key_pem.as_slice(),
                Some("application/x-openssh-private-key"),
            )
            .map_err(IpcError::storage)?;
        let secret = SecretRef {
            kind: SecretKind::PrivateKey,
            cold_blob_id: blob.blob_id,
            hint: Some(display_name.to_string()),
        };

        let entity = if request.create_entity {
            let attributes = EntityAttributes::SshKey(SshKeyAttributes {
                algorithm: generated.algorithm.clone(),
                public_key: generated.public_key.clone(),
                fingerprint: generated.fingerprint.clone(),
                private_key_ref: Some(secret.clone()),
                comment: request
                    .comment
                    .clone()
                    .map(|value| value.trim().to_string())
                    .filter(|value| !value.is_empty()),
                created_at: Some(crate::mail::parser::now_millis()),
            });
            let upsert = UpsertEntityRequest {
                id: None,
                display_name: display_name.to_string(),
                region_code: request.region_code.clone(),
                group_ids: request.group_ids.clone(),
                status: None,
                tags: Vec::new(),
                attributes,
                change_source: Some(ChangeSource::ManualEdit),
                note: Some("Phase 2B 无盘 SSH 工坊生成".to_string()),
            };
            let entity = repo::upsert_entity_with_pwd_hmac(
                &session.db,
                &session.cold,
                &upsert,
                &session.pwd_hmac,
            )?;
            refresh_index(session)?;
            Some(entity)
        } else {
            None
        };

        Ok(GenerateSshKeyResponse {
            session_epoch: epoch,
            algorithm: generated.algorithm.clone(),
            public_key: generated.public_key,
            fingerprint: generated.fingerprint,
            private_key_ref: secret,
            entity,
            receipt: None,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_generate_ssh_key(
    state: State<'_, VaultRuntime>,
    request: GenerateSshKeyRequest,
) -> Result<GenerateSshKeyResponse, IpcError> {
    if state.is_locked() {
        return Err(IpcError::crypto_locked("金库已锁定，禁止生成 SSH 密钥"));
    }
    let display_name = request.display_name.trim();
    if display_name.is_empty() || display_name.chars().count() > 256 {
        return Err(IpcError::invalid_argument(
            "display_name 必须为 1..=256 个字符",
        ));
    }
    let epoch = state.session_epoch();
    let guard = state.acquire_ssh_keygen_guard()?;
    let algorithm = request.algorithm.clone();
    let comment = request.comment.clone();
    let generated = tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        ssh_workshop::generate_keypair(algorithm, comment.as_deref())
    })
    .await
    .map_err(join_error)??;

    persist_generated_ssh_key(state.inner(), epoch, &request, generated)
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_ssh_sign(
    state: State<'_, VaultRuntime>,
    request: SshSignRequest,
) -> Result<SshSignResponse, IpcError> {
    state.with_session(|session| {
        let detail = repo::get_entity(&session.db, &request.ssh_key_entity_id)?;
        let EntityAttributes::SshKey(key) = &detail.entity.attributes else {
            return Err(IpcError::validation_failed(
                "目标实体不是 SSH 密钥",
            ));
        };
        let secret = key.private_key_ref.as_ref().ok_or_else(|| {
            IpcError::validation_failed("SSH 密钥实体缺少 private_key_ref")
        })?;
        if secret.kind != SecretKind::PrivateKey {
            return Err(IpcError::validation_failed(
                "private_key_ref 类型必须是 private_key",
            ));
        }
        let pem = Zeroizing::new(
            session
                .cold
                .get(&secret.cold_blob_id)
                .map_err(IpcError::storage)?,
        );
        let payload = ssh_workshop::decode_base64(&request.payload_base64)?;
        let signature = ssh_workshop::sign_payload(&pem, &request.namespace, &payload)?;

        repo::record_usage_event(
            &session.db,
            &RecordUsageEventRequest {
                action: Some(UsageAction::SshSign),
                kind: Some(UsageKind::SshSign),
                target_entity_id: request.ssh_key_entity_id.clone(),
                target_field: None,
                platform_id: None,
                group_id: detail.entity.group_ids.first().cloned(),
                context: UsageContext::Vault,
                occurred_at: None,
                session_id: None,
                detail: Some(format!(
                    "SSHSIG namespace={}, payload_bytes={}",
                    request.namespace,
                    payload.len()
                )),
            },
        )?;

        Ok(SshSignResponse {
            ssh_key_entity_id: request.ssh_key_entity_id.clone(),
            algorithm: signature.algorithm,
            fingerprint: signature.fingerprint,
            signature_armored: signature.signature_armored,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_scan_whitelist_roots(
    state: State<'_, VaultRuntime>,
) -> Result<Vec<ScanWhitelistRoot>, IpcError> {
    state.with_session(|session| repo::list_scan_whitelist_roots(&session.db).map_err(Into::into))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_add_scan_whitelist_root(
    state: State<'_, VaultRuntime>,
    request: AddScanWhitelistRootRequest,
) -> Result<ScanWhitelistRoot, IpcError> {
    state.with_session(|session| {
        let canonical = shred_scanner::validate_new_whitelist_root(&request.path)?;
        let root = repo::add_scan_whitelist_root(
            &session.db,
            &canonical,
            request.label.as_deref(),
            crate::mail::parser::now_millis(),
        )?;
        Ok(root)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_remove_scan_whitelist_root(
    state: State<'_, VaultRuntime>,
    request: RemoveScanWhitelistRootRequest,
) -> Result<RemoveScanWhitelistRootResponse, IpcError> {
    state.with_session(|session| {
        let removed = repo::remove_scan_whitelist_root(&session.db, &request.root_id)?;
        if !removed {
            return Err(IpcError::not_found("白名单根不存在"));
        }
        Ok(RemoveScanWhitelistRootResponse {
            root_id: request.root_id,
            removed,
            receipt: None,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_scan_whitelist(
    state: State<'_, VaultRuntime>,
    request: ScanWhitelistRequest,
) -> Result<ScanWhitelistResponse, IpcError> {
    if state.is_locked() {
        return Err(IpcError::crypto_locked("金库已锁定，禁止扫盘"));
    }
    let epoch = state.session_epoch();
    let roots = state.with_session(|session| {
        repo::list_scan_whitelist_roots(&session.db).map_err(IpcError::from)
    })?;
    let root_ids = request.root_ids;
    let output = tauri::async_runtime::spawn_blocking(move || {
        shred_scanner::scan_roots(&roots, &root_ids)
    })
    .await
    .map_err(join_error)??;
    state.ensure_session_epoch(epoch)?;

    state.with_session(|session| {
        let now = crate::mail::parser::now_millis();
        repo::mark_scan_whitelist_roots_scanned(&session.db, &output.scanned_root_ids, now)?;
        let mut findings = Vec::with_capacity(output.findings.len());
        for candidate in output.findings {
            let already_staged = repo::is_file_already_staged(
                &session.db,
                &candidate.canonical_path,
                &candidate.file_sha256,
            )?;
            let finding_seed = format!(
                "{}|{}",
                candidate.canonical_path, candidate.file_sha256
            );
            let finding_id = format!("find_{}", &crypto::sha256_hex(finding_seed.as_bytes())[..16]);
            findings.push(ScanCredentialFinding {
                finding_id,
                whitelist_root_id: candidate.whitelist_root_id,
                canonical_path: candidate.canonical_path,
                relative_path: candidate.relative_path,
                file_size: candidate.file_size,
                file_sha256: candidate.file_sha256,
                volume_serial: candidate.volume_serial,
                file_index_hi: candidate.file_index_hi,
                file_index_lo: candidate.file_index_lo,
                kind: candidate.detected.kind,
                suggested_entity_type: candidate.detected.suggested_entity_type,
                suggested_display_name: candidate.detected.suggested_display_name,
                masked_preview: candidate.detected.masked_preview,
                key_names: candidate.detected.key_names,
                already_staged: Some(already_staged),
            });
        }
        Ok(ScanWhitelistResponse {
            scanned_roots: output.scanned_roots,
            scanned_files: output.scanned_files,
            skipped_entries: output.skipped_entries,
            findings,
        })
    })
}

fn build_staged_attributes(
    detected: &shred_scanner::DetectedCredential,
    raw: &[u8],
    blob: &ColdBlobRef,
    label: &str,
    group_id: Option<&str>,
) -> Result<(EntityType, EntityAttributes), IpcError> {
    let secret = SecretRef {
        kind: match detected.content {
            shred_scanner::CredentialContent::OpenSshPrivateKey
            | shred_scanner::CredentialContent::PemPrivateKey => SecretKind::PrivateKey,
            shred_scanner::CredentialContent::StorageState => SecretKind::SessionState,
            _ => SecretKind::ApiKey,
        },
        cold_blob_id: blob.blob_id.clone(),
        hint: Some(label.to_string()),
    };
    match &detected.suggested_entity_type {
        EntityType::SshKey => {
            let (algorithm, public_key, fingerprint) =
                ssh_workshop::inspect_private_key(raw).map_err(|_| {
                    IpcError::validation_failed("扫描命中的 SSH 私钥已无法解析")
                })?;
            Ok((
                EntityType::SshKey,
                EntityAttributes::SshKey(SshKeyAttributes {
                    algorithm,
                    public_key,
                    fingerprint,
                    private_key_ref: Some(secret),
                    comment: None,
                    created_at: None,
                }),
            ))
        }
        EntityType::BrowserContainer => Ok((
            EntityType::BrowserContainer,
            EntityAttributes::BrowserContainer(BrowserContainerAttributes {
                label: label.to_string(),
                container_kind: Some(ContainerKind::Other),
                profile_hint: None,
                fingerprint_hash: None,
                group_id: group_id.map(str::to_string),
                status: Some(ContainerStatus::Active),
                session_state_ref: Some(secret),
                cookie_ttl_summary: None,
                notes: Some("Phase 2B 白名单扫盘导入的 Playwright storageState".to_string()),
            }),
        )),
        _ => Ok((
            EntityType::CloudAccount,
            EntityAttributes::CloudAccount(CloudAccountAttributes {
                console_url: "https://local.whitelist.scan".to_string(),
                account_id: None,
                tenancy_id: None,
                root_credential_ref: None,
                iam_credential_refs: Vec::new(),
                mfa_recovery_refs: Vec::new(),
                api_export_format: Some(match detected.content {
                    shred_scanner::CredentialContent::Env => CloudApiExportFormat::Env,
                    shred_scanner::CredentialContent::Json => CloudApiExportFormat::Json,
                    _ => CloudApiExportFormat::Raw,
                }),
                api_export_ref: Some(blob.clone()),
                servers: Vec::new(),
                notes: Some("Phase 2B 白名单扫盘导入的凭据导出".to_string()),
            }),
        )),
    }
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_stage_scanned_files(
    state: State<'_, VaultRuntime>,
    request: StageScannedFilesRequest,
) -> Result<StageScannedFilesResponse, IpcError> {
    state.with_session(|session| {
        if request.selections.is_empty() {
            return Err(IpcError::invalid_argument("selections 不得为空"));
        }
        let mut items = Vec::with_capacity(request.selections.len());
        let mut bindings = Vec::with_capacity(request.selections.len());
        for selection in &request.selections {
            let root = repo::get_scan_whitelist_root(&session.db, &selection.whitelist_root_id)?
                .ok_or_else(|| IpcError::not_found("白名单根不存在"))?;
            if !root.enabled {
                return Err(IpcError::conflict("白名单根已停用，拒绝暂存文件"));
            }
            let target = shred_scanner::normalize_path_string(&selection.canonical_path)?;
            let verified = shred_scanner::read_file_within_root(
                &root.canonical_path,
                &target,
                shred_scanner::MAX_SCAN_FILE_BYTES,
            )?;
            let sha = crypto::sha256_hex(&verified.bytes);
            if !sha.eq_ignore_ascii_case(selection.expected_file_sha256.trim()) {
                return Err(IpcError::conflict(
                    "文件内容 SHA-256 与扫描结果不一致，拒绝暂存",
                ));
            }
            let blob = session
                .cold
                .put(&verified.bytes, Some("application/octet-stream"))
                .map_err(IpcError::storage)?;
            if blob.blob_id != sha {
                return Err(IpcError::storage(
                    "冷块内容寻址 ID 与文件 SHA-256 不一致",
                ));
            }
            let detected = shred_scanner::detect_credential(
                std::path::Path::new(&target),
                &verified.bytes,
            )
            .ok_or_else(|| {
                IpcError::validation_failed("文件已不再是可识别的凭据格式")
            })?;
            let label = selection
                .display_name
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| detected.suggested_display_name.clone());
            let (entity_type, attributes) = build_staged_attributes(
                &detected,
                &verified.bytes,
                &blob,
                &label,
                selection.group_id.as_deref(),
            )?;
            let item_id = batch2_id("item")?;
            items.push(StagingEntityItem {
                item_id: item_id.clone(),
                action: StagingAction::Create,
                target_entity_id: None,
                expected_target_revision: None,
                entity_type,
                display_name: Some(label),
                region_code: None,
                group_ids: selection.group_id.clone().into_iter().collect(),
                status: None,
                tags: Vec::new(),
                attributes: Some(attributes),
                field_patches: Vec::new(),
                cold_blob_refs: Vec::new(),
            });
            bindings.push((
                item_id,
                staging::ShredPendingBinding {
                    whitelist_root_id: root.id,
                    canonical_path: target,
                    volume_serial: verified.volume_serial,
                    file_index_hi: verified.file_index_hi,
                    file_index_lo: verified.file_index_lo,
                    file_sha256: sha,
                    cold_blob_id: blob.blob_id,
                },
            ));
        }

        let proposal_request = CreateStagingProposalRequest {
            source: StagingSource::Parser,
            actor: crate::core::entities::Actor::Agent,
            target_entity_id: None,
            expected_target_revision: None,
            action: StagingAction::Create,
            payload: StagingPayload {
                entity_items: items,
                edge_items: Vec::new(),
                note: Some("Phase 2B 白名单扫盘暂存".to_string()),
            },
            diff_summary: None,
        };
        let staged_count = proposal_request.payload.entity_items.len() as u32;
        let proposal = staging::create_staging_proposal_with_shred_bindings(
            &session.db,
            &session.cold,
            &proposal_request,
            &bindings,
        )?;
        Ok(StageScannedFilesResponse {
            proposal,
            staged_count,
            receipt: None,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_shred_receipts(
    state: State<'_, VaultRuntime>,
    query: ListShredReceiptsQuery,
) -> Result<Vec<ShredReceipt>, IpcError> {
    state.with_session(|session| {
        repo::list_shred_receipts(&session.db, query.status).map_err(Into::into)
    })
}

fn claim_shred_receipt_for_execution(
    state: &VaultRuntime,
    receipt_id: &str,
) -> Result<(ShredReceipt, String, u64), IpcError> {
    state.with_session_epoch(|session, epoch| {
        let receipt = repo::get_shred_receipt(&session.db, receipt_id)?
            .ok_or_else(|| IpcError::not_found("粉碎回执不存在"))?;
        if receipt.status != ShredReceiptStatus::Ready {
            return Err(IpcError::conflict("粉碎回执不是 ready 状态，禁止执行"));
        }
        if !repo::entity_exists_for_shred(&session.db, &receipt.entity_id)? {
            return Err(IpcError::validation_failed(
                "粉碎回执绑定的实体不存在，拒绝执行",
            ));
        }
        if !repo::entity_has_active_secret_blob(
            &session.db,
            &receipt.entity_id,
            &receipt.cold_blob_id,
        )? {
            return Err(IpcError::validation_failed(
                "粉碎回执绑定的冷块已不是实体当前活跃凭据，拒绝执行",
            ));
        }
        let bytes = session
            .cold
            .get(&receipt.cold_blob_id)
            .map_err(IpcError::storage)?;
        if crypto::sha256_hex(&bytes) != receipt.file_sha256 {
            return Err(IpcError::validation_failed(
                "冷块可恢复副本 SHA-256 与回执不一致，拒绝粉碎",
            ));
        }
        let root = repo::get_scan_whitelist_root(&session.db, &receipt.whitelist_root_id)?
            .ok_or_else(|| IpcError::not_found("粉碎回执绑定的白名单根不存在"))?;
        let affected = repo::claim_shred_receipt(
            &session.db,
            &receipt.id,
            &receipt.file_sha256,
            crate::mail::parser::now_millis(),
        )?;
        if affected != 1 {
            return Err(IpcError::conflict(
                "粉碎回执已被并发任务领取或状态已变化，拒绝重放",
            ));
        }
        Ok((receipt, root.canonical_path, epoch))
    })
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_execute_shred(
    state: State<'_, VaultRuntime>,
    request: ExecuteShredRequest,
) -> Result<ExecuteShredResponse, IpcError> {
    if !request.confirm_irreversible {
        return Err(IpcError::invalid_argument(
            "必须显式确认不可逆粉碎（confirm_irreversible=true）",
        ));
    }
    if state.is_locked() {
        return Err(IpcError::crypto_locked("金库已锁定，禁止粉碎"));
    }
    let receipt_id = request.receipt_id;
    // 在持有会话锁领取回执时原子绑定会话代次，领取后任何锁屏/重解锁都会让终态写回失效。
    let (receipt, root_path, epoch) = claim_shred_receipt_for_execution(&state, &receipt_id)?;

    let disk_result = tauri::async_runtime::spawn_blocking(move || {
        shred_scanner::execute_shred(&receipt, &root_path)
    })
    .await;
    let outcome = match disk_result {
        Ok(result) => result,
        Err(err) => Err(join_error(err)),
    };

    state.with_session_epoch(|session, current_epoch| {
        if current_epoch != epoch {
            return Err(IpcError::crypto_locked(
                "会话代次已变化（已锁定），已拒绝写回粉碎终态",
            ));
        }
        let now = crate::mail::parser::now_millis();
        let (status, error_message) = match &outcome {
            Ok(()) => (ShredReceiptStatus::Shredded, None),
            Err(err) => (ShredReceiptStatus::ShredFailed, Some(err.message.clone())),
        };
        let receipt = repo::finish_shred_receipt(
            &session.db,
            &receipt_id,
            status,
            error_message.as_deref(),
            now,
        )?;
        Ok(ExecuteShredResponse {
            receipt,
            disclosure: shred_scanner::shred_disclosure(),
            mutation_receipt: None,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_compile_paste(
    state: State<'_, VaultRuntime>,
    request: CompilePasteRequest,
) -> Result<CompilePasteResponse, IpcError> {
    if state.is_locked() {
        return Err(IpcError::crypto_locked("金库已锁定，禁止编译粘贴凭据"));
    }
    let (outcome, bytes) = paste_compiler::compile_request(&request)?;
    if outcome.format() == crate::ipc::PasteFormatKind::Unknown {
        return Ok(outcome.to_response(state.session_epoch(), None, None));
    }
    let slot_id = batch2_id("paste")?;
    let expires_at = state.put_paste_slot(
        slot_id.clone(),
        paste_compiler::format_key(outcome.format()).to_string(),
        bytes.to_vec(),
        crate::mail::parser::now_millis(),
    )?;
    Ok(outcome.to_response(
        state.session_epoch(),
        Some(slot_id),
        Some(expires_at),
    ))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_commit_paste_slot(
    state: State<'_, VaultRuntime>,
    request: CommitPasteSlotRequest,
) -> Result<CommitPasteSlotResponse, IpcError> {
    if state.is_locked() {
        return Err(IpcError::crypto_locked("金库已锁定，禁止提交粘贴槽位"));
    }
    // 持有会话锁后再原子消费槽位并复核代次，锁序恒为 state -> paste_slots。
    state.with_session_epoch(|session, session_epoch| {
        let slot = state.take_paste_slot_for_epoch(
            &request.slot_id,
            crate::mail::parser::now_millis(),
            session_epoch,
        )?;
        let response = paste_compiler::commit_slot(
            &session.db,
            &session.cold,
            slot,
            &request,
        )?;
        if response.updated_entity.is_some() {
            refresh_index(session)?;
        }
        Ok(response)
    })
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
        assert!(
            !dir.join("vault.db").exists(),
            "锁态不得创建/打开数据库文件"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unlocked_security_status_reports_live_sqlcipher_facts() {
        let dir = temp_dir("unlocked");
        let keys = crate::core::storage::keys::VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let status = security_status(&runtime).unwrap();
        assert!(!status.locked);
        assert_eq!(
            status.schema_version,
            Some(crate::core::storage::sqlcipher::LATEST_SCHEMA_VERSION)
        );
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

    fn write_test_envelope(dir: &std::path::Path, passphrase: &str) {
        use crate::core::crypto::MasterKey;
        use crate::core::storage::envelope::{self, ENVELOPE_FILE};
        use crate::ipc::Argon2Params;

        let envelope = envelope::forge_with_test_params(
            passphrase.as_bytes(),
            Argon2Params {
                memory_kib: 8 * 1024,
                iterations: 1,
                parallelism: 1,
            },
            &[],
            &MasterKey::from_bytes([51u8; 32]),
        )
        .unwrap();
        envelope.save_atomic(&dir.join(ENVELOPE_FILE)).unwrap();
    }

    #[test]
    fn locked_status_reports_envelope_metadata_without_opening_database() {
        let dir = temp_dir("envelope-locked");
        write_test_envelope(&dir, "status passphrase 1!");
        let runtime = VaultRuntime::new_locked(&dir, true);
        let status = security_status(&runtime).unwrap();
        assert!(status.locked);
        assert_eq!(status.envelope_status, EnvelopeStatus::IntegrityUnchecked);
        assert_eq!(status.envelope_version, Some(1));
        assert!(status.argon2_params.is_some());
        assert_eq!(status.schema_version, None);
        assert_eq!(status.cipher_integrity, None);
        assert!(
            !dir.join("vault.db").exists(),
            "锁定态状态查询绝不能创建 vault.db"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unlocked_status_reports_active_envelope_metadata() {
        let dir = temp_dir("envelope-unlocked");
        write_test_envelope(&dir, "status passphrase 2!");
        let runtime = VaultRuntime::new_locked(&dir, true);
        let prepared = VaultRuntime::prepare_unlock(&dir, "status passphrase 2!").unwrap();
        let epoch = runtime.session_epoch();
        runtime.install_unlocked(epoch, prepared).unwrap();
        let status = security_status(&runtime).unwrap();
        assert!(!status.locked);
        assert_eq!(status.envelope_status, EnvelopeStatus::Unlocked);
        assert_eq!(status.envelope_version, Some(1));
        assert_eq!(
            status.argon2_params,
            Some(crate::ipc::Argon2Params {
                memory_kib: 8 * 1024,
                iterations: 1,
                parallelism: 1,
            })
        );
        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn late_ssh_keygen_artifact_is_discarded_on_epoch_bump_or_lock() {
        let dir = temp_dir("ssh-late");
        let keys = crate::core::storage::keys::VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let epoch = runtime.session_epoch();
        let request = GenerateSshKeyRequest {
            algorithm: crate::core::entities::SshAlgorithm::Ed25519,
            display_name: "late-key".to_string(),
            comment: None,
            group_ids: Vec::new(),
            region_code: None,
            notes: None,
            create_entity: true,
        };

        // 代次已推进（等价于生成期间锁屏）：不得写冷块 / 实体。
        let generated =
            ssh_workshop::generate_keypair(crate::core::entities::SshAlgorithm::Ed25519, None)
                .unwrap();
        let err = persist_generated_ssh_key(&runtime, epoch + 1, &request, generated)
            .unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::CryptoLocked);
        runtime
            .with_session(|session| {
                let entities: i64 = session
                    .db
                    .conn()
                    .query_row("SELECT COUNT(*) FROM entities;", [], |row| row.get(0))
                    .unwrap();
                assert_eq!(entities, 0, "迟到密钥不得写入实体");
                Ok(())
            })
            .unwrap();
        assert_eq!(
            std::fs::read_dir(dir.join("cold")).unwrap().count(),
            0,
            "迟到密钥不得写入冷块"
        );

        // 生成期间真实 lock()：旧 epoch 的持久化入口必须拒绝。
        let generated =
            ssh_workshop::generate_keypair(crate::core::entities::SshAlgorithm::Ed25519, None)
                .unwrap();
        runtime.lock();
        let err = persist_generated_ssh_key(&runtime, epoch, &request, generated).unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::CryptoLocked);
        assert_eq!(
            std::fs::read_dir(dir.join("cold")).unwrap().count(),
            0,
            "锁屏后不得落任何迟到冷块"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ssh_keygen_persists_recoverable_private_key_and_entity() {
        let dir = temp_dir("ssh-persist");
        let keys = crate::core::storage::keys::VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let epoch = runtime.session_epoch();
        let request = GenerateSshKeyRequest {
            algorithm: crate::core::entities::SshAlgorithm::Ed25519,
            display_name: "primary-key".to_string(),
            comment: Some("phase2b".to_string()),
            group_ids: Vec::new(),
            region_code: None,
            notes: None,
            create_entity: true,
        };
        let generated =
            ssh_workshop::generate_keypair(crate::core::entities::SshAlgorithm::Ed25519, None)
                .unwrap();
        let response = persist_generated_ssh_key(&runtime, epoch, &request, generated).unwrap();
        let entity = response.entity.expect("create_entity=true 必须落实体");
        match &entity.attributes {
            EntityAttributes::SshKey(key) => {
                assert_eq!(key.fingerprint, response.fingerprint);
                assert!(key.private_key_ref.is_some());
            }
            _ => panic!("实体类型必须是 ssh_key"),
        }
        let pem = runtime
            .with_session(|session| {
                session
                    .cold
                    .get(&response.private_key_ref.cold_blob_id)
                    .map_err(IpcError::storage)
            })
            .unwrap();
        assert!(pem.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert_eq!(
            std::fs::read_dir(dir.join("cold")).unwrap().count(),
            1,
            "只允许一个加密冷块落盘"
        );
        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ssh_keygen_guard_rejects_concurrent_generation() {
        let dir = temp_dir("ssh-guard");
        let keys = crate::core::storage::keys::VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let guard = runtime.acquire_ssh_keygen_guard().unwrap();
        let err = runtime.acquire_ssh_keygen_guard().err().unwrap();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::Conflict);
        drop(guard);
        assert!(runtime.acquire_ssh_keygen_guard().is_ok());
        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod batch1_oauth_tests {
    use super::*;

    #[test]
    fn callback_requires_registered_redirect_and_matching_state() {
        let redirect = "http://127.0.0.1:43821/callback";
        let ok = "http://127.0.0.1:43821/callback?code=abc&state=deadbeef";
        assert_eq!(
            parse_oauth_callback(ok, redirect, "deadbeef").unwrap(),
            "abc"
        );
        assert!(
            parse_oauth_callback(ok, "http://127.0.0.1:9999/callback", "deadbeef").is_err()
        );
        assert!(parse_oauth_callback(ok, redirect, "other-state").is_err());
        assert!(
            parse_oauth_callback("http://127.0.0.1:43821/callback?state=deadbeef", redirect, "deadbeef")
                .is_err()
        );
        assert!(
            parse_oauth_callback(
                "http://127.0.0.1:43821/callback/?code=abc&state=deadbeef",
                redirect,
                "deadbeef"
            )
            .is_err(),
            "结尾斜杠差异必须精确拒绝"
        );
        assert!(
            parse_oauth_callback(
                "http://127.0.0.1:43821/callback?code=abc&state=deadbeef",
                "http://127.0.0.1:43821/callback/",
                "deadbeef"
            )
            .is_err(),
            "反向结尾斜杠差异同样必须拒绝"
        );
        assert!(parse_oauth_callback(
            "http://127.0.0.1:43821/callback?error=access_denied&state=deadbeef",
            redirect,
            "deadbeef"
        )
        .is_err());
    }

    #[test]
    fn remote_image_proxy_cannot_override_bound_channel_proxy() {
        assert_eq!(
            choose_remote_image_proxy(Some("proxy_a"), None).unwrap(),
            "proxy_a"
        );
        assert_eq!(
            choose_remote_image_proxy(Some("proxy_a"), Some("proxy_a")).unwrap(),
            "proxy_a"
        );
        let err = choose_remote_image_proxy(Some("proxy_a"), Some("proxy_b")).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::Forbidden);
        assert!(choose_remote_image_proxy(None, None).is_err());
        assert_eq!(
            choose_remote_image_proxy(None, Some("proxy_c")).unwrap(),
            "proxy_c"
        );
    }

    #[test]
    fn omitted_refresh_token_keeps_previous_value() {
        assert_eq!(
            merge_refresh_token(None, Some("old-refresh")),
            Some("old-refresh".to_string())
        );
        assert_eq!(
            merge_refresh_token(Some("new-refresh"), Some("old-refresh")),
            Some("new-refresh".to_string())
        );
        assert_eq!(merge_refresh_token(None, None), None);
    }

    #[test]
    fn authorize_url_contains_pkce_and_state() {
        let url = oauth_authorize_url(
            MailChannelProtocol::GmailOauth2,
            "client-id",
            "http://127.0.0.1:1/callback",
            "state-value",
            "challenge-value",
        );
        assert!(url.contains("code_challenge=challenge-value"));
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains("state=state-value"));
        assert!(url.contains("access_type=offline"));
        assert!(url.contains("mail.google.com"));
    }

    #[test]
    fn credential_bundle_v1_seals_and_rejects_cross_channel_aad() {
        use crate::core::crypto::{open_mail_credential_v1, seal_mail_credential_v1, MailCredentialKey};
        let key = MailCredentialKey::from_bytes([7u8; 32]);
        let bundle = MailCredentialBundle {
            access_token: Some("access".to_string()),
            refresh_token: Some("refresh".to_string()),
            client_secret: Some("secret".to_string()),
            token_type: None,
            expires_at: None,
            scope: None,
            password: None,
            bearer_token: None,
        };
        let json = serde_json::to_vec(&bundle).unwrap();
        let sealed = seal_mail_credential_v1(&key, "mch_a", "gmail_oauth2", MAIL_CREDENTIAL_PURPOSE, &json)
            .unwrap();
        let opened =
            open_mail_credential_v1(&key, "mch_a", "gmail_oauth2", MAIL_CREDENTIAL_PURPOSE, &sealed)
                .unwrap();
        let decoded: MailCredentialBundle = serde_json::from_slice(&opened).unwrap();
        assert_eq!(decoded.refresh_token.as_deref(), Some("refresh"));
        assert!(open_mail_credential_v1(
            &key,
            "mch_b",
            "gmail_oauth2",
            MAIL_CREDENTIAL_PURPOSE,
            &sealed
        )
        .is_err());
        assert!(format!("{bundle:?}").contains("<redacted>"));
    }
}

#[cfg(test)]
mod p2b_fix_tests {
    use super::*;
    use crate::core::storage::keys::VaultKeys;
    use crate::core::storage::sqlcipher::SqlCipherDb;
    use rusqlite::params;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-p2bfix-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn open_runtime(tag: &str) -> (PathBuf, VaultRuntime) {
        let dir = temp_dir(tag);
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        (dir, runtime)
    }

    fn insert_email_entity(runtime: &VaultRuntime, entity_id: &str, attributes: &serde_json::Value) {
        runtime
            .with_session(|session| {
                session
                    .db
                    .conn()
                    .execute(
                        "INSERT INTO entities (id, entity_type, display_name, status, \
                         attributes_json, created_at, updated_at) \
                         VALUES (?1, 'email', 'p2bfix@example.com', 'normal', ?2, 1, 1);",
                        params![entity_id, attributes.to_string()],
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                Ok(())
            })
            .unwrap();
    }

    fn insert_oauth_channel(
        runtime: &VaultRuntime,
        entity_id: &str,
        channel_id: &str,
        cred_version: u64,
    ) {
        runtime
            .with_session(|session| {
                session
                    .db
                    .conn()
                    .execute(
                        "INSERT INTO mail_channels (id, mailbox_entity_id, protocol, tls_mode, \
                         folder, last_uid, sync_status, cache_days, channel_version, \
                         cred_format_version, cred_version, reauth_required, oauth_client_id, \
                         oauth_redirect_uri, created_at, updated_at) \
                         VALUES (?1, ?2, 'gmail_oauth2', 'implicit_tls', 'INBOX', 0, 'idle', 30, \
                         1, 1, ?3, 0, 'client-id', 'http://127.0.0.1:43821/callback', 1, 1);",
                        params![channel_id, entity_id, cred_version as i64],
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                Ok(())
            })
            .unwrap();
    }

    fn token_outcome() -> bridge::OAuthTokenOutcome {
        bridge::OAuthTokenOutcome {
            access_token: Zeroizing::new("new-access".to_string()),
            refresh_token: Some(Zeroizing::new("new-refresh".to_string())),
            expires_in: Some(3600),
            token_type: Some("Bearer".to_string()),
            scope: None,
        }
    }

    fn old_bundle() -> MailCredentialBundle {
        MailCredentialBundle {
            access_token: Some("old-access".to_string()),
            refresh_token: Some("old-refresh".to_string()),
            client_secret: None,
            token_type: Some("Bearer".to_string()),
            expires_at: None,
            scope: None,
            password: None,
            bearer_token: None,
        }
    }

    #[test]
    fn oauth_cold_write_failure_marks_reauth_under_attempted_version() {
        let (dir, runtime) = open_runtime("oauth-cold-fail");
        insert_email_entity(
            &runtime,
            "ent_p2b_oauth",
            &serde_json::json!({"kind": "email", "address": "oauth@example.com"}),
        );
        insert_oauth_channel(&runtime, "ent_p2b_oauth", "mch_p2b_oauth", 1);
        let record = runtime
            .with_session(|session| {
                repo::get_mail_channel_record(&session.db, "mch_p2b_oauth").map_err(IpcError::from)
            })
            .unwrap();

        std::fs::remove_dir_all(dir.join("cold")).unwrap();
        std::fs::write(dir.join("cold"), b"blocked-cold-dir").unwrap();
        let err = commit_oauth_refresh_result(
            &runtime,
            "mch_p2b_oauth",
            &record,
            &old_bundle(),
            &token_outcome(),
            1_000,
        )
        .unwrap_err();
        assert!(!err.message.is_empty());

        let after = runtime
            .with_session(|session| {
                repo::get_mail_channel_record(&session.db, "mch_p2b_oauth").map_err(IpcError::from)
            })
            .unwrap();
        assert!(after.reauth_required);
        assert_eq!(after.cred_version, record.cred_version);

        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oauth_cas_conflict_never_marks_newer_credential() {
        let (dir, runtime) = open_runtime("oauth-cas-conflict");
        insert_email_entity(
            &runtime,
            "ent_p2b_oauth",
            &serde_json::json!({"kind": "email", "address": "oauth@example.com"}),
        );
        insert_oauth_channel(&runtime, "ent_p2b_oauth", "mch_p2b_oauth", 2);
        let mut stale = runtime
            .with_session(|session| {
                repo::get_mail_channel_record(&session.db, "mch_p2b_oauth").map_err(IpcError::from)
            })
            .unwrap();
        let current_version = stale.cred_version;
        stale.cred_version = current_version.saturating_sub(1);

        let err = commit_oauth_refresh_result(
            &runtime,
            "mch_p2b_oauth",
            &stale,
            &old_bundle(),
            &token_outcome(),
            1_000,
        )
        .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::Conflict);

        let after = runtime
            .with_session(|session| {
                repo::get_mail_channel_record(&session.db, "mch_p2b_oauth").map_err(IpcError::from)
            })
            .unwrap();
        assert_eq!(after.cred_version, current_version);
        assert!(
            !after.reauth_required,
            "CAS 冲突时不得用陈旧版本误标新凭据"
        );

        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reauth_mark_failure_is_merged_into_original_error() {
        let dir = temp_dir("oauth-mark-merge");
        let mut db = SqlCipherDb::open(&dir.join("vault.db"), &[9u8; 32]).unwrap();
        db.initialize().unwrap();
        db.conn()
            .execute("DROP TABLE mail_channels;", [])
            .unwrap();
        let err = mark_oauth_reauth_on_failure(
            &db,
            "mch_p2b_oauth",
            1,
            IpcError::storage("原始冷块写入失败"),
        );
        assert!(err.message.contains("原始冷块写入失败"));
        assert!(err.message.contains("标记 reauth_required 失败"));
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    struct ShredFixture {
        dir: PathBuf,
        file: PathBuf,
        root_id: String,
        receipt_id: String,
        old_blob_id: String,
        new_blob_id: String,
    }

    fn insert_shred_fixture(runtime: &VaultRuntime, tag: &str) -> ShredFixture {
        let dir = runtime.data_dir().to_path_buf();
        let root_dir = dir.join(format!("root-{tag}"));
        std::fs::create_dir_all(&root_dir).unwrap();
        let file = root_dir.join("secret.env");
        std::fs::write(&file, b"SECRET=old-value\n").unwrap();
        let old_bytes = b"SECRET=old-value\n";
        let root_path = root_dir.to_string_lossy().to_string();
        let file_path = file.to_string_lossy().to_string();

        let (old_blob_id, new_blob_id, root_id) = runtime
            .with_session(|session| {
                let old_blob = session
                    .cold
                    .put(old_bytes, Some("application/octet-stream"))
                    .map_err(IpcError::storage)?;
                let new_blob = session
                    .cold
                    .put(b"SECRET=new-value\n", Some("application/octet-stream"))
                    .map_err(IpcError::storage)?;
                let root =
                    repo::add_scan_whitelist_root(&session.db, &root_path, Some("p2bfix"), 1)?;
                session
                    .db
                    .conn()
                    .execute(
                        "INSERT INTO entities (id, entity_type, display_name, status, \
                         attributes_json, created_at, updated_at) \
                         VALUES ('ent_p2b_shred', 'email', 'shred@example.com', 'normal', ?1, 1, 1);",
                        params![serde_json::json!({
                            "kind": "email",
                            "address": "shred@example.com",
                            "totp_secret_ref": {
                                "kind": "totp_secret",
                                "cold_blob_id": new_blob.blob_id
                            }
                        })
                        .to_string()],
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                session
                    .db
                    .conn()
                    .execute(
                        "INSERT INTO field_history (id, entity_id, field_path, old_value_ref_json, \
                         change_source, actor, changed_at) \
                         VALUES ('hist_p2b_shred', 'ent_p2b_shred', 'attributes.totp_secret_ref', \
                         ?1, 'manual_edit', 'human', 1);",
                        params![serde_json::json!({
                            "kind": "totp_secret",
                            "cold_blob_id": old_blob.blob_id
                        })
                        .to_string()],
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                let file_sha256 = crypto::sha256_hex(old_bytes);
                session
                    .db
                    .conn()
                    .execute(
                        "INSERT INTO shred_receipts (id, whitelist_root_id, canonical_path, \
                         volume_serial, file_index_hi, file_index_lo, file_sha256, entity_id, \
                         cold_blob_id, status, created_at, updated_at, shredded_at, error_message) \
                         VALUES ('rcpt_p2b_shred', ?1, ?2, 1, 2, 3, ?3, 'ent_p2b_shred', ?4, \
                         'ready', 1, 1, NULL, NULL);",
                        params![root.id, file_path, file_sha256, old_blob.blob_id],
                    )
                    .map_err(|err| IpcError::storage(err.to_string()))?;
                Ok((
                    old_blob.blob_id,
                    new_blob.blob_id,
                    root.id,
                ))
            })
            .unwrap();

        ShredFixture {
            dir,
            file,
            root_id,
            receipt_id: "rcpt_p2b_shred".to_string(),
            old_blob_id,
            new_blob_id,
        }
    }

    #[test]
    fn shred_rejects_receipt_when_active_secret_points_to_new_blob() {
        let (_dir, runtime) = open_runtime("shred-active-blob");
        let fixture = insert_shred_fixture(&runtime, "active");
        let disk_before = std::fs::read(&fixture.file).unwrap();
        let err = claim_shred_receipt_for_execution(&runtime, &fixture.receipt_id).unwrap_err();
        assert_eq!(err.code, IpcErrorCode::ValidationFailed);
        assert_eq!(std::fs::read(&fixture.file).unwrap(), disk_before);

        let receipt = runtime
            .with_session(|session| {
                repo::get_shred_receipt(&session.db, &fixture.receipt_id).map_err(IpcError::from)
            })
            .unwrap()
            .unwrap();
        assert_eq!(receipt.status, ShredReceiptStatus::Ready);
        assert_eq!(receipt.cold_blob_id, fixture.old_blob_id);
        assert_ne!(receipt.cold_blob_id, fixture.new_blob_id);

        runtime.lock();
        let _ = std::fs::remove_dir_all(&fixture.dir);
        let _ = fixture.root_id;
    }

    #[test]
    fn orphaned_shredding_receipt_is_failed_on_reopen_and_not_reclaimed() {
        let (dir, runtime) = open_runtime("shred-orphan-runtime");
        let fixture = insert_shred_fixture(&runtime, "orphan");
        runtime
            .with_session(|session| {
                let claimed = repo::claim_shred_receipt(
                    &session.db,
                    &fixture.receipt_id,
                    &crypto::sha256_hex(b"SECRET=old-value\n"),
                    10,
                )?;
                assert_eq!(claimed, 1);
                Ok(())
            })
            .unwrap();
        runtime.lock();
        drop(runtime);

        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let reopened = VaultRuntime::open_dev(&dir, keys).unwrap();
        let receipt = reopened
            .with_session(|session| {
                repo::get_shred_receipt(&session.db, &fixture.receipt_id).map_err(IpcError::from)
            })
            .unwrap()
            .unwrap();
        assert_eq!(receipt.status, ShredReceiptStatus::ShredFailed);
        assert_eq!(
            receipt.error_message.as_deref(),
            Some("SHRED_INTERRUPTED_BY_LOCK_OR_CRASH")
        );
        let reclaimed = reopened
            .with_session(|session| {
                repo::claim_shred_receipt(
                    &session.db,
                    &fixture.receipt_id,
                    &crypto::sha256_hex(b"SECRET=old-value\n"),
                    11,
                )
                .map_err(IpcError::from)
            })
            .unwrap();
        assert_eq!(reclaimed, 0, "shred_failed 回执不得自动重试");
        reopened.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
