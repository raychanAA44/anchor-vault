//! CH-02 IPC 命令层：薄封装，所有真相读写下沉到 `core::storage::sqlcipher::repo`。
//!
//! * 查询与写入命令在 `Locked` 态统一返回 `crypto_locked`，绝不触达 SQLCipher；
//! * 批 2 `P1A-BE-RISK` 暂存/风险/图谱入口已全部接入真实 SQLCipher 实现；
//! * 命令层不持有任何 SQL 字符串，仅做 DTO 映射与邻接索引刷新。

use tauri::{Emitter, Manager, State};
use zeroize::Zeroizing;

use crate::core::entities::{
    MailChannelProtocol, MailChannelTlsMode, SecretRef, UsageAction, UsageContext, UsageKind,
    CONTRACT_VERSION,
};
use crate::core::fingerprint;
use crate::core::risk;
use crate::core::staging;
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
use crate::mail::{bridge, ingest};
use crate::runtime::{VaultRuntime, VaultSession};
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
        repo::upsert_mail_channel(&session.db, &session.cold, &request).map_err(Into::into)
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
        let host = record
            .host
            .clone()
            .ok_or_else(|| IpcError::validation_failed("邮箱通道缺少 host"))?;
        let port = record
            .port
            .ok_or_else(|| IpcError::validation_failed("邮箱通道缺少 port"))?;
        let credential = record
            .credential_ref
            .as_ref()
            .ok_or_else(|| IpcError::validation_failed("邮箱通道缺少凭据"))?;
        let password = Zeroizing::new(
            String::from_utf8(
                session
                    .cold
                    .get(&credential.cold_blob_id)
                    .map_err(IpcError::storage)?,
            )
            .map_err(|_| IpcError::storage("邮箱凭据不是 UTF-8"))?,
        );
        let proxy = match record.proxy_node_id.as_deref() {
            Some(proxy_id) => {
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
            password: password.to_string(),
            proxy,
            folder: record.folder.clone(),
            uidvalidity: record
                .uidvalidity
                .map(|value| value.min(u32::MAX as u64) as u32),
            last_uid: record.last_uid.min(u32::MAX as u64) as u32,
            max_messages: max_messages.clamp(1, 200),
            is_proton_bridge: matches!(record.protocol, MailChannelProtocol::ProtonBridge),
        };
        Ok((frame, record.channel_version, view.mailbox_address))
    })
}

fn sync_mail_channel_blocking(
    app: &tauri::AppHandle,
    request: SyncMailChannelRequest,
) -> Result<SyncMailChannelResponse, IpcError> {
    let state = app.state::<VaultRuntime>();
    let epoch = state.session_epoch();
    let now = crate::mail::parser::now_millis();
    let max_messages = request.max_messages.unwrap_or(50).clamp(1, 200);
    let mailbox_entity_id = state.with_session(|session| {
        let view = repo::get_mail_channel(&session.db, &request.channel_id)?;
        Ok(view.channel.mailbox_entity_id)
    })?;
    let (frame, expected_version, mailbox_address) =
        sync_channel_frame(&state, &request.channel_id, max_messages)?;
    let folder = frame.folder.clone();

    // 注册闭包在 Windows 挂起态下先登记；spawn_supervised 仅在登记成功后
    // 才 ResumeThread，任何失败都在内部 TerminateProcess。
    let (handle, mut io) =
        bridge::spawn_supervised(|handle| state.register_bridge(epoch, handle))?;
    let cleanup = handle.clone();

    let run = (|| -> Result<SyncMailChannelResponse, IpcError> {
        io.handshake()?;
        let fetched = io.sync(frame)?;
        io.shutdown()?;
        cleanup.mark_finished();

        let pairs: Vec<(u32, Vec<u8>)> = fetched
            .messages
            .into_iter()
            .map(|message| (message.uid, message.raw_eml))
            .collect();
        let outcome = state.with_session(|session| {
            // 同一把会话锁内复核代次 + 通道版本，旧代次不得写入或推送 OTP 事件。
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
                if current.channel.channel_version != outcome.channel_version {
                    return Err(IpcError::conflict(
                        "OTP 事件发送前通道版本已变化，已拒绝旧代次推送",
                    ));
                }
                state.ensure_session_epoch(epoch)?;
                app.emit("vault://mail-otp", pending.banner(epoch))
                    .map_err(join_error)?;
            }
            Ok(outcome)
        })?;
        Ok(SyncMailChannelResponse {
            channel_id: request.channel_id.clone(),
            channel_version: outcome.channel_version,
            fetched_count: outcome.fetched_count,
            inserted_count: outcome.inserted_count,
            uidvalidity_reset: outcome.uidvalidity_reset,
            sync_status: crate::core::entities::MailChannelSyncStatus::Ok,
            last_sync_at: outcome.last_sync_at,
            last_error: None,
        })
    })();

    if let Err(err) = &run {
        cleanup.terminate_and_wait();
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
    state.unregister_bridge(cleanup.id());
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
}
