//! Wave R6-2C · 离线高 ROI 命令层：Shamir / Travel Mode / ShareGroupKey / Spend Guard 轨 B / 证件隐私工具箱。
//!
//! 硬契约：每条命令 `#[tauri::command(rename_all = "snake_case")]` 且 `vault_*` 前缀；
//! 返回 Tauri 原生 `Result<T, IpcError>`；锁屏 / 全防窥态默认 Fail-Closed。

use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use rusqlite::params;
use tauri::State;
use zeroize::Zeroizing;

use crate::core::crypto::{hex_encode, sha256};
use crate::core::{privacy_toolbox, shamir, share_group, spend_guard, statement_import, travel_mode};
use crate::ipc::{
    IpcError, IpcErrorCode, LedgerParseStatementRequest, LedgerParseStatementResponse,
    ParsedStatementTxDto, PrivacyApplyWatermarkRequest, PrivacyApplyWatermarkResponse,
    StatementRecurringCandidateDto,
    PrivacyDecodeSdJwtRequest, PrivacyDecodeSdJwtResponse, PrivacyStripImageMetadataRequest,
    PrivacyStripImageMetadataResponse, SdJwtDisclosureDto, ShamirRecoverRequest,
    ShamirRecoverResponse, ShamirShareDto, ShamirSplitRequest, ShamirSplitResponse,
    ShareGroupCreateRequest, ShareGroupCreateResponse, ShareGroupMemberEnvelopeDto,
    ShareGroupMemberInput, ShareGroupRoleDto, ShareGroupRotateKeyRequest,
    ShareGroupRotateKeyResponse, SpendAuthorizationReceiptDto, SpendExecutionModeDto,
    SpendGuardGetLimitsResponse, SpendGuardLimitsDto, SpendGuardListBillsRequest,
    SpendGuardListBillsResponse, SpendGuardReconcileBillRequest,
    SpendGuardReconcileBillResponse, SpendGuardResolveRequest,
    SpendGuardResolveResponse, SpendGuardSetLimitsRequest, SpendGuardSetLimitsResponse,
    SpendReconcileActionKindDto,
    SpendGuardSubmitRequest, SpendGuardSubmitResponse, SpendReconciliationBillDto,
    SpendRequestDto, SpendResolveDecisionDto, TravelActivateRequest, TravelActivateResponse,
    TravelSetGroupSafeRequest, TravelSetGroupSafeResponse, WatermarkOutputFormat,
};
use crate::runtime::VaultRuntime;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

fn decode_b64(text: &str, label: &str) -> Result<Vec<u8>, IpcError> {
    BASE64_STD.decode(text.trim().as_bytes()).map_err(|_| IpcError {
        code: IpcErrorCode::ValidationFailed,
        message: format!("字段 {label} 不是合法 Base64"),
        detail: Some(format!("R6_BASE64_INVALID; field={label}")),
    })
}

fn decode_shamir_share_input(raw: &str) -> Result<shamir::ShamirShare, IpcError> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(IpcError::invalid_argument("Shamir 分片输入不得为空"));
    }
    if trimmed.starts_with("AVSH") || trimmed.contains(shamir::PAPER_CARD_HEADER) {
        return shamir::parse_paper_card(trimmed);
    }
    let bytes = decode_b64(trimmed, "shares_b64")?;
    shamir::decode_share(&bytes)
}

/// 离线证件隐私工具箱输入载荷硬上限（防止超大 Base64 / Token 引发内存尖峰）。
pub const MAX_PRIVACY_IMAGE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_PRIVACY_SD_JWT_BYTES: usize = 64 * 1024;

fn require_unlocked(state: &VaultRuntime, action: &str) -> Result<(), IpcError> {
    if state.is_locked() {
        return Err(IpcError::crypto_locked(format!(
            "金库已锁定，禁止执行 {action}"
        )));
    }
    Ok(())
}

fn require_privacy_toolbox_allowed(state: &VaultRuntime, action: &str) -> Result<(), IpcError> {
    require_unlocked(state, action)?;
    super::v6::assert_sensitive_action_allowed(state, action)?;
    Ok(())
}

fn decode_b64_bounded(text: &str, label: &str, max_bytes: usize) -> Result<Vec<u8>, IpcError> {
    let trimmed = text.trim();
    let max_b64_chars = (max_bytes / 3 + 1) * 4 + 64;
    if trimmed.len() > max_b64_chars {
        return Err(IpcError {
            code: IpcErrorCode::ValidationFailed,
            message: format!("字段 {label} 超过最大允许大小 ({max_bytes} 字节)"),
            detail: Some(format!(
                "PRIVACY_PAYLOAD_TOO_LARGE; field={label}; max_bytes={max_bytes}"
            )),
        });
    }
    let decoded = decode_b64(trimmed, label)?;
    if decoded.len() > max_bytes {
        return Err(IpcError {
            code: IpcErrorCode::ValidationFailed,
            message: format!(
                "字段 {label} 解码后超过最大允许大小 ({} > {max_bytes} 字节)",
                decoded.len()
            ),
            detail: Some(format!(
                "PRIVACY_PAYLOAD_TOO_LARGE; field={label}; max_bytes={max_bytes}"
            )),
        });
    }
    Ok(decoded)
}

fn to_core_role(role: ShareGroupRoleDto) -> share_group::ShareGroupRole {
    match role {
        ShareGroupRoleDto::Owner => share_group::ShareGroupRole::Owner,
        ShareGroupRoleDto::Editor => share_group::ShareGroupRole::Editor,
        ShareGroupRoleDto::Viewer => share_group::ShareGroupRole::Viewer,
    }
}

fn to_dto_role(role: share_group::ShareGroupRole) -> ShareGroupRoleDto {
    match role {
        share_group::ShareGroupRole::Owner => ShareGroupRoleDto::Owner,
        share_group::ShareGroupRole::Editor => ShareGroupRoleDto::Editor,
        share_group::ShareGroupRole::Viewer => ShareGroupRoleDto::Viewer,
    }
}

fn map_member_envelope(
    envelope: share_group::ShareGroupMemberEnvelope,
) -> ShareGroupMemberEnvelopeDto {
    ShareGroupMemberEnvelopeDto {
        share_group_id: envelope.share_group_id,
        member_id: envelope.member_id,
        role: to_dto_role(envelope.role),
        key_epoch: envelope.key_epoch,
        kem_alg: envelope.kem_alg,
        recipient_pubkey_b64: envelope.recipient_pubkey_b64,
        ephemeral_pubkey_b64: envelope.ephemeral_pubkey_b64,
        nonce_b64: envelope.nonce_b64,
        wrapped_key_b64: envelope.wrapped_key_b64,
        pqc_kem_ciphertext_b64: envelope.pqc_kem_ciphertext_b64,
    }
}

fn map_member_inputs(
    inputs: &[ShareGroupMemberInput],
) -> Vec<share_group::ShareGroupMemberSpec> {
    inputs
        .iter()
        .map(|member| share_group::ShareGroupMemberSpec {
            member_id: member.member_id.clone(),
            role: to_core_role(member.role),
            recipient_pubkey_b64: member.recipient_pubkey_b64.clone(),
        })
        .collect()
}

fn decode_hkdf_salt(raw: &str) -> Result<Vec<u8>, IpcError> {
    let salt = decode_b64(raw, "hkdf_salt_b64")?;
    if salt.len() < 16 {
        return Err(IpcError {
            code: IpcErrorCode::ValidationFailed,
            message: "hkdf_salt 至少需要 16 字节".to_string(),
            detail: Some("SHARE_GROUP_HKDF_SALT_INVALID".to_string()),
        });
    }
    Ok(salt)
}

fn map_limits(limits: spend_guard::SpendGuardLimits) -> SpendGuardLimitsDto {
    SpendGuardLimitsDto {
        single_tx_limit_minor: limits.single_tx_limit_minor,
        daily_limit_minor: limits.daily_limit_minor,
        currency: limits.currency,
        allowed_merchant_origins: limits.allowed_merchant_origins,
        blocked_merchant_origins: limits.blocked_merchant_origins,
        updated_at: limits.updated_at,
    }
}

fn map_spend_request(record: spend_guard::SpendRequestRecord) -> SpendRequestDto {
    SpendRequestDto {
        id: record.id,
        idempotency_key: record.idempotency_key,
        actor_id: record.actor_id,
        payment_entity_id: record.payment_entity_id,
        merchant_name: record.merchant_name,
        merchant_origin: record.merchant_origin,
        amount_minor: record.amount_minor,
        currency: record.currency,
        recurring_interval: record.recurring_interval,
        execution_mode: record.execution_mode,
        status: record.status,
        expires_at: record.expires_at,
        created_at: record.created_at,
        resolved_at: record.resolved_at,
    }
}

fn map_receipt(
    receipt: spend_guard::SpendAuthorizationReceipt,
) -> SpendAuthorizationReceiptDto {
    SpendAuthorizationReceiptDto {
        receipt_id: receipt.receipt_id,
        request_id: receipt.request_id,
        execution_mode: receipt.execution_mode,
        merchant_name: receipt.merchant_name,
        merchant_origin: receipt.merchant_origin,
        amount_minor: receipt.amount_minor,
        currency: receipt.currency,
        approved_by: receipt.approved_by,
        approved_at: receipt.approved_at,
        payment_entity_id: receipt.payment_entity_id,
        contains_card_data: receipt.contains_card_data,
    }
}

fn map_bill(bill: spend_guard::SpendReconciliationBill) -> SpendReconciliationBillDto {
    SpendReconciliationBillDto {
        bill_id: bill.bill_id,
        spend_request_id: bill.spend_request_id,
        merchant_name: bill.merchant_name,
        merchant_origin: bill.merchant_origin,
        amount_minor: bill.amount_minor,
        currency: bill.currency,
        status: bill.status,
        created_at: bill.created_at,
    }
}

fn current_gate(state: &VaultRuntime) -> spend_guard::SpendGateContext {
    spend_guard::SpendGateContext {
        vault_locked: state.is_locked(),
        privacy_mask_full: matches!(
            super::v6::current_masking_mode(),
            super::v6::V6MaskingMode::Full
        ),
    }
}

// ---------------------------------------------------------------------------
// ADV-09 · Shamir M-of-N
// ---------------------------------------------------------------------------

#[tauri::command(rename_all = "snake_case")]
pub fn vault_shamir_split(
    state: State<'_, VaultRuntime>,
    request: ShamirSplitRequest,
) -> Result<ShamirSplitResponse, IpcError> {
    require_unlocked(state.inner(), "vault_shamir_split")?;
    let secret = Zeroizing::new(decode_b64(&request.secret_b64, "secret_b64")?);
    let prefix_input = request.vault_id_prefix.trim();
    let prefix = if prefix_input.is_empty() {
        "vault"
    } else {
        prefix_input
    };
    let shares = shamir::split_secret(&secret, request.threshold, request.total_shares, prefix)?;
    let mut out = Vec::with_capacity(shares.len());
    for share in &shares {
        let encoded = shamir::encode_share(share)?;
        let paper_card = shamir::share_to_paper_card(share)?;
        out.push(ShamirShareDto {
            version: share.version,
            threshold: share.threshold,
            total_shares: share.total,
            share_index: share.index,
            vault_id_prefix: share.vault_id_prefix.clone(),
            share_b64: BASE64_STD.encode(encoded),
            paper_card,
            sha256_hex: hex_encode(&share.sha256),
        });
    }
    Ok(ShamirSplitResponse { shares: out })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_shamir_recover(
    state: State<'_, VaultRuntime>,
    request: ShamirRecoverRequest,
) -> Result<ShamirRecoverResponse, IpcError> {
    require_unlocked(state.inner(), "vault_shamir_recover")?;
    super::v6::assert_sensitive_action_allowed(state.inner(), "shamir_recover")?;
    let mut shares = Vec::with_capacity(request.shares_b64.len());
    for raw in &request.shares_b64 {
        shares.push(decode_shamir_share_input(raw)?);
    }
    let secret = shamir::combine_shares(&shares)?;
    let first = shares
        .first()
        .ok_or_else(|| IpcError::invalid_argument("未提供任何 Shamir 分片"))?;
    Ok(ShamirRecoverResponse {
        secret_b64: BASE64_STD.encode(&secret[..]),
        threshold: first.threshold,
        total_shares: first.total,
        share_count: shares.len() as u32,
    })
}

// ---------------------------------------------------------------------------
// DB-23 / ADV-15 · Travel Mode
// ---------------------------------------------------------------------------

#[tauri::command(rename_all = "snake_case")]
pub fn vault_travel_set_group_safe(
    state: State<'_, VaultRuntime>,
    request: TravelSetGroupSafeRequest,
) -> Result<TravelSetGroupSafeResponse, IpcError> {
    let now = now_ms();
    state.with_session(|session| {
        let updated = travel_mode::set_group_travel_safe(
            &session.db,
            &request.group_id,
            request.travel_safe,
            now,
        )?;
        Ok(TravelSetGroupSafeResponse {
            group_id: updated.group_id,
            travel_safe: updated.travel_safe,
            updated_at: updated.updated_at,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_travel_activate(
    state: State<'_, VaultRuntime>,
    request: TravelActivateRequest,
) -> Result<TravelActivateResponse, IpcError> {
    let now = now_ms();
    let actor = request.actor.as_deref().unwrap_or("human");
    state.with_session(|session| {
        let report = travel_mode::activate_travel_mode(
            &mut session.db,
            &session.cold,
            &request.backup_anchor_sha256,
            actor,
            now,
        )?;
        crate::core::native_bridge::on_travel_mode_activated();
        crate::core::agentic_autofill::on_vault_locked_or_full_mask();
        crate::core::quick_access::on_vault_locked_or_full_mask();
        Ok(TravelActivateResponse {
            backup_anchor_sha256: report.backup_anchor_sha256,
            kept_group_count: report.kept_group_count,
            purged_group_count: report.purged_group_count,
            kept_entity_count: report.kept_entity_count,
            purged_entity_count: report.purged_entity_count,
            purged_edge_count: report.purged_edge_count,
            purged_subscription_count: report.purged_subscription_count,
            purged_mail_count: report.purged_mail_count,
            purged_cold_blob_count: report.purged_cold_blob_count,
            audit_seq: report.audit_seq,
            audit_entry_hash: report.audit_entry_hash,
            vacuumed: report.vacuumed,
            wal_checkpoint_truncated: report.wal_checkpoint_truncated,
        })
    })
}

// ---------------------------------------------------------------------------
// 家庭共享 ShareGroupKey
// ---------------------------------------------------------------------------

#[tauri::command(rename_all = "snake_case")]
pub fn vault_share_group_create(
    state: State<'_, VaultRuntime>,
    request: ShareGroupCreateRequest,
) -> Result<ShareGroupCreateResponse, IpcError> {
    let salt = decode_hkdf_salt(&request.hkdf_salt_b64)?;
    let members = map_member_inputs(&request.members);
    let share_group_id = request.share_group_id.trim().to_string();
    let target_group = request
        .group_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let now = now_ms();
    state.with_session(|session| {
        if let Some(group_id) = target_group.as_deref() {
            let exists: i64 = session
                .db
                .conn()
                .query_row(
                    "SELECT COUNT(*) FROM groups WHERE id = ?1;",
                    params![group_id],
                    |row| row.get(0),
                )
                .map_err(|err| IpcError::storage(format!("校验目标分组失败: {err}")))?;
            if exists == 0 {
                return Err(IpcError::not_found(format!("分组不存在: {group_id}")));
            }
        }
        let (key, envelopes) = share_group::create_share_group(&share_group_id, &members, &salt)?;
        let storage = key.encode_storage();
        let blob = session
            .cold
            .put(
                &storage,
                Some("application/vnd.anchor-vault.share-group-key"),
            )
            .map_err(|err| IpcError::storage(format!("写入 ShareGroupKey 冷块失败: {err}")))?;
        if let Some(group_id) = target_group.as_deref() {
            let changed = session
                .db
                .conn()
                .execute(
                    "UPDATE groups SET share_group_id = ?1, updated_at = ?2 WHERE id = ?3;",
                    params![share_group_id, now, group_id],
                )
                .map_err(|err| IpcError::storage(format!("绑定分组 share_group_id 失败: {err}")))?;
            if changed == 0 {
                let _ = session.cold.delete_blob(&blob.blob_id);
                return Err(IpcError::not_found(format!("分组不存在: {group_id}")));
            }
        }
        Ok(ShareGroupCreateResponse {
            share_group_id,
            key_epoch: key.epoch(),
            kem_alg: share_group::KEM_ALG_X25519_ED25519_V1.to_string(),
            key_cold_blob_id: blob.blob_id,
            envelopes: envelopes.into_iter().map(map_member_envelope).collect(),
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_share_group_rotate_key(
    state: State<'_, VaultRuntime>,
    request: ShareGroupRotateKeyRequest,
) -> Result<ShareGroupRotateKeyResponse, IpcError> {
    let salt = decode_hkdf_salt(&request.hkdf_salt_b64)?;
    let members = map_member_inputs(&request.remaining_members);
    let share_group_id = request.share_group_id.trim().to_string();
    let blob_id = request.current_key_cold_blob_id.trim().to_string();
    if blob_id.is_empty() {
        return Err(IpcError {
            code: IpcErrorCode::ValidationFailed,
            message: "current_key_cold_blob_id 不得为空".to_string(),
            detail: Some("SHARE_GROUP_CURRENT_KEY_BLOB_REQUIRED".to_string()),
        });
    }
    let removed_member_id = request.removed_member_id.trim().to_string();
    state.with_session(|session| {
        let raw_key = Zeroizing::new(
            session
                .cold
                .get(&blob_id)
                .map_err(|err| IpcError::storage(format!("读取 ShareGroupKey 冷块失败: {err}")))?,
        );
        let current = share_group::ShareGroupKey::decode_storage(&raw_key)?;
        let previous_epoch = current.epoch();
        let (new_key, envelopes) = share_group::rotate_share_group_key(
            &share_group_id,
            &current,
            &removed_member_id,
            &members,
            &salt,
        )?;
        let storage = new_key.encode_storage();
        let blob = session
            .cold
            .put(
                &storage,
                Some("application/vnd.anchor-vault.share-group-key"),
            )
            .map_err(|err| IpcError::storage(format!("写入轮换 ShareGroupKey 冷块失败: {err}")))?;
        Ok(ShareGroupRotateKeyResponse {
            share_group_id,
            previous_key_epoch: previous_epoch,
            key_epoch: new_key.epoch(),
            kem_alg: share_group::KEM_ALG_X25519_ED25519_V1.to_string(),
            key_cold_blob_id: blob.blob_id,
            removed_member_id,
            envelopes: envelopes.into_iter().map(map_member_envelope).collect(),
        })
    })
}

// ---------------------------------------------------------------------------
// DB-24 / ADV-16 · Agentic Spend Guard 轨 B
// ---------------------------------------------------------------------------

#[tauri::command(rename_all = "snake_case")]
pub fn vault_spend_guard_get_limits(
    state: State<'_, VaultRuntime>,
) -> Result<SpendGuardGetLimitsResponse, IpcError> {
    state.with_session(|session| {
        let limits = spend_guard::get_spend_limits(&session.db)?;
        Ok(SpendGuardGetLimitsResponse {
            configured: limits.is_some(),
            limits: limits.map(map_limits),
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_spend_guard_set_limits(
    state: State<'_, VaultRuntime>,
    request: SpendGuardSetLimitsRequest,
) -> Result<SpendGuardSetLimitsResponse, IpcError> {
    let now = now_ms();
    let input = spend_guard::SpendGuardLimitsInput {
        single_tx_limit_minor: request.single_tx_limit_minor,
        daily_limit_minor: request.daily_limit_minor,
        currency: request.currency,
        allowed_merchant_origins: request.allowed_merchant_origins,
        blocked_merchant_origins: request.blocked_merchant_origins,
    };
    state.with_session(|session| {
        let limits = spend_guard::set_spend_guard_limits(&session.db, &input, now)?;
        Ok(SpendGuardSetLimitsResponse {
            limits: map_limits(limits),
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_spend_guard_submit(
    state: State<'_, VaultRuntime>,
    request: SpendGuardSubmitRequest,
) -> Result<SpendGuardSubmitResponse, IpcError> {
    let gate = current_gate(state.inner());
    let now = now_ms();
    let input = spend_guard::SpendRequestInput {
        idempotency_key: request.idempotency_key,
        actor_id: request.actor_id,
        payment_entity_id: request.payment_entity_id,
        merchant_name: request.merchant_name,
        merchant_origin: request.merchant_origin,
        amount_minor: request.amount_minor,
        currency: request.currency,
        recurring_interval: request.recurring_interval,
        execution_mode: match request.execution_mode {
            SpendExecutionModeDto::BrowserAutofill => {
                spend_guard::SpendExecutionMode::BrowserAutofill
            }
            SpendExecutionModeDto::VirtualCard => spend_guard::SpendExecutionMode::VirtualCard,
        },
        expires_at: request.expires_at,
    };
    state.with_session(|session| {
        let record = spend_guard::submit_spend_request(&session.db, &input, &gate, now)?;
        Ok(SpendGuardSubmitResponse {
            request: map_spend_request(record),
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_spend_guard_resolve(
    state: State<'_, VaultRuntime>,
    request: SpendGuardResolveRequest,
) -> Result<SpendGuardResolveResponse, IpcError> {
    let gate = current_gate(state.inner());
    let now = now_ms();
    let decision = match request.decision {
        SpendResolveDecisionDto::Approve => spend_guard::SpendResolveDecision::Approve,
        SpendResolveDecisionDto::Reject => spend_guard::SpendResolveDecision::Reject,
    };
    state.with_session(|session| {
        let outcome = spend_guard::resolve_spend_request(
            &session.db,
            &request.request_id,
            decision,
            &request.actor_id,
            request.create_reconciliation_bill,
            &gate,
            now,
        )?;
        Ok(SpendGuardResolveResponse {
            request: map_spend_request(outcome.request),
            receipt: outcome.receipt.map(map_receipt),
            reconciliation_bill: outcome.reconciliation_bill.map(map_bill),
            audit_seq: outcome.audit_seq,
            audit_entry_hash: outcome.audit_entry_hash,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_spend_guard_list_bills(
    state: State<'_, VaultRuntime>,
    request: SpendGuardListBillsRequest,
) -> Result<SpendGuardListBillsResponse, IpcError> {
    let gate = current_gate(state.inner());
    let limit = request.limit.map(|value| value as usize).unwrap_or(50);
    state.with_session(|session| {
        let outcome = spend_guard::list_reconciliation_bills(
            &session.db,
            &gate,
            request.status_filter.as_deref(),
            limit,
        )?;
        Ok(SpendGuardListBillsResponse {
            bills: outcome.bills.into_iter().map(map_bill).collect(),
            pending_count: outcome.pending_count,
            reconciled_count: outcome.reconciled_count,
            void_count: outcome.void_count,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_spend_guard_reconcile_bill(
    state: State<'_, VaultRuntime>,
    request: SpendGuardReconcileBillRequest,
) -> Result<SpendGuardReconcileBillResponse, IpcError> {
    let gate = current_gate(state.inner());
    let now = now_ms();
    let action = match request.action.kind {
        SpendReconcileActionKindDto::Reconcile => spend_guard::ReconcileBillAction::Reconcile {
            account_id: request.action.account_id,
            cycle: request.action.cycle,
            payment_method_id: request.action.payment_method_id,
            create_subscription: request.action.create_subscription,
        },
        SpendReconcileActionKindDto::Void => spend_guard::ReconcileBillAction::Void {
            reason: request.action.reason,
        },
    };
    state.with_session(|session| {
        let outcome =
            spend_guard::reconcile_bill(&session.db, &gate, &request.bill_id, action, now)?;
        Ok(SpendGuardReconcileBillResponse {
            bill: map_bill(outcome.bill),
            created_subscription_id: outcome.created_subscription_id,
            audit_seq: outcome.audit_seq,
            audit_entry_hash: outcome.audit_entry_hash,
        })
    })
}

// ---------------------------------------------------------------------------
// 本地证件隐私工具箱（解锁 + 全防窥硬门控 + 输入字节上限）
// ---------------------------------------------------------------------------

fn blocking_image_error(err: tauri::Error) -> IpcError {
    IpcError::new(
        IpcErrorCode::Internal,
        format!("后台图像处理任务失败: {err}"),
    )
}

fn blocking_statement_error(err: tauri::Error) -> IpcError {
    IpcError::new(
        IpcErrorCode::Internal,
        format!("后台对账单解析任务失败: {err}"),
    )
}

fn privacy_strip_image_metadata_core(
    request: PrivacyStripImageMetadataRequest,
) -> Result<PrivacyStripImageMetadataResponse, IpcError> {
    let input = decode_b64_bounded(&request.image_b64, "image_b64", MAX_PRIVACY_IMAGE_BYTES)?;
    let original_byte_len = input.len() as u64;
    let outcome = privacy_toolbox::strip_image_metadata(&input)?;
    Ok(PrivacyStripImageMetadataResponse {
        format: outcome.format,
        original_byte_len,
        stripped_byte_len: outcome.bytes.len() as u64,
        stripped_image_b64: BASE64_STD.encode(&outcome.bytes),
        removed_items: outcome.removed_items,
    })
}

#[cfg(test)]
pub(crate) fn privacy_strip_image_metadata_inner(
    state: &VaultRuntime,
    request: PrivacyStripImageMetadataRequest,
) -> Result<PrivacyStripImageMetadataResponse, IpcError> {
    require_privacy_toolbox_allowed(state, "vault_privacy_strip_image_metadata")?;
    privacy_strip_image_metadata_core(request)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_privacy_strip_image_metadata(
    state: State<'_, VaultRuntime>,
    request: PrivacyStripImageMetadataRequest,
) -> Result<PrivacyStripImageMetadataResponse, IpcError> {
    require_privacy_toolbox_allowed(state.inner(), "vault_privacy_strip_image_metadata")?;
    tauri::async_runtime::spawn_blocking(move || privacy_strip_image_metadata_core(request))
        .await
        .map_err(blocking_image_error)?
}

const MAX_WATERMARK_CANVAS_PIXELS: u64 = 25_000_000;

fn build_watermarked_request_rgba(
    request: &PrivacyApplyWatermarkRequest,
) -> Result<(u32, u32, Vec<u8>, usize), IpcError> {
    let overlay = match request
        .overlay_png_b64
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(raw) => Some(decode_b64_bounded(
            raw,
            "overlay_png_b64",
            MAX_PRIVACY_IMAGE_BYTES,
        )?),
        None => None,
    };
    if let Some(image_b64) = request
        .image_b64
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let input = decode_b64_bounded(image_b64, "image_b64", MAX_PRIVACY_IMAGE_BYTES)?;
        let (_format, width, height, mut rgba) = privacy_toolbox::decode_image_rgba(&input)?;
        let modified = match overlay.as_deref() {
            Some(overlay_png) => {
                privacy_toolbox::composite_watermark_overlay_rgba(width, height, &mut rgba, overlay_png)?
            }
            None => privacy_toolbox::apply_watermark_to_rgba(width, height, &mut rgba, &request.text)?,
        };
        return Ok((width, height, rgba, modified));
    }
    let width = request
        .width
        .unwrap_or(privacy_toolbox::WATERMARK_DEFAULT_WIDTH);
    let height = request
        .height
        .unwrap_or(privacy_toolbox::WATERMARK_DEFAULT_HEIGHT);
    let pixels = u64::from(width)
        .checked_mul(u64::from(height))
        .ok_or_else(|| IpcError {
            code: IpcErrorCode::ValidationFailed,
            message: "水印画布尺寸溢出".to_string(),
            detail: Some("PRIVACY_WATERMARK_DIM_INVALID".to_string()),
        })?;
    if width == 0
        || height == 0
        || width > 8192
        || height > 8192
        || pixels > MAX_WATERMARK_CANVAS_PIXELS
    {
        return Err(IpcError {
            code: IpcErrorCode::ValidationFailed,
            message: "水印画布尺寸非法（需 <= 8192×8192 且 <= 25M 像素）".to_string(),
            detail: Some("PRIVACY_WATERMARK_DIM_INVALID".to_string()),
        });
    }
    let len = usize::try_from(pixels * 4).map_err(|_| IpcError {
        code: IpcErrorCode::ValidationFailed,
        message: "水印画布尺寸溢出".to_string(),
        detail: Some("PRIVACY_WATERMARK_DIM_INVALID".to_string()),
    })?;
    let mut rgba = vec![255u8; len];
    let modified = match overlay.as_deref() {
        Some(overlay_png) => {
            privacy_toolbox::composite_watermark_overlay_rgba(width, height, &mut rgba, overlay_png)?
        }
        None => privacy_toolbox::apply_watermark_to_rgba(width, height, &mut rgba, &request.text)?,
    };
    Ok((width, height, rgba, modified))
}

fn privacy_apply_watermark_core(
    request: PrivacyApplyWatermarkRequest,
) -> Result<PrivacyApplyWatermarkResponse, IpcError> {
    match request.output_format {
        WatermarkOutputFormat::Svg => {
            let width = request
                .width
                .unwrap_or(privacy_toolbox::WATERMARK_DEFAULT_WIDTH);
            let height = request
                .height
                .unwrap_or(privacy_toolbox::WATERMARK_DEFAULT_HEIGHT);
            let svg = privacy_toolbox::render_watermark_svg(width, height, &request.text)?;
            let sha256_hex = hex_encode(&sha256(svg.as_bytes()));
            Ok(PrivacyApplyWatermarkResponse {
                format: WatermarkOutputFormat::Svg,
                width,
                height,
                sha256_hex,
                modified_pixels: 0,
                output_b64: None,
                svg: Some(svg),
            })
        }
        output_format @ (WatermarkOutputFormat::Png | WatermarkOutputFormat::Bmp) => {
            let (width, height, rgba, modified_pixels) = build_watermarked_request_rgba(&request)?;
            let bytes = match output_format {
                WatermarkOutputFormat::Png => {
                    privacy_toolbox::encode_png_rgba(width, height, &rgba)?
                }
                WatermarkOutputFormat::Bmp => {
                    privacy_toolbox::encode_bmp_24_rgba(width, height, &rgba)?
                }
                WatermarkOutputFormat::Svg => unreachable!("svg handled above"),
            };
            let sha256_hex = hex_encode(&sha256(&bytes));
            Ok(PrivacyApplyWatermarkResponse {
                format: output_format,
                width,
                height,
                sha256_hex,
                modified_pixels: modified_pixels.min(u32::MAX as usize) as u32,
                output_b64: Some(BASE64_STD.encode(&bytes)),
                svg: None,
            })
        }
    }
}

fn privacy_apply_watermark_bin_core(
    request: PrivacyApplyWatermarkRequest,
) -> Result<Vec<u8>, IpcError> {
    match request.output_format {
        WatermarkOutputFormat::Svg => Err(IpcError {
            code: IpcErrorCode::ValidationFailed,
            message: "二进制水印输出仅支持 PNG / BMP".to_string(),
            detail: Some("PRIVACY_BIN_FORMAT_UNSUPPORTED".to_string()),
        }),
        output_format => {
            let (width, height, rgba, _modified_pixels) = build_watermarked_request_rgba(&request)?;
            match output_format {
                WatermarkOutputFormat::Png => {
                    privacy_toolbox::encode_png_rgba(width, height, &rgba)
                }
                WatermarkOutputFormat::Bmp => {
                    privacy_toolbox::encode_bmp_24_rgba(width, height, &rgba)
                }
                WatermarkOutputFormat::Svg => unreachable!("svg rejected above"),
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn privacy_apply_watermark_inner(
    state: &VaultRuntime,
    request: PrivacyApplyWatermarkRequest,
) -> Result<PrivacyApplyWatermarkResponse, IpcError> {
    require_privacy_toolbox_allowed(state, "vault_privacy_apply_watermark")?;
    privacy_apply_watermark_core(request)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_privacy_apply_watermark(
    state: State<'_, VaultRuntime>,
    request: PrivacyApplyWatermarkRequest,
) -> Result<PrivacyApplyWatermarkResponse, IpcError> {
    require_privacy_toolbox_allowed(state.inner(), "vault_privacy_apply_watermark")?;
    tauri::async_runtime::spawn_blocking(move || privacy_apply_watermark_core(request))
        .await
        .map_err(blocking_image_error)?
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_privacy_apply_watermark_bin(
    state: State<'_, VaultRuntime>,
    request: PrivacyApplyWatermarkRequest,
) -> Result<tauri::ipc::Response, IpcError> {
    require_privacy_toolbox_allowed(state.inner(), "vault_privacy_apply_watermark_bin")?;
    let bytes = tauri::async_runtime::spawn_blocking(move || {
        privacy_apply_watermark_bin_core(request)
    })
    .await
    .map_err(blocking_image_error)??;
    Ok(tauri::ipc::Response::new(bytes))
}

pub(crate) fn privacy_decode_sd_jwt_inner(
    state: &VaultRuntime,
    request: PrivacyDecodeSdJwtRequest,
) -> Result<PrivacyDecodeSdJwtResponse, IpcError> {
    require_privacy_toolbox_allowed(state, "vault_privacy_decode_sd_jwt")?;
    if request.token.len() > MAX_PRIVACY_SD_JWT_BYTES {
        return Err(IpcError {
            code: IpcErrorCode::ValidationFailed,
            message: format!(
                "SD-JWT 载荷超过最大允许大小 ({} > {MAX_PRIVACY_SD_JWT_BYTES} 字节)",
                request.token.len()
            ),
            detail: Some(format!(
                "PRIVACY_PAYLOAD_TOO_LARGE; field=token; max_bytes={MAX_PRIVACY_SD_JWT_BYTES}"
            )),
        });
    }
    let decoded = privacy_toolbox::decode_sd_jwt_readonly(&request.token)?;
    Ok(PrivacyDecodeSdJwtResponse {
        issuer_header: decoded.issuer_header,
        issuer_payload: decoded.issuer_payload,
        disclosures: decoded
            .disclosures
            .into_iter()
            .map(|item| SdJwtDisclosureDto {
                index: item.index as u32,
                digest_b64u: item.digest_b64u,
                matched: item.matched,
                salt: item.salt,
                claim_name: item.claim_name,
                claim_value: item.claim_value,
            })
            .collect(),
        expected_digests: decoded.expected_digests,
        unmatched_digests: decoded.unmatched_digests,
        matched_disclosure_count: decoded.matched_disclosure_count as u32,
        unmatched_disclosure_count: decoded.unmatched_disclosure_count as u32,
        all_disclosures_matched: decoded.all_disclosures_matched,
        all_digests_matched: decoded.all_digests_matched,
        key_binding_present: decoded.key_binding_present,
        key_binding_header: decoded.key_binding_header,
        key_binding_payload: decoded.key_binding_payload,
        sd_alg: decoded.sd_alg,
        signature_checked: decoded.signature_checked,
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_privacy_decode_sd_jwt(
    state: State<'_, VaultRuntime>,
    request: PrivacyDecodeSdJwtRequest,
) -> Result<PrivacyDecodeSdJwtResponse, IpcError> {
    privacy_decode_sd_jwt_inner(state.inner(), request)
}

// ---------------------------------------------------------------------------
// WO-V26-04 · 纯离线 OFX / CSV 对账单解析（锁屏/全防窥门控 + spawn_blocking）
// ---------------------------------------------------------------------------

fn collect_pending_bill_refs(
    state: &VaultRuntime,
    gate: &spend_guard::SpendGateContext,
) -> Result<Vec<statement_import::PendingBillRef>, IpcError> {
    state.with_session(|session| {
        let outcome =
            spend_guard::list_reconciliation_bills(&session.db, gate, Some("pending_reconciliation"), 200)?;
        Ok(outcome
            .bills
            .into_iter()
            .map(|bill| statement_import::PendingBillRef {
                bill_id: bill.bill_id,
                merchant_name: bill.merchant_name,
                amount_minor: bill.amount_minor,
                currency: bill.currency,
            })
            .collect())
    })
}

fn ledger_parse_statement_core(
    request: LedgerParseStatementRequest,
    pending_bills: Vec<statement_import::PendingBillRef>,
) -> Result<LedgerParseStatementResponse, IpcError> {
    let content = decode_b64_bounded(
        &request.content_b64,
        "content_b64",
        statement_import::MAX_STATEMENT_BYTES,
    )?;
    let parsed = statement_import::parse_statement_with_bills(
        &content,
        &pending_bills,
        request.currency_hint.as_deref(),
    )?;
    let transaction_count = parsed.transactions.len().min(u32::MAX as usize) as u32;
    Ok(LedgerParseStatementResponse {
        format: parsed.format,
        default_currency: parsed.default_currency,
        transaction_count,
        totals_by_currency: parsed.totals_by_currency,
        transactions: parsed
            .transactions
            .into_iter()
            .map(|tx| ParsedStatementTxDto {
                date: tx.date,
                amount_minor: tx.amount_minor,
                currency: tx.currency,
                description: tx.description,
                merchant_normalized: tx.merchant_normalized,
                fit_id: tx.fit_id,
                tx_type: tx.tx_type,
                matched_bill_id: tx.matched_bill_id,
            })
            .collect(),
        recurring_candidates: parsed
            .recurring_candidates
            .into_iter()
            .map(|cand| StatementRecurringCandidateDto {
                merchant: cand.merchant,
                amount_minor: cand.amount_minor,
                currency: cand.currency,
                occurrence_count: cand.occurrence_count,
                inferred_cycle: cand.inferred_cycle,
                median_interval_days: cand.median_interval_days,
                first_date: cand.first_date,
                last_date: cand.last_date,
                matched_bill_id: cand.matched_bill_id,
            })
            .collect(),
        skipped_duplicates: parsed.skipped_duplicates,
        skipped_rows: parsed.skipped_rows,
        warnings: parsed.warnings,
    })
}

#[cfg(test)]
pub(crate) fn ledger_parse_statement_inner(
    state: &VaultRuntime,
    request: LedgerParseStatementRequest,
) -> Result<LedgerParseStatementResponse, IpcError> {
    require_privacy_toolbox_allowed(state, "vault_ledger_parse_statement")?;
    let gate = current_gate(state);
    let pending_bills = collect_pending_bill_refs(state, &gate)?;
    ledger_parse_statement_core(request, pending_bills)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_ledger_parse_statement(
    state: State<'_, VaultRuntime>,
    request: LedgerParseStatementRequest,
) -> Result<LedgerParseStatementResponse, IpcError> {
    require_privacy_toolbox_allowed(state.inner(), "vault_ledger_parse_statement")?;
    let gate = current_gate(state.inner());
    let pending_bills = collect_pending_bill_refs(state.inner(), &gate)?;
    tauri::async_runtime::spawn_blocking(move || {
        ledger_parse_statement_core(request, pending_bills)
    })
    .await
    .map_err(blocking_statement_error)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::v6::{set_masking_mode_for_test, V6MaskingMode};
    use crate::VaultKeys;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_runtime(tag: &str, unlocked: bool) -> (std::path::PathBuf, VaultRuntime) {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_r6_privacy_{tag}_{}_{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let rt = if unlocked {
            VaultRuntime::open_dev(&dir, VaultKeys::load_or_create_dev(&dir).expect("dev keys"))
                .expect("open_dev")
        } else {
            VaultRuntime::new_locked(&dir, true)
        };
        (dir, rt)
    }

    #[test]
    fn privacy_toolbox_commands_enforce_lock_full_mask_and_size_caps() {
        set_masking_mode_for_test(V6MaskingMode::Balanced);

        // 1) 锁屏态三条命令全部硬拒 CryptoLocked
        let (locked_dir, locked_rt) = temp_runtime("locked", false);
        let err1 = privacy_strip_image_metadata_inner(
            &locked_rt,
            PrivacyStripImageMetadataRequest {
                image_b64: BASE64_STD.encode(b"fake"),
            },
        )
        .expect_err("strip must fail when locked");
        assert_eq!(err1.code, IpcErrorCode::CryptoLocked);

        let err2 = privacy_apply_watermark_inner(
            &locked_rt,
            PrivacyApplyWatermarkRequest {
                text: "KYC ONLY".to_string(),
                output_format: WatermarkOutputFormat::Svg,
                image_b64: None,
                overlay_png_b64: None,
                width: Some(120),
                height: Some(80),
            },
        )
        .expect_err("watermark must fail when locked");
        assert_eq!(err2.code, IpcErrorCode::CryptoLocked);

        let err3 = privacy_decode_sd_jwt_inner(
            &locked_rt,
            PrivacyDecodeSdJwtRequest {
                token: "a.b.c".to_string(),
            },
        )
        .expect_err("sd_jwt must fail when locked");
        assert_eq!(err3.code, IpcErrorCode::CryptoLocked);
        let _ = std::fs::remove_dir_all(&locked_dir);

        // 2) 全防窥态三条命令全部硬拒 PRIVACY_MASK_BLOCKED
        let (dir, rt) = temp_runtime("unlocked", true);
        set_masking_mode_for_test(V6MaskingMode::Full);
        let fm1 = privacy_strip_image_metadata_inner(
            &rt,
            PrivacyStripImageMetadataRequest {
                image_b64: BASE64_STD.encode(b"fake"),
            },
        )
        .expect_err("strip blocked in full mask");
        assert_eq!(fm1.code, IpcErrorCode::ValidationFailed);
        assert!(fm1.detail.as_deref().unwrap_or("").contains("PRIVACY_MASK_BLOCKED"));

        let fm2 = privacy_apply_watermark_inner(
            &rt,
            PrivacyApplyWatermarkRequest {
                text: "KYC ONLY".to_string(),
                output_format: WatermarkOutputFormat::Svg,
                image_b64: None,
                overlay_png_b64: None,
                width: Some(120),
                height: Some(80),
            },
        )
        .expect_err("watermark blocked in full mask");
        assert_eq!(fm2.code, IpcErrorCode::ValidationFailed);
        assert!(fm2.detail.as_deref().unwrap_or("").contains("PRIVACY_MASK_BLOCKED"));

        let fm3 = privacy_decode_sd_jwt_inner(
            &rt,
            PrivacyDecodeSdJwtRequest {
                token: "a.b.c".to_string(),
            },
        )
        .expect_err("sd_jwt blocked in full mask");
        assert_eq!(fm3.code, IpcErrorCode::ValidationFailed);
        assert!(fm3.detail.as_deref().unwrap_or("").contains("PRIVACY_MASK_BLOCKED"));

        // 3) 解锁 + Balanced：超限载荷被硬拒，合法 SVG 水印通过
        set_masking_mode_for_test(V6MaskingMode::Balanced);
        let huge_token = "a".repeat(MAX_PRIVACY_SD_JWT_BYTES + 1);
        let big_jwt = privacy_decode_sd_jwt_inner(
            &rt,
            PrivacyDecodeSdJwtRequest { token: huge_token },
        )
        .expect_err("oversized sd-jwt rejected");
        assert_eq!(big_jwt.code, IpcErrorCode::ValidationFailed);
        assert!(big_jwt
            .detail
            .as_deref()
            .unwrap_or("")
            .contains("PRIVACY_PAYLOAD_TOO_LARGE"));

        let huge_b64 = "A".repeat(((MAX_PRIVACY_IMAGE_BYTES / 3 + 1) * 4) + 128);
        let big_img = privacy_strip_image_metadata_inner(
            &rt,
            PrivacyStripImageMetadataRequest {
                image_b64: huge_b64,
            },
        )
        .expect_err("oversized image rejected");
        assert_eq!(big_img.code, IpcErrorCode::ValidationFailed);
        assert!(big_img
            .detail
            .as_deref()
            .unwrap_or("")
            .contains("PRIVACY_PAYLOAD_TOO_LARGE"));

        let ok_svg = privacy_apply_watermark_inner(
            &rt,
            PrivacyApplyWatermarkRequest {
                text: "KYC ONLY".to_string(),
                output_format: WatermarkOutputFormat::Svg,
                image_b64: None,
                overlay_png_b64: None,
                width: Some(120),
                height: Some(80),
            },
        )
        .expect("svg watermark succeeds when unlocked and balanced");
        assert!(ok_svg.svg.as_deref().unwrap_or("").contains("<svg"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shamir_recover_accepts_paper_card_and_base64_and_rejects_invalid() {
        let secret = (0u8..32).map(|i| i.wrapping_mul(11).wrapping_add(3)).collect::<Vec<_>>();
        let shares = shamir::split_secret(&secret, 2, 3, "vault_cmd_recover").unwrap();
        let card_a = shamir::share_to_paper_card(&shares[0]).unwrap();
        let card_b = shamir::share_to_paper_card(&shares[1]).unwrap();
        let parsed_a = decode_shamir_share_input(&format!("\u{feff}\n  {card_a}\n\n")).unwrap();
        let parsed_b = decode_shamir_share_input(&card_b).unwrap();
        assert_eq!(parsed_a, shares[0]);
        assert_eq!(parsed_b, shares[1]);
        let recovered = shamir::combine_shares(&[parsed_a, parsed_b]).unwrap();
        assert_eq!(&recovered[..], &secret[..]);

        let b64 = BASE64_STD.encode(shamir::encode_share(&shares[2]).unwrap());
        assert_eq!(decode_shamir_share_input(&b64).unwrap(), shares[2]);

        let err = decode_shamir_share_input("not-valid-base64!!!").unwrap_err();
        assert_eq!(err.code, IpcErrorCode::ValidationFailed);
        let tampered = card_a.replace("threshold: 2", "threshold: 3");
        let err = decode_shamir_share_input(&tampered).unwrap_err();
        assert!(err
            .detail
            .unwrap_or_default()
            .contains("SHAMIR_PAPER_CARD_MISMATCH"));
    }

    #[test]
    fn watermark_bin_spawn_blocking_and_statement_parse_gates() {
        let (dir, rt) = temp_runtime("bin_parse", true);
        set_masking_mode_for_test(V6MaskingMode::Balanced);

        // 1) 二进制水印输出：spawn_blocking 异步路径 + 零 Base64 Response 载荷（PNG 魔数）
        let base_rgba = vec![240u8; 16 * 12 * 4];
        let base_png = privacy_toolbox::encode_png_rgba(16, 12, &base_rgba).unwrap();
        let mut overlay_rgba = vec![0u8; 16 * 12 * 4];
        for i in 0..(16 * 12) {
            overlay_rgba[i * 4] = 20;
            overlay_rgba[i * 4 + 1] = 20;
            overlay_rgba[i * 4 + 2] = 20;
            overlay_rgba[i * 4 + 3] = if i % 5 == 0 { 140 } else { 0 };
        }
        let overlay_png = privacy_toolbox::encode_png_rgba(16, 12, &overlay_rgba).unwrap();
        let bin_req = PrivacyApplyWatermarkRequest {
            text: "仅供核验".to_string(),
            width: None,
            height: None,
            image_b64: Some(BASE64_STD.encode(&base_png)),
            overlay_png_b64: Some(BASE64_STD.encode(&overlay_png)),
            output_format: WatermarkOutputFormat::Png,
        };
        let bin_bytes = tauri::async_runtime::block_on(tauri::async_runtime::spawn_blocking(
            move || privacy_apply_watermark_bin_core(bin_req),
        ))
        .expect("join")
        .expect("bin watermark");
        assert_eq!(&bin_bytes[..8], b"\x89PNG\r\n\x1a\n");
        let (bw, bh, brgba) = privacy_toolbox::decode_png_rgba(&bin_bytes).unwrap();
        assert_eq!((bw, bh), (16, 12));
        assert_ne!(brgba, base_rgba, "水印必须不可逆改变像素");

        let svg_bin = privacy_apply_watermark_bin_core(PrivacyApplyWatermarkRequest {
            text: "KYC".to_string(),
            width: Some(64),
            height: Some(48),
            image_b64: None,
            overlay_png_b64: None,
            output_format: WatermarkOutputFormat::Svg,
        })
        .expect_err("bin 输出拒绝 SVG");
        assert_eq!(svg_bin.code, IpcErrorCode::ValidationFailed);
        assert!(svg_bin
            .detail
            .as_deref()
            .unwrap_or("")
            .contains("PRIVACY_BIN_FORMAT_UNSUPPORTED"));

        // 同步兼容包装仍返回 Base64 PNG
        let legacy = privacy_apply_watermark_inner(
            &rt,
            PrivacyApplyWatermarkRequest {
                text: "仅供核验".to_string(),
                width: None,
                height: None,
                image_b64: Some(BASE64_STD.encode(&base_png)),
                overlay_png_b64: Some(BASE64_STD.encode(&overlay_png)),
                output_format: WatermarkOutputFormat::Png,
            },
        )
        .expect("legacy b64 watermark");
        assert!(legacy.output_b64.as_deref().unwrap_or("").len() > 32);

        // 2) 锁屏态 & 全防窥态硬拒对账单解析
        let ofx = "OFXHEADER:100\n<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>USD\n\
<BANKTRANLIST>\n\
<STMTTRN><TRNTYPE>DEBIT<DTPOSTED>20260110<TRNAMT>-9.99<FITID>A1<NAME>ACME CLOUD</STMTTRN>\n\
<STMTTRN><TRNTYPE>DEBIT<DTPOSTED>20260210<TRNAMT>-9.99<FITID>A2<NAME>ACME CLOUD</STMTTRN>\n\
</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>";
        let parse_req = LedgerParseStatementRequest {
            content_b64: BASE64_STD.encode(ofx.as_bytes()),
            filename: Some("demo.ofx".to_string()),
            currency_hint: None,
        };
        let (locked_dir, locked_rt) = temp_runtime("parse_locked", false);
        let locked_err =
            ledger_parse_statement_inner(&locked_rt, parse_req.clone()).expect_err("locked reject");
        assert_eq!(locked_err.code, IpcErrorCode::CryptoLocked);
        let _ = std::fs::remove_dir_all(&locked_dir);

        set_masking_mode_for_test(V6MaskingMode::Full);
        let masked_err = ledger_parse_statement_inner(&rt, parse_req.clone())
            .expect_err("full mask reject");
        assert_eq!(masked_err.code, IpcErrorCode::ValidationFailed);
        assert!(masked_err
            .detail
            .as_deref()
            .unwrap_or("")
            .contains("PRIVACY_MASK_BLOCKED"));

        set_masking_mode_for_test(V6MaskingMode::Balanced);
        let parsed = ledger_parse_statement_inner(&rt, parse_req.clone()).expect("parse ok");
        assert_eq!(parsed.format, "ofx");
        assert_eq!(parsed.transaction_count, 2);
        assert_eq!(parsed.recurring_candidates.len(), 1);
        assert_eq!(parsed.recurring_candidates[0].inferred_cycle, "monthly");
        assert_eq!(parsed.totals_by_currency.get("USD"), Some(&1998));

        // spawn_blocking 异步核心路径
        let async_parsed = tauri::async_runtime::block_on(tauri::async_runtime::spawn_blocking(
            move || ledger_parse_statement_core(parse_req, Vec::new()),
        ))
        .expect("join")
        .expect("async parse");
        assert_eq!(async_parsed.transaction_count, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
