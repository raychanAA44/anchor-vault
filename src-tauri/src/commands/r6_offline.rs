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
use crate::core::{privacy_toolbox, shamir, share_group, spend_guard, travel_mode};
use crate::ipc::{
    IpcError, IpcErrorCode, PrivacyApplyWatermarkRequest, PrivacyApplyWatermarkResponse,
    PrivacyDecodeSdJwtRequest, PrivacyDecodeSdJwtResponse, PrivacyStripImageMetadataRequest,
    PrivacyStripImageMetadataResponse, SdJwtDisclosureDto, ShamirRecoverRequest,
    ShamirRecoverResponse, ShamirShareDto, ShamirSplitRequest, ShamirSplitResponse,
    ShareGroupCreateRequest, ShareGroupCreateResponse, ShareGroupMemberEnvelopeDto,
    ShareGroupMemberInput, ShareGroupRoleDto, ShareGroupRotateKeyRequest,
    ShareGroupRotateKeyResponse, SpendAuthorizationReceiptDto, SpendExecutionModeDto,
    SpendGuardGetLimitsResponse, SpendGuardLimitsDto, SpendGuardResolveRequest,
    SpendGuardResolveResponse, SpendGuardSetLimitsRequest, SpendGuardSetLimitsResponse,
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

fn require_unlocked(state: &VaultRuntime, action: &str) -> Result<(), IpcError> {
    if state.is_locked() {
        return Err(IpcError::crypto_locked(format!(
            "金库已锁定，禁止执行 {action}"
        )));
    }
    Ok(())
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
        let bytes = decode_b64(raw, "shares_b64")?;
        shares.push(shamir::decode_share(&bytes)?);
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
        crate::core::native_bridge::on_vault_locked();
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

// ---------------------------------------------------------------------------
// 本地证件隐私工具箱
// ---------------------------------------------------------------------------

#[tauri::command(rename_all = "snake_case")]
pub fn vault_privacy_strip_image_metadata(
    request: PrivacyStripImageMetadataRequest,
) -> Result<PrivacyStripImageMetadataResponse, IpcError> {
    let input = decode_b64(&request.image_b64, "image_b64")?;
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

#[tauri::command(rename_all = "snake_case")]
pub fn vault_privacy_apply_watermark(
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
            let (width, height, rgba, modified_pixels) =
                if let Some(image_b64) = request
                    .image_b64
                    .as_deref()
                    .filter(|value| !value.trim().is_empty())
                {
                    let input = decode_b64(image_b64, "image_b64")?;
                    if !input.starts_with(b"BM") {
                        return Err(IpcError {
                            code: IpcErrorCode::ValidationFailed,
                            message: "仅支持无压缩 BMP 图像作为水印输入".to_string(),
                            detail: Some("PRIVACY_BMP_UNSUPPORTED".to_string()),
                        });
                    }
                    let (width, height, mut rgba) = privacy_toolbox::decode_bmp_rgba(&input)?;
                    let modified =
                        privacy_toolbox::apply_diagonal_watermark_rgba(
                            width,
                            height,
                            &mut rgba,
                            &request.text,
                        )?;
                    (width, height, rgba, modified)
                } else {
                    let width = request
                        .width
                        .unwrap_or(privacy_toolbox::WATERMARK_DEFAULT_WIDTH);
                    let height = request
                        .height
                        .unwrap_or(privacy_toolbox::WATERMARK_DEFAULT_HEIGHT);
                    let (rgba, modified) =
                        privacy_toolbox::build_watermarked_canvas_rgba(width, height, &request.text)?;
                    (width, height, rgba, modified)
                };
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

#[tauri::command(rename_all = "snake_case")]
pub fn vault_privacy_decode_sd_jwt(
    request: PrivacyDecodeSdJwtRequest,
) -> Result<PrivacyDecodeSdJwtResponse, IpcError> {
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
