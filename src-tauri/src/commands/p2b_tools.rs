//! Phase 2B 工具域命令：本地工具 / Ollama / 口令模板 / SSH / 扫盘 / 粉碎 / 粘贴。

use super::*;

// ---------------------------------------------------------------------------
// Phase 2A · 批 2：本地确定性引擎 / Ollama 探活 / 习惯公式与抗撞库
// ---------------------------------------------------------------------------

#[tauri::command(rename_all = "snake_case")]
pub fn vault_run_local_tool(
    state: State<'_, VaultRuntime>,
    request: LocalToolRequest,
) -> Result<LocalToolResponse, IpcError> {
    state.with_session(|session| {
        // 统一强制经独立脱敏气闸（airlock）净化本地工具参数，防止活跃 mail_otp 或密料回显至诊断输出。
        let mut sanitized_req = request.clone();
        if let Some(arg) = sanitized_req.argument.as_deref() {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            let active_otps = local_engine::airlock::collect_active_mail_otps(session, now_ms);
            let air = local_engine::airlock::sanitize_outbound(arg, &active_otps, &[] as &[&str]);
            sanitized_req.argument = Some(air.sanitized_text);
        }
        local_engine::run_local_tool(session, &sanitized_req)
    })
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_probe_ollama() -> Result<ProbeOllamaResponse, IpcError> {
    tauri::async_runtime::spawn_blocking(ollama::probe_ollama)
        .await
        .map_err(join_error)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn vault_run_console_command(
    state: State<'_, VaultRuntime>,
    request: ConsoleRunRequest,
) -> Result<ConsoleRunResponse, IpcError> {
    run_console_command_async(state.inner(), request, local_engine::DEFAULT_OLLAMA_PORT).await
}

/// WO-AG-02：先锁外探活（`/api/tags` 绝不进入 `with_session`），再三段式短锁预备 → 锁外多步工具循环 → epoch 核验提交。
pub(crate) async fn run_console_command_async(
    runtime: &VaultRuntime,
    request: ConsoleRunRequest,
    ollama_port: u16,
) -> Result<ConsoleRunResponse, IpcError> {
    let probe = tauri::async_runtime::spawn_blocking(move || ollama::probe_ollama_port(ollama_port))
        .await
        .map_err(join_error)?;
    local_engine::orchestrator::run_console_turn_with_probe(runtime, request, probe, ollama_port)
        .await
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
        let mut response = password_pattern::backfill_password_hmac(
            &session.db,
            &session.cold,
            &session.pwd_hmac,
        )?;
        response.receipt = Some(build_mutation_receipt(
            session,
            vec![MutationDomain::Risk, MutationDomain::Overview],
            Vec::new(),
            None,
        )?);
        Ok(response)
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

pub(crate) fn persist_generated_ssh_key(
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

        let (primary_entity_id, affected_entity_ids) = match entity.as_ref() {
            Some(entity) => (Some(entity.id.clone()), vec![entity.id.clone()]),
            None => (None, Vec::new()),
        };
        let receipt = Some(build_mutation_receipt(
            session,
            vec![
                MutationDomain::Entities,
                MutationDomain::Overview,
                MutationDomain::Graph,
                MutationDomain::Risk,
            ],
            affected_entity_ids,
            primary_entity_id,
        )?);
        Ok(GenerateSshKeyResponse {
            session_epoch: epoch,
            algorithm: generated.algorithm.clone(),
            public_key: generated.public_key,
            fingerprint: generated.fingerprint,
            private_key_ref: secret,
            entity,
            receipt,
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
            return Err(IpcError::validation_failed("目标实体不是 SSH 密钥"));
        };
        let secret = key
            .private_key_ref
            .as_ref()
            .ok_or_else(|| IpcError::validation_failed("SSH 密钥实体缺少 private_key_ref"))?;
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
        let receipt = Some(build_mutation_receipt(
            session,
            vec![MutationDomain::Staging],
            Vec::new(),
            None,
        )?);
        Ok(RemoveScanWhitelistRootResponse {
            root_id: request.root_id,
            removed,
            receipt,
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
    let output =
        tauri::async_runtime::spawn_blocking(move || shred_scanner::scan_roots(&roots, &root_ids))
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
            let finding_seed = format!("{}|{}", candidate.canonical_path, candidate.file_sha256);
            let finding_id = format!(
                "find_{}",
                &crypto::sha256_hex(finding_seed.as_bytes())[..16]
            );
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
            let (algorithm, public_key, fingerprint) = ssh_workshop::inspect_private_key(raw)
                .map_err(|_| IpcError::validation_failed("扫描命中的 SSH 私钥已无法解析"))?;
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
                return Err(IpcError::storage("冷块内容寻址 ID 与文件 SHA-256 不一致"));
            }
            let detected =
                shred_scanner::detect_credential(std::path::Path::new(&target), &verified.bytes)
                    .ok_or_else(|| IpcError::validation_failed("文件已不再是可识别的凭据格式"))?;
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
        let receipt = Some(build_mutation_receipt(
            session,
            vec![MutationDomain::Staging],
            Vec::new(),
            None,
        )?);
        Ok(StageScannedFilesResponse {
            proposal,
            staged_count,
            receipt,
        })
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_list_shred_receipts(
    state: State<'_, VaultRuntime>,
    query: ListShredReceiptsQuery,
) -> Result<Vec<ShredReceipt>, IpcError> {
    list_shred_receipts_with_state(state.inner(), query)
}

pub(crate) fn list_shred_receipts_with_state(
    state: &VaultRuntime,
    query: ListShredReceiptsQuery,
) -> Result<Vec<ShredReceipt>, IpcError> {
    state.with_session(|session| {
        repo::list_shred_receipts(&session.db, query.status).map_err(Into::into)
    })
}

pub(crate) fn claim_shred_receipt_for_execution(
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

    finalize_shred_execution(state.inner(), &receipt_id, epoch, &outcome)
}

pub(crate) fn finalize_shred_execution(
    state: &VaultRuntime,
    receipt_id: &str,
    epoch: u64,
    outcome: &Result<(), IpcError>,
) -> Result<ExecuteShredResponse, IpcError> {
    state.with_session_epoch(|session, current_epoch| {
        if current_epoch != epoch {
            return Err(IpcError::crypto_locked(
                "会话代次已变化（已锁定），已拒绝写回粉碎终态",
            ));
        }
        let now = crate::mail::parser::now_millis();
        let (status, error_message) = match outcome {
            Ok(()) => (ShredReceiptStatus::Shredded, None),
            Err(err) => (ShredReceiptStatus::ShredFailed, Some(err.message.clone())),
        };
        let receipt = repo::finish_shred_receipt(
            &session.db,
            receipt_id,
            status,
            error_message.as_deref(),
            now,
        )?;
        let mutation_receipt = Some(build_mutation_receipt(
            session,
            if receipt.status == ShredReceiptStatus::Shredded {
                vec![
                    MutationDomain::ShredReceipts,
                    MutationDomain::Entities,
                    MutationDomain::Overview,
                    MutationDomain::Graph,
                ]
            } else {
                vec![MutationDomain::ShredReceipts]
            },
            vec![receipt.entity_id.clone()],
            Some(receipt.entity_id.clone()),
        )?);
        Ok(ExecuteShredResponse {
            receipt,
            disclosure: shred_scanner::shred_disclosure(),
            mutation_receipt,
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
    Ok(outcome.to_response(state.session_epoch(), Some(slot_id), Some(expires_at)))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_commit_paste_slot(
    state: State<'_, VaultRuntime>,
    request: CommitPasteSlotRequest,
) -> Result<CommitPasteSlotResponse, IpcError> {
    commit_paste_slot_with_state(state.inner(), request)
}

pub(crate) fn commit_paste_slot_with_state(
    state: &VaultRuntime,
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
        let response = paste_compiler::commit_slot_with_pwd_hmac(
            &session.db,
            &session.cold,
            slot,
            &request,
            Some(&session.pwd_hmac),
        )?;
        if response.updated_entity.is_some() {
            refresh_index(session)?;
        }
        Ok(response)
    })
}

struct AppHandleSshAgentProvider {
    app: tauri::AppHandle,
}

impl crate::core::ssh_agent::SshAgentVaultProvider for AppHandleSshAgentProvider {
    fn is_unlocked(&self) -> bool {
        !self.app.state::<VaultRuntime>().is_locked()
    }

    fn list_identities(&self) -> Result<Vec<crate::core::ssh_agent::AgentIdentity>, IpcError> {
        let runtime = self.app.state::<VaultRuntime>();
        let provider = crate::core::ssh_agent::VaultRuntimeAgentProvider::new(runtime.inner());
        provider.list_identities()
    }

    fn sign_with_key_blob(
        &self,
        key_blob: &[u8],
        data: &[u8],
        flags: u32,
    ) -> Result<Vec<u8>, IpcError> {
        let runtime = self.app.state::<VaultRuntime>();
        super::assert_sensitive_action_allowed(runtime.inner(), "ssh_agent_sign")?;
        let provider = crate::core::ssh_agent::VaultRuntimeAgentProvider::new(runtime.inner());
        provider.sign_with_key_blob(key_blob, data, flags)
    }
}

fn validate_ssh_agent_enable_preconditions(runtime: &VaultRuntime) -> Result<(), IpcError> {
    if runtime.is_locked() {
        return Err(IpcError::crypto_locked(
            "金库已锁定，禁止启用本地 OS SSH Agent 服务",
        ));
    }
    super::assert_sensitive_action_allowed(runtime, "ssh_agent_enable")?;
    Ok(())
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_ssh_agent_status(state: State<'_, VaultRuntime>) -> crate::ipc::SshAgentStatusDto {
    crate::core::ssh_agent::global_ssh_agent_manager().status(state.is_locked())
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_ssh_agent_set_enabled(
    app: tauri::AppHandle,
    state: State<'_, VaultRuntime>,
    request: crate::ipc::SetSshAgentEnabledRequest,
) -> Result<crate::ipc::SshAgentStatusDto, IpcError> {
    let mgr = crate::core::ssh_agent::global_ssh_agent_manager();
    if request.enabled {
        validate_ssh_agent_enable_preconditions(state.inner())?;
        let provider = std::sync::Arc::new(AppHandleSshAgentProvider { app });
        mgr.start_with_endpoint(
            crate::core::ssh_agent::default_os_agent_endpoint(),
            provider,
        )?;
    } else {
        mgr.stop();
    }
    Ok(mgr.status(state.is_locked()))
}

#[cfg(test)]
mod ssh_agent_guard_tests {
    use super::*;
    use crate::core::storage::keys::VaultKeys;

    struct MaskingModeResetGuard;
    impl Drop for MaskingModeResetGuard {
        fn drop(&mut self) {
            let _ = super::super::set_masking_mode_inner(super::super::V6MaskingMode::Balanced);
        }
    }

    #[test]
    fn ssh_agent_enable_is_blocked_under_full_masking_mode() {
        let base = std::env::temp_dir().join(format!(
            "anchor_vault_ssh_guard_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&base);
        let keys = VaultKeys::load_or_create_dev(&base).unwrap();
        let runtime = VaultRuntime::open_dev(&base, keys).unwrap();

        let _reset_guard = MaskingModeResetGuard;
        super::super::set_masking_mode_inner(super::super::V6MaskingMode::Full)
            .expect("切换全防窥模式应成功");

        let err = validate_ssh_agent_enable_preconditions(&runtime).unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::ValidationFailed);
        assert!(
            err.detail
                .as_deref()
                .unwrap_or_default()
                .contains("PRIVACY_MASK_BLOCKED"),
            "detail 应包含 PRIVACY_MASK_BLOCKED，实际: {:?}",
            err.detail
        );

        runtime.lock();
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod console_three_phase_tests {
    use super::*;
    use crate::core::crypto::MasterKey;
    use crate::core::storage::keys::VaultKeys;
    use crate::runtime::VaultRuntime;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{mpsc, Arc, Mutex};
    use std::time::{Duration, Instant};

    fn wo_ag_01_dev_keys() -> VaultKeys {
        VaultKeys::from_root_key(&MasterKey::from_bytes([0x42u8; 32]), &[0x24u8; 16])
            .expect("vault keys")
    }

    fn wo_ag_01_make_unlocked_runtime(tag: &str) -> (std::path::PathBuf, VaultRuntime) {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-console-3phase-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let rt = VaultRuntime::open_dev(&dir, wo_ag_01_dev_keys()).expect("open_dev");
        (dir, rt)
    }

    /// WO-AG-01 P0-3 红队：Ollama `/api/chat` 在途挂起期间 `lock()` 必须快速回传；
    /// 锁屏后网络调用晚到返回，阶段 3 `with_session_epoch_checked` 必须拒绝（CryptoLocked）且零脏写入。
    #[test]
    fn wo_ag_01_p0_3_console_ollama_hang_releases_lock_and_late_result_writes_zero_rows() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (chat_started_tx, chat_started_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = Arc::new(Mutex::new(release_rx));

        let server = std::thread::spawn(move || {
            // 连接 1：锁外 probe GET /api/tags；连接 2：探活 GET /api/ps；连接 3：discover GET /api/tags；
            // 连接 4：lock-out POST /api/chat（收到请求后挂起，直到测试放行才回包）。
            for _ in 0..4 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req_buf: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 2048];
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            req_buf.extend_from_slice(&chunk[..n]);
                            if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let req_str = String::from_utf8_lossy(&req_buf).to_string();
                if req_str.starts_with("GET /api/tags") {
                    let body = r#"{"models":[{"name":"qwen2.5:7b"}]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.shutdown(std::net::Shutdown::Write);
                } else if req_str.starts_with("GET /api/ps") {
                    let body = r#"{"models":[]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.shutdown(std::net::Shutdown::Write);
                } else {
                    // /api/chat：已进入在途网络调用，通知测试线程后挂起等待放行。
                    let _ = chat_started_tx.send(());
                    let guard = release_rx.lock().unwrap();
                    let _ = guard.recv_timeout(Duration::from_secs(30));
                    drop(guard);
                    let body = r#"{"model":"qwen2.5:7b","message":{"role":"assistant","content":"LATE-REPLY-MUST-NOT-PERSIST"},"done":true}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.shutdown(std::net::Shutdown::Write);
                }
            }
        });

        let (dir, rt) = wo_ag_01_make_unlocked_runtime("hang");
        let rt = Arc::new(rt);
        let rt_thread = Arc::clone(&rt);
        let handle = std::thread::spawn(move || {
            tauri::async_runtime::block_on(run_console_command_async(
                &rt_thread,
                ConsoleRunRequest {
                    prompt: "请总结我当前的账号安全策略".to_string(),
                    session_id: None,
                    route_mode: Some("local".to_string()),
                    target_platform_name: None,
                    target_group_id: None,
                    current_slots: None,
                },
                port,
            ))
        });

        chat_started_rx
            .recv_timeout(Duration::from_secs(15))
            .expect("Ollama /api/chat 请求应到达 mock 并挂起");

        // 1) 会话锁探针：在途 /api/chat 挂起期间，会话锁必须立即可得（若持锁 I/O 此处会阻塞至超时）。
        let probe_started = Instant::now();
        rt.with_session(|_| Ok(())).expect("session probe during hang");
        let probe_elapsed = probe_started.elapsed();

        // 2) 完整 lock()：独立线程 + 超时收口，证明不被在途网络 I/O 阻塞。
        let (lock_tx, lock_rx) = mpsc::channel();
        let rt_lock = Arc::clone(&rt);
        std::thread::spawn(move || {
            let _ = lock_tx.send(rt_lock.lock());
        });
        let lock_started = Instant::now();
        let _lock_result = lock_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("lock() 必须在在途网络挂起期间快速返回");
        let lock_elapsed = lock_started.elapsed();
        eprintln!(
            "WO-AG-01 P0-3 console hang: session probe elapsed={probe_elapsed:?}, lock() elapsed={lock_elapsed:?}"
        );
        assert!(
            probe_elapsed < Duration::from_millis(100),
            "锁探针耗时 {probe_elapsed:?} 必须 <100ms（持锁网络 I/O 回归）"
        );
        assert!(
            lock_elapsed < Duration::from_millis(5000),
            "lock() 在挂起期间必须回传，实际 {lock_elapsed:?}"
        );

        // 3) 放行挂起的 /api/chat；worker 晚到返回后，阶段 3 必须因 epoch 变更被拒绝。
        release_tx.send(()).expect("release gated /api/chat");
        let res = handle.join().expect("console worker thread panicked");
        let err = res.expect_err("锁屏后在途推理晚到结果必须被阶段 3 拒绝");
        assert_eq!(err.code, crate::ipc::IpcErrorCode::CryptoLocked);
        drop(rt);

        // 4) 重新打开同一金库，核验零脏写入（ai_sessions / ai_messages / ai_traces 均 0 行）。
        let rt2 = VaultRuntime::open_dev(&dir, wo_ag_01_dev_keys()).expect("reopen_dev");
        let counts = rt2
            .with_session(|session| {
                let conn = session.db.conn();
                let count = |table: &str| -> i64 {
                    conn.query_row(&format!("SELECT COUNT(*) FROM {table};"), [], |row| {
                        row.get(0)
                    })
                    .unwrap()
                };
                Ok((
                    count("ai_sessions"),
                    count("ai_messages"),
                    count("ai_traces"),
                ))
            })
            .expect("count ai rows after lock");
        assert_eq!(
            counts,
            (0, 0, 0),
            "锁屏后在途推理晚到结果必须零脏写入（ai_sessions / ai_messages / ai_traces）"
        );
        drop(rt2);
        let _ = server.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// WO-AG-02 阶段 1 零 socket 红队：`/api/tags` 探活挂起发生在会话锁外，期间 `with_session`/`lock()` 均立即可得。
    #[test]
    fn wo_ag_02_phase1_probe_hang_does_not_hold_session_lock() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (probe_started_tx, probe_started_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req_buf = Vec::new();
                let mut chunk = [0u8; 2048];
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            req_buf.extend_from_slice(&chunk[..n]);
                            if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let req_str = String::from_utf8_lossy(&req_buf).to_string();
                assert!(req_str.starts_with("GET /api/tags"), "unexpected probe request: {req_str}");
                let _ = probe_started_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(15));
                let body = r#"{"models":[{"name":"qwen2.5:7b"}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
        });

        let (dir, rt) = wo_ag_01_make_unlocked_runtime("probe-hang");
        let rt = Arc::new(rt);
        let rt_thread = Arc::clone(&rt);
        let handle = std::thread::spawn(move || {
            tauri::async_runtime::block_on(run_console_command_async(
                &rt_thread,
                ConsoleRunRequest {
                    prompt: "请总结我当前的账号安全策略".to_string(),
                    session_id: None,
                    route_mode: Some("local".to_string()),
                    target_platform_name: None,
                    target_group_id: None,
                    current_slots: None,
                },
                port,
            ))
        });
        probe_started_rx
            .recv_timeout(Duration::from_secs(15))
            .expect("Ollama /api/tags probe request must reach mock while holding no session lock");

        let session_started = Instant::now();
        rt.with_session(|_| Ok(())).expect("with_session must be available while probe hangs");
        let session_elapsed = session_started.elapsed();
        assert!(session_elapsed < Duration::from_millis(100), "with_session blocked {session_elapsed:?}");

        let (lock_tx, lock_rx) = mpsc::channel();
        let rt_lock = Arc::clone(&rt);
        std::thread::spawn(move || {
            let _ = lock_tx.send(rt_lock.lock());
        });
        let lock_started = Instant::now();
        let _lock_result = lock_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("lock() must return immediately while /api/tags probe hangs");
        let lock_elapsed = lock_started.elapsed();
        assert!(lock_elapsed < Duration::from_secs(5), "lock() blocked {lock_elapsed:?}");
        let _ = release_tx.send(());
        let res = handle.join().expect("console worker thread panicked");
        let err = res.expect_err("锁屏后/prepare 阶段必须因会话代次变更被拒");
        assert_eq!(err.code, crate::ipc::IpcErrorCode::CryptoLocked);
        drop(rt);
        let _ = server.join();
        let rt2 = VaultRuntime::open_dev(&dir, wo_ag_01_dev_keys()).expect("reopen_dev");
        let counts: (i64, i64, i64) = rt2
            .with_session(|session| {
                let conn = session.db.conn();
                let count = |table: &str| -> i64 {
                    conn.query_row(&format!("SELECT COUNT(*) FROM {table};"), [], |row| row.get(0))
                        .unwrap()
                };
                Ok((count("ai_sessions"), count("ai_messages"), count("ai_traces")))
            })
            .expect("count after lock");
        assert_eq!(counts, (0, 0, 0));
        drop(rt2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
