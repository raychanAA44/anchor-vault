//! Phase 3B · 导入向导 IPC 命令（7 条冻结契约）。

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Instant;

use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use tauri::State;
use zeroize::Zeroizing;

use crate::core::crypto::{self, PassphraseLevel};
use crate::core::import::{commit_rollback, disambiguate, parsers};
use crate::core::policy_engine;
use crate::core::storage::cold::ColdStore;
use crate::core::storage::sqlcipher::{repo, SqlCipherDb};
use crate::ipc::{
    ExportFailedImportCsvRequest, ExportFailedImportCsvResponse, ImportBatchStatus,
    ImportBatchSummaryDto, ImportCommitRequest, ImportCommitResponse, ImportPreviewRequest,
    ImportPreviewResponse, ImportProbeRequest, ImportProbeResponse,
    ImportRollbackBatchRequest, ImportRollbackBatchResponse, ImportSourceFormat,
    ListImportBatchesResponse, PlatformPolicyViewDto, WriteImportTemplateRequest,
    WriteImportTemplateResponse, IpcError,
};
use crate::runtime::VaultRuntime;

use super::refresh_index;

fn require_import_allowed(state: &VaultRuntime) -> Result<(), IpcError> {
    state.with_session(|_| Ok(()))?;
    if crate::commands::v6::current_masking_mode() == crate::commands::v6::V6MaskingMode::Full {
        return Err(IpcError {
            code: crate::ipc::IpcErrorCode::ValidationFailed,
            message: "全防窥模式下禁止读取或解析外部导入文件，请先解除防窥".to_string(),
            detail: Some("PRIVACY_MASK_BLOCKED".to_string()),
        });
    }
    Ok(())
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_import_probe_file(
    state: State<'_, VaultRuntime>,
    mut request: ImportProbeRequest,
) -> Result<ImportProbeResponse, IpcError> {
    require_import_allowed(state.inner())?;
    let data_dir = state.data_dir().to_path_buf();
    let passphrase = request.passphrase.take().map(Zeroizing::new);
    let key_file_path = request.key_file_path.take().map(Zeroizing::new);
    parsers::probe_file(
        &request.file_path,
        request.format_hint,
        &data_dir,
        passphrase.as_ref().map(|value| value.as_str()),
        key_file_path.as_ref().map(|value| value.as_str()),
    )
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_import_preview(
    state: State<'_, VaultRuntime>,
    mut request: ImportPreviewRequest,
) -> Result<ImportPreviewResponse, IpcError> {
    require_import_allowed(state.inner())?;
    let data_dir = state.data_dir().to_path_buf();
    let passphrase = request.passphrase.take().map(Zeroizing::new);
    let key_file_path = request.key_file_path.take().map(Zeroizing::new);
    let parsed = parsers::parse_import_with_credentials(
        &request.file_path,
        request.format,
        &request.column_mappings,
        &data_dir,
        passphrase.as_ref().map(|value| value.as_str()),
        key_file_path.as_ref().map(|value| value.as_str()),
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
    mut request: ImportCommitRequest,
) -> Result<ImportCommitResponse, IpcError> {
    require_import_allowed(state.inner())?;
    let data_dir = state.data_dir().to_path_buf();
    let passphrase = request.passphrase.take().map(Zeroizing::new);
    let key_file_path = request.key_file_path.take().map(Zeroizing::new);
    let parsed = parsers::parse_import_with_credentials(
        &request.file_path,
        request.format,
        &request.column_mappings,
        &data_dir,
        passphrase.as_ref().map(|value| value.as_str()),
        key_file_path.as_ref().map(|value| value.as_str()),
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

/// PRD-V1-DAY1-BE 支撑 2：导入后实时资产诊断与 2026 政策成网聚合请求。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportDay1DiagnosisRequest {
    /// 可选：指定导入批次 ID；缺省时自动取最近一次已提交的导入批次。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_id: Option<String>,
}

/// 命中常见付费服务域名的只读线索（绝不自动写入 subscriptions 表）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportDay1PaidClueDto {
    pub domain: String,
    pub matched_entity_count: u64,
    pub entity_ids: Vec<String>,
}

/// 命中的 2026 平台政策聚合条目。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportDay1PolicyHitDto {
    pub platform_id: String,
    pub display_name: String,
    pub matched_entity_count: u64,
    pub high_risk: bool,
    pub risk_reasons: Vec<String>,
}

/// 导入首日诊断摘要（100% 源自本地真实落盘数据，纯离线、零假订阅写入）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportDay1DiagnosisResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_id: Option<String>,
    pub total_imported: u64,
    pub policy_matched_count: u64,
    pub high_risk_platform_count: u64,
    pub weak_password_count: u64,
    pub reused_password_count: u64,
    pub reused_password_groups: u64,
    pub paid_service_clue_count: u64,
    pub paid_service_domains: Vec<ImportDay1PaidClueDto>,
    pub policy_hits: Vec<ImportDay1PolicyHitDto>,
    pub elapsed_ms: u64,
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_import_day1_diagnosis(
    state: State<'_, VaultRuntime>,
    request: Option<ImportDay1DiagnosisRequest>,
) -> Result<ImportDay1DiagnosisResponse, IpcError> {
    let batch_id = request.and_then(|r| r.batch_id);
    state.with_session(|session| {
        compute_import_day1_diagnosis(
            &session.db,
            &session.cold,
            batch_id.as_deref(),
            now_millis(),
        )
    })
}

const PAID_SERVICE_DOMAINS: &[&str] = &[
    "openai.com",
    "chatgpt.com",
    "anthropic.com",
    "claude.ai",
    "github.com",
    "netflix.com",
    "spotify.com",
    "apple.com",
    "icloud.com",
    "aws.amazon.com",
    "cloudflare.com",
    "vercel.com",
    "cursor.com",
    "jetbrains.com",
    "adobe.com",
    "microsoft.com",
    "notion.so",
    "figma.com",
    "1password.com",
    "dropbox.com",
    "digitalocean.com",
    "hetzner.com",
    "vultr.com",
    "linode.com",
    "stripe.com",
    "youtube.com",
    "x.com",
    "midjourney.com",
    "perplexity.ai",
    "linear.app",
    "slack.com",
    "zoom.us",
    "canva.com",
    "google.com",
    "oracle.com",
    "fly.io",
    "supabase.com",
    "render.com",
];

fn normalize_domain_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return None;
    }
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(&trimmed);
    let host_port = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    let host = host_port
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(host_port)
        .split(':')
        .next()
        .unwrap_or("")
        .trim_start_matches("www.")
        .trim_matches('.');
    if host.is_empty() || !host.contains('.') {
        return None;
    }
    Some(host.to_string())
}

fn domain_matches_suffix(candidate: &str, rule_domain: &str) -> bool {
    let rule = rule_domain.trim().to_ascii_lowercase();
    let rule = rule.trim_start_matches("www.");
    candidate == rule || candidate.ends_with(&format!(".{rule}"))
}

fn extract_entity_domains_and_names(
    display_name: &str,
    attributes_json: &str,
) -> (Vec<String>, Vec<String>) {
    let mut domains = BTreeSet::new();
    let mut names = Vec::new();
    if !display_name.trim().is_empty() {
        names.push(display_name.trim().to_ascii_lowercase());
        if let Some(d) = normalize_domain_token(display_name) {
            domains.insert(d);
        }
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(attributes_json) {
        if let Some(obj) = val.as_object() {
            for key in [
                "domain",
                "platform_domain",
                "url",
                "login_url",
                "website",
                "issuer",
                "provider",
                "platform",
                "service",
            ] {
                if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
                    if let Some(d) = normalize_domain_token(s) {
                        domains.insert(d);
                    }
                    let lowered = s.trim().to_ascii_lowercase();
                    if !lowered.is_empty() {
                        names.push(lowered);
                    }
                }
            }
            if let Some(urls) = obj.get("urls").and_then(|v| v.as_array()) {
                for item in urls {
                    if let Some(s) = item.as_str() {
                        if let Some(d) = normalize_domain_token(s) {
                            domains.insert(d);
                        }
                    }
                }
            }
        }
    }
    (domains.into_iter().collect(), names)
}

fn match_policy<'a>(
    policies: &'a [PlatformPolicyViewDto],
    domains: &[String],
    names: &[String],
) -> Option<&'a PlatformPolicyViewDto> {
    for policy in policies {
        for cand in domains {
            if policy
                .domains
                .iter()
                .any(|pd| domain_matches_suffix(cand, pd))
            {
                return Some(policy);
            }
        }
    }
    for policy in policies {
        let pid = policy.platform_id.to_ascii_lowercase();
        let pname = policy.display_name.to_ascii_lowercase();
        for name in names {
            if name == &pid || name == &pname {
                return Some(policy);
            }
        }
    }
    None
}

fn policy_high_risk_reasons(policy: &PlatformPolicyViewDto) -> Vec<String> {
    let mut reasons = Vec::new();
    if let Some(mfa) = policy
        .merged_fact
        .get("mfa_policy")
        .and_then(|v| v.as_str())
    {
        if mfa.starts_with("mandatory") {
            reasons.push(format!("强制 2FA/MFA（{mfa}）"));
        }
    }
    if let Some(af) = policy
        .merged_fact
        .get("anti_fraud_notes")
        .and_then(|v| v.as_str())
    {
        let trimmed = af.trim();
        if !trimmed.is_empty() {
            reasons.push(trimmed.to_string());
        }
    }
    reasons
}

fn extract_batch_entity_ids(pre_images_json: &str, post_versions_json: &str) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(pre_images_json) {
        if let Some(arr) = val.get("created_entities").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(id) = item.get("entity_id").and_then(|v| v.as_str()) {
                    ids.insert(id.to_string());
                }
            }
        }
        if let Some(arr) = val.get("updated").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(id) = item.get("entity_id").and_then(|v| v.as_str()) {
                    ids.insert(id.to_string());
                }
            }
        }
    }
    if ids.is_empty() {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(post_versions_json) {
            if let Some(map) = val.get("entities").and_then(|v| v.as_object()) {
                for k in map.keys() {
                    ids.insert(k.clone());
                }
            } else if let Some(map) = val.as_object() {
                for k in map.keys() {
                    ids.insert(k.clone());
                }
            }
        }
    }
    ids
}

/// 纯离线、只读聚合导入批次首日诊断事实（绝不写入 subscriptions 表）。
pub(crate) fn compute_import_day1_diagnosis(
    db: &SqlCipherDb,
    cold: &ColdStore,
    batch_id: Option<&str>,
    now_ms: i64,
) -> Result<ImportDay1DiagnosisResponse, IpcError> {
    let started = Instant::now();
    let conn = db.conn();

    // 1. 定位目标导入批次（显式 batch_id 或最近一次 committed 批次）
    let batch_row: Option<(String, String, String)> = match batch_id {
        Some(bid) => conn
            .query_row(
                "SELECT id, pre_images_json, post_versions_json \
                 FROM import_batches WHERE id = ?1 LIMIT 1;",
                params![bid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| IpcError::storage(format!("查询导入批次失败: {e}")))?,
        None => conn
            .query_row(
                "SELECT id, pre_images_json, post_versions_json \
                 FROM import_batches WHERE status != 'rolled_back' \
                 ORDER BY created_at DESC LIMIT 1;",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| IpcError::storage(format!("查询最近导入批次失败: {e}")))?,
    };

    let (resolved_batch_id, target_ids): (Option<String>, BTreeSet<String>) = match batch_row {
        Some((bid, pre_json, post_json)) => {
            (Some(bid), extract_batch_entity_ids(&pre_json, &post_json))
        }
        None => (None, BTreeSet::new()),
    };

    if target_ids.is_empty() {
        return Ok(ImportDay1DiagnosisResponse {
            batch_id: resolved_batch_id,
            total_imported: 0,
            policy_matched_count: 0,
            high_risk_platform_count: 0,
            weak_password_count: 0,
            reused_password_count: 0,
            reused_password_groups: 0,
            paid_service_clue_count: 0,
            paid_service_domains: Vec::new(),
            policy_hits: Vec::new(),
            elapsed_ms: started.elapsed().as_millis() as u64,
        });
    }

    // 2. 加载离线 2026 平台政策基线（零出网）
    policy_engine::ensure_baseline_seeded(db, now_ms)?;
    let policies = policy_engine::list_policies(db, now_ms)?;

    // 3. 查询全库当前有效密码指纹，用于确定性复用检测
    let mut hmac_to_entities: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut entity_current_blobs: HashMap<String, (String, String)> = HashMap::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT pf.entity_id, pf.hmac_hex, pf.cold_blob_id \
                 FROM password_fingerprints pf \
                 INNER JOIN entities e ON e.id = pf.entity_id \
                 WHERE pf.source_kind = 'entity_current' AND e.archived_at IS NULL;",
            )
            .map_err(|e| IpcError::storage(format!("读取密码指纹失败: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(|e| IpcError::storage(format!("遍历密码指纹失败: {e}")))?;
        for row in rows.flatten() {
            let (eid, hmac_hex, blob_id) = row;
            hmac_to_entities
                .entry(hmac_hex.clone())
                .or_default()
                .insert(eid.clone());
            if target_ids.contains(&eid) {
                entity_current_blobs.insert(eid, (hmac_hex, blob_id));
            }
        }
    }

    // 4. 加载目标批次中真实落盘的未归档实体
    let mut entities: Vec<(String, String, String)> = Vec::with_capacity(target_ids.len());
    {
        let mut stmt = conn
            .prepare(
                "SELECT id, display_name, attributes_json \
                 FROM entities WHERE archived_at IS NULL;",
            )
            .map_err(|e| IpcError::storage(format!("读取导入实体失败: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(|e| IpcError::storage(format!("遍历导入实体失败: {e}")))?;
        for row in rows.flatten() {
            if target_ids.contains(&row.0) {
                entities.push(row);
            }
        }
    }

    let mut policy_matched_count = 0u64;
    let mut high_risk_platform_count = 0u64;
    let mut weak_password_count = 0u64;
    let mut reused_password_count = 0u64;
    let mut reused_hmacs_hit: BTreeSet<String> = BTreeSet::new();
    let mut policy_hit_map: BTreeMap<String, ImportDay1PolicyHitDto> = BTreeMap::new();
    let mut paid_clue_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut paid_clue_entities: BTreeSet<String> = BTreeSet::new();

    for (entity_id, display_name, attributes_json) in &entities {
        let (domains, names) = extract_entity_domains_and_names(display_name, attributes_json);

        // 4a. 政策引擎匹配 + 强风控平台统计
        let matched_policy = match_policy(&policies, &domains, &names);
        if let Some(policy) = matched_policy {
            policy_matched_count += 1;
            let reasons = policy_high_risk_reasons(policy);
            let is_high_risk = !reasons.is_empty();
            if is_high_risk {
                high_risk_platform_count += 1;
            }
            let entry = policy_hit_map
                .entry(policy.platform_id.clone())
                .or_insert_with(|| ImportDay1PolicyHitDto {
                    platform_id: policy.platform_id.clone(),
                    display_name: policy.display_name.clone(),
                    matched_entity_count: 0,
                    high_risk: is_high_risk,
                    risk_reasons: reasons,
                });
            entry.matched_entity_count += 1;
        }

        // 4b. 密码复用与弱口令确定性检测（明文仅在 Zeroizing 局部缓冲中短暂评估）
        if let Some((hmac_hex, blob_id)) = entity_current_blobs.get(entity_id) {
            if hmac_to_entities
                .get(hmac_hex)
                .map(|owners| owners.len() > 1)
                .unwrap_or(false)
            {
                reused_password_count += 1;
                reused_hmacs_hit.insert(hmac_hex.clone());
            }
            if let Ok(raw_bytes) = cold.get(blob_id) {
                let secret_bytes = Zeroizing::new(raw_bytes);
                if let Ok(secret_str) = std::str::from_utf8(&secret_bytes) {
                    let assessment = crypto::assess_passphrase(secret_str);
                    if assessment.level == PassphraseLevel::Weak || !assessment.meets_minimum {
                        weak_password_count += 1;
                    }
                }
            }
        }

        // 4c. 常见付费服务域名线索（纯只读线索，严禁自动写 subscriptions 表）
        let mut matched_paid_domain: Option<String> = None;
        for cand in &domains {
            if let Some(known) = PAID_SERVICE_DOMAINS
                .iter()
                .find(|known| domain_matches_suffix(cand, known))
            {
                matched_paid_domain = Some((*known).to_string());
                break;
            }
        }
        if matched_paid_domain.is_none() {
            if let Some(policy) = matched_policy {
                let has_billing = policy
                    .merged_fact
                    .get("billing_policy")
                    .and_then(|v| v.as_str())
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false);
                if has_billing {
                    if let Some(first_domain) = policy.domains.first() {
                        matched_paid_domain = Some(first_domain.clone());
                    }
                }
            }
        }
        if let Some(paid_domain) = matched_paid_domain {
            paid_clue_entities.insert(entity_id.clone());
            paid_clue_map
                .entry(paid_domain)
                .or_default()
                .push(entity_id.clone());
        }
    }

    let paid_service_domains: Vec<ImportDay1PaidClueDto> = paid_clue_map
        .into_iter()
        .map(|(domain, entity_ids)| ImportDay1PaidClueDto {
            domain,
            matched_entity_count: entity_ids.len() as u64,
            entity_ids,
        })
        .collect();

    let mut policy_hits: Vec<ImportDay1PolicyHitDto> = policy_hit_map.into_values().collect();
    policy_hits.sort_by(|a, b| {
        b.matched_entity_count
            .cmp(&a.matched_entity_count)
            .then_with(|| a.platform_id.cmp(&b.platform_id))
    });

    Ok(ImportDay1DiagnosisResponse {
        batch_id: resolved_batch_id,
        total_imported: entities.len() as u64,
        policy_matched_count,
        high_risk_platform_count,
        weak_password_count,
        reused_password_count,
        reused_password_groups: reused_hmacs_hit.len() as u64,
        paid_service_clue_count: paid_clue_entities.len() as u64,
        paid_service_domains,
        policy_hits,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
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
        "keepass_kdbx" => ImportSourceFormat::KeepassKdbx,
        "proton_pass_json" => ImportSourceFormat::ProtonPassJson,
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

#[cfg(test)]
mod day1_diagnosis_tests {
    use super::*;
    use crate::commands::ensure_default_primary_profile;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TestTempDir(PathBuf);
    impl TestTempDir {
        fn new(tag: &str) -> Self {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "anchor_vault_day1_{tag}_{}_{seq}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }
    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn default_primary_profile_auto_ready_on_cold_start_db() {
        let dir = TestTempDir::new("profile");
        let db_path = dir.path().join("vault.db");
        let key = [0x42u8; 32];
        let mut db = SqlCipherDb::open(&db_path, &key).expect("open db");
        db.initialize().expect("init migrations");

        // 冷启建库后 profiles 表为空；调用 ensure_default_primary_profile 必须自动创建唯一默认主档案
        let first_id =
            ensure_default_primary_profile(db.conn()).expect("ensure default profile");
        let second_id =
            ensure_default_primary_profile(db.conn()).expect("idempotent ensure");
        assert_eq!(first_id, second_id);

        let default_count: i64 = db
            .conn()
            .query_row(
                "SELECT COUNT(1) FROM profiles WHERE deleted_at IS NULL AND is_default = 1;",
                [],
                |r| r.get(0),
            )
            .expect("count default profiles");
        assert_eq!(default_count, 1);

        let active_id: Option<String> = db
            .conn()
            .query_row(
                "SELECT active_profile_id FROM vault_settings WHERE id = 1;",
                [],
                |r| r.get(0),
            )
            .expect("active_profile_id");
        assert_eq!(active_id.as_deref(), Some(first_id.as_str()));
    }

    #[test]
    fn import_day1_diagnosis_120_mixed_entities_under_2s_and_zero_fake_subscriptions() {
        let dir = TestTempDir::new("diagnosis_120");
        let db_path = dir.path().join("vault.db");
        let db_key = [0x24u8; 32];
        let cold_key = [0x55u8; 32];
        let mut db = SqlCipherDb::open(&db_path, &db_key).expect("open db");
        db.initialize().expect("init migrations");
        let cold = ColdStore::new(dir.path(), cold_key).expect("cold store");

        let now = 1_750_000_000_000i64;
        let mut created_entries = Vec::new();
        let hmac_key = [0x99u8; 32];

        // 构造 120 条真实混合导入数据：
        // - 0..30: openai.com (命中 2026 政策 + 付费域名 + 弱密码 "123456" 且复用)
        // - 30..60: github.com (命中 2026 政策 + 付费域名 + 强且唯一密码)
        // - 60..80: netflix.com (非政策基线但命中常见付费域名 + 强且唯一密码)
        // - 80..120: custom-site-N.example (无政策、无付费线索 + 强且唯一密码)
        let weak_reused_pwd = "123456";
        let weak_blob = cold
            .put(weak_reused_pwd.as_bytes(), Some("text/plain"))
            .expect("put weak blob");
        let weak_hmac = crypto::hmac_sha256_hex(&hmac_key, weak_reused_pwd.as_bytes());

        for i in 0..120usize {
            let eid = format!("ent_day1_{i:03}");
            let (name, domain, is_weak_reused) = if i < 30 {
                (format!("OpenAI Account {i}"), "https://platform.openai.com/login", true)
            } else if i < 60 {
                (format!("GitHub Dev {i}"), "https://github.com/login", false)
            } else if i < 80 {
                (format!("Netflix Family {i}"), "https://www.netflix.com/browse", false)
            } else {
                (format!("Internal Tool {i}"), "https://intranet.local-example.test", false)
            };

            let attrs = serde_json::json!({
                "domain": domain,
                "username": format!("user{i}@example.com"),
            })
            .to_string();

            db.conn()
                .execute(
                    "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at) \
                     VALUES (?1, 'platform_account', ?2, 'normal', ?3, ?4, ?4);",
                    params![eid, name, attrs, now],
                )
                .expect("insert entity");

            let (blob_id, hmac_hex) = if is_weak_reused {
                (weak_blob.blob_id.clone(), weak_hmac.clone())
            } else {
                let strong_pwd = format!("Str0ng!Vault#Key-{i:04}-XyZ");
                let blob = cold
                    .put(strong_pwd.as_bytes(), Some("text/plain"))
                    .expect("put strong blob");
                let hmac = crypto::hmac_sha256_hex(&hmac_key, strong_pwd.as_bytes());
                (blob.blob_id, hmac)
            };

            db.conn()
                .execute(
                    "INSERT INTO password_fingerprints (id, entity_id, source_kind, cold_blob_id, hmac_hex, hmac_version, created_at) \
                     VALUES (?1, ?2, 'entity_current', ?3, ?4, 'password-hmac/v1', ?5);",
                    params![format!("pf_{i:03}"), eid, blob_id, hmac_hex, now],
                )
                .expect("insert fingerprint");

            created_entries.push(serde_json::json!({
                "entity_id": eid,
                "entity_type": "platform_account",
            }));
        }

        let pre_images = serde_json::json!({
            "created_entities": created_entries,
            "updated": [],
        })
        .to_string();

        db.conn()
            .execute(
                "INSERT INTO import_batches (id, source_format, created_at, status, summary_json, pre_images_json, post_versions_json) \
                 VALUES ('batch_day1_120', 'chrome_csv', ?1, 'committed', '{}', ?2, '{}');",
                params![now, pre_images],
            )
            .expect("insert import batch");

        let report = compute_import_day1_diagnosis(&db, &cold, Some("batch_day1_120"), now)
            .expect("compute day1 diagnosis");

        assert_eq!(report.batch_id.as_deref(), Some("batch_day1_120"));
        assert_eq!(report.total_imported, 120);
        assert_eq!(report.policy_matched_count, 60); // 30 OpenAI + 30 GitHub
        assert!(report.high_risk_platform_count >= 30);
        assert_eq!(report.weak_password_count, 30);
        assert_eq!(report.reused_password_count, 30);
        assert_eq!(report.reused_password_groups, 1);
        assert_eq!(report.paid_service_clue_count, 80); // 30 OpenAI + 30 GitHub + 20 Netflix
        assert!(
            report.elapsed_ms < 2000,
            "120 条诊断耗时必须 < 2000ms，实测 {}ms",
            report.elapsed_ms
        );

        // 红线验证：严禁私自向 subscriptions 表写入任何假订阅记录
        let sub_count: i64 = db
            .conn()
            .query_row("SELECT COUNT(1) FROM subscriptions;", [], |r| r.get(0))
            .expect("count subscriptions");
        assert_eq!(sub_count, 0, "导入诊断严禁私自写入 subscriptions");
    }

    #[test]
    fn aud_v26_36_import_gate_rejects_locked_and_full_mask_before_parsing() {
        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_aud_v26_36_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let locked_rt = VaultRuntime::new_locked(&dir, true);
        let err = require_import_allowed(&locked_rt).unwrap_err();
        assert_eq!(err.code, crate::ipc::IpcErrorCode::CryptoLocked);

        let keys = crate::VaultKeys::load_or_create_dev(&dir).expect("dev keys");
        let unlocked_rt = VaultRuntime::open_dev(&dir, keys).expect("open_dev");
        let prev_mode = crate::commands::v6::current_masking_mode();
        crate::commands::v6::set_masking_mode_for_test(crate::commands::v6::V6MaskingMode::Full);
        let full_err = require_import_allowed(&unlocked_rt).unwrap_err();
        crate::commands::v6::set_masking_mode_for_test(prev_mode);
        assert_eq!(full_err.code, crate::ipc::IpcErrorCode::ValidationFailed);
        assert_eq!(full_err.detail.as_deref(), Some("PRIVACY_MASK_BLOCKED"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
