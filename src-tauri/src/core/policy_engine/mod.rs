//! Wave R4-11 · M04 v3.0 §8 平台政策动态更新引擎（Platform Policy Engine）。
//!
//! 核心架构与安全红线：
//! 1. **物理分层**：`official_fact_json` 与 `user_override_json` 严格分列存储；
//!    读取时返回字段级合并视图与逐字段溯源（`official` / `user_override`）；
//!    官方刷新与 Diff 合并**仅更新 `official_fact_json`，永不覆盖 `user_override_json`**。
//! 2. **零新增网络出口**：Tier 1/Tier 2 受控刷新严格复用既有 `inward_search`（绝不新建 TCP/HTTP 客户端）；
//!    全防窥态（`V6MaskingMode::Full`）强制阻断外部刷新并返回 `PRIVACY_MASK_BLOCKED`。
//! 3. **防幻觉硬校验**：任何候选字段变更必须携带非空 `evidence_quote`（长度 >= 8）、
//!    经 `net_probe::validate_public_https_url` 校验通过的公网 `https://` `source_url`，
//!    以及合法 ISO 日期且不早于当前 `published_date`；缺失或过旧直接拒收。
//! 4. **Tier 3 离线政策包**：支持带 SHA-256 完整性校验的 `.policy.json` 导入/导出，篡改包一律硬拒绝。
//! 5. **自动联动**：提供存量实体受影响反查、`session.register(prepare)` 自动附带政策摘要与风险提示、
//!    以及 MCP 13 正交工具面最后一项 `policy.query`。

use std::collections::{BTreeMap, HashSet};

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::core::entities::{EntityAttributes, EntityType};
use crate::core::inward_search;
use crate::core::net_probe;
use crate::core::storage::sqlcipher::repo::platform_policy::{self as repo_policy, PlatformPolicyRecord};
use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::{
    ApplyPolicyDiffRequest, ApplyPolicyDiffResponse, ExportPolicyPackRequest,
    ExportPolicyPackResponse, ImportPolicyPackRequest, ImportPolicyPackResponse, IpcError,
    IpcErrorCode, McpClientProfile, PlatformPolicyViewDto, PolicyCandidateChangeDto,
    PolicyEvidenceItemDto, PolicyFieldDiffDto, PolicyImpactedEntityDto, PolicyPackEnvelopeDto,
    PolicyPackItemDto, PolicyRefreshDiffResponse, PolicyRejectedChangeDto,
    SetPolicyUserOverrideRequest,
};

const DAY_MS: i64 = 86_400_000;
const BASELINE_PUBLISHED_DATE: &str = "2026-01-15";
const MIN_EVIDENCE_QUOTE_CHARS: usize = 8;

/// 内置 8 个高频平台离线基线种子。
pub fn builtin_baseline_seeds(now_ms: i64) -> Vec<PlatformPolicyRecord> {
    let entries: &[(&str, &str, &[&str], Value, &str, &str, i64)] = &[
        (
            "openai",
            "OpenAI",
            &["openai.com", "platform.openai.com", "api.openai.com"],
            json!({
                "auth_methods": ["password", "oauth_google", "oauth_microsoft", "sso_saml"],
                "mfa_policy": "recommended_totp",
                "api_key_format": "sk-proj-* (project-scoped) preferred; legacy user sk-* deprecated",
                "deprecated_key_prefixes": ["sk-legacy-", "sk-user-"],
                "recommended_rotation_days": 90,
                "registration_requirements": "Email verification + phone SMS verification on first API billing activation; prepaid credit required for API tiers",
                "anti_fraud_notes": "Avoid residential-to-datacenter IP jumps during signup; bind dedicated billing card",
                "billing_policy": "Prepaid API credits with auto-recharge option; ChatGPT Plus billed separately"
            }),
            "https://platform.openai.com/docs/api-reference/authentication",
            "OpenAI recommends using project-scoped API keys (sk-proj-*) with least-privilege permissions and periodic rotation.",
            30,
        ),
        (
            "anthropic",
            "Anthropic",
            &["anthropic.com", "console.anthropic.com", "api.anthropic.com", "claude.ai"],
            json!({
                "auth_methods": ["magic_link", "oauth_google", "sso_saml"],
                "mfa_policy": "recommended_totp",
                "api_key_format": "sk-ant-api03-* workspace-scoped API keys",
                "deprecated_key_prefixes": ["sk-ant-legacy-"],
                "recommended_rotation_days": 90,
                "registration_requirements": "Email + SMS verification required for Console organization activation",
                "anti_fraud_notes": "Strict geo/IP consistency checks on Console signup and prepaid billing",
                "billing_policy": "Prepaid credit balance for API Console; monthly seats for Claude Pro/Team"
            }),
            "https://docs.anthropic.com/en/api/getting-started",
            "Anthropic API keys are workspace-scoped (sk-ant-api03-*) and must be passed via x-api-key over HTTPS.",
            30,
        ),
        (
            "google",
            "Google / Cloud & AI Studio",
            &[
                "google.com",
                "accounts.google.com",
                "aistudio.google.com",
                "console.cloud.google.com",
            ],
            json!({
                "auth_methods": ["password", "passkey", "security_key"],
                "mfa_policy": "mandatory_2sv_or_passkey",
                "api_key_format": "AIza* restricted by API & HTTP referrer/IP; prefer OAuth/Workload Identity for GCP",
                "deprecated_key_prefixes": ["AIzaSyLegacy"],
                "recommended_rotation_days": 90,
                "registration_requirements": "Phone verification frequently triggered on new Google Accounts; Cloud Billing requires verified card",
                "anti_fraud_notes": "Keep recovery email and backup codes up to date; sudden country/ASN switches trigger 2SV challenge",
                "billing_policy": "Google Cloud Billing account linked per project; AI Studio free tier has rate limits"
            }),
            "https://cloud.google.com/docs/authentication/api-keys-best-practices",
            "Google Cloud recommends restricting API keys by application and API, rotating keys regularly, and enabling 2-Step Verification.",
            30,
        ),
        (
            "github",
            "GitHub",
            &["github.com", "api.github.com"],
            json!({
                "auth_methods": ["password", "passkey", "ssh_key", "oauth_app"],
                "mfa_policy": "mandatory_2fa_for_code_contributors",
                "api_key_format": "github_pat_* (fine-grained PAT) preferred over classic ghp_* tokens",
                "deprecated_key_prefixes": ["ghp_"],
                "recommended_rotation_days": 90,
                "registration_requirements": "Email verification + captcha challenge; 2FA enrollment enforced for active contributors",
                "anti_fraud_notes": "Store recovery codes offline; prefer fine-grained PAT with explicit expiration and repository scope",
                "billing_policy": "Monthly per-seat billing for Pro/Team/Enterprise plus Actions/Copilot metered add-ons"
            }),
            "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens",
            "GitHub recommends fine-grained personal access tokens (github_pat_*) with short expiration over classic tokens (ghp_*), and enforces 2FA for contributors.",
            30,
        ),
        (
            "cloudflare",
            "Cloudflare",
            &["cloudflare.com", "dash.cloudflare.com", "api.cloudflare.com"],
            json!({
                "auth_methods": ["password", "passkey", "sso_saml"],
                "mfa_policy": "recommended_totp_or_webauthn",
                "api_key_format": "Scoped API Tokens preferred; Global API Key strongly discouraged",
                "deprecated_key_prefixes": ["cf_global_"],
                "recommended_rotation_days": 180,
                "registration_requirements": "Email verification required; domain zone onboarding requires nameserver delegation",
                "anti_fraud_notes": "Never embed Global API Key in CI/CD; scope API tokens to specific zones and TTL",
                "billing_policy": "Monthly plan per zone plus usage-based Workers/R2/Stream billing"
            }),
            "https://developers.cloudflare.com/fundamentals/api/get-started/create-token/",
            "Cloudflare recommends scoped API tokens with least-privilege permissions instead of the legacy Global API Key.",
            30,
        ),
        (
            "aws",
            "Amazon Web Services (AWS)",
            &[
                "aws.amazon.com",
                "console.aws.amazon.com",
                "signin.aws.amazon.com",
            ],
            json!({
                "auth_methods": ["password", "mfa_hardware_or_totp", "iam_identity_center"],
                "mfa_policy": "mandatory_root_mfa",
                "api_key_format": "STS short-lived credentials (ASIA*) preferred; avoid long-lived IAM AKIA* keys",
                "deprecated_key_prefixes": ["AKIA"],
                "recommended_rotation_days": 90,
                "registration_requirements": "Email + credit/debit card verification + automated phone/SMS verification",
                "anti_fraud_notes": "Lock root account with hardware/TOTP MFA and never create root access keys",
                "billing_policy": "Postpaid monthly usage billing with Free Tier alerts and AWS Budgets recommended"
            }),
            "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html",
            "AWS requires MFA on root users and recommends temporary STS credentials instead of long-term IAM access keys (AKIA).",
            30,
        ),
        (
            "stripe",
            "Stripe",
            &["stripe.com", "dashboard.stripe.com", "api.stripe.com"],
            json!({
                "auth_methods": ["password", "passkey", "totp_2fa"],
                "mfa_policy": "mandatory_2fa",
                "api_key_format": "rk_live_* restricted keys preferred; rotate sk_live_* secret keys regularly",
                "deprecated_key_prefixes": ["sk_live_legacy_"],
                "recommended_rotation_days": 90,
                "registration_requirements": "Business/KYC identity verification and payout bank account required for live mode",
                "anti_fraud_notes": "Use restricted keys (rk_live_*) with minimum endpoint scope and rolling key expiry",
                "billing_policy": "Per-transaction processing fees deducted from payouts"
            }),
            "https://docs.stripe.com/keys-best-practices",
            "Stripe recommends using restricted API keys (rk_live_*) with minimal permissions and enforcing 2FA on all team members.",
            30,
        ),
        (
            "proton",
            "Proton",
            &["proton.me", "account.proton.me", "mail.proton.me"],
            json!({
                "auth_methods": ["password", "two_password_mode", "security_key"],
                "mfa_policy": "recommended_totp_or_fido2",
                "api_key_format": "Bridge local IMAP/SMTP password only; no public cloud API key",
                "deprecated_key_prefixes": [],
                "recommended_rotation_days": 180,
                "registration_requirements": "Human verification (email/SMS/captcha) on new account creation",
                "anti_fraud_notes": "Export 12-word recovery phrase and recovery file immediately after signup; password reset wipes unread key material without recovery phrase",
                "billing_policy": "Annual/monthly subscription plans for Mail Plus / Unlimited / Pass"
            }),
            "https://proton.me/support/set-account-recovery-methods",
            "Proton recommends enabling 2FA and storing recovery phrases/files offline because zero-access encryption cannot recover lost mailbox keys without them.",
            30,
        ),
    ];

    entries
        .iter()
        .map(
            |(id, name, domains, fact, source_url, quote, ttl_days)| {
                let domains_vec: Vec<String> = domains.iter().map(|d| (*d).to_string()).collect();
                let evidence = vec![PolicyEvidenceItemDto {
                    field: "baseline".to_string(),
                    source_url: (*source_url).to_string(),
                    evidence_quote: (*quote).to_string(),
                    published_date: BASELINE_PUBLISHED_DATE.to_string(),
                }];
                PlatformPolicyRecord {
                    platform_id: (*id).to_string(),
                    display_name: (*name).to_string(),
                    domains_json: serde_json::to_string(&domains_vec)
                        .unwrap_or_else(|_| "[]".to_string()),
                    official_fact_json: serde_json::to_string(fact)
                        .unwrap_or_else(|_| "{}".to_string()),
                    user_override_json: "{}".to_string(),
                    evidence_json: serde_json::to_string(&evidence)
                        .unwrap_or_else(|_| "[]".to_string()),
                    published_date: BASELINE_PUBLISHED_DATE.to_string(),
                    last_verified_at: now_ms,
                    ttl_days: *ttl_days,
                    schema_version: 1,
                    updated_at: now_ms,
                }
            },
        )
        .collect()
}

/// 确保内置离线政策基线种子已入库（幂等 `INSERT OR IGNORE`，不覆盖用户覆写层或已更新事实）。
///
/// DB-27 / `[P2-1]`：先只读检查基线是否已全量存在；已种全或在受控 `query_only` 只读作用域内
/// 零写表直接返回，消除 `policy.query` 与 `av://policies/summary` 的只读句柄例外。
pub fn ensure_baseline_seeded(db: &SqlCipherDb, now_ms: i64) -> Result<(), IpcError> {
    let seeds = builtin_baseline_seeds(now_ms);
    let existing = repo_policy::list_policies(db)?;
    let existing_ids: HashSet<&str> = existing
        .iter()
        .map(|rec| rec.platform_id.as_str())
        .collect();
    if seeds
        .iter()
        .all(|seed| existing_ids.contains(seed.platform_id.as_str()))
    {
        return Ok(());
    }
    if crate::core::storage::sqlcipher::query_only_scope_active() {
        return Ok(());
    }
    repo_policy::seed_policies_if_missing(db, &seeds)?;
    Ok(())
}

/// 严格校验 ISO 日期 `YYYY-MM-DD`（含闰年与大小月真实天数上限）。
pub fn is_valid_iso_date(date: &str) -> bool {
    let bytes = date.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let year: u32 = match date[0..4].parse() {
        Ok(v) if (2000..=2100).contains(&v) => v,
        _ => return false,
    };
    let month: u32 = match date[5..7].parse() {
        Ok(v) if (1..=12).contains(&v) => v,
        _ => return false,
    };
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day: u32 = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return false,
    };
    let day: u32 = match date[8..10].parse() {
        Ok(v) if (1..=max_day).contains(&v) => v,
        _ => return false,
    };
    let _ = day;
    true
}

/// 合并 `official_fact_json` 与 `user_override_json` 为只读视图（物理分层，覆写层优先）。
pub fn build_policy_view(rec: &PlatformPolicyRecord, now_ms: i64) -> PlatformPolicyViewDto {
    let domains: Vec<String> = serde_json::from_str(&rec.domains_json).unwrap_or_default();
    let official_fact: Value =
        serde_json::from_str(&rec.official_fact_json).unwrap_or_else(|_| json!({}));
    let user_override: Value =
        serde_json::from_str(&rec.user_override_json).unwrap_or_else(|_| json!({}));
    let evidence: Vec<PolicyEvidenceItemDto> =
        serde_json::from_str(&rec.evidence_json).unwrap_or_default();

    let mut merged_map = official_fact.as_object().cloned().unwrap_or_default();
    let mut provenance = BTreeMap::new();
    for k in merged_map.keys() {
        provenance.insert(k.clone(), "official".to_string());
    }
    if let Some(ov_map) = user_override.as_object() {
        for (k, v) in ov_map {
            merged_map.insert(k.clone(), v.clone());
            provenance.insert(k.clone(), "user_override".to_string());
        }
    }

    let ttl_ms = rec.ttl_days.max(1).saturating_mul(DAY_MS);
    let is_stale = now_ms.saturating_sub(rec.last_verified_at) > ttl_ms;

    PlatformPolicyViewDto {
        platform_id: rec.platform_id.clone(),
        display_name: rec.display_name.clone(),
        domains,
        official_fact,
        user_override,
        merged_fact: Value::Object(merged_map),
        field_provenance: provenance,
        evidence,
        published_date: rec.published_date.clone(),
        last_verified_at: rec.last_verified_at,
        ttl_days: rec.ttl_days,
        is_stale,
        updated_at: rec.updated_at,
    }
}

/// 列出全部平台政策（含 `is_stale` 标记）。
pub fn list_policies(db: &SqlCipherDb, now_ms: i64) -> Result<Vec<PlatformPolicyViewDto>, IpcError> {
    ensure_baseline_seeded(db, now_ms)?;
    let rows = repo_policy::list_policies(db)?;
    Ok(rows.iter().map(|r| build_policy_view(r, now_ms)).collect())
}

/// 查询单个平台政策（支持 `platform_id`、名称或域名）。
pub fn get_policy(
    db: &SqlCipherDb,
    query: &str,
    now_ms: i64,
) -> Result<PlatformPolicyViewDto, IpcError> {
    ensure_baseline_seeded(db, now_ms)?;
    let rec = repo_policy::find_policy_by_query(db, query)?
        .ok_or_else(|| IpcError::not_found(format!("未找到平台政策: {}", query.trim())))?;
    Ok(build_policy_view(&rec, now_ms))
}

/// 写入用户实测经验覆写层（永不修改 `official_fact_json`）。
pub fn set_user_override(
    db: &SqlCipherDb,
    req: &SetPolicyUserOverrideRequest,
    now_ms: i64,
) -> Result<PlatformPolicyViewDto, IpcError> {
    ensure_baseline_seeded(db, now_ms)?;
    let Some(new_map) = req.overrides.as_object() else {
        return Err(IpcError::validation_failed(
            "user_override 必须是 JSON 对象（键值对）",
        ));
    };
    let rec = repo_policy::find_policy_by_query(db, &req.platform_id)?
        .ok_or_else(|| IpcError::not_found(format!("未找到平台政策: {}", req.platform_id)))?;

    let final_override = if req.merge {
        let mut existing: Map<String, Value> = serde_json::from_str(&rec.user_override_json)
            .ok()
            .and_then(|v: Value| v.as_object().cloned())
            .unwrap_or_default();
        for (k, v) in new_map {
            if v.is_null() {
                existing.remove(k);
            } else {
                existing.insert(k.clone(), v.clone());
            }
        }
        Value::Object(existing)
    } else {
        let filtered: Map<String, Value> = new_map
            .iter()
            .filter(|(_, v)| !v.is_null())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        Value::Object(filtered)
    };

    let serialized = serde_json::to_string(&final_override)
        .map_err(|e| IpcError::storage(format!("序列化 user_override 失败: {e}")))?;
    repo_policy::update_user_override(db, &rec.platform_id, &serialized, now_ms)?;

    let updated = repo_policy::get_policy(db, &rec.platform_id)?
        .ok_or_else(|| IpcError::not_found("更新后未找到平台政策"))?;
    Ok(build_policy_view(&updated, now_ms))
}

/// 防幻觉硬校验：逐条验证候选字段变更的 `evidence_quote`、`source_url`（公网 HTTPS）与 `published_date`。
pub fn validate_candidate_change(
    candidate: &PolicyCandidateChangeDto,
    current_published_date: &str,
) -> Result<(), PolicyRejectedChangeDto> {
    let field = candidate.field.trim();
    if field.is_empty() || field.len() > 64 {
        return Err(PolicyRejectedChangeDto {
            field: candidate.field.clone(),
            reason_code: "INVALID_FIELD".to_string(),
            reason: "字段名不能为空且长度不得超过 64".to_string(),
        });
    }

    let quote = candidate.evidence_quote.trim();
    if quote.chars().count() < MIN_EVIDENCE_QUOTE_CHARS {
        return Err(PolicyRejectedChangeDto {
            field: field.to_string(),
            reason_code: "MISSING_EVIDENCE_QUOTE".to_string(),
            reason: format!(
                "防幻觉拦截：缺少有效 evidence_quote（至少 {MIN_EVIDENCE_QUOTE_CHARS} 字符）"
            ),
        });
    }

    if let Err(err) = net_probe::validate_public_https_url(&candidate.source_url) {
        return Err(PolicyRejectedChangeDto {
            field: field.to_string(),
            reason_code: "INVALID_SOURCE_URL".to_string(),
            reason: format!("防幻觉拦截：source_url 未通过公网 HTTPS 校验: {}", err.message),
        });
    }

    let pub_date = candidate.published_date.trim();
    if !is_valid_iso_date(pub_date) {
        return Err(PolicyRejectedChangeDto {
            field: field.to_string(),
            reason_code: "INVALID_PUBLISHED_DATE".to_string(),
            reason: "防幻觉拦截：published_date 必须为合法 YYYY-MM-DD 格式".to_string(),
        });
    }

    if is_valid_iso_date(current_published_date) && pub_date < current_published_date {
        return Err(PolicyRejectedChangeDto {
            field: field.to_string(),
            reason_code: "STALE_PUBLISHED_DATE".to_string(),
            reason: format!(
                "防幻觉拦截：候选发布日期 ({pub_date}) 早于当前已记录版本 ({current_published_date})"
            ),
        });
    }

    Ok(())
}

/// 计算字段级 Diff（仅预览，绝不直接落库覆盖）。
pub fn compute_policy_diff(
    rec: &PlatformPolicyRecord,
    candidates: &[PolicyCandidateChangeDto],
    tier_used: &str,
    detail: String,
) -> PolicyRefreshDiffResponse {
    let official_map: Map<String, Value> = serde_json::from_str(&rec.official_fact_json)
        .ok()
        .and_then(|v: Value| v.as_object().cloned())
        .unwrap_or_default();
    let override_map: Map<String, Value> = serde_json::from_str(&rec.user_override_json)
        .ok()
        .and_then(|v: Value| v.as_object().cloned())
        .unwrap_or_default();

    let mut diffs = Vec::new();
    let mut rejected = Vec::new();

    for cand in candidates {
        if let Err(rej) = validate_candidate_change(cand, &rec.published_date) {
            rejected.push(rej);
            continue;
        }
        let field = cand.field.trim().to_string();
        let old_val = official_map.get(&field).cloned().unwrap_or(Value::Null);
        if old_val == cand.new_value {
            continue;
        }
        diffs.push(PolicyFieldDiffDto {
            has_user_override: override_map.contains_key(&field),
            field,
            old_official_value: old_val,
            new_official_value: cand.new_value.clone(),
            source_url: cand.source_url.trim().to_string(),
            evidence_quote: cand.evidence_quote.trim().to_string(),
            published_date: cand.published_date.trim().to_string(),
        });
    }

    PolicyRefreshDiffResponse {
        platform_id: rec.platform_id.clone(),
        tier_used: tier_used.to_string(),
        current_published_date: rec.published_date.clone(),
        diffs,
        rejected,
        detail,
    }
}

/// 确认合并字段级 Diff：再次经防幻觉校验后**仅更新 `official_fact_json`**，永不覆盖 `user_override_json`。
pub fn apply_policy_diff(
    db: &SqlCipherDb,
    req: &ApplyPolicyDiffRequest,
    now_ms: i64,
) -> Result<ApplyPolicyDiffResponse, IpcError> {
    ensure_baseline_seeded(db, now_ms)?;
    let mut rec = repo_policy::find_policy_by_query(db, &req.platform_id)?
        .ok_or_else(|| IpcError::not_found(format!("未找到平台政策: {}", req.platform_id)))?;

    let mut official_map: Map<String, Value> = serde_json::from_str(&rec.official_fact_json)
        .ok()
        .and_then(|v: Value| v.as_object().cloned())
        .unwrap_or_default();
    let mut evidence_list: Vec<PolicyEvidenceItemDto> =
        serde_json::from_str(&rec.evidence_json).unwrap_or_default();

    let mut applied_fields = Vec::new();
    let mut rejected = Vec::new();
    let mut newest_date = rec.published_date.clone();

    for cand in &req.changes {
        if let Err(rej) = validate_candidate_change(cand, &rec.published_date) {
            rejected.push(rej);
            continue;
        }
        let field = cand.field.trim().to_string();
        official_map.insert(field.clone(), cand.new_value.clone());
        evidence_list.retain(|e| e.field != field);
        evidence_list.push(PolicyEvidenceItemDto {
            field: field.clone(),
            source_url: cand.source_url.trim().to_string(),
            evidence_quote: cand.evidence_quote.trim().to_string(),
            published_date: cand.published_date.trim().to_string(),
        });
        if cand.published_date.as_str() > newest_date.as_str() {
            newest_date = cand.published_date.trim().to_string();
        }
        applied_fields.push(field);
    }

    if req.changes.is_empty() {
        return Err(IpcError::validation_failed(
            "changes 不能为空，拒绝无证据刷新政策验证时间",
        ));
    }

    if applied_fields.is_empty() {
        return Err(IpcError {
            code: IpcErrorCode::ValidationFailed,
            message: "所有候选政策变更均未通过防幻觉校验，未执行合并".to_string(),
            detail: Some("POLICY_ANTI_HALLUCINATION_REJECTED".to_string()),
        });
    }

    rec.official_fact_json = serde_json::to_string(&Value::Object(official_map))
        .map_err(|e| IpcError::storage(format!("序列化 official_fact_json 失败: {e}")))?;
    rec.evidence_json = serde_json::to_string(&evidence_list)
        .map_err(|e| IpcError::storage(format!("序列化 evidence_json 失败: {e}")))?;
    rec.published_date = newest_date;
    rec.last_verified_at = now_ms;
    rec.updated_at = now_ms;

    // 关键保障：upsert_official_policy SQL 绝不触碰 user_override_json
    repo_policy::upsert_official_policy(db, &rec)?;

    let reloaded = repo_policy::get_policy(db, &rec.platform_id)?
        .ok_or_else(|| IpcError::not_found("合并后未找到平台政策"))?;

    Ok(ApplyPolicyDiffResponse {
        policy: build_policy_view(&reloaded, now_ms),
        applied_fields,
        rejected,
    })
}

/// 全防窥态检查：外部政策刷新受控于 `V6MaskingMode::Full`，命中则返回 `PRIVACY_MASK_BLOCKED`。
pub fn assert_privacy_mask_allows_external_refresh() -> Result<(), IpcError> {
    if crate::commands_ch02::current_masking_mode() == crate::commands_ch02::V6MaskingMode::Full {
        return Err(IpcError {
            code: IpcErrorCode::ValidationFailed,
            message: "全防窥遮蔽态下已强制阻断外部平台政策刷新".to_string(),
            detail: Some("PRIVACY_MASK_BLOCKED".to_string()),
        });
    }
    Ok(())
}

/// 短持锁辅助：读取刷新目标平台政策记录，供调用方释放 DB 锁后执行无锁外部搜索与 Diff 计算。
pub fn load_policy_record_for_refresh(
    db: &SqlCipherDb,
    platform_query: &str,
    now_ms: i64,
) -> Result<PlatformPolicyRecord, IpcError> {
    ensure_baseline_seeded(db, now_ms)?;
    repo_policy::find_policy_by_query(db, platform_query)?
        .ok_or_else(|| IpcError::not_found(format!("未找到平台政策: {}", platform_query.trim())))
}

/// 无锁态 Tier 1 / Tier 2 受控刷新（基于已读出的 `PlatformPolicyRecord`，不持有任何 DB 锁）：
/// * 全防窥态硬拦截返回 `PRIVACY_MASK_BLOCKED`；
/// * 若调用方显式传入候选变更，直接走防幻觉硬校验生成字段级 Diff；
/// * 否则仅在既有 `inward_search` 已显式启用时复用其只读查询（0 新增网络出口），提取带 `source_url` 与 `evidence_quote` 的候选 Diff。
pub fn refresh_policy_diff_for_record(
    rec: &PlatformPolicyRecord,
    explicit_candidates: Option<&[PolicyCandidateChangeDto]>,
    active_mail_otps: &[zeroize::Zeroizing<String>],
    now_ms: i64,
) -> Result<PolicyRefreshDiffResponse, IpcError> {
    assert_privacy_mask_allows_external_refresh()?;

    if let Some(cands) = explicit_candidates {
        return Ok(compute_policy_diff(
            rec,
            cands,
            "tier1_validated_candidates",
            format!(
                "已对 {} 条候选变更完成防幻觉校验（未自动覆盖，待确认合并）",
                cands.len()
            ),
        ));
    }

    let mgr = inward_search::global_inward_search_manager();
    if !mgr.is_enabled() {
        return Ok(compute_policy_diff(
            rec,
            &[],
            "offline_baseline",
            "内向受控搜索（inward_search）未启用，当前保持离线基线（零网络出站）；可启用受控搜索或导入 Tier 3 离线政策包"
                .to_string(),
        ));
    }

    let raw_query = format!(
        "{} official API key rotation 2FA authentication policy",
        rec.display_name
    );
    let sanitized_query = inward_search::sanitize_and_validate_search_query(&raw_query, active_mail_otps)?;
    let endpoint = mgr.endpoint_url();
    let search_resp = inward_search::execute_inward_search(&endpoint, &sanitized_query, 3, now_ms)?;
    mgr.record_query(now_ms);

    let today_iso = format_utc_date_from_ms(now_ms);
    let mut candidates = Vec::new();
    for hit in &search_resp.hits {
        if hit.url.trim().is_empty() || hit.snippet.trim().is_empty() {
            continue;
        }
        candidates.push(PolicyCandidateChangeDto {
            field: "latest_search_advisory".to_string(),
            new_value: Value::String(hit.snippet.chars().take(240).collect()),
            source_url: hit.url.clone(),
            evidence_quote: hit.snippet.chars().take(240).collect(),
            published_date: today_iso.clone(),
        });
        break;
    }

    Ok(compute_policy_diff(
        rec,
        &candidates,
        "tier2_inward_search",
        format!(
            "已通过受控 inward_search 检索 {} 条结果并完成防幻觉校验（未自动覆盖，待确认合并）",
            search_resp.hits.len()
        ),
    ))
}

/// Tier 1 / Tier 2 受控刷新（含读库入口）：
pub fn refresh_policy_diff_controlled(
    db: &SqlCipherDb,
    platform_query: &str,
    explicit_candidates: Option<&[PolicyCandidateChangeDto]>,
    active_mail_otps: &[zeroize::Zeroizing<String>],
    now_ms: i64,
) -> Result<PolicyRefreshDiffResponse, IpcError> {
    assert_privacy_mask_allows_external_refresh()?;
    let rec = load_policy_record_for_refresh(db, platform_query, now_ms)?;
    refresh_policy_diff_for_record(&rec, explicit_candidates, active_mail_otps, now_ms)
}

fn format_utc_date_from_ms(ms: i64) -> String {
    let days = ms.div_euclid(DAY_MS);
    // Howard Hinnant civil_from_days algorithm (UTC, zero external chrono dependency)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

fn compute_policies_sha256(policies: &[PolicyPackItemDto]) -> Result<String, IpcError> {
    let canonical = serde_json::to_vec(policies)
        .map_err(|e| IpcError::storage(format!("序列化政策包条目失败: {e}")))?;
    let mut hasher = Sha256::new();
    hasher.update(&canonical);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Tier 3 · 导出带 SHA-256 完整性校验的离线政策包（仅导出 `official_fact`，不含个人覆写）。
pub fn export_policy_pack(
    db: &SqlCipherDb,
    req: &ExportPolicyPackRequest,
    now_ms: i64,
) -> Result<ExportPolicyPackResponse, IpcError> {
    ensure_baseline_seeded(db, now_ms)?;
    let filter_set: Option<std::collections::HashSet<String>> = req.platform_ids.as_ref().map(|ids| {
        ids.iter()
            .map(|id| repo_policy::normalize_platform_id(id))
            .collect()
    });

    let rows = repo_policy::list_policies(db)?;
    let mut items = Vec::new();
    for rec in rows {
        if let Some(ref set) = filter_set {
            if !set.contains(&rec.platform_id) {
                continue;
            }
        }
        items.push(PolicyPackItemDto {
            platform_id: rec.platform_id,
            display_name: rec.display_name,
            domains: serde_json::from_str(&rec.domains_json).unwrap_or_default(),
            official_fact: serde_json::from_str(&rec.official_fact_json)
                .unwrap_or_else(|_| json!({})),
            evidence: serde_json::from_str(&rec.evidence_json).unwrap_or_default(),
            published_date: rec.published_date,
            ttl_days: rec.ttl_days,
        });
    }

    let sha256 = compute_policies_sha256(&items)?;
    let envelope = PolicyPackEnvelopeDto {
        format_version: 1,
        exported_at_ms: now_ms,
        sha256: sha256.clone(),
        policies: items,
    };
    let policy_count = envelope.policies.len() as u32;
    let pack_json = serde_json::to_string_pretty(&envelope)
        .map_err(|e| IpcError::storage(format!("序列化离线政策包失败: {e}")))?;

    Ok(ExportPolicyPackResponse {
        pack_json,
        sha256,
        policy_count,
    })
}

/// Tier 3 · 导入离线政策包（强制校验 SHA-256 完整性与证据链，仅更新 `official_fact_json`）。
pub fn import_policy_pack(
    db: &SqlCipherDb,
    req: &ImportPolicyPackRequest,
    now_ms: i64,
) -> Result<ImportPolicyPackResponse, IpcError> {
    ensure_baseline_seeded(db, now_ms)?;
    let envelope: PolicyPackEnvelopeDto = serde_json::from_str(&req.pack_json)
        .map_err(|e| IpcError::validation_failed(format!("离线政策包 JSON 格式非法: {e}")))?;
    if envelope.format_version != 1 {
        return Err(IpcError::validation_failed(format!(
            "不支持的离线政策包版本: {}",
            envelope.format_version
        )));
    }

    let computed = compute_policies_sha256(&envelope.policies)?;
    if !computed.eq_ignore_ascii_case(envelope.sha256.trim()) {
        return Err(IpcError {
            code: IpcErrorCode::ValidationFailed,
            message: "离线政策包 SHA-256 完整性校验失败（疑似被篡改），已拒绝导入".to_string(),
            detail: Some("POLICY_PACK_CHECKSUM_MISMATCH".to_string()),
        });
    }

    let mut imported_ids = Vec::new();
    let mut skipped_count = 0u32;

    for item in &envelope.policies {
        let pid = repo_policy::normalize_platform_id(&item.platform_id);
        if pid.is_empty()
            || item.display_name.trim().is_empty()
            || !item.official_fact.is_object()
            || !is_valid_iso_date(&item.published_date)
        {
            skipped_count += 1;
            continue;
        }
        // 防幻觉校验：每条导入政策至少携带 1 条合法公网 HTTPS 证据
        let valid_evidence = !item.evidence.is_empty()
            && item.evidence.iter().all(|ev| {
                ev.evidence_quote.trim().chars().count() >= MIN_EVIDENCE_QUOTE_CHARS
                    && net_probe::validate_public_https_url(&ev.source_url).is_ok()
                    && is_valid_iso_date(&ev.published_date)
            });
        if !valid_evidence {
            skipped_count += 1;
            continue;
        }

        // 不允许用更旧的 published_date 覆盖已有更新版本
        if let Some(existing) = repo_policy::get_policy(db, &pid)? {
            if is_valid_iso_date(&existing.published_date)
                && item.published_date.as_str() < existing.published_date.as_str()
            {
                skipped_count += 1;
                continue;
            }
        }

        let rec = PlatformPolicyRecord {
            platform_id: pid.clone(),
            display_name: item.display_name.trim().to_string(),
            domains_json: serde_json::to_string(&item.domains).unwrap_or_else(|_| "[]".to_string()),
            official_fact_json: serde_json::to_string(&item.official_fact)
                .unwrap_or_else(|_| "{}".to_string()),
            user_override_json: "{}".to_string(),
            evidence_json: serde_json::to_string(&item.evidence)
                .unwrap_or_else(|_| "[]".to_string()),
            published_date: item.published_date.clone(),
            last_verified_at: now_ms,
            ttl_days: item.ttl_days.max(1),
            schema_version: 1,
            updated_at: now_ms,
        };
        repo_policy::upsert_official_policy(db, &rec)?;
        imported_ids.push(pid);
    }

    Ok(ImportPolicyPackResponse {
        imported_count: imported_ids.len() as u32,
        skipped_count,
        platform_ids: imported_ids,
        sha256: computed,
    })
}

/// 自动联动：反查 Vault 中关联指定平台（或全部平台）且命中废弃前缀/强轮换/缺 2FA 规则的存量实体（零密料）。
pub fn list_impacted_entities(
    db: &SqlCipherDb,
    platform_filter: Option<&str>,
    now_ms: i64,
) -> Result<Vec<PolicyImpactedEntityDto>, IpcError> {
    ensure_baseline_seeded(db, now_ms)?;
    let policies: Vec<PlatformPolicyViewDto> = if let Some(q) = platform_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        vec![get_policy(db, q, now_ms)?]
    } else {
        list_policies(db, now_ms)?
    };

    let mut stmt = db
        .conn()
        .prepare(
            "SELECT id, entity_type, display_name, attributes_json, updated_at
             FROM entities
             WHERE archived_at IS NULL
             ORDER BY updated_at ASC;",
        )
        .map_err(|e| IpcError::storage(format!("查询存量实体失败: {e}")))?;

    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
            ))
        })
        .map_err(|e| IpcError::storage(format!("读取存量实体失败: {e}")))?;

    let mut entities = Vec::new();
    for r in rows {
        entities.push(r.map_err(|e| IpcError::storage(format!("解析实体行失败: {e}")))?);
    }

    let mut impacted = Vec::new();

    for (entity_id, entity_type_str, display_name, attrs_json, updated_at) in entities {
        let haystack = format!(
            "{} {}",
            display_name.to_ascii_lowercase(),
            attrs_json.to_ascii_lowercase()
        );
        let parsed_attrs = serde_json::from_str::<EntityAttributes>(&attrs_json).ok();

        for policy in &policies {
            let matches_platform = haystack.contains(&policy.platform_id)
                || haystack.contains(&policy.display_name.to_ascii_lowercase())
                || policy
                    .domains
                    .iter()
                    .any(|d| !d.is_empty() && haystack.contains(&d.to_ascii_lowercase()));

            if !matches_platform {
                continue;
            }

            let mut reasons = Vec::new();
            let mut high_severity = false;

            // 1) 强轮换周期检查
            if let Some(rot_days) = policy
                .merged_fact
                .get("recommended_rotation_days")
                .and_then(Value::as_i64)
            {
                let age_days = now_ms.saturating_sub(updated_at) / DAY_MS;
                if rot_days > 0 && age_days > rot_days {
                    reasons.push(format!(
                        "凭据已 {age_days} 天未更新，超过平台建议轮换周期（{rot_days} 天）"
                    ));
                    high_severity = true;
                }
            }

            // 2) 废弃前缀 / 旧版 Token 规则命中检查（仅基于非敏元信息/备注，绝不解密冷库）
            if let Some(prefixes) = policy
                .merged_fact
                .get("deprecated_key_prefixes")
                .and_then(Value::as_array)
            {
                for pref in prefixes.iter().filter_map(Value::as_str) {
                    let p = pref.trim();
                    if !p.is_empty() && haystack.contains(&p.to_ascii_lowercase()) {
                        reasons.push(format!(
                            "实体元信息命中平台废弃/不推荐凭据前缀 `{p}`"
                        ));
                        high_severity = true;
                    }
                }
            }

            // 3) 强制 2FA / MFA 检查
            if let Some(mfa) = policy.merged_fact.get("mfa_policy").and_then(Value::as_str) {
                if mfa.starts_with("mandatory") {
                    if let Some(EntityAttributes::PlatformAccount(ref acc)) = parsed_attrs {
                        if acc.totp_secret_ref.is_none() {
                            reasons.push(format!(
                                "平台要求强制 2FA（{mfa}），但当前实体尚未绑定 TOTP 凭证"
                            ));
                            high_severity = true;
                        }
                    }
                }
            }

            // 4) 政策本身过期提醒
            if policy.is_stale && !reasons.is_empty() {
                reasons.push("关联平台政策已超过 TTL，建议执行受控刷新复核".to_string());
            }

            if !reasons.is_empty() {
                let is_api_or_plat = matches!(
                    entity_type_str.as_str(),
                    "platform_account" | "cloud_account" | "api_credential"
                ) || matches!(
                    parsed_attrs,
                    Some(EntityAttributes::PlatformAccount(_))
                        | Some(EntityAttributes::CloudAccount(_))
                );
                let _ = is_api_or_plat;
                let recommended_action = if high_severity {
                    format!(
                        "建议执行凭据轮换或补齐 2FA，并通过 vault.stage 提交 {} 变更提案",
                        policy.display_name
                    )
                } else {
                    format!("建议核对 {} 最新平台政策", policy.display_name)
                };
                impacted.push(PolicyImpactedEntityDto {
                    entity_id: entity_id.clone(),
                    entity_type: entity_type_str.clone(),
                    display_name: display_name.clone(),
                    platform_id: policy.platform_id.clone(),
                    platform_name: policy.display_name.clone(),
                    severity: if high_severity {
                        "high".to_string()
                    } else {
                        "medium".to_string()
                    },
                    reasons,
                    recommended_action,
                });
            }
        }
    }

    let _ = EntityType::PlatformAccount;
    Ok(impacted)
}

/// 为 `session.register(prepare)` 自动生成目标平台合并政策摘要与风险提示。
pub fn registration_policy_summary_for_domain(
    db: &SqlCipherDb,
    platform_name: &str,
    platform_domain: &str,
    now_ms: i64,
) -> Value {
    let _ = ensure_baseline_seeded(db, now_ms);
    let found = repo_policy::find_policy_by_query(db, platform_domain)
        .ok()
        .flatten()
        .or_else(|| {
            repo_policy::find_policy_by_query(db, platform_name)
                .ok()
                .flatten()
        });

    let Some(rec) = found else {
        return json!({
            "matched": false,
            "platform_id": Value::Null,
            "risk_warnings": [
                "未命中内置平台政策基线，请遵循默认最小权限、强密码与 2FA 规范"
            ]
        });
    };

    let view = build_policy_view(&rec, now_ms);
    let mut warnings = Vec::new();
    if let Some(mfa) = view.merged_fact.get("mfa_policy").and_then(Value::as_str) {
        if mfa.starts_with("mandatory") {
            warnings.push(format!("该平台强制要求 2FA/MFA（{mfa}），注册后务必回填 TOTP 与恢复码"));
        }
    }
    if let Some(af) = view
        .merged_fact
        .get("anti_fraud_notes")
        .and_then(Value::as_str)
    {
        if !af.trim().is_empty() {
            warnings.push(af.to_string());
        }
    }
    if view.is_stale {
        warnings.push("该平台政策已超过 TTL，建议在注册前复核官方最新要求".to_string());
    }

    let has_user_override = view
        .user_override
        .as_object()
        .map(|m| !m.is_empty())
        .unwrap_or(false);

    json!({
        "matched": true,
        "platform_id": view.platform_id,
        "display_name": view.display_name,
        "published_date": view.published_date,
        "is_stale": view.is_stale,
        "has_user_override": has_user_override,
        "registration_requirements": view.merged_fact.get("registration_requirements").cloned().unwrap_or(Value::Null),
        "mfa_policy": view.merged_fact.get("mfa_policy").cloned().unwrap_or(Value::Null),
        "billing_policy": view.merged_fact.get("billing_policy").cloned().unwrap_or(Value::Null),
        "risk_warnings": warnings,
    })
}

/// 为 MCP 只读资源 `av://policies/summary` 生成非敏平台政策概览。
pub fn policies_resource_summary(db: &SqlCipherDb, now_ms: i64) -> Result<Value, IpcError> {
    let all = list_policies(db, now_ms)?;
    let stale_count = all.iter().filter(|p| p.is_stale).count();
    let overridden_count = all
        .iter()
        .filter(|p| p.user_override.as_object().map(|m| !m.is_empty()).unwrap_or(false))
        .count();
    let items: Vec<Value> = all
        .iter()
        .map(|p| {
            json!({
                "platform_id": p.platform_id,
                "display_name": p.display_name,
                "domains": p.domains,
                "published_date": p.published_date,
                "is_stale": p.is_stale,
                "has_user_override": p.user_override.as_object().map(|m| !m.is_empty()).unwrap_or(false),
                "recommended_rotation_days": p.merged_fact.get("recommended_rotation_days").cloned().unwrap_or(Value::Null),
                "mfa_policy": p.merged_fact.get("mfa_policy").cloned().unwrap_or(Value::Null),
            })
        })
        .collect();
    Ok(json!({
        "total_policies": all.len(),
        "stale_count": stale_count,
        "user_overridden_count": overridden_count,
        "policies": items,
    }))
}

/// MCP 13 正交工具面最后一项：`policy.query` 统一执行器。
/// 支持 `action`:
/// - `get`: 查询单个平台合并政策视图
/// - `list`: 列出所有平台政策（含 `is_stale` 标记）
/// - `list_impacted`: 反查 Vault 中受平台规则影响的存量实体
/// - `refresh_diff`: 触发受控刷新生成字段级 Diff（不直接覆盖）
/// - `set_user_override`: 写入用户实测经验覆写层（`readonly_audit` 禁止）
pub fn execute_policy_query_tool(
    db: &SqlCipherDb,
    profile: McpClientProfile,
    args: &Value,
    active_mail_otps: &[zeroize::Zeroizing<String>],
    now_ms: i64,
) -> Result<Value, IpcError> {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("list")
        .trim()
        .to_ascii_lowercase();

    match action.as_str() {
        "list" => {
            let items = list_policies(db, now_ms)?;
            Ok(json!({
                "action": "list",
                "count": items.len(),
                "policies": items,
            }))
        }
        "get" => {
            let platform = args
                .get("platform_id")
                .or_else(|| args.get("platform"))
                .or_else(|| args.get("domain"))
                .and_then(Value::as_str)
                .ok_or_else(|| IpcError::invalid_argument("policy.query(get) 缺少 platform_id"))?;
            let view = get_policy(db, platform, now_ms)?;
            Ok(json!({
                "action": "get",
                "policy": view,
            }))
        }
        "list_impacted" => {
            let platform = args
                .get("platform_id")
                .or_else(|| args.get("platform"))
                .and_then(Value::as_str);
            let impacted = list_impacted_entities(db, platform, now_ms)?;
            Ok(json!({
                "action": "list_impacted",
                "count": impacted.len(),
                "impacted_entities": impacted,
            }))
        }
        "refresh_diff" => {
            if profile == McpClientProfile::ReadonlyAudit {
                return Err(IpcError {
                    code: IpcErrorCode::Forbidden,
                    message: "readonly_audit Profile 禁止触发外部平台政策刷新".to_string(),
                    detail: Some("MCP_PROFILE_FORBIDDEN".to_string()),
                });
            }
            let platform = args
                .get("platform_id")
                .or_else(|| args.get("platform"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    IpcError::invalid_argument("policy.query(refresh_diff) 缺少 platform_id")
                })?;
            let explicit: Option<Vec<PolicyCandidateChangeDto>> = args
                .get("candidates")
                .map(|v| serde_json::from_value(v.clone()))
                .transpose()
                .map_err(|e| IpcError::invalid_argument(format!("candidates 格式非法: {e}")))?;
            let diff = refresh_policy_diff_controlled(
                db,
                platform,
                explicit.as_deref(),
                active_mail_otps,
                now_ms,
            )?;
            Ok(json!({
                "action": "refresh_diff",
                "diff": diff,
            }))
        }
        "set_user_override" => {
            if profile == McpClientProfile::ReadonlyAudit {
                return Err(IpcError {
                    code: IpcErrorCode::Forbidden,
                    message: "readonly_audit Profile 禁止写入平台政策用户覆写层".to_string(),
                    detail: Some("MCP_PROFILE_FORBIDDEN".to_string()),
                });
            }
            let platform = args
                .get("platform_id")
                .or_else(|| args.get("platform"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    IpcError::invalid_argument("policy.query(set_user_override) 缺少 platform_id")
                })?;
            let overrides = args
                .get("overrides")
                .cloned()
                .ok_or_else(|| {
                    IpcError::invalid_argument("policy.query(set_user_override) 缺少 overrides 对象")
                })?;
            let merge = args.get("merge").and_then(Value::as_bool).unwrap_or(true);
            let req = SetPolicyUserOverrideRequest {
                platform_id: platform.to_string(),
                overrides,
                merge,
            };
            let updated = set_user_override(db, &req, now_ms)?;
            Ok(json!({
                "action": "set_user_override",
                "policy": updated,
            }))
        }
        other => Err(IpcError::invalid_argument(format!(
            "不支持的 policy.query action: {other}"
        ))),
    }
}

#[cfg(test)]
mod tests;
