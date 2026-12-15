//! Wave R4-11 · 平台政策动态更新引擎（Platform Policy Engine）零信任测试套件。

use std::fs;
use std::path::PathBuf;

use serde_json::{json, Value};

use crate::commands_ch02::{set_masking_mode_inner, V6MaskingMode};
use crate::core::crypto::KEY_LEN;
use crate::core::entities::{
    ChangeSource, EntityAttributes, PlatformAccountAttributes, RiskStatus, ServiceType,
};
use crate::core::policy_engine::{
    apply_policy_diff, compute_policies_sha256, compute_policy_diff, ensure_baseline_seeded,
    execute_policy_query_tool, export_policy_pack, get_policy, import_policy_pack,
    is_valid_iso_date, list_impacted_entities, list_policies, policies_resource_summary,
    refresh_policy_diff_controlled, registration_policy_summary_for_domain, set_user_override,
    DAY_MS,
};
use crate::core::storage::cold::ColdStore;
use crate::core::storage::sqlcipher::repo::{self, platform_policy as repo_policy};
use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::{
    ApplyPolicyDiffRequest, ExportPolicyPackRequest, ImportPolicyPackRequest, IpcErrorCode,
    McpClientProfile, PolicyCandidateChangeDto, PolicyEvidenceItemDto, PolicyPackEnvelopeDto,
    PolicyPackItemDto, SetPolicyUserOverrideRequest, UpsertEntityRequest,
};

struct MaskingResetGuard;
impl Drop for MaskingResetGuard {
    fn drop(&mut self) {
        let _ = set_masking_mode_inner(V6MaskingMode::Off);
    }
}

fn temp_vault_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "anchor-vault-policy-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn open_test_db(tag: &str) -> (PathBuf, SqlCipherDb, ColdStore) {
    let dir = temp_vault_dir(tag);
    let key = [0x42u8; KEY_LEN];
    let mut db = SqlCipherDb::open(&dir.join("vault.db"), &key).unwrap();
    db.initialize().unwrap();
    let cold = ColdStore::new(&dir, [0x24u8; KEY_LEN]).unwrap();
    (dir, db, cold)
}

#[test]
fn baseline_seeds_physical_separation_and_diff_never_overwrites_user_override() {
    let (_dir, db, _cold) = open_test_db("separation");
    let now_ms = 1_780_000_000_000i64;

    let all = list_policies(&db, now_ms).unwrap();
    assert!(all.len() >= 8, "应内置至少 8 个高频平台基线种子");
    assert!(all.iter().any(|p| p.platform_id == "openai"));
    assert!(all.iter().any(|p| p.platform_id == "github"));
    assert!(all.iter().any(|p| p.platform_id == "proton"));
    assert!(all.iter().all(|p| !p.is_stale));

    // 1. 写入用户实测覆写层
    let overridden = set_user_override(
        &db,
        &SetPolicyUserOverrideRequest {
            platform_id: "openai".to_string(),
            overrides: json!({
                "recommended_rotation_days": 45,
                "custom_field_note": "国内信用卡需走美区账单地址"
            }),
            merge: true,
        },
        now_ms + 1_000,
    )
    .unwrap();
    assert_eq!(overridden.official_fact["recommended_rotation_days"], 90);
    assert_eq!(overridden.user_override["recommended_rotation_days"], 45);
    assert_eq!(overridden.merged_fact["recommended_rotation_days"], 45);
    assert_eq!(
        overridden.field_provenance.get("recommended_rotation_days").map(String::as_str),
        Some("user_override")
    );
    assert_eq!(
        overridden.field_provenance.get("mfa_policy").map(String::as_str),
        Some("official")
    );

    // 2. 合并官方 Diff：仅更新 official_fact_json，绝不覆盖 user_override_json
    let apply_resp = apply_policy_diff(
        &db,
        &ApplyPolicyDiffRequest {
            platform_id: "openai".to_string(),
            changes: vec![
                PolicyCandidateChangeDto {
                    field: "recommended_rotation_days".to_string(),
                    new_value: json!(60),
                    source_url: "https://platform.openai.com/docs/api-reference/authentication"
                        .to_string(),
                    evidence_quote: "OpenAI updated recommended rotation cadence to 60 days for project keys."
                        .to_string(),
                    published_date: "2026-06-01".to_string(),
                },
                PolicyCandidateChangeDto {
                    field: "mfa_policy".to_string(),
                    new_value: json!("mandatory_totp_for_org_admins"),
                    source_url: "https://platform.openai.com/docs/guides/safety-best-practices"
                        .to_string(),
                    evidence_quote: "Organization owners and admins must enroll TOTP MFA before issuing admin keys."
                        .to_string(),
                    published_date: "2026-06-01".to_string(),
                },
            ],
        },
        now_ms + 2_000,
    )
    .unwrap();

    assert_eq!(apply_resp.applied_fields.len(), 2);
    assert!(apply_resp.rejected.is_empty());
    // official_fact 已更新为 60
    assert_eq!(apply_resp.policy.official_fact["recommended_rotation_days"], 60);
    assert_eq!(
        apply_resp.policy.official_fact["mfa_policy"],
        "mandatory_totp_for_org_admins"
    );
    // user_override 毫发无损，merged_fact 仍以用户实测值 45 为准
    assert_eq!(apply_resp.policy.user_override["recommended_rotation_days"], 45);
    assert_eq!(
        apply_resp.policy.user_override["custom_field_note"],
        "国内信用卡需走美区账单地址"
    );
    assert_eq!(apply_resp.policy.merged_fact["recommended_rotation_days"], 45);
    assert_eq!(
        apply_resp.policy.merged_fact["mfa_policy"],
        "mandatory_totp_for_org_admins"
    );

    // 3. TTL 过期判定（超过 30 天即标 is_stale = true）
    let future_ms = now_ms + 35 * 86_400_000;
    let stale_view = get_policy(&db, "api.openai.com", future_ms).unwrap();
    assert_eq!(stale_view.platform_id, "openai");
    assert!(stale_view.is_stale);
}

#[test]
fn anti_hallucination_validator_rejects_missing_evidence_non_https_and_stale_dates() {
    let (_dir, db, _cold) = open_test_db("anti_hallucination");
    let now_ms = 1_780_000_000_000i64;
    ensure_baseline_seeded(&db, now_ms).unwrap();
    let rec = repo_policy::get_policy(&db, "github").unwrap().unwrap();

    let candidates = vec![
        // 1. 缺 evidence_quote
        PolicyCandidateChangeDto {
            field: "mfa_policy".to_string(),
            new_value: json!("optional"),
            source_url: "https://docs.github.com/en/authentication".to_string(),
            evidence_quote: "short".to_string(),
            published_date: "2026-07-01".to_string(),
        },
        // 2. 非 HTTPS / SSRF 内网地址
        PolicyCandidateChangeDto {
            field: "billing_policy".to_string(),
            new_value: json!("free"),
            source_url: "http://127.0.0.1/internal".to_string(),
            evidence_quote: "Internal SSRF link that must be rejected by validator.".to_string(),
            published_date: "2026-07-01".to_string(),
        },
        // 3. 早于当前基线版本 (2026-01-15)
        PolicyCandidateChangeDto {
            field: "recommended_rotation_days".to_string(),
            new_value: json!(365),
            source_url: "https://docs.github.com/en/authentication".to_string(),
            evidence_quote: "Outdated 2024 article claiming 365 days rotation is fine.".to_string(),
            published_date: "2024-12-01".to_string(),
        },
        // 4. 合法变更
        PolicyCandidateChangeDto {
            field: "recommended_rotation_days".to_string(),
            new_value: json!(60),
            source_url: "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens".to_string(),
            evidence_quote: "GitHub recommends setting 60-day expiration on fine-grained personal access tokens.".to_string(),
            published_date: "2026-07-01".to_string(),
        },
    ];

    let diff = compute_policy_diff(&rec, &candidates, "tier1_test", "test".to_string());
    assert_eq!(diff.diffs.len(), 1);
    assert_eq!(diff.diffs[0].field, "recommended_rotation_days");
    assert_eq!(diff.diffs[0].new_official_value, json!(60));

    assert_eq!(diff.rejected.len(), 3);
    let codes: Vec<&str> = diff.rejected.iter().map(|r| r.reason_code.as_str()).collect();
    assert!(codes.contains(&"MISSING_EVIDENCE_QUOTE"));
    assert!(codes.contains(&"INVALID_SOURCE_URL"));
    assert!(codes.contains(&"STALE_PUBLISHED_DATE"));

    // 全部非法提交 apply_policy_diff 时硬拒绝
    let err = apply_policy_diff(
        &db,
        &ApplyPolicyDiffRequest {
            platform_id: "github".to_string(),
            changes: vec![candidates[0].clone()],
        },
        now_ms,
    )
    .unwrap_err();
    assert_eq!(err.detail.as_deref(), Some("POLICY_ANTI_HALLUCINATION_REJECTED"));
}

#[test]
fn full_privacy_mask_blocks_external_policy_refresh() {
    let (_dir, db, _cold) = open_test_db("privacy_mask");
    let now_ms = 1_780_000_000_000i64;
    let _guard = MaskingResetGuard;

    set_masking_mode_inner(V6MaskingMode::Full).unwrap();
    let err = refresh_policy_diff_controlled(&db, "openai", None, &[], now_ms).unwrap_err();
    assert_eq!(err.detail.as_deref(), Some("PRIVACY_MASK_BLOCKED"));

    set_masking_mode_inner(V6MaskingMode::Off).unwrap();
    let ok = refresh_policy_diff_controlled(&db, "openai", None, &[], now_ms).unwrap();
    assert_eq!(ok.tier_used, "offline_baseline");
}

#[test]
fn tier3_offline_pack_sha256_integrity_and_tamper_rejection() {
    let (_dir, db, _cold) = open_test_db("pack");
    let now_ms = 1_780_000_000_000i64;
    ensure_baseline_seeded(&db, now_ms).unwrap();

    // 写入用户覆写，验证导入离线包时绝不被覆盖
    set_user_override(
        &db,
        &SetPolicyUserOverrideRequest {
            platform_id: "stripe".to_string(),
            overrides: json!({ "my_kyc_note": "已绑定香港公司主体" }),
            merge: true,
        },
        now_ms,
    )
    .unwrap();

    let exported = export_policy_pack(
        &db,
        &ExportPolicyPackRequest {
            platform_ids: Some(vec!["stripe".to_string(), "aws".to_string()]),
        },
        now_ms,
    )
    .unwrap();
    assert_eq!(exported.policy_count, 2);
    assert_eq!(exported.sha256.len(), 64);

    // 篡改包内容后导入必须被 SHA-256 拒绝
    let tampered = exported.pack_json.replace("Stripe", "Stripe-Tampered");
    let err = import_policy_pack(
        &db,
        &ImportPolicyPackRequest {
            pack_json: tampered,
        },
        now_ms + 5000,
    )
    .unwrap_err();
    assert_eq!(err.detail.as_deref(), Some("POLICY_PACK_CHECKSUM_MISMATCH"));

    // 合法包导入成功，且用户覆写层完好无损
    let imported = import_policy_pack(
        &db,
        &ImportPolicyPackRequest {
            pack_json: exported.pack_json,
        },
        now_ms + 6000,
    )
    .unwrap();
    assert_eq!(imported.imported_count, 2);
    assert_eq!(imported.sha256, exported.sha256);

    let stripe_view = get_policy(&db, "stripe", now_ms + 6000).unwrap();
    assert_eq!(stripe_view.user_override["my_kyc_note"], "已绑定香港公司主体");
}

#[test]
fn list_impacted_entities_detects_deprecated_prefix_and_missing_mfa() {
    let (_dir, db, cold) = open_test_db("impacted");
    let now_ms = 1_780_000_000_000i64;
    ensure_baseline_seeded(&db, now_ms).unwrap();

    let upsert = UpsertEntityRequest {
        id: Some("ent_gh_legacy".to_string()),
        display_name: "GitHub Main Account".to_string(),
        region_code: Some("US".to_string()),
        status: Some(RiskStatus::Normal),
        group_ids: vec![],
        tags: vec!["dev".to_string()],
        attributes: EntityAttributes::PlatformAccount(PlatformAccountAttributes {
            platform_name: "GitHub".to_string(),
            service_type: ServiceType::SocialCustom,
            login_url: Some("https://github.com/acme".to_string()),
            login_method: None,
            primary_email_id: None,
            handle: Some("acme-dev".to_string()),
            password_ref: None,
            password_hint: None,
            totp_secret_ref: None,
            backup_codes_ref: None,
            security_questions: Vec::new(),
            registration_identity_id: None,
            registration_address_snapshot: None,
            registration_postal_code: None,
            registration_ip_snapshot_id: None,
            registered_at: None,
            container_id: None,
            status: None,
            subscription: None,
            session_state_ref: None,
            cookie_ttl_summary: None,
            notes: Some("Uses legacy ghp_ classic token".to_string()),
        }),
        change_source: Some(ChangeSource::AiProposal),
        note: None,
    };
    repo::upsert_entity(&db, &cold, &upsert).unwrap();

    let impacted = list_impacted_entities(&db, Some("github"), now_ms).unwrap();
    assert_eq!(impacted.len(), 1);
    assert_eq!(impacted[0].entity_id, "ent_gh_legacy");
    assert_eq!(impacted[0].platform_id, "github");
    assert_eq!(impacted[0].severity, "high");
    assert!(impacted[0].reasons.iter().any(|r| r.contains("ghp_")));
    assert!(impacted[0].reasons.iter().any(|r| r.contains("2FA")));
}

#[test]
fn mcp_policy_query_tool_and_register_summary_and_resource_work() {
    let (_dir, db, _cold) = open_test_db("mcp_tool");
    let now_ms = 1_780_000_000_000i64;

    // ReadonlyAudit 允许 list / get / list_impacted，禁止 set_user_override
    let listed = execute_policy_query_tool(
        &db,
        McpClientProfile::ReadonlyAudit,
        &json!({ "action": "list" }),
        &[],
        now_ms,
    )
    .unwrap();
    assert!(listed["count"].as_u64().unwrap() >= 8);

    let ro_err = execute_policy_query_tool(
        &db,
        McpClientProfile::ReadonlyAudit,
        &json!({
            "action": "set_user_override",
            "platform_id": "openai",
            "overrides": { "note": "blocked" }
        }),
        &[],
        now_ms,
    )
    .unwrap_err();
    assert_eq!(ro_err.detail.as_deref(), Some("MCP_PROFILE_FORBIDDEN"));

    // DevBlindExec 允许 set_user_override
    let dev_ok = execute_policy_query_tool(
        &db,
        McpClientProfile::DevBlindExec,
        &json!({
            "action": "set_user_override",
            "platform_id": "openai",
            "overrides": { "note": "verified_ok" }
        }),
        &[],
        now_ms,
    )
    .unwrap();
    assert_eq!(dev_ok["policy"]["user_override"]["note"], "verified_ok");

    // session.register(prepare) 政策摘要
    let reg_summary =
        registration_policy_summary_for_domain(&db, "OpenAI", "platform.openai.com", now_ms);
    assert_eq!(reg_summary["matched"], true);
    assert_eq!(reg_summary["platform_id"], "openai");
    assert_eq!(reg_summary["has_user_override"], true);

    // av://policies/summary 资源摘要
    let res = policies_resource_summary(&db, now_ms).unwrap();
    assert!(res["total_policies"].as_u64().unwrap() >= 8);
    assert_eq!(res["user_overridden_count"].as_u64().unwrap(), 1);
}

#[test]
fn readonly_audit_policy_query_refresh_diff_is_forbidden() {
    let (_dir, db, _cold) = open_test_db("ro_refresh_diff");
    let now_ms = 1_780_000_000_000i64;
    let err = execute_policy_query_tool(
        &db,
        McpClientProfile::ReadonlyAudit,
        &json!({
            "action": "refresh_diff",
            "platform_id": "openai"
        }),
        &[],
        now_ms,
    )
    .unwrap_err();
    assert_eq!(err.code, IpcErrorCode::Forbidden);
    assert_eq!(err.detail.as_deref(), Some("MCP_PROFILE_FORBIDDEN"));
}

#[test]
fn apply_policy_diff_rejects_empty_changes_without_updating_verified_at() {
    let (_dir, db, _cold) = open_test_db("empty_changes");
    let base_ms = 1_700_000_000_000i64;
    let before = get_policy(&db, "openai", base_ms).unwrap();
    let later_ms = base_ms + 400 * DAY_MS;

    let err = apply_policy_diff(
        &db,
        &ApplyPolicyDiffRequest {
            platform_id: "openai".to_string(),
            changes: vec![],
        },
        later_ms,
    )
    .unwrap_err();
    assert_eq!(err.code, IpcErrorCode::ValidationFailed);

    let after = get_policy(&db, "openai", later_ms).unwrap();
    assert_eq!(after.last_verified_at, before.last_verified_at);
    assert!(after.is_stale);
}

#[test]
fn import_policy_pack_skips_non_object_fact_and_empty_display_name() {
    let (_dir, db, _cold) = open_test_db("import_bad_items");
    let now_ms = 1_780_000_000_000i64;
    let before = get_policy(&db, "openai", now_ms).unwrap();

    let valid_ev = vec![PolicyEvidenceItemDto {
        field: "api_key_ttl".to_string(),
        source_url: "https://platform.openai.com/docs/api-reference".to_string(),
        evidence_quote: "OpenAI API keys remain active until explicitly revoked by the workspace owner."
            .to_string(),
        published_date: "2026-12-01".to_string(),
    }];
    let bad_items = vec![
        PolicyPackItemDto {
            platform_id: "openai".to_string(),
            display_name: "OpenAI".to_string(),
            domains: vec!["platform.openai.com".to_string()],
            official_fact: Value::Null,
            evidence: valid_ev.clone(),
            published_date: "2026-12-01".to_string(),
            ttl_days: 90,
        },
        PolicyPackItemDto {
            platform_id: "github".to_string(),
            display_name: "   ".to_string(),
            domains: vec!["github.com".to_string()],
            official_fact: json!({ "pat_ttl": "90d" }),
            evidence: valid_ev.clone(),
            published_date: "2026-12-01".to_string(),
            ttl_days: 90,
        },
        PolicyPackItemDto {
            platform_id: "cloudflare".to_string(),
            display_name: "Cloudflare".to_string(),
            domains: vec!["dash.cloudflare.com".to_string()],
            official_fact: json!(["not", "an", "object"]),
            evidence: valid_ev,
            published_date: "2026-12-01".to_string(),
            ttl_days: 90,
        },
    ];
    let sha = compute_policies_sha256(&bad_items).unwrap();
    let pack = PolicyPackEnvelopeDto {
        format_version: 1,
        exported_at_ms: now_ms,
        policies: bad_items,
        sha256: sha,
    };
    let pack_json = serde_json::to_string(&pack).unwrap();
    let resp = import_policy_pack(&db, &ImportPolicyPackRequest { pack_json }, now_ms).unwrap();
    assert_eq!(resp.imported_count, 0);
    assert_eq!(resp.skipped_count, 3);

    let after = get_policy(&db, "openai", now_ms).unwrap();
    assert_eq!(after.official_fact, before.official_fact);
}

#[test]
fn is_valid_iso_date_enforces_real_calendar_day_bounds() {
    assert!(!is_valid_iso_date("2026-02-31"));
    assert!(!is_valid_iso_date("2025-02-29"));
    assert!(!is_valid_iso_date("2026-04-31"));
    assert!(is_valid_iso_date("2024-02-29"));
    assert!(is_valid_iso_date("2026-02-28"));
}

