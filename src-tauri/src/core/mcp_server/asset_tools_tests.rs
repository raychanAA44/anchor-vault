//! Wave R4-10 · M04 v3.0 6 正交资产与控制工具（`vault.query` / `vault.scan` / `vault.probe` /
//! `vault.stage` / `vault.compile` / `control.provider`）零信任测试套件。

use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::params;
use serde_json::json;

use crate::core::entities::{
    Actor, EntityAttributes, EntityType, PlatformAccountAttributes, PlatformAccountStatus,
    SecretKind, SecretRef, ServiceType,
};
use crate::core::mcp_server::asset_tools::{
    clear_stage_idempotency_cache_for_test, control_provider, vault_compile, vault_query,
    vault_scan, vault_stage,
};
use crate::core::mcp_server::protocol::{
    handle_mcp_jsonrpc_line, McpVaultProvider, VaultRuntimeMcpProvider,
};
use crate::core::mcp_server::McpHostManager;
use crate::core::storage::keys::VaultKeys;
use crate::core::storage::sqlcipher::repo;
use crate::core::storage::sqlcipher::repo::ai_provider as repo_ai;
use crate::ipc::{
    AiProviderProtocol, AiProviderSyncScope, AiProxyMode, AllowedMetadataFieldPath,
    CreateStagingProposalRequest, IpcError, IpcErrorCode, McpClientProfile, MetadataPatchValue,
    StagingAction, StagingEntityItem, StagingFieldPatch, StagingFieldPatchOp, StagingPayload,
    StagingSource, UpsertAiProviderRequest, UpsertEntityRequest,
};
use crate::runtime::VaultRuntime;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(1_775_000_000_000)
}

struct TempRuntime {
    dir: std::path::PathBuf,
    runtime: VaultRuntime,
}

impl TempRuntime {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_r4_10_{tag}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let keys = VaultKeys::load_or_create_dev(&dir).expect("dev keys");
        let runtime = VaultRuntime::open_dev(&dir, keys).expect("open dev runtime");
        Self { dir, runtime }
    }
}

impl Drop for TempRuntime {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn seed_account(
    runtime: &VaultRuntime,
    display_name: &str,
    tags: Vec<&str>,
    with_totp: bool,
    stale_days: Option<i64>,
) -> String {
    runtime
        .with_session(|session| {
            let pwd_plain = format!("SuperSecretPwd!2026_{display_name}");
            let pwd_blob = session
                .cold
                .put(pwd_plain.as_bytes(), Some("text/plain"))
                .map_err(IpcError::storage)?;
            let totp_ref = if with_totp {
                let tb = session
                    .cold
                    .put(b"JBSWY3DPEHPK3PXP", Some("text/plain"))
                    .map_err(IpcError::storage)?;
                Some(SecretRef {
                    kind: SecretKind::TotpSecret,
                    cold_blob_id: tb.blob_id,
                    hint: Some("2fa".to_string()),
                })
            } else {
                None
            };
            let ent = repo::upsert_entity_with_pwd_hmac(
                &session.db,
                &session.cold,
                &UpsertEntityRequest {
                    id: None,
                    display_name: display_name.to_string(),
                    region_code: Some("US".to_string()),
                    group_ids: Vec::new(),
                    status: None,
                    tags: tags.into_iter().map(str::to_string).collect(),
                    attributes: EntityAttributes::PlatformAccount(PlatformAccountAttributes {
                        platform_name: display_name.to_string(),
                        service_type: ServiceType::SocialCustom,
                        login_url: Some("https://api.example.com".to_string()),
                        login_method: None,
                        primary_email_id: None,
                        handle: Some("ops@example.com".to_string()),
                        password_ref: Some(SecretRef {
                            kind: SecretKind::Password,
                            cold_blob_id: pwd_blob.blob_id,
                            hint: Some("prod".to_string()),
                        }),
                        password_hint: Some("prod".to_string()),
                        totp_secret_ref: totp_ref,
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
                        notes: Some("billing_cycle monthly".to_string()),
                    }),
                    change_source: None,
                    note: None,
                },
                &session.pwd_hmac,
            )?;
            if let Some(days) = stale_days {
                let old_ts = now_ms() - days * 86_400_000;
                session
                    .db
                    .conn()
                    .execute(
                        "UPDATE entities SET updated_at = ?1 WHERE id = ?2;",
                        params![old_ts, &ent.id],
                    )
                    .map_err(|e| IpcError::storage(e.to_string()))?;
            }
            Ok(ent.id)
        })
        .expect("seed account")
}

#[test]
fn vault_query_six_modes_return_structured_data_with_zero_secrets() {
    let tr = TempRuntime::new("query6");
    let ts = now_ms();
    let e1 = seed_account(&tr.runtime, "AWS Prod", vec!["prod", "cloud"], true, None);
    let e2 = seed_account(&tr.runtime, "GitHub CI", vec!["ci"], false, Some(220));

    tr.runtime
        .with_session(|session| {
            session
                .db
                .conn()
                .execute(
                    "INSERT INTO edges (id, from_entity_id, to_entity_id, relation, created_at)
                     VALUES (?1, ?2, ?3, 'uses', ?4);",
                    params!["edge_q1_q2", &e1, &e2, ts],
                )
                .map_err(|e| IpcError::storage(e.to_string()))?;
            // 给 e1 注入符合 Subscription schema 的账单属性用于 billing 模式验证
            session
                .db
                .conn()
                .execute(
                    "UPDATE entities SET attributes_json = json_set(attributes_json, '$.subscription', json('{\"plan\":\"Pro\",\"amount_minor\":2900,\"currency\":\"USD\",\"cycle\":\"monthly\"}')) WHERE id = ?1;",
                    params![&e1],
                )
                .map_err(|e| IpcError::storage(e.to_string()))?;

            // 1. entities
            let q_ent = vault_query(
                &session.db,
                &json!({ "mode": "entities", "tag": "prod" }),
                &[],
                ts,
            )?;
            assert_eq!(q_ent["count"], 1);
            assert_eq!(q_ent["items"][0]["id"], e1);
            assert!(!q_ent.to_string().contains("SuperSecretPwd!2026"));

            // 2. topology
            let q_topo = vault_query(
                &session.db,
                &json!({ "mode": "topology", "entity_id": &e1, "depth": 2 }),
                &[],
                ts,
            )?;
            assert_eq!(q_topo["node_count"], 2);
            assert_eq!(q_topo["edge_count"], 1);

            // 3. audit
            let q_audit = vault_query(&session.db, &json!({ "mode": "audit" }), &[], ts)?;
            assert_eq!(q_audit["total_entities"], 2);
            assert!(q_audit["stale_count"].as_u64().unwrap() >= 1);

            // 4. billing
            let q_bill = vault_query(&session.db, &json!({ "mode": "billing" }), &[], ts)?;
            assert!(q_bill["total_count"].as_u64().unwrap() >= 1);
            assert!(!q_bill.to_string().contains("SuperSecretPwd!2026"));

            // 5. recovery
            let q_rec = vault_query(&session.db, &json!({ "mode": "recovery" }), &[], ts)?;
            assert_eq!(q_rec["total_checked"], 2);
            assert_eq!(q_rec["with_2fa"], 1);
            assert!(q_rec["gap_count"].as_u64().unwrap() >= 1);

            // 6. rotation_impact
            let q_rot = vault_query(
                &session.db,
                &json!({ "mode": "rotation_impact", "entity_id": &e1 }),
                &[],
                ts,
            )?;
            assert_eq!(q_rot["entity_id"], e1);
            assert!(q_rot["recommended_steps"].as_array().unwrap().len() >= 3);
            Ok(())
        })
        .expect("query6");
}

#[test]
fn vault_scan_blocks_forbidden_paths_diffs_anchorvault_and_redacts_parse_text() {
    let tr = TempRuntime::new("scan");
    let ts = now_ms();
    let e1 = seed_account(&tr.runtime, "Stripe Live", vec!["pay"], true, None);

    tr.runtime
        .with_session(|session| {
            // 1. 严禁扫描浏览器配置或系统受保护目录
            for forbidden in [
                r"C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default",
                r"C:\Users\alice\AppData\Roaming\Microsoft\Protect",
            ] {
                let err = vault_scan(
                    &session.db,
                    &json!({ "mode": "project_secrets", "path": forbidden }),
                    &[],
                    ts,
                )
                .expect_err("must block forbidden path");
                assert_eq!(err.code, IpcErrorCode::Forbidden);
                assert_eq!(err.detail.as_deref(), Some("MCP_SCAN_FORBIDDEN_PATH"));
            }

            // 2. 白名单目录扫描 + .anchorvault.json 绑定差异检查
            let proj_dir = tr.dir.join("demo_repo");
            std::fs::create_dir_all(&proj_dir).unwrap();
            std::fs::write(
                proj_dir.join(".anchorvault.json"),
                serde_json::to_string_pretty(&json!({
                    "schema_version": "1.0",
                    "bindings": {
                        "STRIPE_KEY": { "entity_id": &e1, "secret_kind": "api_key" },
                        "GHOST_KEY": { "entity_id": "ent_missing_999", "secret_kind": "api_key" }
                    }
                }))
                .unwrap(),
            )
            .unwrap();
            let norm_proj =
                crate::core::shred_scanner::normalize_path_string(&proj_dir.to_string_lossy())?;
            session
                .db
                .conn()
                .execute(
                    "INSERT INTO scan_whitelist_roots (id, canonical_path, label, enabled, created_at, updated_at)
                     VALUES ('root_demo', ?1, 'demo', 1, ?2, ?2);",
                    params![norm_proj, ts],
                )
                .map_err(|e| IpcError::storage(e.to_string()))?;

            let scan_res = vault_scan(
                &session.db,
                &json!({ "mode": "project_secrets", "path": proj_dir.to_string_lossy() }),
                &[],
                ts,
            )?;
            let diffs = scan_res["anchorvault_binding_diffs"].as_array().unwrap();
            assert_eq!(diffs.len(), 1);
            assert_eq!(diffs[0]["valid_count"], 1);
            assert_eq!(diffs[0]["missing_count"], 1);

            // 3. parse_text 经 Airlock 脱敏且绝不回吐明文
            let raw_secret = "sk-proj-AbCdEf1234567890ZyXwVu9876543210";
            let parsed = vault_scan(
                &session.db,
                &json!({
                    "mode": "parse_text",
                    "text": format!("OPENAI_API_KEY={raw_secret}\nENDPOINT=https://api.openai.com/v1")
                }),
                &[],
                ts,
            )?;
            assert_eq!(parsed["secret_omitted"], true);
            assert!(!parsed.to_string().contains(raw_secret));
            Ok(())
        })
        .expect("scan");
}

#[test]
fn vault_stage_idempotency_key_prevents_duplicate_proposals() {
    clear_stage_idempotency_cache_for_test();
    let tr = TempRuntime::new("stage");
    let e1 = seed_account(&tr.runtime, "Cloudflare Staging", vec!["cdn"], false, None);

    tr.runtime
        .with_session(|session| {
            let req = CreateStagingProposalRequest {
                source: StagingSource::Ide,
                actor: Actor::Agent,
                action: StagingAction::Update,
                target_entity_id: None,
                expected_target_revision: None,
                diff_summary: None,
                payload: StagingPayload {
                    entity_items: vec![StagingEntityItem {
                        item_id: "item_r410_1".to_string(),
                        action: StagingAction::Update,
                        target_entity_id: Some(e1.clone()),
                        expected_target_revision: Some("rev_1".to_string()),
                        entity_type: EntityType::PlatformAccount,
                        display_name: None,
                        region_code: None,
                        group_ids: Vec::new(),
                        status: None,
                        tags: Vec::new(),
                        attributes: None,
                        field_patches: vec![StagingFieldPatch {
                            field_path: AllowedMetadataFieldPath::AttributesNotes,
                            op: StagingFieldPatchOp::Set,
                            value: Some(MetadataPatchValue::Text("staged note".to_string())),
                        }],
                        cold_blob_refs: Vec::new(),
                    }],
                    edge_items: Vec::new(),
                    note: Some("idempotent stage".to_string()),
                },
            };
            let args = json!({
                "idempotency_key": "idem-r4-10-unique-001",
                "proposal": req,
            });

            let first = vault_stage(&session.db, &session.cold, &args, StagingSource::Mcp)?;
            assert_eq!(first["deduplicated"], false);
            assert_eq!(first["source"], "mcp");

            let second = vault_stage(&session.db, &session.cold, &args, StagingSource::Mcp)?;
            assert_eq!(second["deduplicated"], true);
            assert_eq!(second["proposal_id"], first["proposal_id"]);

            let row_count: i64 = session
                .db
                .conn()
                .query_row("SELECT COUNT(1) FROM staging_proposals;", [], |r| r.get(0))
                .unwrap();
            assert_eq!(row_count, 1);
            Ok(())
        })
        .expect("stage");
}

#[test]
fn vault_compile_six_languages_and_templates_zero_plaintext() {
    let tr = TempRuntime::new("compile");
    let e1 = seed_account(&tr.runtime, "OpenAI Prod", vec!["ai"], true, None);

    tr.runtime
        .with_session(|session| {
            for target in [
                "node",
                "python",
                "rust",
                "go",
                "shell",
                "docker_compose",
                "anchorvault_json",
                "rotation_checklist",
            ] {
                let out = vault_compile(
                    &session.db,
                    &json!({
                        "target": target,
                        "entity_ids": [&e1],
                        "project_name": "my-service"
                    }),
                )?;
                assert_eq!(out["zero_plaintext"], true);
                let snippet = out["snippet"].as_str().unwrap();
                assert!(!snippet.is_empty());
                assert!(!snippet.contains("SuperSecretPwd!2026"));
                assert!(snippet.contains("OPENAI_PROD") || snippet.contains(&e1));
            }

            let agents_out = vault_compile(
                &session.db,
                &json!({
                    "target": "agents_md",
                    "entity_ids": [&e1],
                    "project_name": "my-service"
                }),
            )?;
            assert_eq!(agents_out["zero_plaintext"], true);
            assert_eq!(agents_out["target"], "agents_md");
            let agents_md = agents_out["snippet"].as_str().unwrap();
            let line_count = agents_md.lines().count();
            assert!(
                (15..=25).contains(&line_count),
                "agents_md line count should be 15..=25, got {line_count}:\n{agents_md}"
            );
            assert!(agents_md.contains("OPENAI_PROD"));
            assert!(agents_md.contains(".anchorvault.json"));
            assert!(agents_md.contains(".env"));
            assert!(agents_md.contains("anchor-mcp-bridge"));
            assert!(agents_md.contains("exec.cli"));
            assert!(agents_md.contains("exec.http"));
            assert!(!agents_md.contains("SuperSecretPwd!2026"));

            let air = crate::local_engine::airlock::sanitize_outbound(
                agents_md,
                &[] as &[&str],
                &["SuperSecretPwd!2026"],
            );
            assert_eq!(air.redacted_count, 0, "agents_md must pass Airlock cleanly");
            Ok(())
        })
        .expect("compile");
}

#[test]
fn control_provider_reports_budget_and_blocks_readonly_switch() {
    let tr = TempRuntime::new("provider");
    let ts = now_ms();

    tr.runtime
        .with_session(|session| {
            let p1 = repo_ai::upsert_ai_provider(
                &session.db,
                &UpsertAiProviderRequest {
                    id: Some("prov_a".to_string()),
                    name: "Local Ollama".to_string(),
                    protocol: AiProviderProtocol::OllamaNative,
                    base_url: "http://127.0.0.1:11434".to_string(),
                    model_id: "qwen2.5:7b".to_string(),
                    fast_model_id: None,
                    credential_entity_id: None,
                    proxy_mode: AiProxyMode::Direct,
                    proxy_url: None,
                    timeout_ms: Some(15_000),
                    max_tokens: Some(1024),
                    daily_token_limit: Some(10_000),
                    is_default: true,
                    enabled: true,
                    sync_scope: AiProviderSyncScope::LocalOnly,
                },
                ts,
            )?;
            let p2 = repo_ai::upsert_ai_provider(
                &session.db,
                &UpsertAiProviderRequest {
                    id: Some("prov_b".to_string()),
                    name: "Cloud OpenAI".to_string(),
                    protocol: AiProviderProtocol::OpenaiCompat,
                    base_url: "https://api.openai.com/v1".to_string(),
                    model_id: "gpt-4o-mini".to_string(),
                    fast_model_id: None,
                    credential_entity_id: None,
                    proxy_mode: AiProxyMode::Direct,
                    proxy_url: None,
                    timeout_ms: Some(15_000),
                    max_tokens: Some(2048),
                    daily_token_limit: Some(50_000),
                    is_default: false,
                    enabled: true,
                    sync_scope: AiProviderSyncScope::LocalOnly,
                },
                ts,
            )?;
            repo_ai::insert_ai_trace(
                &session.db,
                &repo_ai::NewAiTrace {
                    session_id: None,
                    provider_id: Some(&p1.id),
                    protocol: "ollama_native",
                    model_id: "qwen2.5:7b",
                    route_tier: "L1",
                    outcome: "ok",
                    prompt_tokens: 400,
                    completion_tokens: 600,
                    total_tokens: 1000,
                    latency_ms: 120,
                    cred_sha256_prefix: None,
                    airlock_redacted_count: 1,
                    detail: "ok",
                    created_at: ts,
                },
            )?;

            let status = control_provider(
                &session.db,
                McpClientProfile::ReadonlyAudit,
                &json!({ "action": "status" }),
                ts,
            )?;
            assert_eq!(status["default_provider_id"], "prov_a");
            let provs = status["providers"].as_array().unwrap();
            let p1_row = provs.iter().find(|p| p["id"] == "prov_a").unwrap();
            assert_eq!(p1_row["tokens_used_today"], 1000);
            assert_eq!(p1_row["tokens_remaining_today"], 9000);
            assert_eq!(status["recent_traces"].as_array().unwrap().len(), 1);

            let err = control_provider(
                &session.db,
                McpClientProfile::ReadonlyAudit,
                &json!({ "action": "set_default", "provider_id": p2.id }),
                ts,
            )
            .expect_err("readonly must be blocked");
            assert_eq!(err.code, IpcErrorCode::Forbidden);
            assert_eq!(err.detail.as_deref(), Some("MCP_PROFILE_FORBIDDEN"));

            let switched = control_provider(
                &session.db,
                McpClientProfile::AdminCurator,
                &json!({ "action": "set_default", "provider_id": "prov_b" }),
                ts,
            )?;
            assert_eq!(switched["default_provider_id"], "prov_b");
            Ok(())
        })
        .expect("provider");
}

#[test]
fn tools_list_exposes_all_orthogonal_tools_with_annotations_per_profile() {
    let tr = TempRuntime::new("rt");
    let provider = VaultRuntimeMcpProvider::new(&tr.runtime);
    let mgr = McpHostManager::new();
    let ts = now_ms();
    mgr.set_enabled(true, ts);

    let (_, ro_tok) = mgr
        .add_whitelisted_client_with_profile("ro", "RO", McpClientProfile::ReadonlyAudit, ts)
        .unwrap();
    let (_, dev_tok) = mgr
        .add_whitelisted_client_with_profile("dev", "DEV", McpClientProfile::DevBlindExec, ts)
        .unwrap();
    let (_, adm_tok) = mgr
        .add_whitelisted_client_with_profile("adm", "ADM", McpClientProfile::AdminCurator, ts)
        .unwrap();

    for (cid, tok, expected_count) in [
        ("ro", ro_tok.as_str(), 8usize),
        ("dev", dev_tok.as_str(), 18usize),
        ("adm", adm_tok.as_str(), 19usize),
    ] {
        let mut sess = None;
        let init = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut sess,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "client_id": cid, "handshake_token": tok }
            })
            .to_string(),
            ts,
        );
        assert!(init.get("result").is_some(), "init failed for {cid}");

        let list = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut sess,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            ts,
        );
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), expected_count, "profile={cid}");
        for t in tools {
            let ann = &t["annotations"];
            assert!(ann["title"].is_string());
            assert!(ann["readOnlyHint"].is_boolean());
            assert!(ann["destructiveHint"].is_boolean());
            assert!(ann["idempotentHint"].is_boolean());
            assert!(ann["openWorldHint"].is_boolean());
        }
    }

    assert!(provider.is_unlocked());
}
