//! Wave R4-10 · M04 v3.0 6 正交资产与控制工具（`vault.query` / `vault.scan` / `vault.probe` /
//! `vault.stage` / `vault.compile` / `control.provider`）零信任测试套件。

use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::params;
use serde_json::{json, Value};

use crate::core::entities::{
    Actor, EntityAttributes, EntityType, PlatformAccountAttributes, PlatformAccountStatus,
    SecretKind, SecretRef, ServiceType,
};
use crate::core::mcp_server::asset_tools::{
    clear_stage_idempotency_cache_for_test, control_provider, env_bindings_summary_scoped,
    vault_compile, vault_query, vault_query_scoped, vault_scan, vault_stage,
};
use crate::core::mcp_server::protocol::{
    handle_mcp_jsonrpc_line, is_tool_allowed_for_profile, mcp_tools_catalog,
    mcp_tools_catalog_for_era, tool_metadata, McpVaultProvider, VaultRuntimeMcpProvider,
    MCP_TOOL_METADATA,
};
use crate::core::mcp_server::{McpHostManager, McpSessionBoundary};
use crate::core::storage::keys::VaultKeys;
use crate::core::storage::sqlcipher::repo;
use crate::core::storage::sqlcipher::SqlCipherDb;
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
    // Deterministic test entity ID: slug + short monotonic sequence. The
    // sequence never forms a long consecutive-digit run, so the generated
    // ID can never collide with the Airlock PAN scan (13+ digits) that
    // flaked vault_compile_*_agents_md ~1/20 with random ent_<32hex> IDs.
    static NEXT_SEED_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = NEXT_SEED_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let slug: String = display_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let entity_id = format!("ent_{slug}_{seq}");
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
                    id: Some(entity_id.clone()),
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

    for (cid, tok, profile) in [
        ("ro", ro_tok.as_str(), McpClientProfile::ReadonlyAudit),
        ("dev", dev_tok.as_str(), McpClientProfile::DevBlindExec),
        ("adm", adm_tok.as_str(), McpClientProfile::AdminCurator),
    ] {
        // WO-AG-01 · 单源契约：legacy 兼容纪元（2025-11-25）完整目录计数直接由元数据表派生。
        let expected_count = MCP_TOOL_METADATA
            .iter()
            .filter(|meta| is_tool_allowed_for_profile(meta.name, profile))
            .count();
        let mut sess = None;
        let init = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut sess,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "client_id": cid,
                    "handshake_token": tok
                }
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
        let full_names: std::collections::BTreeSet<&str> = tools
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        let allowed_names: std::collections::BTreeSet<&str> = MCP_TOOL_METADATA
            .iter()
            .filter(|meta| is_tool_allowed_for_profile(meta.name, profile))
            .map(|meta| meta.name)
            .collect();
        assert_eq!(
            full_names, allowed_names,
            "legacy full projection must equal metadata allowed set for {cid}"
        );
        for t in tools {
            let name = t["name"].as_str().unwrap();
            let meta = tool_metadata(name).expect("catalog tool must exist in metadata table");
            let description = t["description"].as_str().unwrap_or_default();
            match meta.deprecated_replacement {
                Some(replacement) => assert!(
                    description.ends_with(&format!(
                        " [DEPRECATED; removal >= 12 months; use {replacement}]"
                    )),
                    "deprecated suffix missing for {name}: {description}"
                ),
                None => assert!(
                    !description.contains("[DEPRECATED"),
                    "unexpected deprecation suffix for {name}"
                ),
            }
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

struct TempScopedDb {
    dir: std::path::PathBuf,
    db: SqlCipherDb,
}

impl TempScopedDb {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_r4_10_scope_{tag}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create scope temp dir");
        let mut db = SqlCipherDb::open(&dir.join("vault.db"), &[0x44u8; 32]).expect("open scope db");
        db.initialize().expect("migrate scope db");
        Self { dir, db }
    }
}

impl Drop for TempScopedDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// FIX-P0-A · ADV-14：绑定档案 prf_work 的外部 Agent 在六个 vault.query 模式下
/// 均不得窥探 prf_personal 的名称、拓扑、账单、恢复缺口、审计统计或轮换影响。
#[test]
fn vault_query_scoped_six_modes_isolate_cross_profile_metadata() {
    let t = TempScopedDb::new("six_modes");
    let now = 1_760_000_000_000i64;
    let old = now - 200 * 86_400_000i64;
    let attrs_a1 = r#"{"kind":"platform_account","platform_name":"Work Alpha","service_type":"social_custom","totp_secret_ref":{"kind":"totp_secret","cold_blob_id":"blob_a_totp"},"backup_codes_ref":{"kind":"backup_codes","cold_blob_id":"blob_a_backup"},"subscription":{"plan":"Pro","amount_minor":1250,"currency":"USD","cycle":"monthly"}}"#;
    let attrs_a2 = r#"{"kind":"platform_account","platform_name":"Work Beta","service_type":"social_custom"}"#;
    let attrs_b1 = r#"{"kind":"platform_account","platform_name":"Personal SecretBank","service_type":"social_custom","subscription":{"plan":"PrivateBankPlan","amount_minor":9900,"currency":"EUR","cycle":"yearly"}}"#;
    let attrs_b2 = r#"{"kind":"platform_account","platform_name":"Personal Vault","service_type":"social_custom","totp_secret_ref":{"kind":"totp_secret","cold_blob_id":"blob_b_totp"},"backup_codes_ref":{"kind":"backup_codes","cold_blob_id":"blob_b_backup"}}"#;
    t.db.conn()
        .execute(
            "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, profile_id, created_at, updated_at) \
             VALUES ('ent_a1', 'platform_account', 'Work Alpha', 'banned', ?1, 'prf_work', ?5, ?5), \
                    ('ent_a2', 'platform_account', 'Work Beta', 'normal', ?4, 'prf_work', ?5, ?5), \
                    ('ent_b1', 'platform_account', 'Personal SecretBank', 'normal', ?2, 'prf_personal', ?5, ?6), \
                    ('ent_b2', 'platform_account', 'Personal Vault', 'normal', ?3, 'prf_personal', ?5, ?6);",
            params![attrs_a1, attrs_b1, attrs_b2, attrs_a2, now, old],
        )
        .expect("seed profiles");
    t.db.conn()
        .execute(
            "INSERT INTO edges (id, from_entity_id, to_entity_id, relation, created_at) VALUES \
             ('edge_a1_a2', 'ent_a1', 'ent_a2', 'owns', ?1), \
             ('edge_a1_b1', 'ent_a1', 'ent_b1', 'owns', ?1), \
             ('edge_b1_b2', 'ent_b1', 'ent_b2', 'owns', ?1);",
            params![now],
        )
        .expect("seed edges");
    t.db.conn()
        .execute(
            "INSERT INTO staging_proposals (id, source, actor, target_entity_id, expected_target_revision, action, payload_json, status, created_at) VALUES \
             ('prop_a_pending', 'mcp', 'agent', 'ent_a1', 'rev_a1', 'update', '{}', 'pending', ?1), \
             ('prop_b_pending', 'mcp', 'agent', 'ent_b1', 'rev_b1', 'update', '{}', 'pending', ?1);",
            params![now],
        )
        .expect("seed proposals");

    let boundary = McpSessionBoundary {
        bound_profile_id: Some("prf_work".to_string()),
        bound_project_scope: None,
    };
    let query = |args: serde_json::Value| {
        vault_query_scoped(&t.db, &args, &[], now + 100, Some(&boundary))
    };

    // 1) entities
    let entities = query(json!({ "mode": "entities" })).expect("entities scoped");
    let entities_text = entities.to_string();
    assert_eq!(entities["count"], 2, "entities={entities}");
    assert!(entities_text.contains("Work Alpha") && entities_text.contains("Work Beta"));
    assert!(!entities_text.contains("Personal") && !entities_text.contains("ent_b"));

    // 2) topology：跨档案边 ent_a1 -> ent_b1 必须被裁掉，且拒绝对 ent_b1 起查
    let topology = query(json!({ "mode": "topology", "entity_id": "ent_a1", "depth": 2 }))
        .expect("topology scoped");
    let topology_text = topology.to_string();
    assert!(topology_text.contains("ent_a2"), "topology={topology}");
    assert!(!topology_text.contains("Personal") && !topology_text.contains("ent_b"));
    let err = query(json!({ "mode": "topology", "entity_id": "ent_b1" }))
        .expect_err("foreign topology root must fail closed");
    assert!(err.message.contains("SCOPE_VIOLATION"), "err={}", err.message);

    // 3) audit：只统计 A 内复用组/待审提案/陈旧凭据，不泄露 B 名称
    let audit = query(json!({ "mode": "audit" })).expect("audit scoped");
    let audit_text = audit.to_string();
    assert_eq!(audit["total_entities"], 2, "audit={audit}");
    assert_eq!(audit["pending_proposals"], 1, "audit={audit}");
    assert_eq!(audit["stale_count"], 0, "audit={audit}");
    assert!(!audit_text.contains("Personal") && !audit_text.contains("ent_b"));
    let unlocked_audit = vault_query(&t.db, &json!({ "mode": "audit" }), &[], now)
        .expect("unlocked audit");
    assert_eq!(unlocked_audit["stale_count"], 2, "unlocked_audit={unlocked_audit}");
    assert!(unlocked_audit.to_string().contains("Personal SecretBank"));

    // 4) billing：仅 A 账单进入合计
    let billing = query(json!({ "mode": "billing" })).expect("billing scoped");
    let billing_text = billing.to_string();
    assert_eq!(billing["total_count"], 1, "billing={billing}");
    assert!(billing_text.contains("USD") && !billing_text.contains("EUR"), "billing={billing}");
    assert!(!billing_text.contains("Personal") && !billing_text.contains("ent_b"));

    // 5) recovery：仅 A 缺口，不含 B 名称
    let recovery = query(json!({ "mode": "recovery" })).expect("recovery scoped");
    let recovery_text = recovery.to_string();
    assert_eq!(recovery["total_checked"], 2, "recovery={recovery}");
    assert_eq!(recovery["gap_count"], 1, "recovery={recovery}");
    assert!(recovery_text.contains("Work Beta"), "recovery={recovery}");
    assert!(!recovery_text.contains("Personal") && !recovery_text.contains("ent_b"));

    // 6) rotation_impact：只列 A 受影响实体，且拒绝对 B 起查
    let rotation = query(json!({ "mode": "rotation_impact", "entity_id": "ent_a1" }))
        .expect("rotation scoped");
    let rotation_text = rotation.to_string();
    assert!(rotation_text.contains("ent_a2"), "rotation={rotation}");
    assert!(!rotation_text.contains("Personal") && !rotation_text.contains("ent_b"));
    let err = query(json!({ "mode": "rotation_impact", "entity_id": "ent_b1" }))
        .expect_err("foreign rotation root must fail closed");
    assert!(err.message.contains("SCOPE_VIOLATION"), "err={}", err.message);

    // 未绑定 boundary 的内部调用保持全量可用（不削弱既有合法调用）
    let all = vault_query(&t.db, &json!({ "mode": "entities" }), &[], now)
        .expect("internal unscoped query");
    assert_eq!(all["count"], 4, "internal={all}");
}

/// FIX-P0-A red-team：`av://env/bindings` 必须先按档案 WHERE 再 LIMIT 200，
/// 其他档案的 205 条新实体不得挤掉绑定档案 A 的 3 条较旧绑定。
#[test]
fn env_bindings_summary_scoped_filters_profile_before_limit() {
    let t = TempScopedDb::new("bindings_limit");
    let now = 1_760_000_100_000i64;
    for idx in 0..205 {
        t.db.conn()
            .execute(
                "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, profile_id, created_at, updated_at) \
                 VALUES (?1, 'platform_account', ?2, 'normal', '{}', 'prf_other', ?3, ?3);",
                params![
                    format!("ent_other_{idx}"),
                    format!("Other Noise {idx}"),
                    now + 10_000 + idx
                ],
            )
            .expect("seed other profile entity");
    }
    for idx in 0..3 {
        t.db.conn()
            .execute(
                "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, profile_id, created_at, updated_at) \
                 VALUES (?1, 'platform_account', ?2, 'normal', '{}', 'prf_work', ?3, ?3);",
                params![
                    format!("ent_work_{idx}"),
                    format!("Work Binding {idx}"),
                    now + idx
                ],
            )
            .expect("seed work profile entity");
    }

    let scoped = env_bindings_summary_scoped(&t.db, Some("prf_work")).expect("scoped bindings");
    assert_eq!(scoped["count"], 3, "scoped={scoped}");
    let items = scoped["bindings"].as_array().expect("bindings array");
    assert_eq!(items.len(), 3);
    assert!(items
        .iter()
        .all(|b| b["entity_id"].as_str().is_some_and(|id| id.starts_with("ent_work_"))));
    let scoped_text = scoped.to_string();
    assert!(!scoped_text.contains("Other Noise"));

    let unscoped = env_bindings_summary_scoped(&t.db, None).expect("unscoped bindings");
    assert_eq!(unscoped["count"], 200, "legacy LIMIT 200 behavior");
    assert!(!unscoped.to_string().contains("Work Binding"));
}

#[test]
fn wo_ag_03_nhi_drift_scoped_hides_foreign_profile_and_never_leaks_plaintext() {
    let t = TempScopedDb::new("nhi_drift");
    let now = 1_760_000_000_000i64;
    let sentinel = "SuperSecretPwd!2026-nhi-must-not-leak";
    t.db.conn()
        .execute(
            "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, profile_id, created_at, updated_at) \
             VALUES ('ent_nhi_work', 'platform_account', 'Work Deploy', 'normal', '{}', 'prf_work', ?1, ?1), \
                    ('ent_nhi_personal', 'platform_account', 'Personal SecretBank', 'normal', ?2, 'prf_personal', ?1, ?1);",
            params![now, json!({"secret": sentinel}).to_string()],
        )
        .expect("seed NHI entities");
    t.db.conn()
        .execute(
            "INSERT INTO machine_identities \
             (id, owner_entity_id, display_name, issuer, credential_kind, declared_scopes_json, observed_scopes_json, status, expires_at, last_observed_at, created_at, updated_at) \
             VALUES \
             ('nhi_work_key', 'ent_nhi_work', 'Work Deploy Key', 'Example CI', 'api_key', '[\"read\",\"write\"]', '[\"read\"]', 'active', ?1, ?3, ?3, ?3), \
             ('nhi_personal_key', 'ent_nhi_personal', 'Personal Private Key', 'Example CI', 'api_key', '[\"admin\"]', '[\"admin\"]', 'active', ?2, ?3, ?3, ?3);",
            params![now + 7 * 86_400_000i64, now - 86_400_000i64, now],
        )
        .expect("seed machine identities");
    // Extra foreign identity under the same profile name shape must remain private too.
    t.db.conn()
        .execute(
            "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, profile_id, created_at, updated_at) \
             VALUES ('ent_nhi_work_other', 'platform_account', 'Work Other', 'normal', '{}', 'prf_other', ?1, ?1);",
            params![now],
        )
        .expect("seed other profile");
    t.db.conn()
        .execute(
            "INSERT INTO machine_identities \
             (id, owner_entity_id, display_name, issuer, credential_kind, declared_scopes_json, observed_scopes_json, status, expires_at, last_observed_at, created_at, updated_at) \
             VALUES ('nhi_other_key', 'ent_nhi_work_other', 'Other Profile Key', 'Example CI', 'api_key', '[\"admin\"]', '[\"admin\"]', 'expiring', ?1, ?2, ?2, ?2);",
            params![now + 2 * 86_400_000i64, now],
        )
        .expect("seed other machine identity");

    let boundary = McpSessionBoundary {
        bound_profile_id: Some("prf_work".to_string()),
        bound_project_scope: None,
    };
    let out = vault_query_scoped(
        &t.db,
        &json!({ "mode": "nhi_drift" }),
        &[],
        now + 100,
        Some(&boundary),
    )
    .expect("scoped nhi_drift");
    let text = out.to_string();
    assert_eq!(out["mode"], "nhi_drift");
    assert_eq!(out["zero_plaintext"], true);
    assert_eq!(out["expiring_soon_days"], 14);
    assert_eq!(out["checked_count"], 1, "out={out}");
    assert_eq!(out["identities"].as_array().map(Vec::len), Some(1));
    assert_eq!(out["identities"][0]["id"], "nhi_work_key");
    assert_eq!(out["expiring_soon_count"], 1, "out={out}");
    assert!(text.contains("Work Deploy Key"), "out={out}");
    assert!(!text.contains("Personal"), "foreign entity leaked: {out}");
    assert!(!text.contains("nhi_personal_key"), "foreign identity leaked: {out}");
    assert!(!text.contains("nhi_other_key"), "other profile identity leaked: {out}");
    assert!(!text.contains("Other Profile Key"), "other profile identity leaked: {out}");
    assert!(!text.contains(sentinel), "plaintext sentinel leaked: {out}");
    assert!(!text.contains("av://"), "pointer details should not be projected: {out}");

    let unscoped = vault_query(&t.db, &json!({ "mode": "nhi_drift" }), &[], now + 100)
        .expect("unscoped nhi_drift");
    assert_eq!(unscoped["checked_count"], 3, "unscoped={unscoped}");
}

#[test]
fn wo_ag_03_rotation_playbook_is_zero_plaintext_and_requires_entity() {
    let t = TempScopedDb::new("rotation_playbook");
    let now = 1_760_000_000_000i64;
    t.db.conn()
        .execute(
            "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, profile_id, created_at, updated_at) \
             VALUES ('ent_nhi_work', 'platform_account', 'Work Deploy', 'normal', '{}', 'prf_work', ?1, ?1);",
            params![now],
        )
        .expect("seed entity");
    t.db.conn()
        .execute(
            "INSERT INTO machine_identities \
             (id, owner_entity_id, display_name, issuer, credential_kind, declared_scopes_json, observed_scopes_json, status, expires_at, last_observed_at, created_at, updated_at) \
             VALUES ('nhi_work_key', 'ent_nhi_work', 'Work Deploy Key', 'Example CI', 'api_key', '[\"read\",\"write\"]', '[\"read\"]', 'active', ?1, ?2, ?2, ?2);",
            params![now + 7 * 86_400_000i64, now],
        )
        .expect("seed machine identity");
    let out = vault_compile(
        &t.db,
        &json!({ "target": "rotation_playbook", "entity_id": "ent_nhi_work" }),
    )
    .expect("rotation playbook");
    assert_eq!(out["target"], "rotation_playbook");
    assert_eq!(out["zero_plaintext"], true);
    let snippet = out["snippet"].as_str().expect("string snippet");
    let playbook: Value = serde_json::from_str(snippet).expect("playbook JSON");
    assert_eq!(playbook["identity_id"], "nhi_work_key");
    assert_eq!(playbook["auto_rotate"], false);
    assert_eq!(playbook["plaintext_included"], false);
    assert_eq!(playbook["double_phase_overlap_required"], true);
    assert_eq!(playbook["steps"].as_array().map(Vec::len), Some(4));
    assert!(snippet.contains("双阶段重叠"), "missing overlap guidance: {snippet}");
    assert!(!snippet.contains("SuperSecretPwd!2026"));

    let err = vault_compile(&t.db, &json!({ "target": "rotation_playbook" }))
        .expect_err("entity_id required");
    assert!(err.message.contains("entity_id"), "err={}", err.message);
}

#[test]
fn wo_ag_03_nhi_modes_append_audit_chain_events_for_all_three_profiles() {
    let tr = TempRuntime::new("nhi_audit");
    let ts = now_ms();
    let entity_id = "ent_ag03_audit_work";
    tr.runtime
        .with_session(|session| {
            session
                .db
                .conn()
                .execute(
                    "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, profile_id, created_at, updated_at) \
                     VALUES (?1, 'platform_account', 'Audit Work', 'normal', '{}', 'prf_work', ?2, ?2);",
                    params![entity_id, ts],
                )
                .map_err(|e| IpcError::storage(e.to_string()))?;
            session
                .db
                .conn()
                .execute(
                    "INSERT INTO machine_identities \
                     (id, owner_entity_id, display_name, issuer, credential_kind, declared_scopes_json, observed_scopes_json, status, expires_at, last_observed_at, created_at, updated_at) \
                     VALUES ('nhi_ag03_audit_key', ?1, 'Audit Deploy Key', 'Example CI', 'api_key', '[\"read\"]', '[\"read\"]', 'active', ?2, ?3, ?3, ?3);",
                    params![entity_id, ts + 7 * 86_400_000i64, ts],
                )
                .map_err(|e| IpcError::storage(e.to_string()))?;
            Ok(())
        })
        .expect("seed audit fixture");
    let provider = VaultRuntimeMcpProvider::new(&tr.runtime);
    for (idx, profile) in [
        McpClientProfile::ReadonlyAudit,
        McpClientProfile::DevBlindExec,
        McpClientProfile::AdminCurator,
    ]
    .into_iter()
    .enumerate()
    {
        let client_id = format!("wo-ag03-audit-{idx}");
        let mgr = McpHostManager::new();
        mgr.set_enabled(true, ts);
        let (_, token) = mgr
            .add_whitelisted_client_with_profile(&client_id, "WO Audit", profile, ts)
            .unwrap();
        mgr.bind_client_session_boundary(&client_id, Some("prf_work".to_string()), None)
            .unwrap();
        let mut session = None;
        let init = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "client_id": client_id.clone(),
                    "handshake_token": token.as_str()
                }
            })
            .to_string(),
            ts,
        );
        assert!(init.get("error").is_none(), "init={init}");
        let query = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "vault.query", "arguments": { "mode": "nhi_drift" } }
            })
            .to_string(),
            ts + 1,
        );
        assert!(query.get("error").is_none(), "query={query}");
        assert_eq!(
            query["result"]["content"][0]["json"]["zero_plaintext"],
            true,
            "query={query}"
        );
        let compile = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "vault.compile",
                    "arguments": { "target": "rotation_playbook", "entity_id": entity_id }
                }
            })
            .to_string(),
            ts + 2,
        );
        assert!(compile.get("error").is_none(), "compile={compile}");
        let (query_audits, compile_audits) = tr
            .runtime
            .with_session(|session| {
                let query_count = session
                    .db
                    .conn()
                    .query_row(
                        "SELECT COUNT(*) FROM audit_chain_events WHERE action_kind = ?1 AND actor = ?2;",
                        params!["mcp_nhi_drift_read", &client_id],
                        |row| row.get::<_, i64>(0),
                    )
                    .map_err(|e| IpcError::storage(e.to_string()))?;
                let compile_count = session
                    .db
                    .conn()
                    .query_row(
                        "SELECT COUNT(*) FROM audit_chain_events WHERE action_kind = ?1 AND actor = ?2;",
                        params!["mcp_rotation_playbook_read", &client_id],
                        |row| row.get::<_, i64>(0),
                    )
                    .map_err(|e| IpcError::storage(e.to_string()))?;
                Ok((query_count, compile_count))
            })
            .unwrap();
        assert_eq!(query_audits, 1, "profile={profile:?} query audits");
        assert_eq!(compile_audits, 1, "profile={profile:?} compile audits");
    }
}

fn find_catalog_tool<'a>(tools: &'a [Value], name: &str) -> &'a Value {
    tools
        .iter()
        .find(|t| t["name"] == name)
        .unwrap_or_else(|| panic!("catalog missing tool {name}"))
}

const DEPRECATED_LEGACY_V1_TOOLS: [&str; 5] = [
    "vault.list_entities_summary",
    "vault.get_entity_metadata",
    "vault.check_risk_propagation",
    "vault.propose_change",
    "vault.request_blind_handle",
];

#[test]
fn wo_ag_01_catalog_single_source_of_truth_matches_metadata_for_every_profile() {
    assert_eq!(MCP_TOOL_METADATA.len(), 20, "metadata table must cover all 20 tools");
    let unique_meta: std::collections::BTreeSet<&str> =
        MCP_TOOL_METADATA.iter().map(|m| m.name).collect();
    assert_eq!(unique_meta.len(), 20, "metadata tool names must be unique");
    let deprecated: Vec<&str> = MCP_TOOL_METADATA
        .iter()
        .filter(|m| m.deprecated_replacement.is_some())
        .map(|m| m.name)
        .collect();
    assert_eq!(deprecated, DEPRECATED_LEGACY_V1_TOOLS.to_vec());
    for meta in MCP_TOOL_METADATA {
        assert_eq!(
            meta.hidden_in_2026_07_28,
            meta.deprecated_replacement.is_some(),
            "hidden flag follows deprecation for {}",
            meta.name
        );
    }
    assert!(tool_metadata("vault.browser_autofill").is_some());
    assert!(tool_metadata("vault.not_a_tool").is_none());
    assert!(!is_tool_allowed_for_profile("vault.not_a_tool", McpClientProfile::AdminCurator));

    let mut counts = Vec::new();
    for profile in [
        McpClientProfile::ReadonlyAudit,
        McpClientProfile::DevBlindExec,
        McpClientProfile::AdminCurator,
    ] {
        let expected_names: std::collections::BTreeSet<&str> = MCP_TOOL_METADATA
            .iter()
            .filter(|meta| is_tool_allowed_for_profile(meta.name, profile))
            .map(|meta| meta.name)
            .collect();
        let full = mcp_tools_catalog(profile);
        let tools = full["tools"].as_array().expect("tools array");
        let mut names = Vec::new();
        for tool in tools {
            let name = tool["name"].as_str().expect("tool name");
            names.push(name);
            let meta = tool_metadata(name).expect("every projected tool must exist in metadata table");
            let description = tool["description"].as_str().unwrap_or_default();
            match meta.deprecated_replacement {
                Some(replacement) => {
                    assert!(
                        description.contains("[DEPRECATED; removal >= 12 months; use "),
                        "missing deprecation marker for {name}: {description}"
                    );
                    assert!(
                        description.ends_with(&format!(
                            "[DEPRECATED; removal >= 12 months; use {replacement}]"
                        )),
                        "deprecation suffix mismatch for {name}: {description}"
                    );
                }
                None => assert!(
                    !description.contains("[DEPRECATED"),
                    "non-deprecated {name} must not carry a deprecation marker"
                ),
            }
        }
        let unique: std::collections::BTreeSet<&str> = names.iter().copied().collect();
        assert_eq!(unique.len(), names.len(), "duplicate tool names for {profile:?}: {names:?}");
        assert_eq!(
            unique, expected_names,
            "catalog projection must equal metadata allowed set for {profile:?}"
        );

        let modern = mcp_tools_catalog_for_era(profile, true);
        let modern_names: std::collections::BTreeSet<&str> = modern["tools"]
            .as_array()
            .expect("modern tools array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        let expected_modern: std::collections::BTreeSet<&str> = MCP_TOOL_METADATA
            .iter()
            .filter(|meta| {
                is_tool_allowed_for_profile(meta.name, profile) && !meta.hidden_in_2026_07_28
            })
            .map(|meta| meta.name)
            .collect();
        assert_eq!(modern_names, expected_modern, "modern projection mismatch for {profile:?}");
        for old in DEPRECATED_LEGACY_V1_TOOLS {
            assert!(!modern_names.contains(old), "modern catalog must hide {old} for {profile:?}");
        }
        let legacy = mcp_tools_catalog_for_era(profile, false);
        assert_eq!(legacy, full, "legacy projection equals full catalog for {profile:?}");
        counts.push((profile, names.len(), modern_names.len()));
    }
    assert_eq!(
        counts,
        vec![
            (McpClientProfile::ReadonlyAudit, 8usize, 5usize),
            (McpClientProfile::DevBlindExec, 19usize, 14usize),
            (McpClientProfile::AdminCurator, 20usize, 15usize),
        ],
        "legacy/full -> 2026-07-28 counts per profile"
    );

    // 单源描述/枚举：Admin 完整目录覆盖全部 20 工具，以下字段必须与新契约一致。
    let admin = mcp_tools_catalog(McpClientProfile::AdminCurator);
    let admin_tools = admin["tools"].as_array().expect("admin tools");
    let query_enum: Vec<&str> = find_catalog_tool(admin_tools, "vault.query")
        ["inputSchema"]["properties"]["mode"]["enum"]
        .as_array()
        .expect("vault.query mode enum")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for value in ["overview", "env_bindings", "risk_propagation"] {
        assert!(query_enum.contains(&value), "vault.query mode enum missing {value}: {query_enum:?}");
    }
    let compile_enum: Vec<&str> = find_catalog_tool(admin_tools, "vault.compile")
        ["inputSchema"]["properties"]["target"]["enum"]
        .as_array()
        .expect("vault.compile target enum")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(compile_enum.contains(&"agents_md"), "vault.compile target enum missing agents_md");
    let payment = find_catalog_tool(admin_tools, "payment.spend_request");
    assert!(
        payment["description"]
            .as_str()
            .unwrap_or_default()
            .contains("消费事前限额审批与非敏授权回执/待核销账单草稿（不含自动支付或自动填卡执行）"),
        "payment.spend_request description must carry the non-execution boundary"
    );
    // vault.browser_autofill 仍保留：DevBlindExec 与 AdminCurator 目录均投影。
    for profile in [McpClientProfile::DevBlindExec, McpClientProfile::AdminCurator] {
        let catalog = mcp_tools_catalog(profile);
        let tools = catalog["tools"].as_array().unwrap();
        let _ = find_catalog_tool(tools, "vault.browser_autofill");
        let _ = find_catalog_tool(tools, "payment.spend_request");
    }
    let readonly_catalog = mcp_tools_catalog(McpClientProfile::ReadonlyAudit);
    let readonly_tools = readonly_catalog["tools"].as_array().unwrap();
    assert!(readonly_tools.iter().all(|t| t["name"] != "vault.browser_autofill"));
    assert!(readonly_tools.iter().all(|t| t["name"] != "payment.spend_request"));
}

#[test]
fn wo_ag_01_readonly_audit_browser_autofill_is_known_but_forbidden_and_audited() {
    let tr = TempRuntime::new("wo_ag_01_bf");
    let provider = VaultRuntimeMcpProvider::new(&tr.runtime);
    let mgr = McpHostManager::new();
    let ts = now_ms();
    mgr.set_enabled(true, ts);
    let (_, ro_tok) = mgr
        .add_whitelisted_client_with_profile(
            "ro-bf-client",
            "RO BF",
            McpClientProfile::ReadonlyAudit,
            ts,
        )
        .unwrap();
    let mut sess = None;
    let init = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut sess,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "client_id": "ro-bf-client",
                "handshake_token": ro_tok.as_str()
            }
        })
        .to_string(),
        ts,
    );
    assert!(init.get("result").is_some(), "init={init}");

    let resp = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut sess,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "vault.browser_autofill",
                "arguments": { "target_url": "https://example.com", "intent": "login" }
            }
        })
        .to_string(),
        ts,
    );
    assert_eq!(resp["error"]["code"], -32001, "resp={resp}");
    assert_eq!(resp["error"]["data"]["detail"], "MCP_PROFILE_FORBIDDEN");
    assert_eq!(resp["error"]["data"]["code"], "MCP_PROFILE_FORBIDDEN");
    assert_eq!(resp["error"]["data"]["ipc_code"], "forbidden");
    assert!(
        resp["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("vault.browser_autofill"),
        "message must name the forbidden tool: {resp}"
    );
    assert!(resp.get("result").is_none(), "error reply must not carry result: {resp}");
    let st = mgr.status(false, ts);
    assert!(
        st.recent_audit.iter().any(|e| {
            e.client_id == "ro-bf-client"
                && e.action == "vault.browser_autofill"
                && e.outcome == "blocked"
                && e.detail == "MCP_PROFILE_FORBIDDEN"
        }),
        "blocked audit missing: {:?}",
        st.recent_audit
    );
}

#[test]
fn wo_ag_01_2026_07_28_stateless_projection_completion_and_deprecation_notice() {
    let tr = TempRuntime::new("wo_ag_01_era");
    let provider = VaultRuntimeMcpProvider::new(&tr.runtime);
    let mgr = McpHostManager::new();
    let ts = now_ms();
    mgr.set_enabled(true, ts);
    let (_, dev_tok) = mgr
        .add_whitelisted_client_with_profile(
            "modern-dev",
            "MODERN DEV",
            McpClientProfile::DevBlindExec,
            ts,
        )
        .unwrap();
    let mut sess = None;
    let auth_meta = json!({
        "protocolVersion": "2026-07-28",
        "client_id": "modern-dev",
        "handshake_token": dev_tok.as_str(),
        "clientInfo": { "name": "wo-ag-01-host", "version": "1.0.0" }
    });

    let list1 = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut sess,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": { "_meta": auth_meta }
        })
        .to_string(),
        ts,
    );
    assert!(list1.get("error").is_none(), "list1={list1}");
    assert_eq!(list1["result"]["_meta"]["cache"]["cacheScope"], "private");
    assert_eq!(list1["result"]["_meta"]["cache"]["ttlMs"], 300_000);
    let tools1 = list1["result"]["tools"].as_array().expect("tools array");
    let names1: Vec<&str> = tools1.iter().filter_map(|t| t["name"].as_str()).collect();
    assert_eq!(names1.len(), 14, "modern DevBlindExec = 19 allowed - 5 deprecated: {names1:?}");
    for meta in MCP_TOOL_METADATA {
        let expected = is_tool_allowed_for_profile(meta.name, McpClientProfile::DevBlindExec)
            && !meta.hidden_in_2026_07_28;
        assert_eq!(names1.contains(&meta.name), expected, "modern projection mismatch for {}", meta.name);
    }
    for old in DEPRECATED_LEGACY_V1_TOOLS {
        assert!(!names1.contains(&old), "modern tools/list must hide deprecated {old}");
    }

    // 同句柄第二次仅带 _meta.protocolVersion：内容/顺序/缓存元数据确定性一致。
    let list2 = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut sess,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": { "_meta": { "protocolVersion": "2026-07-28" } }
        })
        .to_string(),
        ts,
    );
    assert!(list2.get("error").is_none(), "list2={list2}");
    assert_eq!(list1["result"]["tools"], list2["result"]["tools"], "modern tools/list order must be deterministic");
    assert_eq!(list1["result"]["_meta"], list2["result"]["_meta"]);

    // 显式 opt-in（顶层 include_deprecated=true）恢复完整 19 工具，弃用描述带后缀。
    let opt_top = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut sess,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/list",
            "params": {
                "_meta": { "protocolVersion": "2026-07-28" },
                "include_deprecated": true
            }
        })
        .to_string(),
        ts,
    );
    assert!(opt_top.get("error").is_none(), "opt_top={opt_top}");
    let opt_tools = opt_top["result"]["tools"].as_array().expect("opt-in tools");
    assert_eq!(opt_tools.len(), 19, "opt-in shows full legacy catalog for Dev");
    for old in DEPRECATED_LEGACY_V1_TOOLS {
        assert!(opt_tools.iter().any(|t| t["name"] == old), "opt-in must include {old}");
    }
    let old_summary = find_catalog_tool(opt_tools, "vault.list_entities_summary");
    assert!(old_summary["description"]
        .as_str()
        .unwrap_or_default()
        .contains("[DEPRECATED; removal >= 12 months; use vault.query]"));

    // 显式 opt-in（_meta.includeDeprecated=true）等价。
    let opt_meta = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut sess,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/list",
            "params": { "_meta": { "protocolVersion": "2026-07-28", "includeDeprecated": true } }
        })
        .to_string(),
        ts,
    );
    assert!(opt_meta.get("error").is_none(), "opt_meta={opt_meta}");
    assert_eq!(opt_meta["result"]["tools"], opt_top["result"]["tools"]);

    // 2026-07-28 普通成功 tools/call：resultType == "complete"。
    let call = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut sess,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "vault.query",
                "arguments": { "mode": "entities" },
                "_meta": { "protocolVersion": "2026-07-28" }
            }
        })
        .to_string(),
        ts,
    );
    assert!(call.get("error").is_none(), "call={call}");
    assert_eq!(call["result"]["isError"], false);
    assert_eq!(call["result"]["resultType"], "complete");
    assert!(call["result"].get("deprecationNotice").is_none());

    // 2026-07-28 调用弃用工具成功：resultType + deprecationNotice。
    let old_call = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut sess,
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "vault.list_entities_summary",
                "arguments": { "limit": 10 },
                "_meta": { "protocolVersion": "2026-07-28" }
            }
        })
        .to_string(),
        ts,
    );
    assert!(old_call.get("error").is_none(), "old_call={old_call}");
    assert_eq!(old_call["result"]["isError"], false);
    assert_eq!(old_call["result"]["resultType"], "complete");
    assert_eq!(
        old_call["result"]["deprecationNotice"],
        "[DEPRECATED; removal >= 12 months; use vault.query]"
    );

    // MRTR input_required 不是完成结果：禁止标注 resultType。
    let mrtr = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut sess,
        &json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "vault.browser_autofill",
                "arguments": { "target_url": "https://example.com", "intent": "login" },
                "_meta": { "protocolVersion": "2026-07-28" }
            }
        })
        .to_string(),
        ts,
    );
    assert!(mrtr.get("error").is_none(), "mrtr={mrtr}");
    assert_eq!(mrtr["result"]["status"], "input_required");
    assert!(mrtr["result"]["requestState"].as_str().is_some());
    assert!(
        mrtr["result"].get("resultType").is_none(),
        "MRTR must not be marked complete: {mrtr}"
    );

    // 错误回复禁止注入 resultType。
    let missing = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut sess,
        &json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": { "arguments": {}, "_meta": { "protocolVersion": "2026-07-28" } }
        })
        .to_string(),
        ts,
    );
    assert!(missing.get("error").is_some(), "missing={missing}");
    assert!(
        !missing.to_string().contains("resultType"),
        "error replies must not carry resultType: {missing}"
    );
}
