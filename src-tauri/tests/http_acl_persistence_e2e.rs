#![cfg(debug_assertions)]
//! WO-R6-03A · 独立端到端验收：`http_acl_rules` 持久化、优先级查表、`VaultRuntimeMcpProvider`
//! 实时生效、`exec.http` 三维 ACL（`ADV-20`）经工具分发层生效与哈希链审计留痕。

use std::fs;
use std::path::PathBuf;

use anchor_vault_lib::mcp_server::http_proxy::{extract_http_acl_policy, HttpApprovalMode};
use anchor_vault_lib::mcp_server::protocol::{
    handle_mcp_jsonrpc_line, AuthenticatedMcpClient, McpVaultProvider, VaultRuntimeMcpProvider,
};
use anchor_vault_lib::mcp_server::McpHostManager;
use anchor_vault_lib::{
    delete_http_acl_for_runtime, list_http_acl_for_runtime, upsert_http_acl_for_runtime,
    DeleteHttpAclRuleRequest, IpcError, IpcErrorCode, ListHttpAclRulesQuery,
    UpsertHttpAclRuleRequest, VaultKeys, VaultRuntimeForTest as VaultRuntime,
    __test_set_v6_full_masking,
};
use serde_json::json;

const NOW_MS: i64 = 1_785_000_000_000;
const ENTITY_ID: &str = "ent_http_acl_r603a";
const CLIENT_EXACT: &str = "client-exact-r603a";

struct TestVault {
    dir: PathBuf,
    runtime: VaultRuntime,
}

impl Drop for TestVault {
    fn drop(&mut self) {
        let _ = self.runtime.lock();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

struct MaskingResetGuard;

impl Drop for MaskingResetGuard {
    fn drop(&mut self) {
        __test_set_v6_full_masking(false);
    }
}

fn open_test_vault(tag: &str) -> TestVault {
    let dir = std::env::temp_dir().join(format!(
        "anchor-vault-r603a-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    let keys = VaultKeys::load_or_create_dev(&dir).expect("load_or_create_dev");
    let runtime = VaultRuntime::open_dev(&dir, keys).expect("open_dev");
    TestVault { dir, runtime }
}

fn sql_escape(value: &str) -> String {
    value.replace('\'', "''")
}

fn query_i64(runtime: &VaultRuntime, sql: &str) -> i64 {
    runtime
        .with_session(|session| {
            session
                .db
                .query_i64(sql)
                .map_err(|err| IpcError::storage(err.to_string()))
        })
        .expect("query_i64")
}

fn query_text(runtime: &VaultRuntime, sql: &str) -> String {
    runtime
        .with_session(|session| {
            session
                .db
                .query_text(sql)
                .map_err(|err| IpcError::storage(err.to_string()))
        })
        .expect("query_text")
}

fn audit_count(runtime: &VaultRuntime, action_kind: &str) -> i64 {
    query_i64(
        runtime,
        &format!(
            "SELECT COUNT(*) FROM audit_chain_events WHERE action_kind = '{}';",
            sql_escape(action_kind)
        ),
    )
}

fn rule_count(runtime: &VaultRuntime) -> i64 {
    query_i64(runtime, "SELECT COUNT(*) FROM http_acl_rules;")
}

fn make_req(
    id: Option<&str>,
    client_id: &str,
    entity_id: Option<&str>,
    methods: &[&str],
    prefixes: &[&str],
    approval_mode: Option<&str>,
) -> UpsertHttpAclRuleRequest {
    UpsertHttpAclRuleRequest {
        id: id.map(str::to_string),
        client_id: client_id.to_string(),
        entity_id: entity_id.map(str::to_string),
        allowed_methods: methods.iter().map(|m| (*m).to_string()).collect(),
        allowed_path_prefixes: prefixes.iter().map(|p| (*p).to_string()).collect(),
        approval_mode: approval_mode.map(str::to_string),
    }
}

fn seed_http_entity(runtime: &VaultRuntime) -> String {
    let credential_marker = format!("http-acl-synthetic-{}", 6030_u32);
    runtime
        .with_session(|session| {
            let blob = session
                .cold
                .put(credential_marker.as_bytes(), Some("text/plain"))
                .map_err(IpcError::storage)?;
            let attrs = json!({
                "kind": "platform_account",
                "platform_name": "ExampleCloud",
                "service_type": "social_custom",
                "login_url": "https://api.example.com/v1/read",
                "password_ref": {
                    "kind": "password",
                    "cold_blob_id": blob.blob_id,
                    "hint": "synthetic"
                }
            });
            let attrs_json = serde_json::to_string(&attrs).expect("serialize entity attrs");
            let sql = format!(
                "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, \
                 profile_id, created_at, updated_at) VALUES ('{ENTITY_ID}', 'platform_account', \
                 'HTTP ACL Synthetic', 'normal', '{}', 'prf_r603a', {NOW_MS}, {NOW_MS});",
                sql_escape(&attrs_json)
            );
            session
                .db
                .execute_batch(&sql)
                .map_err(|err| IpcError::storage(err.to_string()))?;
            Ok(())
        })
        .expect("seed entity");
    credential_marker
}

fn assert_validation_failed(res: Result<impl std::fmt::Debug, IpcError>, label: &str) {
    let err = res.expect_err(&format!("{label} 必须被拒绝"));
    assert_eq!(err.code, IpcErrorCode::ValidationFailed, "{label}: {err:?}");
}

#[test]
fn http_acl_persistence_e2e_full_matrix() {
    let vault = open_test_vault("full");
    let marker = seed_http_entity(&vault.runtime);
    let provider = VaultRuntimeMcpProvider::new(&vault.runtime);

    // ------------------------------------------------------------------
    // 1) 无 DB 规则时 Provider 返回 None，回退属性提取默认唯读（兼容既有路径）
    // ------------------------------------------------------------------
    assert!(provider
        .resolve_http_acl_policy(CLIENT_EXACT, ENTITY_ID)
        .expect("provider initial")
        .is_none());
    let metadata = provider
        .get_entity_metadata(ENTITY_ID)
        .expect("entity metadata");
    let fallback = extract_http_acl_policy(&metadata["attributes"]);
    assert_eq!(fallback.allowed_methods, vec!["GET", "HEAD"]);
    assert_eq!(fallback.approval_mode, HttpApprovalMode::EachWrite);
    assert_eq!(fallback.allowed_domains, vec!["api.example.com"]);

    // ------------------------------------------------------------------
    // 2) 写入强校验（Fail-Closed，零行落盘、零审计污染）
    // ------------------------------------------------------------------
    assert_validation_failed(
        upsert_http_acl_for_runtime(
            &vault.runtime,
            &make_req(None, "   ", None, &["GET"], &["/"], None),
            NOW_MS,
        ),
        "blank client_id",
    );
    assert_validation_failed(
        upsert_http_acl_for_runtime(
            &vault.runtime,
            &make_req(None, CLIENT_EXACT, None, &["TRACE"], &["/"], None),
            NOW_MS,
        ),
        "unsupported method TRACE",
    );
    for (idx, bad_prefix) in [
        "v1/read",
        "/v1/../admin",
        "/v1/%2e%2e/admin",
        "/v1/%2fadmin",
        "/v1\\admin",
        "/v1/\u{0007}admin",
    ]
    .iter()
    .enumerate()
    {
        assert_validation_failed(
            upsert_http_acl_for_runtime(
                &vault.runtime,
                &make_req(
                    None,
                    CLIENT_EXACT,
                    Some(ENTITY_ID),
                    &["GET"],
                    &[bad_prefix],
                    Some("each"),
                ),
                NOW_MS + idx as i64,
            ),
            &format!("bad path prefix {bad_prefix}"),
        );
    }
    assert_validation_failed(
        upsert_http_acl_for_runtime(
            &vault.runtime,
            &make_req(
                None,
                CLIENT_EXACT,
                Some(ENTITY_ID),
                &["GET"],
                &["/"],
                Some("each_write"),
            ),
            NOW_MS,
        ),
        "non-canonical approval_mode alias",
    );
    let missing_entity = upsert_http_acl_for_runtime(
        &vault.runtime,
        &make_req(
            None,
            CLIENT_EXACT,
            Some("ent_missing_acl"),
            &["GET"],
            &["/"],
            Some("each"),
        ),
        NOW_MS,
    )
    .expect_err("missing entity must fail");
    assert_eq!(missing_entity.code, IpcErrorCode::NotFound);
    assert_eq!(rule_count(&vault.runtime), 0);
    assert_eq!(audit_count(&vault.runtime, "http_acl_upsert"), 0);

    // ------------------------------------------------------------------
    // 3) 全防窥硬阻断写操作（PRIVACY_MASK_BLOCKED），列表读取不受影响
    // ------------------------------------------------------------------
    {
        let _reset = MaskingResetGuard;
        __test_set_v6_full_masking(true);
        let req = make_req(
            None,
            CLIENT_EXACT,
            Some(ENTITY_ID),
            &["GET", "POST"],
            &["/v1/read"],
            Some("each"),
        );
        let err = upsert_http_acl_for_runtime(&vault.runtime, &req, NOW_MS)
            .expect_err("full masking must block upsert");
        assert_eq!(err.code, IpcErrorCode::ValidationFailed);
        assert!(
            err.detail
                .as_deref()
                .unwrap_or_default()
                .contains("PRIVACY_MASK_BLOCKED"),
            "detail={:?}",
            err.detail
        );
        assert!(list_http_acl_for_runtime(&vault.runtime, None)
            .expect("list allowed while only locked blocks")
            .is_empty());
        assert_eq!(rule_count(&vault.runtime), 0);
        assert_eq!(audit_count(&vault.runtime, "http_acl_upsert"), 0);
    }

    // ------------------------------------------------------------------
    // 4) 优先级四层查表：精确 (client, entity) > 精确 (client, None) >
    //    通配 (*, entity) > 通配 (*, None)
    // ------------------------------------------------------------------
    let wild_none = upsert_http_acl_for_runtime(
        &vault.runtime,
        &make_req(
            Some("acl_wild_none"),
            "*",
            None,
            &["GET"],
            &["/v1/wild-none"],
            Some("auto_readonly"),
        ),
        NOW_MS + 10,
    )
    .expect("upsert wildcard none");
    assert_eq!(wild_none.approval_mode, "auto_readonly");

    let wild_entity = upsert_http_acl_for_runtime(
        &vault.runtime,
        &make_req(
            Some("acl_wild_entity"),
            "*",
            Some(ENTITY_ID),
            &["get", "HEAD", "get"],
            &["/v1/wild-ent/"],
            Some("auto_readonly"),
        ),
        NOW_MS + 11,
    )
    .expect("upsert wildcard entity");
    assert_eq!(wild_entity.allowed_methods, vec!["GET", "HEAD"]);
    assert_eq!(wild_entity.allowed_path_prefixes, vec!["/v1/wild-ent"]);

    let exact_none = upsert_http_acl_for_runtime(
        &vault.runtime,
        &make_req(
            Some("acl_exact_none"),
            CLIENT_EXACT,
            None,
            &["GET"],
            &["/v1/exact-none"],
            Some("session"),
        ),
        NOW_MS + 12,
    )
    .expect("upsert exact none");
    assert_eq!(exact_none.approval_mode, "session");
    assert_eq!(exact_none.entity_id, None);

    let exact_entity = upsert_http_acl_for_runtime(
        &vault.runtime,
        &make_req(
            Some("acl_exact_entity"),
            CLIENT_EXACT,
            Some(ENTITY_ID),
            &["GET", "POST"],
            &["/v1/read"],
            Some("each"),
        ),
        NOW_MS + 13,
    )
    .expect("upsert exact entity");
    assert_eq!(exact_entity.entity_id.as_deref(), Some(ENTITY_ID));
    assert_eq!(exact_entity.approval_mode, "each");
    assert_eq!(audit_count(&vault.runtime, "http_acl_upsert"), 4);

    let all_rules = list_http_acl_for_runtime(&vault.runtime, None).expect("list all");
    assert_eq!(all_rules.len(), 4);
    assert_eq!(
        list_http_acl_for_runtime(
            &vault.runtime,
            Some(&ListHttpAclRulesQuery {
                client_id: Some(CLIENT_EXACT.to_string()),
                entity_id: None,
            }),
        )
        .expect("filter client")
        .len(),
        2
    );
    assert_eq!(
        list_http_acl_for_runtime(
            &vault.runtime,
            Some(&ListHttpAclRulesQuery {
                client_id: None,
                entity_id: Some(ENTITY_ID.to_string()),
            }),
        )
        .expect("filter entity")
        .len(),
        2
    );
    assert_eq!(
        list_http_acl_for_runtime(
            &vault.runtime,
            Some(&ListHttpAclRulesQuery {
                client_id: Some("*".to_string()),
                entity_id: Some(ENTITY_ID.to_string()),
            }),
        )
        .expect("filter client+entity")
        .len(),
        1
    );

    let policy = provider
        .resolve_http_acl_policy(CLIENT_EXACT, ENTITY_ID)
        .expect("provider exact entity")
        .expect("rule present");
    assert_eq!(policy.allowed_domains, vec!["api.example.com"]);
    assert_eq!(policy.allowed_methods, vec!["GET", "POST"]);
    assert_eq!(policy.allowed_path_prefixes, vec!["/v1/read"]);
    assert_eq!(policy.approval_mode, HttpApprovalMode::EachWrite);

    // 依次删除验证优先级降级与审计回执
    let del1 = delete_http_acl_for_runtime(
        &vault.runtime,
        &DeleteHttpAclRuleRequest {
            id: "acl_exact_entity".to_string(),
        },
        NOW_MS + 20,
    )
    .expect("delete exact entity");
    assert!(del1.deleted);
    assert_eq!(del1.id, "acl_exact_entity");
    assert!(del1.audit_seq > 0);
    assert_eq!(del1.audit_entry_hash.len(), 64);
    assert_eq!(
        query_text(
            &vault.runtime,
            &format!(
                "SELECT entry_hash FROM audit_chain_events WHERE seq = {};",
                del1.audit_seq
            )
        ),
        del1.audit_entry_hash
    );
    let del_summary = query_text(
        &vault.runtime,
        &format!(
            "SELECT summary_json FROM audit_chain_events WHERE seq = {};",
            del1.audit_seq
        ),
    );
    assert!(del_summary.contains("acl_exact_entity"));
    let policy = provider
        .resolve_http_acl_policy(CLIENT_EXACT, ENTITY_ID)
        .expect("provider exact none")
        .expect("rule present");
    assert_eq!(policy.allowed_methods, vec!["GET"]);
    assert_eq!(policy.allowed_path_prefixes, vec!["/v1/exact-none"]);
    assert_eq!(policy.approval_mode, HttpApprovalMode::EachAll);

    delete_http_acl_for_runtime(
        &vault.runtime,
        &DeleteHttpAclRuleRequest {
            id: "acl_exact_none".to_string(),
        },
        NOW_MS + 21,
    )
    .expect("delete exact none");
    let policy = provider
        .resolve_http_acl_policy(CLIENT_EXACT, ENTITY_ID)
        .expect("provider wildcard entity")
        .expect("rule present");
    assert_eq!(policy.allowed_methods, vec!["GET", "HEAD"]);
    assert_eq!(policy.allowed_path_prefixes, vec!["/v1/wild-ent"]);
    assert_eq!(policy.approval_mode, HttpApprovalMode::ReadOnlyAuto);

    delete_http_acl_for_runtime(
        &vault.runtime,
        &DeleteHttpAclRuleRequest {
            id: "acl_wild_entity".to_string(),
        },
        NOW_MS + 22,
    )
    .expect("delete wildcard entity");
    let policy = provider
        .resolve_http_acl_policy(CLIENT_EXACT, ENTITY_ID)
        .expect("provider wildcard none")
        .expect("rule present");
    assert_eq!(policy.allowed_methods, vec!["GET"]);
    assert_eq!(policy.allowed_path_prefixes, vec!["/v1/wild-none"]);
    assert_eq!(policy.approval_mode, HttpApprovalMode::ReadOnlyAuto);

    delete_http_acl_for_runtime(
        &vault.runtime,
        &DeleteHttpAclRuleRequest {
            id: "acl_wild_none".to_string(),
        },
        NOW_MS + 23,
    )
    .expect("delete wildcard none");
    assert!(provider
        .resolve_http_acl_policy(CLIENT_EXACT, ENTITY_ID)
        .expect("provider after all deleted")
        .is_none());

    // 删除不存在的规则必须 NotFound 且不再追加审计事件
    let delete_audits_before = audit_count(&vault.runtime, "http_acl_delete");
    let missing_del = delete_http_acl_for_runtime(
        &vault.runtime,
        &DeleteHttpAclRuleRequest {
            id: "acl_missing".to_string(),
        },
        NOW_MS + 24,
    )
    .expect_err("missing rule delete");
    assert_eq!(missing_del.code, IpcErrorCode::NotFound);
    assert_eq!(
        audit_count(&vault.runtime, "http_acl_delete"),
        delete_audits_before
    );
    assert_eq!(audit_count(&vault.runtime, "http_acl_delete"), 4);
    assert_eq!(audit_count(&vault.runtime, "http_acl_upsert"), 4);
    assert_eq!(
        query_i64(
            &vault.runtime,
            "SELECT COUNT(*) FROM audit_chain_events \
             WHERE action_kind IN ('http_acl_upsert', 'http_acl_delete') \
               AND length(prev_hash) = 64 AND length(entry_hash) = 64;"
        ),
        8
    );

    // ------------------------------------------------------------------
    // 5) 同 (client_id, entity_id) 唯一收敛 + 按 id 更新 + 冲突保护
    // ------------------------------------------------------------------
    let converged = upsert_http_acl_for_runtime(
        &vault.runtime,
        &make_req(
            None,
            CLIENT_EXACT,
            Some(ENTITY_ID),
            &["post", "GET", "POST"],
            &["/v1/read/", "/v1/read"],
            None,
        ),
        NOW_MS + 30,
    )
    .expect("converge create");
    let converged_id = converged.id.clone();
    assert!(converged_id.starts_with("acl_"));
    assert_eq!(converged.allowed_methods, vec!["POST", "GET"]);
    assert_eq!(converged.allowed_path_prefixes, vec!["/v1/read"]);
    assert_eq!(converged.approval_mode, "each");
    assert_eq!(rule_count(&vault.runtime), 1);

    let updated = upsert_http_acl_for_runtime(
        &vault.runtime,
        &make_req(
            None,
            CLIENT_EXACT,
            Some(ENTITY_ID),
            &["DELETE"],
            &["/v1/write"],
            Some("session"),
        ),
        NOW_MS + 31,
    )
    .expect("converge update");
    assert_eq!(updated.id, converged_id);
    assert_eq!(updated.allowed_methods, vec!["DELETE"]);
    assert_eq!(updated.approval_mode, "session");
    assert_eq!(rule_count(&vault.runtime), 1);

    let updated_by_alias = upsert_http_acl_for_runtime(
        &vault.runtime,
        &make_req(
            Some("acl_alias_should_converge"),
            CLIENT_EXACT,
            Some(ENTITY_ID),
            &["GET"],
            &["/v1/read"],
            Some("auto_readonly"),
        ),
        NOW_MS + 32,
    )
    .expect("alias converges to pair row");
    assert_eq!(updated_by_alias.id, converged_id);
    assert_eq!(updated_by_alias.approval_mode, "auto_readonly");
    assert_eq!(rule_count(&vault.runtime), 1);

    let _other = upsert_http_acl_for_runtime(
        &vault.runtime,
        &make_req(
            Some("acl_conflict_probe"),
            CLIENT_EXACT,
            None,
            &["GET"],
            &["/"],
            Some("each"),
        ),
        NOW_MS + 33,
    )
    .expect("create other pair");
    let conflict = upsert_http_acl_for_runtime(
        &vault.runtime,
        &make_req(
            Some("acl_conflict_probe"),
            CLIENT_EXACT,
            Some(ENTITY_ID),
            &["GET"],
            &["/"],
            Some("each"),
        ),
        NOW_MS + 34,
    )
    .expect_err("cross-pair id collision must conflict");
    assert_eq!(conflict.code, IpcErrorCode::Conflict);
    delete_http_acl_for_runtime(
        &vault.runtime,
        &DeleteHttpAclRuleRequest {
            id: "acl_conflict_probe".to_string(),
        },
        NOW_MS + 35,
    )
    .expect("cleanup conflict probe");

    // ------------------------------------------------------------------
    // 6) VaultRuntimeMcpProvider + exec.http 工具分发层 ADV-20 持久化场景
    // ------------------------------------------------------------------
    let rule_req = make_req(
        Some(&converged_id),
        CLIENT_EXACT,
        Some(ENTITY_ID),
        &["GET", "POST"],
        &["/v1/read"],
        Some("each"),
    );
    upsert_http_acl_for_runtime(&vault.runtime, &rule_req, NOW_MS + 40)
        .expect("set each rule for ADV-20");

    let mgr = McpHostManager::new();
    mgr.set_enabled(true, NOW_MS + 40);
    let (_dto, token) = mgr
        .add_whitelisted_client(CLIENT_EXACT, "HTTP ACL Client", NOW_MS + 40)
        .expect("whitelist client");
    let mut session: Option<AuthenticatedMcpClient> = None;

    let init = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut session,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "client_id": CLIENT_EXACT, "handshake_token": token.as_str() }
        })
        .to_string(),
        NOW_MS + 41,
    );
    assert!(init.get("error").is_none(), "initialize={init}");

    let mut call_http = |id: u64, method: &str, url: &str, approved: bool| {
        handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "exec.http",
                    "arguments": {
                        "entity_id": ENTITY_ID,
                        "secret_kind": "password",
                        "method": method,
                        "url": url,
                        "explicit_write_approved": approved
                    }
                }
            })
            .to_string(),
            NOW_MS + 42 + id as i64,
        )
    };

    // 实体 attributes 无 http_acl 字段（deny_unknown_fields 不可写），必须命中 DB 规则：
    // POST 在 DB 允许列表内 -> 缺写审批，而非回退默认唯读的 METHOD_NOT_ALLOWED。
    let post_unapproved = call_http(2, "POST", "https://api.example.com/v1/read/1", false);
    assert_eq!(
        post_unapproved["error"]["data"]["detail"],
        "MCP_HTTP_WRITE_APPROVAL_REQUIRED",
        "resp={post_unapproved}"
    );
    let delete_denied = call_http(3, "DELETE", "https://api.example.com/v1/read/1", true);
    assert_eq!(
        delete_denied["error"]["data"]["detail"],
        "MCP_HTTP_METHOD_NOT_ALLOWED",
        "resp={delete_denied}"
    );
    let bad_path = call_http(4, "GET", "https://api.example.com/v1/admin", false);
    assert_eq!(
        bad_path["error"]["data"]["detail"],
        "MCP_HTTP_PATH_NOT_ALLOWED",
        "resp={bad_path}"
    );

    // auto_readonly：即使 allowed_methods 含 POST，也绝不自动放行写方法
    upsert_http_acl_for_runtime(
        &vault.runtime,
        &make_req(
            Some(&converged_id),
            CLIENT_EXACT,
            Some(ENTITY_ID),
            &["GET", "POST"],
            &["/v1/read"],
            Some("auto_readonly"),
        ),
        NOW_MS + 50,
    )
    .expect("set auto_readonly rule");
    let readonly_denied = call_http(5, "POST", "https://api.example.com/v1/read/1", true);
    assert_eq!(
        readonly_denied["error"]["data"]["detail"],
        "MCP_HTTP_METHOD_NOT_ALLOWED",
        "resp={readonly_denied}"
    );
    assert!(
        readonly_denied["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("ReadOnlyAuto"),
        "resp={readonly_denied}"
    );

    // session -> EachAll：任意方法（含 GET）均需本次显式审批
    upsert_http_acl_for_runtime(
        &vault.runtime,
        &make_req(
            Some(&converged_id),
            CLIENT_EXACT,
            Some(ENTITY_ID),
            &["GET"],
            &["/v1/read"],
            Some("session"),
        ),
        NOW_MS + 51,
    )
    .expect("set session rule");
    let session_denied = call_http(6, "GET", "https://api.example.com/v1/read", false);
    assert_eq!(
        session_denied["error"]["data"]["detail"],
        "MCP_HTTP_WRITE_APPROVAL_REQUIRED",
        "resp={session_denied}"
    );
    assert!(
        session_denied["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("EachAll"),
        "resp={session_denied}"
    );
    mgr.stop(NOW_MS + 52);

    // 审计链全量零明文密料核验
    assert_eq!(
        query_i64(
            &vault.runtime,
            &format!(
                "SELECT COUNT(*) FROM audit_chain_events WHERE summary_json LIKE '%{}%';",
                sql_escape(&marker)
            )
        ),
        0,
        "audit_chain_events 不得包含密料明文"
    );

    // ------------------------------------------------------------------
    // 7) 锁定态三命令一律 CryptoLocked 且不打开数据库
    // ------------------------------------------------------------------
    let locked_dir = vault.dir.join("locked-probe");
    let locked = VaultRuntime::new_locked(&locked_dir, true);
    let locked_req = make_req(
        None,
        CLIENT_EXACT,
        Some(ENTITY_ID),
        &["GET"],
        &["/"],
        Some("each"),
    );
    assert_eq!(
        upsert_http_acl_for_runtime(&locked, &locked_req, NOW_MS)
            .unwrap_err()
            .code,
        IpcErrorCode::CryptoLocked
    );
    assert_eq!(
        list_http_acl_for_runtime(&locked, None)
            .unwrap_err()
            .code,
        IpcErrorCode::CryptoLocked
    );
    assert_eq!(
        delete_http_acl_for_runtime(
            &locked,
            &DeleteHttpAclRuleRequest {
                id: converged_id.clone(),
            },
            NOW_MS,
        )
        .unwrap_err()
        .code,
        IpcErrorCode::CryptoLocked
    );
    assert!(!locked_dir.join("vault.db").exists());
}
