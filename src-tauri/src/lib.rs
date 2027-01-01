//! Anchor Vault Tauri 入口：锁定态启动、P1B 信封/锁屏命令注册与系统级自动锁定。
//!
//! 启动策略（Phase 1B）：
//! 1. `setup` 恒以 `VaultRuntime::new_locked` 启动，绝不自动打开 `vault.db`；
//! 2. 只有 `vault_forge_master_key` / `vault_unlock` 成功后才装载 SQLCipher 会话；
//! 3. 后台空闲监控 + Windows 会话锁定/系统挂起监听统一走 `lock_and_emit`；
//! 4. 注册 CH-02 全部命令（含 P1B 锁屏、口令轮换、隐私剪贴板与安全偏好）。

mod commands;
mod commands_ch02;
mod core;
pub use crate::core::zeroize_alloc::ZeroizingAllocator;
pub use core::coding_shield::evaluate_coding_guard_event;
pub use core::mcp_server::blind_exec::{
    apply_cleanroom_env, configure_isolated_process_group, scrub_secret_four_encodings,
    validate_allowed_program, JobHandle, FORBIDDEN_SHELL_BASENAMES,
};
#[doc(hidden)]
pub use core::biometric::{CrossPlatformFileLock, FileLockError};
#[doc(hidden)]
pub use core::passkey;
#[doc(hidden)]
pub use core::{privacy_toolbox, shamir, share_group, spend_guard, travel_mode};
#[doc(hidden)]
pub use core::storage::cold::ColdStore;
#[doc(hidden)]
pub use core::storage::sqlcipher::SqlCipherDb;
#[doc(hidden)]
pub use ipc::{IpcError, IpcErrorCode};

#[doc(hidden)]
#[cfg(any(debug_assertions, test))]
pub use commands::{
    delete_http_acl_for_runtime, list_http_acl_for_runtime, upsert_http_acl_for_runtime,
};
#[doc(hidden)]
#[cfg(any(debug_assertions, test))]
pub use core::mcp_server;
#[doc(hidden)]
#[cfg(any(debug_assertions, test))]
pub use core::storage::keys::VaultKeys;
#[doc(hidden)]
#[cfg(any(debug_assertions, test))]
pub use core::storage::sqlcipher::repo;
#[doc(hidden)]
#[cfg(any(debug_assertions, test))]
pub use ipc::{
    DeleteHttpAclRuleRequest, DeleteHttpAclRuleResponse, HttpAclRuleDto, ListHttpAclRulesQuery,
    UpsertHttpAclRuleRequest,
};
#[doc(hidden)]
#[cfg(any(debug_assertions, test))]
pub use runtime::VaultRuntime as VaultRuntimeForTest;

#[doc(hidden)]
#[cfg(any(debug_assertions, test))]
pub fn __test_set_v6_full_masking(enabled: bool) {
    let mode = if enabled {
        commands::V6MaskingMode::Full
    } else {
        commands::V6MaskingMode::Balanced
    };
    commands::set_masking_mode_for_test(mode);
}

#[doc(hidden)]
#[cfg(any(debug_assertions, test))]
pub fn run_coding_shield_inject_env_e2e(bridge_bin: &std::path::Path) {
    use std::fs;
    use std::process::Command;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};
    use serde_json::Value;
    use zeroize::Zeroizing;

    use crate::commands_ch02::{set_masking_mode_for_test, V6MaskingMode};
    use crate::core::coding_shield::{
        apply_config_takeover_rewrite, scan_plaintext_configs, stage_config_takeover_proposals,
        ApplyTakeoverItem, CodingHostPaths,
    };
    use crate::core::mcp_server::protocol::{McpVaultProvider, VaultRuntimeMcpProvider};
    use crate::core::mcp_server::transport::{McpManagerRef, McpTransportServer};
    use crate::core::mcp_server::{McpHostManager, McpSessionBoundary};
    use crate::core::staging;
    use crate::core::storage::keys::VaultKeys;
    use crate::ipc::{
        CreateStagingProposalRequest, McpClientProfile, McpPendingAuthDto, ResolveStagingAction,
        ResolveStagingRequest,
    };

    fn adv19_encoding_variants(secret: &str) -> Vec<String> {
        fn b64_encode(bytes: &[u8], url_safe: bool, pad: bool) -> String {
            const STD_TABLE: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            const URL_TABLE: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let table = if url_safe { URL_TABLE } else { STD_TABLE };
            let mut out = String::with_capacity((bytes.len() + 2) / 3 * 4);
            for chunk in bytes.chunks(3) {
                let b0 = chunk[0] as u32;
                let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
                let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
                let triple = (b0 << 16) | (b1 << 8) | b2;
                out.push(table[((triple >> 18) & 0x3F) as usize] as char);
                out.push(table[((triple >> 12) & 0x3F) as usize] as char);
                if chunk.len() > 1 {
                    out.push(table[((triple >> 6) & 0x3F) as usize] as char);
                } else if pad {
                    out.push('=');
                }
                if chunk.len() > 2 {
                    out.push(table[(triple & 0x3F) as usize] as char);
                } else if pad {
                    out.push('=');
                }
            }
            out
        }
        fn pct_encode(bytes: &[u8], upper: bool, encode_all_non_alnum: bool) -> String {
            let mut out = String::with_capacity(bytes.len() * 3);
            for &b in bytes {
                let keep = if encode_all_non_alnum {
                    b.is_ascii_alphanumeric()
                } else {
                    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
                };
                if keep {
                    out.push(b as char);
                } else {
                    use std::fmt::Write as _;
                    if upper {
                        let _ = write!(&mut out, "%{b:02X}");
                    } else {
                        let _ = write!(&mut out, "%{b:02x}");
                    }
                }
            }
            out
        }
        fn hex_encode(bytes: &[u8], upper: bool) -> String {
            let mut out = String::with_capacity(bytes.len() * 2);
            for &b in bytes {
                use std::fmt::Write as _;
                if upper {
                    let _ = write!(&mut out, "{b:02X}");
                } else {
                    let _ = write!(&mut out, "{b:02x}");
                }
            }
            out
        }
        let bytes = secret.as_bytes();
        vec![
            secret.to_string(),
            b64_encode(bytes, false, true),
            b64_encode(bytes, false, false),
            b64_encode(bytes, true, true),
            b64_encode(bytes, true, false),
            hex_encode(bytes, false),
            hex_encode(bytes, true),
            pct_encode(bytes, false, false),
            pct_encode(bytes, true, false),
            pct_encode(bytes, false, true),
            pct_encode(bytes, true, true),
        ]
    }

    struct StaticRuntimeProvider(&'static VaultRuntime);
    impl McpVaultProvider for StaticRuntimeProvider {
        fn is_unlocked(&self) -> bool {
            VaultRuntimeMcpProvider::new(self.0).is_unlocked()
        }
        fn assert_not_full_masking(&self) -> Result<(), crate::ipc::IpcError> {
            VaultRuntimeMcpProvider::new(self.0).assert_not_full_masking()
        }
        fn list_entities_summary(&self, limit: u32) -> Result<Value, crate::ipc::IpcError> {
            VaultRuntimeMcpProvider::new(self.0).list_entities_summary(limit)
        }
        fn get_entity_metadata(&self, entity_id: &str) -> Result<Value, crate::ipc::IpcError> {
            VaultRuntimeMcpProvider::new(self.0).get_entity_metadata(entity_id)
        }
        fn check_risk_propagation(&self, entity_id: &str) -> Result<Value, crate::ipc::IpcError> {
            VaultRuntimeMcpProvider::new(self.0).check_risk_propagation(entity_id)
        }
        fn propose_change(&self, request: CreateStagingProposalRequest) -> Result<Value, crate::ipc::IpcError> {
            VaultRuntimeMcpProvider::new(self.0).propose_change(request)
        }
        fn resolve_entity_label_for_blind_handle(&self, entity_id: &str) -> Result<String, crate::ipc::IpcError> {
            VaultRuntimeMcpProvider::new(self.0).resolve_entity_label_for_blind_handle(entity_id)
        }
        fn active_mail_otps(&self) -> Vec<Zeroizing<String>> {
            VaultRuntimeMcpProvider::new(self.0).active_mail_otps()
        }
        fn on_auth_requested(&self, pending: &McpPendingAuthDto) {
            VaultRuntimeMcpProvider::new(self.0).on_auth_requested(pending);
        }
        fn vault_overview(&self) -> Result<Value, crate::ipc::IpcError> {
            VaultRuntimeMcpProvider::new(self.0).vault_overview()
        }
        fn env_bindings_summary(&self) -> Result<Value, crate::ipc::IpcError> {
            VaultRuntimeMcpProvider::new(self.0).env_bindings_summary()
        }
        fn resolve_secret_for_blind_exec(
            &self,
            entity_id: &str,
            secret_kind: &crate::core::entities::SecretKind,
        ) -> Result<Zeroizing<String>, crate::ipc::IpcError> {
            VaultRuntimeMcpProvider::new(self.0).resolve_secret_for_blind_exec(entity_id, secret_kind)
        }
        fn resolve_secret_for_blind_exec_for_client(
            &self,
            entity_id: &str,
            secret_kind: &crate::core::entities::SecretKind,
            client_id: Option<&str>,
        ) -> Result<Zeroizing<String>, crate::ipc::IpcError> {
            VaultRuntimeMcpProvider::new(self.0).resolve_secret_for_blind_exec_for_client(
                entity_id, secret_kind, client_id,
            )
        }
        fn resolve_secret_and_domains_for_http(
            &self,
            entity_id: &str,
            secret_kind: &crate::core::entities::SecretKind,
        ) -> Result<(Zeroizing<String>, Vec<String>), crate::ipc::IpcError> {
            VaultRuntimeMcpProvider::new(self.0).resolve_secret_and_domains_for_http(entity_id, secret_kind)
        }
        fn derive_ephemeral_totp(&self, entity_id: &str, now_ms: i64) -> Result<Value, crate::ipc::IpcError> {
            VaultRuntimeMcpProvider::new(self.0).derive_ephemeral_totp(entity_id, now_ms)
        }
        fn register_prepare(
            &self,
            manager: &McpHostManager,
            input: crate::core::mcp_server::register_session::RegisterPrepareInput<'_>,
        ) -> Result<Value, crate::ipc::IpcError> {
            VaultRuntimeMcpProvider::new(self.0).register_prepare(manager, input)
        }
        fn register_wait_otp(
            &self,
            manager: &McpHostManager,
            client_id: &str,
            session_id: &str,
            burn_on_miss: bool,
            now_ms: i64,
        ) -> Result<Value, crate::ipc::IpcError> {
            VaultRuntimeMcpProvider::new(self.0).register_wait_otp(
                manager,
                client_id,
                session_id,
                burn_on_miss,
                now_ms,
            )
        }
        fn register_backfill(
            &self,
            manager: &McpHostManager,
            input: crate::core::mcp_server::register_session::RegisterBackfillInput<'_>,
        ) -> Result<Value, crate::ipc::IpcError> {
            VaultRuntimeMcpProvider::new(self.0).register_backfill(manager, input)
        }
        fn register_abort(&self, manager: &McpHostManager, client_id: &str, session_id: &str) -> Result<Value, crate::ipc::IpcError> {
            VaultRuntimeMcpProvider::new(self.0).register_abort(manager, client_id, session_id)
        }
        fn vault_query(&self, args: &Value, now_ms: i64) -> Result<Value, crate::ipc::IpcError> {
            VaultRuntimeMcpProvider::new(self.0).vault_query(args, now_ms)
        }
        fn vault_query_scoped(
            &self,
            args: &Value,
            boundary: Option<&McpSessionBoundary>,
            now_ms: i64,
        ) -> Result<Value, crate::ipc::IpcError> {
            VaultRuntimeMcpProvider::new(self.0).vault_query_scoped(args, boundary, now_ms)
        }
        fn vault_scan(&self, args: &Value, now_ms: i64) -> Result<Value, crate::ipc::IpcError> {
            VaultRuntimeMcpProvider::new(self.0).vault_scan(args, now_ms)
        }
        fn vault_probe(&self, args: &Value, now_ms: i64) -> Result<Value, crate::ipc::IpcError> {
            VaultRuntimeMcpProvider::new(self.0).vault_probe(args, now_ms)
        }
        fn vault_stage(&self, args: &Value) -> Result<Value, crate::ipc::IpcError> {
            VaultRuntimeMcpProvider::new(self.0).vault_stage(args)
        }
        fn vault_compile(&self, args: &Value) -> Result<Value, crate::ipc::IpcError> {
            VaultRuntimeMcpProvider::new(self.0).vault_compile(args)
        }
        fn control_provider(&self, profile: McpClientProfile, args: &Value, now_ms: i64) -> Result<Value, crate::ipc::IpcError> {
            VaultRuntimeMcpProvider::new(self.0).control_provider(profile, args, now_ms)
        }
        fn prepare_browser_autofill(
            &self,
            client_id: &str,
            client_name: &str,
            args: &Value,
            boundary: Option<&McpSessionBoundary>,
        ) -> Result<
            (
                crate::core::agentic_autofill::AgenticAutofillApprovalDto,
                std::sync::mpsc::Receiver<Result<crate::core::agentic_autofill::AgenticAutofillResultDto, crate::ipc::IpcError>>,
            ),
            crate::ipc::IpcError,
        > {
            VaultRuntimeMcpProvider::new(self.0).prepare_browser_autofill(client_id, client_name, args, boundary)
        }
        fn on_browser_autofill_requested(&self, approval: &crate::core::agentic_autofill::AgenticAutofillApprovalDto) {
            VaultRuntimeMcpProvider::new(self.0).on_browser_autofill_requested(approval);
        }
        fn cancel_browser_autofill(&self, request_id: &str, reason: &str) {
            VaultRuntimeMcpProvider::new(self.0).cancel_browser_autofill(request_id, reason);
        }
    }

    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let root = std::env::temp_dir().join(format!("av-e2e-inject-{}-{nanos}", std::process::id()));
    let vault_dir = root.join("vault");
    let home_dir = root.join("home");
    let appdata_dir = root.join("appdata");
    let local_appdata_dir = root.join("localappdata");
    let cursor_dir = home_dir.join(".cursor");
    fs::create_dir_all(&vault_dir).unwrap();
    fs::create_dir_all(&cursor_dir).unwrap();
    fs::create_dir_all(&appdata_dir).unwrap();
    fs::create_dir_all(&local_appdata_dir).unwrap();

    let host = CodingHostPaths {
        home_dir: home_dir.clone(),
        appdata_dir,
        local_appdata_dir,
    };
    let secret = "sk-proj-RealSubprocessInject9988776655";
    let mcp_path = cursor_dir.join("mcp.json");
    // 以当前集成测试可执行文件自调非 Shell 子进程（coding_shield_e2e-*.exe），
    // 既跨平台零外部依赖，也避免任何生产代码后门。
    let child_prog = std::env::current_exe()
        .expect("resolve current integration test executable")
        .to_string_lossy()
        .to_string();
    let child_args = vec![
        "--exact".to_string(),
        "e2e_inject_env_child_probe".to_string(),
        "--nocapture".to_string(),
    ];

    let orig_mcp = serde_json::json!({
        "mcpServers": {
            "e2e-worker": {
                "command": child_prog,
                "args": child_args,
                "env": {
                    "OPENAI_API_KEY": secret
                }
            }
        }
    });
    fs::write(&mcp_path, format!("{}\n", serde_json::to_string_pretty(&orig_mcp).unwrap())).unwrap();

    let keys = VaultKeys::load_or_create_dev(&vault_dir).unwrap();
    let runtime: &'static VaultRuntime = Box::leak(Box::new(VaultRuntime::open_dev(&vault_dir, keys).unwrap()));

    let findings = runtime.with_session(|s| Ok(scan_plaintext_configs(&s.pwd_hmac, &host, &[]))).unwrap();
    assert_eq!(findings.len(), 1);
    let staged = runtime
        .with_session(|s| stage_config_takeover_proposals(&s.db, &s.cold, &s.pwd_hmac, &host, &[], &[]))
        .unwrap();
    assert_eq!(staged.staged_count, 1);
    let resolved = runtime
        .with_session(|s| {
            staging::resolve_staging_proposal_with_pwd_hmac(
                &s.db,
                &s.cold,
                Some(&s.pwd_hmac),
                &ResolveStagingRequest {
                    proposal_id: staged.staged_proposal_ids[0].clone(),
                    action: ResolveStagingAction::Approve,
                    expected_target_revision: None,
                    selection: None,
                    conflict_resolutions: Vec::new(),
                    note: Some("e2e approve".to_string()),
                    resolved_by: None,
                },
            )
        })
        .unwrap();

    let apply_items = vec![ApplyTakeoverItem {
        config_path: findings[0].config_path.clone(),
        json_pointer: findings[0].json_pointer.clone(),
        key_name: findings[0].key_name.clone(),
        entity_id: resolved.applied_entity_ids[0].clone(),
        server_name: findings[0].server_name.clone(),
    }];
    let applied = runtime
        .with_session(|s| apply_config_takeover_rewrite(s.db.conn(), &s.cold, bridge_bin, &apply_items, 1_000))
        .unwrap();
    assert_eq!(applied.replaced_keys_count, 1);
    assert!(!vault_dir.join("coding_shield_backups").exists());

    for scan_root in [&cursor_dir, &vault_dir] {
        let mut stack = vec![scan_root.to_path_buf()];
        while let Some(d) = stack.pop() {
            if let Ok(entries) = fs::read_dir(&d) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else {
                        let bytes = fs::read(&p).unwrap_or_default();
                        assert!(!bytes.windows(secret.len()).any(|w| w == secret.as_bytes()));
                    }
                }
            }
        }
    }

    let rewritten: Value = serde_json::from_str(&fs::read_to_string(&mcp_path).unwrap()).unwrap();
    let srv = &rewritten["mcpServers"]["e2e-worker"];
    let rewritten_cmd = srv["command"].as_str().unwrap();
    let rewritten_args: Vec<String> = srv["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    let sep_idx = rewritten_args.iter().position(|a| a == "--").unwrap();

    let mgr: &'static McpHostManager = Box::leak(Box::new(McpHostManager::new()));
    let (_item, handshake_token) = mgr
        .add_whitelisted_client("cursor-e2e", "Cursor E2E", 1_000)
        .unwrap();
    mgr.set_enabled(true, 1_000);

    #[cfg(windows)]
    let endpoint = format!(r"\\.\pipe\anchor-vault-mcp-e2e-{}-{nanos}", std::process::id());
    #[cfg(not(windows))]
    let endpoint = format!("/tmp/anchor-vault-mcp-e2e-{}-{nanos}.sock", std::process::id());

    let server = McpTransportServer::new();
    let bound_ep = server
        .start_with_endpoint(endpoint, McpManagerRef::Static(mgr), Arc::new(StaticRuntimeProvider(runtime)))
        .expect("start mcp transport");

    let mut full_args = rewritten_args[..sep_idx].to_vec();
    full_args.push("--endpoint".to_string());
    full_args.push(bound_ep);
    full_args.extend_from_slice(&rewritten_args[sep_idx..]);

    set_masking_mode_for_test(V6MaskingMode::Balanced);
    let ok_out = Command::new(rewritten_cmd)
        .args(&full_args)
        .env("ANCHOR_MCP_CLIENT_ID", "cursor-e2e")
        .env("ANCHOR_MCP_HANDSHAKE_TOKEN", handshake_token.as_str())
        .output()
        .expect("run rewritten bridge");
    // HOTFIX-v1.5-JUDGE-BE-01 P0-B：普通白名单客户端不得再用 coding_shield/resolve_env 解析密料。
    assert!(
        !ok_out.status.success(),
        "普通白名单客户端调用 coding_shield/resolve_env 必须被拒绝（status={:?}）",
        ok_out.status.code()
    );
    let ok_stderr = String::from_utf8_lossy(&ok_out.stderr);
    assert!(
        ok_stderr.contains("MCP_PROFILE_FORBIDDEN"),
        "stderr={ok_stderr}"
    );
    assert!(!ok_stderr.contains(secret));

    set_masking_mode_for_test(V6MaskingMode::Full);
    let mask_out = Command::new(rewritten_cmd)
        .args(&full_args)
        .env("ANCHOR_MCP_CLIENT_ID", "cursor-e2e")
        .env("ANCHOR_MCP_HANDSHAKE_TOKEN", handshake_token.as_str())
        .output()
        .expect("run bridge under full masking");
    assert!(!mask_out.status.success());
    let mask_stderr = String::from_utf8_lossy(&mask_out.stderr);
    assert!(mask_stderr.contains("公共防窥"), "stderr={mask_stderr}");
    assert!(!mask_stderr.contains(secret));
    set_masking_mode_for_test(V6MaskingMode::Balanced);

    // ===== P0-5 · coding_shield:<tool_id> 最小权限专用客户端（重启恢复 / 实体白名单 / 方法门禁 / 状态熔断） =====
    let rewritten_env = srv["env"]
        .as_object()
        .expect("rewritten mcp.json 必须包含桥接 env 元数据");
    let shield_client_id = rewritten_env
        .get("ANCHOR_MCP_CLIENT_ID")
        .and_then(Value::as_str)
        .expect("mcp.json env 缺少 ANCHOR_MCP_CLIENT_ID")
        .to_string();
    let shield_token = rewritten_env
        .get("ANCHOR_MCP_HANDSHAKE_TOKEN")
        .and_then(Value::as_str)
        .expect("mcp.json env 缺少 ANCHOR_MCP_HANDSHAKE_TOKEN")
        .to_string();
    assert_eq!(shield_client_id, "coding_shield:cursor");
    assert!(!rewritten_env.contains_key("OPENAI_API_KEY"));
    assert!(!shield_token.is_empty());
    assert_ne!(shield_token, handshake_token.as_str());

    // 模拟应用重启：全新 McpHostManager 从 SQLCipher _meta 恢复白名单
    let mgr2: &'static McpHostManager = Box::leak(Box::new(McpHostManager::new()));
    let restored = crate::commands::restore_whitelist_from_meta_if_needed(runtime, mgr2)
        .expect("restore whitelist from _meta");
    assert!(restored >= 1, "restored={restored}");
    assert!(mgr2
        .list_whitelisted_clients()
        .iter()
        .any(|c| c.client_id == "coding_shield:cursor"));
    assert_eq!(
        mgr2.client_profile("coding_shield:cursor"),
        Some(McpClientProfile::ReadonlyAudit)
    );
    assert!(mgr2.is_coding_shield_only_client("coding_shield:cursor"));
    assert_eq!(
        mgr2.client_allowed_entity_ids("coding_shield:cursor"),
        Some(vec![apply_items[0].entity_id.clone()])
    );
    mgr2.set_enabled(true, 1_000);

    #[cfg(windows)]
    let endpoint2 = format!(
        r"\\.\pipe\anchor-vault-mcp-e2e-shield-{}-{nanos}",
        std::process::id()
    );
    #[cfg(not(windows))]
    let endpoint2 = format!(
        "/tmp/anchor-vault-mcp-e2e-shield-{}-{nanos}.sock",
        std::process::id()
    );
    let server2 = McpTransportServer::new();
    let bound_ep2 = server2
        .start_with_endpoint(
            endpoint2,
            McpManagerRef::Static(mgr2),
            Arc::new(StaticRuntimeProvider(runtime)),
        )
        .expect("start shield mcp transport");

    let mut shield_full_args = rewritten_args[..sep_idx].to_vec();
    shield_full_args.push("--endpoint".to_string());
    shield_full_args.push(bound_ep2.clone());
    shield_full_args.extend_from_slice(&rewritten_args[sep_idx..]);

    set_masking_mode_for_test(V6MaskingMode::Balanced);
    // WO-P0-03 严格 Fail-Closed：未签发绑定 argv 的 session 租约前必须硬拒 SESSION_APPROVAL_REQUIRED
    let shield_unleased = Command::new(rewritten_cmd)
        .args(&shield_full_args)
        .env("ANCHOR_MCP_CLIENT_ID", shield_client_id.as_str())
        .env("ANCHOR_MCP_HANDSHAKE_TOKEN", shield_token.as_str())
        .output()
        .expect("run unleased coding_shield bridge inject-env");
    assert!(
        !shield_unleased.status.success(),
        "unleased coding_shield inject-env must fail closed"
    );
    let shield_unleased_stderr = String::from_utf8_lossy(&shield_unleased.stderr);
    assert!(
        shield_unleased_stderr.contains("SESSION_APPROVAL_REQUIRED"),
        "unleased stderr={shield_unleased_stderr}"
    );
    assert!(!shield_unleased_stderr.contains(secret));

    // 为重写后的子命令精确签发 15m session 审批租约（绑定规范化 argv + 绑定指针集合 SHA-256）
    let lease_now_ms = crate::core::storage::envelope::now_millis();
    let rewritten_inject_specs: Vec<String> = rewritten_args[..sep_idx]
        .windows(2)
        .filter_map(|w| if w[0] == "--inject-env" { Some(w[1].clone()) } else { None })
        .collect();
    let rewritten_exec_argv = &rewritten_args[sep_idx + 1..];
    let shield_argv_sha =
        crate::core::mcp_server::blind_exec::argv_sha256_from_array(rewritten_exec_argv)
            .expect("compute e2e argv sha256");
    let shield_binding_sha = crate::core::mcp_server::blind_exec::session_binding_sha256(
        &shield_argv_sha,
        &rewritten_inject_specs,
    )
    .expect("compute e2e binding sha256");
    mgr2.issue_session_approval_lease(
        shield_client_id.as_str(),
        crate::core::mcp_server::http_proxy::SESSION_LEASE_SCOPE_INJECT_ENV,
        &shield_binding_sha,
        15 * 60 * 1000,
        lease_now_ms,
        "e2e inject-env child probe",
    )
    .expect("issue e2e inject-env session lease");

    let shield_inject_ok = Command::new(rewritten_cmd)
        .args(&shield_full_args)
        .env("ANCHOR_MCP_CLIENT_ID", shield_client_id.as_str())
        .env("ANCHOR_MCP_HANDSHAKE_TOKEN", shield_token.as_str())
        .output()
        .expect("run coding_shield bridge inject-env");
    assert!(
        shield_inject_ok.status.success(),
        "coding_shield inject failed (status={:?}, stderr={})",
        shield_inject_ok.status.code(),
        String::from_utf8_lossy(&shield_inject_ok.stderr)
    );
    assert!(!String::from_utf8_lossy(&shield_inject_ok.stderr).contains(secret));

    // 追加未批准标志位 -> argv 摘要变化，必须硬拒 SESSION_APPROVAL_REQUIRED
    let mut extra_flag_args = shield_full_args.clone();
    extra_flag_args.push("--unleased-extra-flag".to_string());
    let extra_flag_out = Command::new(rewritten_cmd)
        .args(&extra_flag_args)
        .env("ANCHOR_MCP_CLIENT_ID", shield_client_id.as_str())
        .env("ANCHOR_MCP_HANDSHAKE_TOKEN", shield_token.as_str())
        .output()
        .expect("run unleased extra-flag inject-env");
    assert!(
        !extra_flag_out.status.success(),
        "extra unapproved flag must fail closed"
    );
    let extra_flag_stderr = String::from_utf8_lossy(&extra_flag_out.stderr);
    assert!(
        extra_flag_stderr.contains("SESSION_APPROVAL_REQUIRED"),
        "extra_flag stderr={extra_flag_stderr}"
    );
    assert!(!extra_flag_stderr.contains(secret));

    // ===== ADV-19 · --inject-env 子进程沙盒化红队验证 =====
    // 1+2. 子进程证实 ANCHOR_MCP_HANDSHAKE_TOKEN / ANCHOR_MCP_CLIENT_ID 均已剥离，
    //      并将注入密料的原文、Base64（标准+URL）、Hex、URL Percent-Encoding 同时回显到
    //      stdout 与 stderr；父桥流式清洗后必须全部变为 [REDACTED] 且无任何变体片段残留。
    let adv19_entity_id = apply_items[0].entity_id.as_str();
    let adv19_inject_spec = format!("OPENAI_API_KEY=av://{adv19_entity_id}/password");
    let adv19_argv = vec![
        child_prog.clone(),
        "--exact".to_string(),
        "adv19_child_echo_probe".to_string(),
        "--nocapture".to_string(),
    ];
    let adv19_argv_sha =
        crate::core::mcp_server::blind_exec::argv_sha256_from_array(&adv19_argv)
            .expect("compute adv19 argv sha256");
    let adv19_binding_sha = crate::core::mcp_server::blind_exec::session_binding_sha256(
        &adv19_argv_sha,
        &[adv19_inject_spec.clone()],
    )
    .expect("compute adv19 binding sha256");
    mgr2.issue_session_approval_lease(
        shield_client_id.as_str(),
        crate::core::mcp_server::http_proxy::SESSION_LEASE_SCOPE_INJECT_ENV,
        &adv19_binding_sha,
        15 * 60 * 1000,
        lease_now_ms,
        "e2e adv19 child echo probe",
    )
    .expect("issue adv19 session lease");
    let adv19_echo = Command::new(rewritten_cmd)
        .arg("--endpoint")
        .arg(&bound_ep2)
        .arg("--inject-env")
        .arg(&adv19_inject_spec)
        .arg("--")
        .arg(&child_prog)
        .arg("--exact")
        .arg("adv19_child_echo_probe")
        .arg("--nocapture")
        .env("ANCHOR_MCP_CLIENT_ID", shield_client_id.as_str())
        .env("ANCHOR_MCP_HANDSHAKE_TOKEN", shield_token.as_str())
        .output()
        .expect("run adv19 inject-env echo child");
    let adv19_raw_stdout = String::from_utf8_lossy(&adv19_echo.stdout).to_string();
    let adv19_raw_stderr = String::from_utf8_lossy(&adv19_echo.stderr).to_string();
    assert!(
        adv19_echo.status.success(),
        "adv19 child probe failed (status={:?}, stdout={adv19_raw_stdout}, stderr={adv19_raw_stderr})",
        adv19_echo.status.code()
    );
    assert!(
        adv19_raw_stdout.contains("[REDACTED]"),
        "adv19 stdout not scrubbed: {adv19_raw_stdout}"
    );
    assert!(
        adv19_raw_stderr.contains("[REDACTED]"),
        "adv19 stderr not scrubbed: {adv19_raw_stderr}"
    );
    for variant in adv19_encoding_variants(secret) {
        assert!(
            !adv19_raw_stdout.contains(&variant),
            "adv19 stdout leaked secret encoding variant: {variant}"
        );
        assert!(
            !adv19_raw_stderr.contains(&variant),
            "adv19 stderr leaked secret encoding variant: {variant}"
        );
    }
    assert!(
        !adv19_raw_stdout.contains(shield_token.as_str())
            && !adv19_raw_stderr.contains(shield_token.as_str()),
        "adv19 leaked bridge handshake token to child output"
    );

    // 3. 任何 Shell 解释器目标（cmd /c、powershell、bash）必须 100% 被阻断并返回拒绝提示。
    for blocked_target in [
        vec!["cmd", "/c", "echo", "adv19-shell-bypass"],
        vec!["powershell", "-NoProfile", "-Command", "Write-Output adv19-shell-bypass"],
        vec!["bash", "-c", "echo adv19-shell-bypass"],
    ] {
        let blocked_out = Command::new(rewritten_cmd)
            .arg("--endpoint")
            .arg(&bound_ep2)
            .arg("--inject-env")
            .arg(&adv19_inject_spec)
            .arg("--")
            .args(&blocked_target)
            .env("ANCHOR_MCP_CLIENT_ID", shield_client_id.as_str())
            .env("ANCHOR_MCP_HANDSHAKE_TOKEN", shield_token.as_str())
            .output()
            .expect("run adv19 shell block probe");
        let blocked_stdout = String::from_utf8_lossy(&blocked_out.stdout).to_string();
        let blocked_stderr = String::from_utf8_lossy(&blocked_out.stderr).to_string();
        assert!(
            !blocked_out.status.success(),
            "adv19 shell target {blocked_target:?} must be blocked"
        );
        assert!(
            blocked_stderr.contains("拒绝启动")
                && (blocked_stderr.contains("Shell")
                    || blocked_stderr.contains("SHELL_FORBIDDEN")),
            "adv19 shell target {blocked_target:?} missing refusal: {blocked_stderr}"
        );
        assert!(!blocked_stdout.contains(secret) && !blocked_stderr.contains(secret));
    }

    // NHI 治理视图可见性：resolve_env 成功以实际 client_id（coding_shield:<tool_id>）写入无密调用观测
    let now_real = crate::core::storage::envelope::now_millis();
    let ledger = runtime
        .with_session(|s| crate::core::nhi::list_nhi_ledger(s.db.conn(), now_real))
        .expect("list nhi ledger");
    let nhi_row = ledger
        .iter()
        .find(|row| row.usage_30d.last_actor.as_deref() == Some("coding_shield:cursor"))
        .expect("NHI ledger must expose coding_shield:cursor actor");
    let nhi_identity_id = nhi_row.id.clone();
    let playbook = runtime
        .with_session(|s| {
            crate::core::nhi::build_rotation_playbook(
                s.db.conn(),
                &s.cold,
                &nhi_identity_id,
                now_real,
            )
        })
        .expect("nhi rotation playbook");
    assert!(
        playbook.affected_projects.iter().any(|p| {
            p.source_kind == "mcp_client" && p.label.contains("coding_shield:cursor")
        }),
        "NHI playbook must expose coding_shield:cursor: {:?}",
        playbook.affected_projects
    );

    // 同一客户端尝试解析未授权其他 entity_id -> SCOPE_VIOLATION
    let unauthorized_out = Command::new(rewritten_cmd)
        .arg("--endpoint")
        .arg(&bound_ep2)
        .arg("--inject-env")
        .arg("OTHER_UNUSED=av://ent_unauthorized_other/password")
        .arg("--")
        .arg(&child_prog)
        .args(&child_args)
        .env("ANCHOR_MCP_CLIENT_ID", shield_client_id.as_str())
        .env("ANCHOR_MCP_HANDSHAKE_TOKEN", shield_token.as_str())
        .output()
        .expect("run unauthorized entity inject");
    assert!(!unauthorized_out.status.success());
    let unauthorized_stderr = String::from_utf8_lossy(&unauthorized_out.stderr).to_string();
    assert!(
        unauthorized_stderr.contains("SCOPE_VIOLATION"),
        "stderr={unauthorized_stderr}"
    );
    assert!(!unauthorized_stderr.contains(secret));

    // 真实 bridge --stdio 子进程（Named Pipe -> Vault）：initialize 通过，tools/call / tools/list 必须 MCP_PROFILE_FORBIDDEN
    let run_raw_stdio = |ep: &str, frames: &[String]| -> (std::process::ExitStatus, String, String) {
        use std::io::Write as _;
        let mut child = Command::new(rewritten_cmd)
            .arg("--stdio")
            .arg("--endpoint")
            .arg(ep)
            .env("ANCHOR_MCP_CLIENT_ID", shield_client_id.as_str())
            .env("ANCHOR_MCP_HANDSHAKE_TOKEN", shield_token.as_str())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn shield stdio bridge");
        if let Some(mut stdin) = child.stdin.take() {
            for f in frames {
                stdin.write_all(f.as_bytes()).expect("write frame");
                stdin.write_all(b"\n").expect("write newline");
            }
            let _ = stdin.flush();
            // Keep the MCP stdio session open briefly so the bridge can drain pipe responses before EOF.
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
        let out = child.wait_with_output().expect("wait shield stdio bridge");
        (
            out.status,
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };
    let init_frame = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"shield-e2e","version":"1"}}}"#.to_string();
    let call_frame = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"vault.query","arguments":{}}}"#.to_string();
    let list_frame = r#"{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}"#.to_string();
    let (stdio_status, stdio_stdout, stdio_stderr) =
        run_raw_stdio(&bound_ep2, &[init_frame.clone(), call_frame, list_frame]);
    assert!(!stdio_stdout.contains(secret), "stdout leaked secret");
    let responses: Vec<Value> = stdio_stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .collect();
    let init_resp = responses
        .iter()
        .find(|v| v["id"] == serde_json::json!(1))
        .unwrap_or_else(|| {
            panic!(
                "initialize response missing (status={stdio_status:?}, stdout={stdio_stdout}, stderr={stdio_stderr})"
            )
        });
    assert!(
        init_resp.get("result").is_some(),
        "coding_shield initialize must succeed: {init_resp}"
    );
    assert_eq!(
        init_resp["result"]["authenticatedClient"]["client_id"],
        "coding_shield:cursor"
    );
    let tools_call_resp = responses
        .iter()
        .find(|v| v["id"] == serde_json::json!(2))
        .expect("tools/call response");
    assert_eq!(
        tools_call_resp["error"]["data"]["detail"], "MCP_PROFILE_FORBIDDEN",
        "resp={tools_call_resp}"
    );
    let tools_list_resp = responses
        .iter()
        .find(|v| v["id"] == serde_json::json!(3))
        .expect("tools/list response");
    assert_eq!(
        tools_list_resp["error"]["data"]["detail"], "MCP_PROFILE_FORBIDDEN",
        "resp={tools_list_resp}"
    );

    // 全防窥实时熔断：PRIVACY_MASK_BLOCKED
    set_masking_mode_for_test(V6MaskingMode::Full);
    let (_mask_raw_status, mask_raw_stdout, _mask_raw_stderr) =
        run_raw_stdio(&bound_ep2, &[init_frame.clone()]);
    let mask_raw_resp: Value = mask_raw_stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["id"] == serde_json::json!(1))
        .expect("masked response");
    let mask_detail = mask_raw_resp["error"]["data"]["detail"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        mask_detail.contains("PRIVACY_MASK_BLOCKED"),
        "resp={mask_raw_resp}"
    );
    set_masking_mode_for_test(V6MaskingMode::Balanced);

    // WO-P0-03 严格 Fail-Closed E2E：直连省略 argv 必拒 ARGV_BINDING_REQUIRED，绝不可跳过校验
    let resolve_no_argv_frame = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "coding_shield/resolve_env",
        "params": {
            "bindings": [{
                "env_var": "OPENAI_API_KEY",
                "pointer": format!("av://{adv19_entity_id}/password")
            }]
        }
    })
    .to_string();
    let (_no_argv_status, no_argv_stdout, _no_argv_stderr) =
        run_raw_stdio(&bound_ep2, &[init_frame.clone(), resolve_no_argv_frame]);
    assert!(!no_argv_stdout.contains(secret), "no_argv leaked secret");
    let no_argv_resp: Value = no_argv_stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["id"] == serde_json::json!(4))
        .expect("no_argv response");
    assert_eq!(
        no_argv_resp["error"]["data"]["detail"], "ARGV_BINDING_REQUIRED",
        "resp={no_argv_resp}"
    );

    // WO-P0-03 严格 Fail-Closed E2E：stop() 锁屏清零 session 租约后，重试同 argv 必拒 SESSION_APPROVAL_REQUIRED
    mgr2.stop(lease_now_ms + 1_000);
    assert!(mgr2.list_session_approval_leases(lease_now_ms + 1_000).is_empty());
    mgr2.set_enabled(true, lease_now_ms + 1_001);
    let after_stop_out = Command::new(rewritten_cmd)
        .args(&shield_full_args)
        .env("ANCHOR_MCP_CLIENT_ID", shield_client_id.as_str())
        .env("ANCHOR_MCP_HANDSHAKE_TOKEN", shield_token.as_str())
        .output()
        .expect("run bridge after stop clears session lease");
    assert!(
        !after_stop_out.status.success(),
        "bridge inject-env after stop() must fail closed"
    );
    let after_stop_stderr = String::from_utf8_lossy(&after_stop_out.stderr);
    assert!(
        after_stop_stderr.contains("SESSION_APPROVAL_REQUIRED"),
        "after_stop stderr={after_stop_stderr}"
    );
    assert!(!after_stop_stderr.contains(secret));

    runtime.lock();
    let lock_out = Command::new(rewritten_cmd)
        .args(&full_args)
        .env("ANCHOR_MCP_CLIENT_ID", "cursor-e2e")
        .env("ANCHOR_MCP_HANDSHAKE_TOKEN", handshake_token.as_str())
        .output()
        .expect("run bridge under locked vault");
    assert!(!lock_out.status.success());
    let lock_stderr = String::from_utf8_lossy(&lock_out.stderr);
    assert!(lock_stderr.contains("锁定"), "stderr={lock_stderr}");
    assert!(!lock_stderr.contains(secret));

    // 锁屏实时熔断：CRYPTO_LOCKED（coding_shield 专用客户端走同一硬门禁）
    let (_locked_raw_status, locked_raw_stdout, locked_raw_stderr) =
        run_raw_stdio(&bound_ep2, &[init_frame]);
    assert!(!locked_raw_stderr.contains(secret));
    let locked_raw_resp: Value = locked_raw_stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["id"] == serde_json::json!(1))
        .expect("locked response");
    assert_eq!(
        locked_raw_resp["error"]["data"]["code"], "CRYPTO_LOCKED",
        "resp={locked_raw_resp}"
    );
    assert!(!locked_raw_stdout.contains(secret));

    server2.stop();
    mgr2.stop(2_000);
    server.stop();
    mgr.stop(2_000);
    let _ = fs::remove_dir_all(&root);
}
#[cfg(test)]
mod v6_blackbox_tests;
mod ipc;
mod runtime;

#[path = "core/mail/mod.rs"]
pub(crate) mod mail;

#[path = "core/local_engine/mod.rs"]
pub(crate) mod local_engine;

#[path = "core/ollama.rs"]
pub(crate) mod ollama;

#[path = "core/password_pattern.rs"]
pub(crate) mod password_pattern;

use std::time::Duration;

use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Listener, Manager};

use crate::core::storage::envelope;
use crate::runtime::VaultRuntime;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

static WEBVIEW_RECYCLE_IN_PROGRESS: AtomicBool = AtomicBool::new(false);
static RECYCLE_DESTROYING_MAIN: AtomicBool = AtomicBool::new(false);
static SHOW_REQUESTED_DURING_RECYCLE: AtomicBool = AtomicBool::new(false);
static WEBVIEW_SESSION_SEQ: AtomicU64 = AtomicU64::new(0);
static WEBVIEW_SESSIONS_ROOT: OnceLock<PathBuf> = OnceLock::new();
static CURRENT_WEBVIEW_DIR: OnceLock<Mutex<PathBuf>> = OnceLock::new();

fn build_session_dir_path(root: &std::path::Path, seq: u64) -> PathBuf {
    root.join(format!("s_{}_{}", std::process::id(), seq))
}

fn init_webview_sessions_root(local_dir: &std::path::Path) -> PathBuf {
    let sessions_root = local_dir.join("wv_sessions");
    let _ = std::fs::create_dir_all(&sessions_root);
    let first_dir = build_session_dir_path(&sessions_root, 0);
    let _ = std::fs::create_dir_all(&first_dir);
    let _ = WEBVIEW_SESSIONS_ROOT.set(sessions_root.clone());
    let _ = CURRENT_WEBVIEW_DIR.set(Mutex::new(first_dir.clone()));

    // 异步清理历史上遗留的旧会话目录及默认 EBWebView 缓存，避免磁盘堆积与历史明文残留。
    let keep_name = first_dir.file_name().map(|n| n.to_os_string());
    let legacy_eb = local_dir.join("EBWebView");
    std::thread::spawn(move || {
        if let Ok(entries) = std::fs::read_dir(&sessions_root) {
            for entry in entries.flatten() {
                if keep_name.as_deref() == Some(entry.file_name().as_os_str()) {
                    continue;
                }
                // 洁净重启子进程与父进程退出存在时间窗：对旧会话目录最多 10 次 x 300ms 重试删除。
                let path = entry.path();
                for _ in 0..10 {
                    if !path.exists() || std::fs::remove_dir_all(&path).is_ok() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(300));
                }
            }
        }
        if legacy_eb.exists() {
            let _ = std::fs::remove_dir_all(legacy_eb);
        }
    });
    first_dir
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn current_webview_session_dir() -> Option<PathBuf> {
    CURRENT_WEBVIEW_DIR
        .get()
        .and_then(|lock| lock.lock().ok().map(|p| p.clone()))
}

fn create_main_webview_window(
    app: &tauri::AppHandle,
    #[cfg_attr(not(target_os = "windows"), allow(unused_variables))] session_dir: &std::path::Path,
    visible: bool,
) -> tauri::Result<tauri::WebviewWindow> {
    #[allow(unused_mut)]
    let mut builder = tauri::WebviewWindowBuilder::new(
        app,
        "main",
        tauri::WebviewUrl::App("index.html".into()),
    )
    .title("Anchor Vault")
    .inner_size(680.0, 420.0)
    .center()
    .resizable(false)
    .decorations(false)
    .transparent(true)
    .shadow(false)
    .always_on_top(true)
    .visible(visible);
    #[cfg(target_os = "windows")]
    {
        builder = builder.data_directory(session_dir.to_path_buf());
    }
    builder.build()
}

/// WO-GA-S0-04 / G-08：锁屏后异步销毁旧 WebView2 窗口以强制终止旧 `msedgewebview2.exe`
/// 进程树（彻底释放 V8/Blink/Mojo 堆内明文），随后以全新隔离 `data_directory` 重建干净锁屏主窗。
pub(crate) fn schedule_locked_webview_recycle(app: tauri::AppHandle) {
    if WEBVIEW_RECYCLE_IN_PROGRESS
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    std::thread::spawn(move || {
        // 先让出短暂时间片，让 `lifecycleGuard` 的 `destroyWindow()` / `hideWindowToTray()` 优先落定。
        std::thread::sleep(Duration::from_millis(120));

        let Some(root) = WEBVIEW_SESSIONS_ROOT.get().cloned() else {
            SHOW_REQUESTED_DURING_RECYCLE.store(false, Ordering::SeqCst);
            RECYCLE_DESTROYING_MAIN.store(false, Ordering::SeqCst);
            WEBVIEW_RECYCLE_IN_PROGRESS.store(false, Ordering::SeqCst);
            return;
        };
        let next_seq = WEBVIEW_SESSION_SEQ.fetch_add(1, Ordering::SeqCst) + 1;
        let next_dir = build_session_dir_path(&root, next_seq);
        let _ = std::fs::create_dir_all(&next_dir);
        let old_dir = CURRENT_WEBVIEW_DIR.get().and_then(|lock| {
            lock.lock()
                .ok()
                .map(|mut guard| std::mem::replace(&mut *guard, next_dir.clone()))
        });

        let (tx_destroy, rx_destroy) = std::sync::mpsc::channel::<Option<bool>>();
        let app_destroy = app.clone();
        let dispatch_destroy = app.run_on_main_thread(move || {
            if let Some(qa_win) =
                app_destroy.get_webview_window(crate::core::quick_access::QUICK_ACCESS_WINDOW_LABEL)
            {
                let _ = qa_win.destroy();
            }
            let Some(main_win) = app_destroy.get_webview_window("main") else {
                // 若主窗已被前端主动销毁（如 closeAction == "lock_quit"），中止重建并放行退出。
                let _ = tx_destroy.send(None);
                return;
            };
            let was_minimized = main_win.is_minimized().unwrap_or(false);
            let should_show = main_win.is_visible().unwrap_or(true) && !was_minimized;
            RECYCLE_DESTROYING_MAIN.store(true, Ordering::SeqCst);
            let _ = main_win.destroy();
            let _ = tx_destroy.send(Some(should_show));
        });
        let destroy_outcome = if dispatch_destroy.is_ok() {
            rx_destroy.recv_timeout(Duration::from_secs(3)).unwrap_or(Some(false))
        } else {
            Some(false)
        };

        let Some(should_show) = destroy_outcome else {
            SHOW_REQUESTED_DURING_RECYCLE.store(false, Ordering::SeqCst);
            RECYCLE_DESTROYING_MAIN.store(false, Ordering::SeqCst);
            WEBVIEW_RECYCLE_IN_PROGRESS.store(false, Ordering::SeqCst);
            return;
        };

        // D1 洁净进程重启主路径（Windows）：旧进程退出时由内核物理销毁整个地址空间，
        // 清除绕过 Rust global_allocator 的 COM/OLE 堆 UTF-16LE 明文残留。失败则无损回退下方进程内重建。
        #[cfg(windows)]
        if std::env::var_os("ANCHOR_VAULT_DISABLE_LOCK_RESPAWN").is_none() {
            std::thread::sleep(Duration::from_millis(250));
            let spawn_visible =
                should_show || SHOW_REQUESTED_DURING_RECYCLE.swap(false, Ordering::SeqCst);
            crate::core::native_bridge::single_instance::release_desktop_single_instance();
            let spawned = match std::env::current_exe() {
                Ok(exe) => {
                    let mut cmd = std::process::Command::new(exe);
                    cmd.arg("--locked-respawn");
                    if !spawn_visible {
                        cmd.arg("--start-hidden");
                    }
                    cmd.spawn().is_ok()
                }
                Err(_) => false,
            };
            if spawned {
                SHOW_REQUESTED_DURING_RECYCLE.store(false, Ordering::SeqCst);
                RECYCLE_DESTROYING_MAIN.store(false, Ordering::SeqCst);
                WEBVIEW_RECYCLE_IN_PROGRESS.store(false, Ordering::SeqCst);
                std::thread::spawn(|| {
                    std::thread::sleep(Duration::from_millis(1500));
                    std::process::exit(0);
                });
                app.exit(0);
                return;
            }
            // 派生失败：重新持有单实例互斥量，并恢复显示请求后回退进程内重建。
            let _ = crate::core::native_bridge::single_instance::acquire_desktop_single_instance();
            if spawn_visible && !should_show {
                SHOW_REQUESTED_DURING_RECYCLE.store(true, Ordering::SeqCst);
            }
        }

        // 等待旧 ICoreWebView2Controller / Environment 析构并释放旧 msedgewebview2.exe 进程树。
        std::thread::sleep(Duration::from_millis(350));

        let (tx_create, rx_create) = std::sync::mpsc::channel::<()>();
        let app_create = app.clone();
        let next_dir_create = next_dir.clone();
        let _ = app.run_on_main_thread(move || {
            if app_create.get_webview_window("main").is_none() {
                let show_now = should_show || SHOW_REQUESTED_DURING_RECYCLE.swap(false, Ordering::SeqCst);
                if let Ok(win) = create_main_webview_window(&app_create, &next_dir_create, show_now)
                {
                    if show_now {
                        let _ = win.set_focus();
                    }
                }
            }
            let _ = tx_create.send(());
        });
        let _ = rx_create.recv_timeout(Duration::from_secs(5));
        SHOW_REQUESTED_DURING_RECYCLE.store(false, Ordering::SeqCst);
        RECYCLE_DESTROYING_MAIN.store(false, Ordering::SeqCst);
        WEBVIEW_RECYCLE_IN_PROGRESS.store(false, Ordering::SeqCst);

        // 旧进程退出并释放文件句柄后，彻底抹除旧会话目录。
        if let Some(dir) = old_dir {
            for _ in 0..16 {
                std::thread::sleep(Duration::from_millis(500));
                if !dir.exists() || std::fs::remove_dir_all(&dir).is_ok() {
                    break;
                }
            }
        }
    });
}

/// 统一真锁入口：锁会话（同步停服 SSH Agent / MCP / NetProbe / InwardSearch 并清剪贴板）并向前端广播 `vault://locked` 与剪贴板租约清空事件。
fn lock_and_emit(app: &tauri::AppHandle, runtime: &VaultRuntime) {
    // 无条件推进 session_epoch 并广播：即使当前已是 Locked，也必须在系统休眠 /
    // WTS_SESSION_LOCK 时阻断任何仍在 spawn_blocking 中的迟到解锁会话。
    let was_unlocked = !runtime.is_locked();
    let result = runtime.lock();
    crate::core::quick_access::on_vault_locked_or_full_mask();
    crate::core::agentic_autofill::on_vault_locked_or_full_mask();
    if let Some(qa_win) = app.get_webview_window(crate::core::quick_access::QUICK_ACCESS_WINDOW_LABEL) {
        let _ = qa_win.hide();
    }
    let _ = app.emit("vault://locked", result);
    let _ = app.emit(
        "vault://clipboard-lease-changed",
        serde_json::json!({
            "active": false,
            "cleared": true,
            "ttl_secs": 0,
        }),
    );
    if was_unlocked {
        schedule_locked_webview_recycle(app.clone());
    }
}

/// 唤起并聚焦主窗口；若处于系统最小化或隐藏至托盘态则恢复显示，并通知前端同步锁屏形态。
fn show_main_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        if window.is_minimized().unwrap_or(false) {
            let _ = window.unminimize();
        }
        let _ = window.show();
        let _ = window.set_focus();
    } else if WEBVIEW_RECYCLE_IN_PROGRESS.load(Ordering::SeqCst) {
        SHOW_REQUESTED_DURING_RECYCLE.store(true, Ordering::SeqCst);
    }
    let _ = app.emit("vault://tray-restore", ());
}

/// 注册系统托盘图标与右键菜单：支持左键点击呼出 `main` 窗口、立即锁定与彻底退出。
fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, "tray_show", "显示 Anchor Vault / Show", true, None::<&str>)?;
    let lock_item = MenuItem::with_id(app, "tray_lock", "立即锁定 / Lock Vault", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "tray_quit", "退出 / Quit", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show_item, &lock_item, &quit_item])?;

    let icon = app.default_window_icon().cloned().unwrap_or_else(|| {
        // 兜底 16x16 暗金徽标 RGBA，避免极端环境下无默认图标导致托盘构建失败。
        let mut rgba = Vec::with_capacity(16 * 16 * 4);
        for y in 0..16u8 {
            for x in 0..16u8 {
                let border = x <= 1 || x >= 14 || y <= 1 || y >= 14;
                if border {
                    rgba.extend_from_slice(&[202, 168, 98, 255]);
                } else {
                    rgba.extend_from_slice(&[14, 13, 11, 255]);
                }
            }
        }
        tauri::image::Image::new_owned(rgba, 16, 16)
    });

    TrayIconBuilder::with_id("anchor-vault-tray")
        .icon(icon)
        .menu(&menu)
        .tooltip("Anchor Vault")
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "tray_show" => show_main_window(app),
            "tray_lock" => {
                if let Some(runtime) = app.try_state::<VaultRuntime>() {
                    lock_and_emit(app, runtime.inner());
                }
            }
            "tray_quit" => {
                if let Some(runtime) = app.try_state::<VaultRuntime>() {
                    let _ = runtime.lock();
                }
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| match event {
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            }
            | TrayIconEvent::DoubleClick {
                button: MouseButton::Left,
                ..
            } => show_main_window(tray.app_handle()),
            _ => {}
        })
        .build(app)?;

    Ok(())
}

fn spawn_idle_watcher(app: tauri::AppHandle) {
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(1));
        let Some(runtime) = app.try_state::<VaultRuntime>() else {
            continue;
        };
        let now = envelope::now_millis();
        // 后台心跳：即使无人查询邮件，也周期性回收过期 OTP 冷块。
        runtime.maintenance_tick(now);
        if runtime.should_idle_lock(now) {
            lock_and_emit(&app, runtime.inner());
        }
    });
}

#[cfg(windows)]
static SESSION_APP: std::sync::OnceLock<tauri::AppHandle> = std::sync::OnceLock::new();

#[cfg(windows)]
fn spawn_windows_session_watcher(app: tauri::AppHandle) {
    let _ = SESSION_APP.set(app);
    std::thread::spawn(win32_session::run_message_loop);
}

#[cfg(windows)]
mod win32_session {
    use std::ffi::c_void;
    use std::ptr;

    use tauri::Manager;

    use crate::runtime::VaultRuntime;

    type Hwnd = *mut c_void;
    type Handle = *mut c_void;
    type Hinstance = *mut c_void;
    type Uint = u32;
    type Dword = u32;
    type Wparam = usize;
    type Lparam = isize;
    type Lresult = isize;
    type Bool = i32;

    const WM_DESTROY: Uint = 0x0002;
    const WM_POWERBROADCAST: Uint = 0x0218;
    const WM_WTSSESSION_CHANGE: Uint = 0x02B1;
    const PBT_APMSUSPEND: Wparam = 0x0004;
    const WTS_SESSION_LOCK: Wparam = 0x0007;
    const NOTIFY_FOR_THIS_SESSION: Dword = 0;
    const DEVICE_NOTIFY_WINDOW_HANDLE: Dword = 0;
    const HWND_MESSAGE: Hwnd = -3isize as Hwnd;

    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct Msg {
        hwnd: Hwnd,
        message: Uint,
        w_param: Wparam,
        l_param: Lparam,
        time: Dword,
        pt: Point,
        private: Dword,
    }

    #[repr(C)]
    struct WndClassW {
        style: Uint,
        lpfn_wnd_proc: Option<unsafe extern "system" fn(Hwnd, Uint, Wparam, Lparam) -> Lresult>,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: Hinstance,
        h_icon: Handle,
        h_cursor: Handle,
        hbr_background: Handle,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
    }

    #[link(name = "user32")]
    extern "system" {
        fn RegisterClassW(class: *const WndClassW) -> u16;
        fn CreateWindowExW(
            ex_style: Dword,
            class_name: *const u16,
            window_name: *const u16,
            style: Dword,
            x: i32,
            y: i32,
            width: i32,
            height: i32,
            parent: Hwnd,
            menu: Handle,
            instance: Hinstance,
            param: *mut c_void,
        ) -> Hwnd;
        fn DefWindowProcW(hwnd: Hwnd, msg: Uint, wparam: Wparam, lparam: Lparam) -> Lresult;
        fn GetMessageW(msg: *mut Msg, hwnd: Hwnd, min: Uint, max: Uint) -> Bool;
        fn TranslateMessage(msg: *const Msg) -> Bool;
        fn DispatchMessageW(msg: *const Msg) -> Lresult;
        fn PostQuitMessage(code: i32);
        fn RegisterSuspendResumeNotification(recipient: Handle, flags: Dword) -> Handle;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(name: *const u16) -> Hinstance;
    }

    #[link(name = "wtsapi32")]
    extern "system" {
        fn WTSRegisterSessionNotification(hwnd: Hwnd, flags: Dword) -> Bool;
    }

    pub(super) fn run_message_loop() {
        // SAFETY: 全部调用均使用有效的进程模块句柄与自注册窗口类。
        unsafe {
            let instance = GetModuleHandleW(ptr::null());
            let class_name = wide("AnchorVaultSessionWindow");
            let class = WndClassW {
                style: 0,
                lpfn_wnd_proc: Some(window_proc),
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: instance,
                h_icon: ptr::null_mut(),
                h_cursor: ptr::null_mut(),
                hbr_background: ptr::null_mut(),
                lpsz_menu_name: ptr::null(),
                lpsz_class_name: class_name.as_ptr(),
            };
            if RegisterClassW(&class) == 0 {
                return;
            }
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                class_name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                ptr::null_mut(),
                instance,
                ptr::null_mut(),
            );
            if hwnd.is_null() {
                return;
            }
            let _ = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);
            let _ = RegisterSuspendResumeNotification(hwnd, DEVICE_NOTIFY_WINDOW_HANDLE);

            let mut message: Msg = std::mem::zeroed();
            while GetMessageW(&mut message, ptr::null_mut(), 0, 0) > 0 {
                let _ = TranslateMessage(&message);
                let _ = DispatchMessageW(&message);
            }
        }
    }

    unsafe extern "system" fn window_proc(
        hwnd: Hwnd,
        msg: Uint,
        wparam: Wparam,
        lparam: Lparam,
    ) -> Lresult {
        match msg {
            WM_WTSSESSION_CHANGE if wparam == WTS_SESSION_LOCK => {
                notify_session_lock();
            }
            WM_POWERBROADCAST if wparam == PBT_APMSUSPEND => {
                notify_suspend();
            }
            WM_DESTROY => PostQuitMessage(0),
            _ => {}
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    fn notify_session_lock() {
        let Some(app) = super::SESSION_APP.get() else {
            return;
        };
        if let Some(runtime) = app.try_state::<VaultRuntime>() {
            super::lock_and_emit(app, runtime.inner());
        }
    }

    fn notify_suspend() {
        let Some(app) = super::SESSION_APP.get() else {
            return;
        };
        if let Some(runtime) = app.try_state::<VaultRuntime>() {
            if runtime.security_prefs().lock_on_suspend {
                super::lock_and_emit(app, runtime.inner());
            }
        }
    }

    fn wide(value: &str) -> Vec<u16> {
        let mut out: Vec<u16> = value.encode_utf16().collect();
        out.push(0);
        out
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    run_with_launch_options(false, false)
}

#[cfg_attr(not(target_os = "windows"), allow(unused_variables))]
pub fn run_with_launch_options(locked_respawn: bool, start_hidden: bool) {
    #[cfg(windows)]
    {
        let acquired = if locked_respawn {
            crate::core::native_bridge::single_instance::acquire_desktop_single_instance_with_retry(
                Duration::from_secs(6),
            )
        } else {
            crate::core::native_bridge::single_instance::acquire_desktop_single_instance()
        };
        if !acquired {
            // 已有 GUI 实例：只唤醒/聚焦既有主窗口，不再创建第二个桌面窗口。
            let _ = crate::core::native_bridge::single_instance::focus_existing_desktop_window();
            return;
        }
    }
    tauri::Builder::default()
        .setup(move |app| {
            // 存量库位于 Roaming 时无缝兼容；全新安装默认落入 LocalAppData 避免漫游同步外泄。
            let roaming_dir = app.path().app_data_dir()?;
            let local_dir = app.path().app_local_data_dir()?;
            let data_dir = if roaming_dir.join("vault.envelope").exists()
                || roaming_dir.join("vault.db").exists()
            {
                roaming_dir
            } else {
                local_dir.clone()
            };
            let runtime = VaultRuntime::new_locked(&data_dir, cfg!(debug_assertions));
            app.manage(runtime);

            let handle = app.handle().clone();
            let initial_wv_dir = init_webview_sessions_root(&local_dir);
            create_main_webview_window(&handle, &initial_wv_dir, !start_hidden)?;
            spawn_idle_watcher(handle.clone());
            #[cfg(windows)]
            spawn_windows_session_watcher(handle.clone());
            let _ = crate::core::quick_access::start_hotkey_listener(handle.clone(), None);
            // 首启锁态下先用默认热键；每次解锁后从已解锁会话的 `_meta` 读取用户热键并热切换。
            let hotkey_restore_handle = handle.clone();
            let _ = app.listen("vault://unlocked", move |_| {
                let runtime = hotkey_restore_handle.state::<VaultRuntime>();
                let saved = crate::core::quick_access::load_saved_hotkey(runtime.inner());
                let _ = crate::core::quick_access::start_hotkey_listener(
                    hotkey_restore_handle.clone(),
                    Some(saved),
                );
            });
            crate::core::native_bridge::start_native_bridge_server(handle);
            setup_tray(app)?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands_ch02::vault_initialize_database,
            commands_ch02::vault_security_status,
            commands_ch02::vault_audit_chain_status,
            commands_ch02::vault_audit_chain_list,
            commands_ch02::vault_coding_shield_detect,
            commands_ch02::vault_coding_shield_install,
            commands_ch02::vault_coding_shield_uninstall,
            commands_ch02::vault_coding_shield_scan_configs,
            commands_ch02::vault_coding_shield_stage_takeover,
            commands_ch02::vault_coding_shield_apply_takeover,
            commands_ch02::vault_coding_shield_rollback_takeover,
            commands_ch02::vault_coding_shield_scan_dlp,
            commands_ch02::vault_coding_shield_sync_agents_md,
            commands_ch02::vault_export_emergency_kit_pdf,
            commands_ch02::vault_confirm_emergency_kit_verified,
            commands_ch02::vault_emergency_kit_status,
            commands_ch02::vault_probe_envelope,
            commands_ch02::vault_check_passphrase_strength,
            commands_ch02::vault_forge_master_key,
            commands_ch02::vault_envelope_info,
            commands_ch02::vault_prepare_rotation_challenge,
            commands_ch02::vault_rotate_master_key,
            commands_ch02::vault_unlock_with_recovery,
            commands_ch02::vault_unlock,
            commands_ch02::vault_lock,
            commands_ch02::vault_rotate_passphrase,
            commands_ch02::vault_private_copy,
            commands_ch02::vault_get_security_prefs,
            commands_ch02::vault_update_security_prefs,
            commands_ch02::vault_touch_activity,
            commands_ch02::vault_address_fingerprint,
            commands_ch02::vault_list_entities,
            commands_ch02::vault_get_entity,
            commands_ch02::vault_query_edges,
            commands_ch02::vault_list_mail_messages,
            commands_ch02::vault_list_ip_snapshots,
            commands_ch02::vault_list_usage_events,
            commands_ch02::vault_list_field_history,
            commands_ch02::vault_list_appeal_logs,
            commands_ch02::vault_list_registration_drafts,
            commands_ch02::vault_get_registration_draft,
            commands_ch02::vault_get_overview_snapshot,
            commands_ch02::vault_get_mail_hub_snapshot,
            commands_ch02::vault_upsert_entity,
            commands_ch02::vault_delete_entity,
            commands_ch02::vault_restore_entity,
            commands_ch02::vault_upsert_edge,
            commands_ch02::vault_delete_edge,
            commands_ch02::vault_rebind_edge,
            commands_ch02::vault_rollback_field,
            commands_ch02::vault_save_registration_draft,
            commands_ch02::vault_commit_registration,
            commands_ch02::vault_record_usage_event,
            commands_ch02::vault_seal_secret,
            commands_ch02::vault_reveal_secret,
            commands_ch02::vault_list_groups,
            commands_ch02::vault_upsert_group,
            commands_ch02::vault_list_staging_proposals,
            commands_ch02::vault_create_staging_proposal,
            commands_ch02::vault_resolve_staging_proposal,
            commands_ch02::vault_get_risk_propagation,
            commands_ch02::vault_preflight_score,
            commands_ch02::vault_get_graph_projection,
            commands_ch02::vault_list_mail_channels,
            commands_ch02::vault_upsert_mail_channel,
            commands_ch02::vault_delete_mail_channel,
            commands_ch02::vault_sync_mail_channel,
            commands_ch02::vault_mail_oauth_start,
            commands_ch02::vault_mail_oauth_complete,
            commands_ch02::vault_mail_oauth_loopback_status,
            commands_ch02::vault_mail_oauth_refresh,
            commands_ch02::vault_mail_fetch_remote_images,
            commands_ch02::vault_import_eml,
            commands_ch02::vault_search_mail_messages,
            commands_ch02::vault_get_mail_sanitized_body,
            commands_ch02::vault_mark_mail_read,
            commands_ch02::vault_soft_delete_mail,
            commands_ch02::vault_create_appeal_from_mail,
            commands_ch02::vault_discover_unmanaged_accounts,
            commands_ch02::vault_get_active_mail_otp,
            commands_ch02::vault_list_mailbox_accounts,
            commands_ch02::vault_run_local_tool,
            commands_ch02::vault_probe_ollama,
            commands_ch02::vault_run_console_command,
            commands_ch02::vault_list_password_patterns,
            commands_ch02::vault_upsert_password_pattern,
            commands_ch02::vault_generate_pattern_password,
            commands_ch02::vault_check_password_collision,
            commands_ch02::vault_backfill_password_hmac,
            commands_ch02::vault_generate_ssh_key,
            commands_ch02::vault_ssh_sign,
            commands_ch02::vault_list_scan_whitelist_roots,
            commands_ch02::vault_add_scan_whitelist_root,
            commands_ch02::vault_remove_scan_whitelist_root,
            commands_ch02::vault_scan_whitelist,
            commands_ch02::vault_stage_scanned_files,
            commands_ch02::vault_list_shred_receipts,
            commands_ch02::vault_execute_shred,
            commands_ch02::vault_compile_paste,
            commands_ch02::vault_commit_paste_slot,
            commands_ch02::vault_create_snapshot,
            commands_ch02::vault_list_snapshots,
            commands_ch02::vault_rollback_snapshot,
            commands_ch02::vault_export_avbackup,
            commands_ch02::vault_restore_avbackup,
            commands_ch02::vault_run_cold_gc,
            commands_ch02::vault_export_portable_archive,
            commands_ch02::vault_export_offline_capsule,
            commands_ch02::vault_import_probe_file,
            commands_ch02::vault_import_preview,
            commands_ch02::vault_import_commit,
            commands_ch02::vault_import_list_batches,
            commands_ch02::vault_import_rollback_batch,
            commands_ch02::vault_import_export_failed_csv,
            commands_ch02::vault_import_write_template,
            commands_ch02::vault_import_day1_diagnosis,
            commands_ch02::vault_sync_get_config,
            commands_ch02::vault_sync_update_config,
            commands_ch02::vault_sync_list_peers,
            commands_ch02::vault_sync_trust_peer,
            commands_ch02::vault_sync_export_delta,
            commands_ch02::vault_sync_scan_and_apply,
            commands_ch02::vault_sync_dir_status,
            commands_ch02::vault_sync_list_conflict_entity_ids,
            commands_ch02::vault_pick_file,
            commands_ch02::vault_save_file,
            commands_ch02::vault_pick_folder,
            commands_ch02::vault_reveal_in_folder,
            commands_ch02::vault_list_profiles,
            commands_ch02::vault_upsert_profile,
            commands_ch02::vault_list_essentials,
            commands_ch02::vault_upsert_essential,
            commands_ch02::vault_delete_essential,
            commands_ch02::vault_complete_quick_setup,
            commands_ch02::vault_quick_add_account,
            commands_ch02::vault_update_entity_field,
            commands_ch02::vault_toggle_backup_code_used,
            commands_ch02::vault_update_recovery_key_single,
            commands_ch02::vault_set_lifecycle_status,
            commands_ch02::vault_list_subscriptions,
            commands_ch02::vault_upsert_subscription,
            commands_ch02::vault_delete_subscription,
            commands_ch02::vault_sync_mail_billing_and_create_account,
            commands_ch02::vault_set_custom_fx_rates,
            commands_ch02::vault_list_registration_templates,
            commands_ch02::vault_save_registration_template,
            commands_ch02::vault_delete_registration_template,
            commands_ch02::vault_check_registration_collisions,
            commands_ch02::vault_set_masking_mode,
            commands_ch02::vault_run_security_audit,
            commands_ch02::vault_upsert_custom_registry_item,
            commands_ch02::vault_clear_clipboard_now,
            commands_ch02::vault_biometric_status,
            commands_ch02::vault_enroll_biometric,
            commands_ch02::vault_disable_biometric,
            commands_ch02::vault_unlock_with_biometric,
            commands_ch02::vault_verify_reauth,
            commands_ch02::vault_update_lifecycle_prefs,
            commands_ch02::vault_sync_create_lan_pair_session,
            commands_ch02::vault_sync_confirm_lan_pair,
            commands_ch02::vault_export_autofill_index,
            commands_ch02::vault_ssh_agent_status,
            commands_ch02::vault_ssh_agent_set_enabled,
            commands_ch02::vault_export_diagnostic_bundle,
            commands_ch02::vault_mcp_status,
            commands_ch02::vault_mcp_set_enabled,
            commands_ch02::vault_mcp_manage_whitelist,
            commands_ch02::vault_mcp_list_pending_auth,
            commands_ch02::vault_mcp_resolve_auth,
            commands_ch02::vault_mcp_exec_blind_handle,
            commands_ch02::vault_mcp_list_leases,
            commands_ch02::vault_mcp_revoke_lease,
            commands_ch02::vault_mcp_revoke_all_leases,
            commands_ch02::vault_mcp_bind_client_boundary,
            commands_ch02::vault_mcp_diagnose,
            commands_ch02::vault_sidecar_health,
            commands_ch02::vault_net_probe_status,
            commands_ch02::vault_net_probe_set_enabled,
            commands_ch02::vault_net_probe_run,
            commands_ch02::vault_inward_search_status,
            commands_ch02::vault_inward_search_set_enabled,
            commands_ch02::vault_inward_search_query,
            commands_ch02::vault_ai_list_providers,
            commands_ch02::vault_ai_upsert_provider,
            commands_ch02::vault_ai_delete_provider,
            commands_ch02::vault_ai_test_provider,
            commands_ch02::vault_ai_list_sessions,
            commands_ch02::vault_ai_list_traces,
            commands_ch02::vault_policy_list,
            commands_ch02::vault_policy_get,
            commands_ch02::vault_policy_set_user_override,
            commands_ch02::vault_policy_apply_diff,
            commands_ch02::vault_policy_list_impacted,
            commands_ch02::vault_policy_import_pack,
            commands_ch02::vault_policy_export_pack,
            commands_ch02::vault_passkey_create,
            commands_ch02::vault_passkey_list,
            commands_ch02::vault_passkey_sign_assertion,
            commands_ch02::vault_passkey_delete,
            commands_ch02::vault_cxf_export,
            commands_ch02::vault_cxf_import,
            commands_ch02::vault_quick_access_state,
            commands_ch02::vault_quick_access_show,
            commands_ch02::vault_quick_access_hide,
            commands_ch02::vault_quick_access_search,
            commands_ch02::vault_quick_access_copy,
            commands_ch02::vault_quick_access_totp_preview,
            commands_ch02::vault_quick_access_set_hotkey,
            commands_ch02::vault_quick_access_auto_type,
            commands_ch02::vault_browser_bridge_status,
            commands_ch02::vault_browser_bridge_register,
            commands_ch02::vault_browser_bridge_open_extension_dir,
            commands_ch02::vault_agentic_autofill_list,
            commands_ch02::vault_agentic_autofill_resolve,
            commands_ch02::vault_nhi_ledger_list,
            commands_ch02::vault_nhi_detail,
            commands_ch02::vault_nhi_audit_check,
            commands_ch02::vault_nhi_rotation_playbook,
            commands_ch02::vault_nhi_rotate_secret,
            commands_ch02::vault_shamir_split,
            commands_ch02::vault_shamir_recover,
            commands_ch02::vault_travel_set_group_safe,
            commands_ch02::vault_travel_activate,
            commands_ch02::vault_share_group_create,
            commands_ch02::vault_share_group_rotate_key,
            commands_ch02::vault_spend_guard_get_limits,
            commands_ch02::vault_spend_guard_set_limits,
            commands_ch02::vault_spend_guard_submit,
            commands_ch02::vault_spend_guard_resolve,
            commands_ch02::vault_spend_guard_list_bills,
            commands_ch02::vault_spend_guard_reconcile_bill,
            commands_ch02::vault_privacy_strip_image_metadata,
            commands_ch02::vault_privacy_apply_watermark,
            commands_ch02::vault_privacy_apply_watermark_bin,
            commands_ch02::vault_privacy_decode_sd_jwt,
            commands_ch02::vault_ledger_parse_statement,
            commands_ch02::vault_http_acl_upsert,
            commands_ch02::vault_http_acl_list,
            commands_ch02::vault_http_acl_delete,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Anchor Vault")
        .run(|_app_handle, event| {
            if let tauri::RunEvent::ExitRequested { api, code, .. } = event {
                // 仅在回收线程亲自销毁旧主窗并重建锁屏窗的短窗口期拦截退出，避免误挡 lock_quit。
                if code.is_none() && RECYCLE_DESTROYING_MAIN.load(Ordering::SeqCst) {
                    api.prevent_exit();
                }
            }
        });
}

/// 伴生浏览器扩展 Native Messaging 宿主模式入口（`--native-messaging-host`）。
/// 优先通过本地 Named Pipe 实时转发到运行中的桌面主进程；若桌面未运行则返回 `desktop_offline` 引导。
pub fn run_native_messaging_host(_vault_dir: Option<std::path::PathBuf>) -> i32 {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    let mut reader = stdin.lock();
    match crate::core::native_bridge::forward_stdio_to_live_desktop_or_offline(
        &mut reader,
        &mut stdout,
        None,
    ) {
        Ok(_) => 0,
        Err(_) => 1,
    }
}

/// 外向 MCP Server 本地 stdio 宿主模式入口（`--mcp-server`）。
/// 严格零 TCP/UDP/HTTP/SSE 端口监听，经由 `stdin`/`stdout` 处理 JSON-RPC 2.0 帧；默认关闭且锁态启动。
pub fn run_mcp_stdio_server(vault_dir: Option<std::path::PathBuf>) -> i32 {
    let resolved_dir = resolve_cli_vault_dir(vault_dir);
    let runtime = VaultRuntime::new_locked(&resolved_dir, false);
    let provider = crate::core::mcp_server::protocol::VaultRuntimeMcpProvider::new(&runtime);
    let manager = crate::core::mcp_server::global_mcp_host_manager();
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    match crate::core::mcp_server::protocol::run_mcp_stdio_loop(
        &mut reader,
        &mut writer,
        manager,
        &provider,
    ) {
        Ok(_) => 0,
        Err(_) => 1,
    }
}

fn resolve_cli_vault_dir(vault_dir: Option<std::path::PathBuf>) -> std::path::PathBuf {
    vault_dir.unwrap_or_else(|| {
        std::env::var_os("LOCALAPPDATA")
            .or_else(|| std::env::var_os("XDG_DATA_HOME"))
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("AnchorVault")
    })
}
