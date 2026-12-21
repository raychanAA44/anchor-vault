    use super::*;
    use crate::core::entities::{
        Actor, EntityAttributes, PlatformAccountAttributes, PlatformAccountStatus, SecretRef,
        ServiceType,
    };
    use crate::core::storage::keys::VaultKeys;
    use crate::ipc::{
        AllowedMetadataFieldPath, MetadataPatchValue, StagingAction, StagingEntityItem,
        StagingFieldPatch, StagingFieldPatchOp, StagingPayload, UpsertEntityRequest,
    };

    struct MaskingResetGuard;
    impl Drop for MaskingResetGuard {
        fn drop(&mut self) {
            let _ = crate::commands_ch02::set_masking_mode_inner(
                crate::commands_ch02::V6MaskingMode::Balanced,
            );
        }
    }

    fn temp_vault_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_mcp_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    fn seed_platform_account(runtime: &VaultRuntime, display_name: &str, password_plain: &str) -> String {
        runtime
            .with_session(|session| {
                let pwd_blob = session
                    .cold
                    .put(password_plain.as_bytes(), Some("text/plain"))
                    .map_err(IpcError::storage)?;
                let ent = repo::upsert_entity_with_pwd_hmac(
                    &session.db,
                    &session.cold,
                    &UpsertEntityRequest {
                        id: None,
                        display_name: display_name.to_string(),
                        region_code: None,
                        group_ids: Vec::new(),
                        status: None,
                        tags: vec!["prod".to_string()],
                        attributes: EntityAttributes::PlatformAccount(PlatformAccountAttributes {
                            platform_name: "ExampleCloud".to_string(),
                            service_type: ServiceType::SocialCustom,
                            login_url: Some("https://login.example.com".to_string()),
                            login_method: None,
                            primary_email_id: None,
                            handle: Some("ops@example.com".to_string()),
                            password_ref: Some(SecretRef {
                                kind: SecretKind::Password,
                                cold_blob_id: pwd_blob.blob_id,
                                hint: Some("prod".to_string()),
                            }),
                            password_hint: Some("prod".to_string()),
                            totp_secret_ref: None,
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
                            notes: Some("password is InlineLeakSecret#99 and otp 618294".to_string()),
                        }),
                        change_source: None,
                        note: None,
                    },
                    &session.pwd_hmac,
                )?;
                Ok(ent.id)
            })
            .unwrap()
    }

    #[test]
    fn mcp_default_disabled_whitelist_locked_and_full_masking_gates() {
        let dir = temp_vault_dir("gates");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let mgr = McpHostManager::new();
        let provider = VaultRuntimeMcpProvider::new(&runtime);
        let now_ms = 1_762_000_000_000;

        // 1) 默认关闭态拒绝 initialize
        let mut session = None;
        let disabled_resp = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"client_id":"c1","handshake_token":"bad"}}"#,
            now_ms,
        );
        assert_eq!(disabled_resp["error"]["data"]["detail"], "MCP_HOST_DISABLED");

        // 2) 启用后未白名单客户端返 MCP_CLIENT_NOT_WHITELISTED
        mgr.set_enabled(true, now_ms);
        let unauth_resp = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"client_id":"rogue","handshake_token":"nope"}}"#,
            now_ms,
        );
        assert_eq!(
            unauth_resp["error"]["data"]["detail"],
            "MCP_CLIENT_NOT_WHITELISTED"
        );

        // 3) V6MaskingMode::Full 下拦截并返 PRIVACY_MASK_BLOCKED
        let (_, token) = mgr
            .add_whitelisted_client("claude-code", "Claude Code Local", now_ms)
            .unwrap();
        {
            let _reset = MaskingResetGuard;
            crate::commands_ch02::set_masking_mode_inner(
                crate::commands_ch02::V6MaskingMode::Full,
            )
            .unwrap();
            let req = json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "initialize",
                "params": { "client_id": "claude-code", "handshake_token": token.as_str() }
            })
            .to_string();
            let mask_resp = handle_mcp_jsonrpc_line(&mgr, &provider, &mut session, &req, now_ms);
            assert_eq!(mask_resp["error"]["data"]["ipc_code"], "validation_failed");
            assert!(mask_resp["error"]["data"]["detail"]
                .as_str()
                .unwrap_or_default()
                .contains("PRIVACY_MASK_BLOCKED"));
        }

        // 4) 锁态返 crypto_locked
        runtime.lock();
        let req = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "initialize",
            "params": { "client_id": "claude-code", "handshake_token": token.as_str() }
        })
        .to_string();
        let locked_resp = handle_mcp_jsonrpc_line(&mgr, &provider, &mut session, &req, now_ms);
        assert_eq!(locked_resp["error"]["data"]["ipc_code"], "crypto_locked");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_mail_zero_permission_and_propose_change_single_queue_and_stdio_loop() {
        let dir = temp_vault_dir("mail_and_propose");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let entity_id = seed_platform_account(&runtime, "ProdCloud", "VaultMasterSecret!2026");

        let mgr = McpHostManager::new();
        let now_ms = 1_762_000_000_000;
        mgr.set_enabled(true, now_ms);
        let (_, token) = mgr
            .add_whitelisted_client("local-agent", "Local Agent", now_ms)
            .unwrap();

        struct OtpInjectingProvider<'a> {
            inner: VaultRuntimeMcpProvider<'a>,
        }
        impl<'a> McpVaultProvider for OtpInjectingProvider<'a> {
            fn is_unlocked(&self) -> bool {
                self.inner.is_unlocked()
            }
            fn assert_not_full_masking(&self) -> Result<(), IpcError> {
                self.inner.assert_not_full_masking()
            }
            fn list_entities_summary(&self, limit: u32) -> Result<Value, IpcError> {
                self.inner.list_entities_summary(limit)
            }
            fn get_entity_metadata(&self, entity_id: &str) -> Result<Value, IpcError> {
                self.inner.get_entity_metadata(entity_id)
            }
            fn check_risk_propagation(&self, entity_id: &str) -> Result<Value, IpcError> {
                self.inner.check_risk_propagation(entity_id)
            }
            fn propose_change(&self, request: CreateStagingProposalRequest) -> Result<Value, IpcError> {
                self.inner.propose_change(request)
            }
            fn resolve_entity_label_for_blind_handle(&self, entity_id: &str) -> Result<String, IpcError> {
                self.inner.resolve_entity_label_for_blind_handle(entity_id)
            }
            fn active_mail_otps(&self) -> Vec<Zeroizing<String>> {
                vec![Zeroizing::new("618294".to_string())]
            }
        }

        let provider = OtpInjectingProvider {
            inner: VaultRuntimeMcpProvider::new(&runtime),
        };

        // 通过 run_mcp_stdio_loop 执行多帧往返（initialize + tools/list + mail 零权限拦截 + get_entity_metadata + propose_change）
        let proposal = CreateStagingProposalRequest {
            source: StagingSource::Ide, // 故意传 Ide，内核必须强制覆盖为 Mcp
            actor: Actor::Agent,
            action: StagingAction::Update,
            target_entity_id: None,
            expected_target_revision: None,
            diff_summary: None,
            payload: StagingPayload {
                entity_items: vec![StagingEntityItem {
                    item_id: "mcp_item_1".to_string(),
                    action: StagingAction::Update,
                    target_entity_id: Some(entity_id.clone()),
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
                        value: Some(MetadataPatchValue::Text(
                            "Updated via staging queue only".to_string(),
                        )),
                    }],
                    cold_blob_refs: Vec::new(),
                }],
                edge_items: Vec::new(),
                note: Some("MCP 建议更新备注".to_string()),
            },
        };

        let frames = [
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "client_id": "local-agent", "handshake_token": token.as_str() }
            }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "vault.get_entity_metadata", "arguments": { "table": "mail_messages", "entity_id": "m1" } }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "vault.get_entity_metadata", "arguments": { "entity_id": entity_id } }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "vault.propose_change", "arguments": { "proposal": proposal } }
            }),
        ];
        let mut input = String::new();
        for f in &frames {
            input.push_str(&f.to_string());
            input.push('\n');
        }
        let mut cursor = std::io::Cursor::new(input.into_bytes());
        let mut out = Vec::new();
        let count = run_mcp_stdio_loop(&mut cursor, &mut out, &mgr, &provider).unwrap();
        assert_eq!(count, 5);

        let lines: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 5);
        assert_eq!(lines[0]["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
        assert_eq!(lines[1]["result"]["tools"].as_array().unwrap().len(), 18);
        // 帧 3：mail_messages 零权限硬拦截
        assert_eq!(lines[2]["error"]["data"]["detail"], "MCP_MAIL_ZERO_PERMISSION");
        // 帧 4：元数据返回且活跃 OTP 618294 与内联密料 InlineLeakSecret#99 均被气闸抹除
        let meta_str = lines[3]["result"].to_string();
        assert!(!meta_str.contains("618294"));
        assert!(!meta_str.contains("InlineLeakSecret#99"));
        assert!(!meta_str.contains("VaultMasterSecret!2026"));
        assert!(meta_str.contains("[REDACTED:MAIL_OTP]"));
        // 帧 5：propose_change 强制 source = "mcp" 入队，且主表 entities 未被直改
        assert_eq!(lines[4]["result"]["content"][0]["json"]["source"], "mcp");
        assert_eq!(lines[4]["result"]["content"][0]["json"]["status"], "pending");

        let detail = runtime
            .with_session(|session| Ok(repo::get_entity(&session.db, &entity_id)?))
            .unwrap();
        assert_eq!(detail.entity.display_name, "ProdCloud");
        let detail_json = serde_json::to_string(&detail.entity.attributes).unwrap();
        assert!(!detail_json.contains("Updated via staging queue only"));

        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_blind_handle_lifecycle_airlock_redaction_replay_expiry_lock_and_shell_block() {
        let dir = temp_vault_dir("blind_exec");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let secret_plain = "SuperBlindSecret-Token-778899!";
        let entity_id = seed_platform_account(&runtime, "ApiTarget", secret_plain);

        let mgr = McpHostManager::new();
        let now_ms = 1_762_000_000_000;
        mgr.set_enabled(true, now_ms);
        let (_, client_token) = mgr
            .add_whitelisted_client("cli-agent", "CLI Agent", now_ms)
            .unwrap();
        let provider = VaultRuntimeMcpProvider::new(&runtime);

        // 1) Shell 解释器（cmd.exe / powershell / sh）必被硬拒
        for shell in ["cmd.exe", "powershell.exe", "/bin/sh", "C:\\Windows\\System32\\cmd.exe"] {
            let err = blind_exec::validate_allowed_program(shell).unwrap_err();
            assert_eq!(err.code, IpcErrorCode::Forbidden);
            assert_eq!(err.detail.as_deref(), Some("MCP_BLIND_EXEC_SHELL_FORBIDDEN"));
        }

        // 2) 未经人工批准的伪造句柄必被拒
        let fake_handle = format!("avh_{}", "a".repeat(64));
        let unapproved = mgr.consume_blind_handle(&fake_handle, "cli-agent", "node", now_ms);
        assert_eq!(unapproved.unwrap_err().code, IpcErrorCode::Forbidden);

        // 3) 经 MCP 协议申请盲句柄 -> 桌面端人工批准 -> 执行非 Shell 子进程故意打印环境变量 -> 回显被 airlock 抹除
        let mut session = None;
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "client_id": "cli-agent", "handshake_token": client_token.as_str() }
        })
        .to_string();
        let init_resp = handle_mcp_jsonrpc_line(&mgr, &provider, &mut session, &init_req, now_ms);
        assert!(init_resp.get("result").is_some());

        let req_blind = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "vault.request_blind_handle",
                "arguments": {
                    "entity_id": entity_id,
                    "secret_kind": "password",
                    "env_var_name": "AV_TEST_BLIND_SECRET",
                    "allowed_program": "node",
                    "action_summary": "测试盲句柄环境变量注入"
                }
            }
        })
        .to_string();
        let pending_resp = handle_mcp_jsonrpc_line(&mgr, &provider, &mut session, &req_blind, now_ms);
        let request_id = pending_resp["result"]["content"][0]["json"]["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(
            pending_resp["result"]["content"][0]["json"]["status"],
            "pending_approval"
        );

        let approved = mgr
            .resolve_pending_auth(&request_id, true, Some(60), now_ms)
            .unwrap();
        assert!(approved.approved);
        let receipt = approved.blind_handle.unwrap();
        assert!(receipt.handle_token.starts_with("avh_"));

        // 消费并执行 node 子进程故意回显环境变量
        let record = mgr
            .consume_blind_handle(&receipt.handle_token, "cli-agent", "node", now_ms + 1_000)
            .unwrap();
        let secret_val = runtime
            .with_session(|session| {
                blind_exec::resolve_entity_secret_for_blind_exec(
                    &session.db,
                    &session.cold,
                    &record.entity_id,
                    &record.secret_kind,
                )
            })
            .unwrap();
        let exec_res = blind_exec::execute_blind_command(
            &record.allowed_program,
            &[
                "-e".to_string(),
                "process.stdout.write('LEAK=' + process.env.AV_TEST_BLIND_SECRET)".to_string(),
            ],
            &record.env_var_name,
            &secret_val,
            &[],
            10,
            now_ms + 1_000,
        )
        .unwrap();
        assert_eq!(exec_res.exit_code, 0);
        assert!(!exec_res.stdout.contains(secret_plain));
        assert!(
            exec_res.stdout.contains("[REDACTED:SECRET]"),
            "stdout 应把故意打印的密料抹除为 [REDACTED:SECRET]，实际: {}",
            exec_res.stdout
        );
        assert!(exec_res.redacted_count >= 1);

        // 4) 二次重放必拒
        let replay_err = mgr
            .consume_blind_handle(&receipt.handle_token, "cli-agent", "node", now_ms + 2_000)
            .unwrap_err();
        assert_eq!(replay_err.code, IpcErrorCode::Forbidden);

        // 5) 超 60s 过期必拒
        let pending2 = mgr
            .enqueue_pending_auth(
                "cli-agent",
                "CLI Agent",
                &entity_id,
                "ApiTarget",
                SecretKind::Password,
                "AV_TEST_BLIND_SECRET",
                "node",
                "测试过期",
                now_ms,
            )
            .unwrap();
        let approved2 = mgr
            .resolve_pending_auth(&pending2.request_id, true, Some(60), now_ms)
            .unwrap();
        let handle2 = approved2.blind_handle.unwrap().handle_token;
        let expired_err = mgr
            .consume_blind_handle(&handle2, "cli-agent", "node", now_ms + 61_000)
            .unwrap_err();
        assert_eq!(expired_err.code, IpcErrorCode::Forbidden);

        // 6) VaultRuntime::lock() 联动全局停止后句柄即刻失效
        let global_mgr = crate::core::mcp_server::global_mcp_host_manager();
        global_mgr.set_enabled(true, now_ms);
        let pending3 = global_mgr
            .enqueue_pending_auth(
                "cli-agent",
                "CLI Agent",
                &entity_id,
                "ApiTarget",
                SecretKind::Password,
                "AV_TEST_BLIND_SECRET",
                "node",
                "测试锁屏销毁",
                now_ms,
            )
            .unwrap();
        let handle3 = global_mgr
            .resolve_pending_auth(&pending3.request_id, true, Some(60), now_ms)
            .unwrap()
            .blind_handle
            .unwrap()
            .handle_token;
        runtime.lock();
        assert!(!global_mgr.is_enabled());
        let after_lock_err = global_mgr
            .consume_blind_handle(&handle3, "cli-agent", "node", now_ms + 1_000)
            .unwrap_err();
        assert_eq!(after_lock_err.code, IpcErrorCode::Forbidden);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_2026_tool_annotations_and_profile_least_privilege() {
        let dir = temp_vault_dir("r4_7_annotations_profile");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let entity_id = seed_platform_account(&runtime, "AuditTarget", "AuditSecret!2026");

        let mgr = McpHostManager::new();
        let now_ms = 1_762_000_000_000;
        mgr.set_enabled(true, now_ms);

        let (dev_dto, dev_token) = mgr
            .add_whitelisted_client_with_profile(
                "dev-client",
                "Dev Client",
                McpClientProfile::DevBlindExec,
                now_ms,
            )
            .unwrap();
        assert_eq!(dev_dto.profile, McpClientProfile::DevBlindExec);

        let (ro_dto, ro_token) = mgr
            .add_whitelisted_client_with_profile(
                "audit-client",
                "Audit Client",
                McpClientProfile::ReadonlyAudit,
                now_ms,
            )
            .unwrap();
        assert_eq!(ro_dto.profile, McpClientProfile::ReadonlyAudit);

        let provider = VaultRuntimeMcpProvider::new(&runtime);

        // 1) DevBlindExec 看到全部 5 工具且精确携带 MCP 2026 ToolAnnotations 四维布尔值
        let mut dev_session = None;
        let dev_init = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut dev_session,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "client_id": "dev-client", "handshake_token": dev_token.as_str() }
            })
            .to_string(),
            now_ms,
        );
        assert_eq!(
            dev_init["result"]["authenticatedClient"]["profile"],
            "dev_blind_exec"
        );

        let dev_list = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut dev_session,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            now_ms,
        );
        let dev_tools = dev_list["result"]["tools"].as_array().unwrap();
        assert_eq!(dev_tools.len(), 18);

        let expected_annotations: &[(&str, bool, bool, bool, bool)] = &[
            ("vault.list_entities_summary", true, false, true, false),
            ("vault.get_entity_metadata", true, false, true, false),
            ("vault.check_risk_propagation", true, false, true, false),
            ("vault.propose_change", false, false, false, false),
            ("vault.request_blind_handle", false, true, false, true),
        ];
        for (idx, (name, ro, destr, idemp, open_w)) in expected_annotations.iter().enumerate() {
            let tool = &dev_tools[idx];
            assert_eq!(tool["name"], *name);
            let ann = &tool["annotations"];
            assert!(ann["title"].as_str().map(|s| !s.is_empty()).unwrap_or(false));
            assert_eq!(ann["readOnlyHint"], *ro, "readOnlyHint mismatch for {name}");
            assert_eq!(
                ann["destructiveHint"], *destr,
                "destructiveHint mismatch for {name}"
            );
            assert_eq!(
                ann["idempotentHint"], *idemp,
                "idempotentHint mismatch for {name}"
            );
            assert_eq!(
                ann["openWorldHint"], *open_w,
                "openWorldHint mismatch for {name}"
            );
        }

        // 2) ReadonlyAudit 客户端 tools/list 仅返回 4 个只读工具（含 control.capabilities）
        let mut ro_session = None;
        let ro_init = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut ro_session,
            &json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "initialize",
                "params": { "client_id": "audit-client", "handshake_token": ro_token.as_str() }
            })
            .to_string(),
            now_ms,
        );
        assert_eq!(
            ro_init["result"]["authenticatedClient"]["profile"],
            "readonly_audit"
        );

        let ro_list = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut ro_session,
            r#"{"jsonrpc":"2.0","id":11,"method":"tools/list"}"#,
            now_ms,
        );
        let ro_names: Vec<&str> = ro_list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(
            ro_names,
            vec![
                "vault.list_entities_summary",
                "vault.get_entity_metadata",
                "vault.check_risk_propagation",
                "vault.query",
                "vault.compile",
                "policy.query",
                "control.provider",
                "control.capabilities",
            ]
        );

        // 3) ReadonlyAudit 强行调用 propose_change / request_blind_handle 均返 Forbidden(MCP_PROFILE_FORBIDDEN)
        let forbidden_propose = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut ro_session,
            &json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": { "name": "vault.propose_change", "arguments": { "proposal": {} } }
            })
            .to_string(),
            now_ms,
        );
        assert_eq!(forbidden_propose["error"]["data"]["ipc_code"], "forbidden");
        assert_eq!(
            forbidden_propose["error"]["data"]["detail"],
            "MCP_PROFILE_FORBIDDEN"
        );

        let forbidden_blind = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut ro_session,
            &json!({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "vault.request_blind_handle",
                    "arguments": {
                        "entity_id": entity_id,
                        "secret_kind": "password",
                        "env_var_name": "AV_RO_FORBIDDEN",
                        "allowed_program": "node"
                    }
                }
            })
            .to_string(),
            now_ms,
        );
        assert_eq!(forbidden_blind["error"]["data"]["ipc_code"], "forbidden");
        assert_eq!(
            forbidden_blind["error"]["data"]["detail"],
            "MCP_PROFILE_FORBIDDEN"
        );

        // 3b) R4-11 P0 回归：ReadonlyAudit 直接调用 vault.stage / vault.scan / vault.probe 必须全部返回 MCP_PROFILE_FORBIDDEN
        for (idx, forbidden_tool) in ["vault.stage", "vault.scan", "vault.probe"].iter().enumerate() {
            let resp = handle_mcp_jsonrpc_line(
                &mgr,
                &provider,
                &mut ro_session,
                &json!({
                    "jsonrpc": "2.0",
                    "id": 14 + idx,
                    "method": "tools/call",
                    "params": { "name": forbidden_tool, "arguments": {} }
                })
                .to_string(),
                now_ms,
            );
            assert_eq!(
                resp["error"]["data"]["ipc_code"], "forbidden",
                "expected forbidden for {forbidden_tool}"
            );
            assert_eq!(
                resp["error"]["data"]["detail"], "MCP_PROFILE_FORBIDDEN",
                "expected MCP_PROFILE_FORBIDDEN for {forbidden_tool}"
            );
        }

        // 4) ReadonlyAudit 正常调用只读工具仍放行
        let allowed_summary = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut ro_session,
            r#"{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"vault.list_entities_summary","arguments":{"limit":10}}}"#,
            now_ms,
        );
        assert!(allowed_summary.get("error").is_none());
        assert_eq!(allowed_summary["result"]["isError"], false);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_remove_client_revokes_pending_auth_and_active_blind_handles() {
        let mgr = McpHostManager::new();
        let now_ms = 1_762_000_000_000;
        mgr.set_enabled(true, now_ms);

        mgr.add_whitelisted_client_with_profile(
            "victim-agent",
            "Victim Agent",
            McpClientProfile::DevBlindExec,
            now_ms,
        )
        .unwrap();
        mgr.add_whitelisted_client_with_profile(
            "survivor-agent",
            "Survivor Agent",
            McpClientProfile::DevBlindExec,
            now_ms,
        )
        .unwrap();

        // 为 victim-agent 入队 2 条待审：1 条保持挂起，1 条批准签发 60s 盲句柄
        let victim_pending_kept = mgr
            .enqueue_pending_auth(
                "victim-agent",
                "Victim Agent",
                "ent-1",
                "Target 1",
                SecretKind::ApiKey,
                "AV_VICTIM_PENDING",
                "node",
                "挂起待吊销",
                now_ms,
            )
            .unwrap();
        let victim_to_approve = mgr
            .enqueue_pending_auth(
                "victim-agent",
                "Victim Agent",
                "ent-1",
                "Target 1",
                SecretKind::ApiKey,
                "AV_VICTIM_HANDLE",
                "node",
                "活跃句柄待吊销",
                now_ms,
            )
            .unwrap();
        let victim_handle = mgr
            .resolve_pending_auth(&victim_to_approve.request_id, true, Some(60), now_ms)
            .unwrap()
            .blind_handle
            .unwrap()
            .handle_token;

        // 为 survivor-agent 也签发 1 条活跃句柄，确保移除 victim 不会误伤其他客户端
        let survivor_to_approve = mgr
            .enqueue_pending_auth(
                "survivor-agent",
                "Survivor Agent",
                "ent-2",
                "Target 2",
                SecretKind::ApiKey,
                "AV_SURVIVOR_HANDLE",
                "node",
                "幸存客户端句柄",
                now_ms,
            )
            .unwrap();
        let survivor_handle = mgr
            .resolve_pending_auth(&survivor_to_approve.request_id, true, Some(60), now_ms)
            .unwrap()
            .blind_handle
            .unwrap()
            .handle_token;

        assert_eq!(mgr.list_pending_auth(now_ms).len(), 1);
        assert_eq!(mgr.status(false, now_ms).active_blind_handles_count, 2);

        // 移除 victim-agent：瞬间同步吊销其挂起授权与活跃盲句柄
        mgr.remove_whitelisted_client("victim-agent", now_ms + 500)
            .unwrap();

        assert!(
            mgr.list_pending_auth(now_ms + 500)
                .iter()
                .all(|p| p.request_id != victim_pending_kept.request_id),
            "victim pending auth must be revoked"
        );
        assert_eq!(mgr.status(false, now_ms + 500).active_blind_handles_count, 1);

        let revoked_err = mgr
            .consume_blind_handle(&victim_handle, "victim-agent", "node", now_ms + 600)
            .unwrap_err();
        assert_eq!(revoked_err.code, IpcErrorCode::Forbidden);
        assert_eq!(
            revoked_err.detail.as_deref(),
            Some("MCP_BLIND_HANDLE_INVALID_OR_EXPIRED")
        );

        // 审计日志记录了同步吊销计数
        let status = mgr.status(false, now_ms + 600);
        assert!(
            status.recent_audit.iter().any(|e| {
                e.action == "whitelist_remove"
                    && e.client_id == "victim-agent"
                    && e.detail.contains("pending_auth=1")
                    && e.detail.contains("blind_handles=1")
            }),
            "audit should record lifecycle revocation counts"
        );

        // survivor-agent 的句柄依然完好可消费
        let survivor_rec = mgr
            .consume_blind_handle(&survivor_handle, "survivor-agent", "node", now_ms + 700)
            .unwrap();
        assert_eq!(survivor_rec.client_id, "survivor-agent");
    }

    #[test]
    fn mcp_2026_07_28_governance_and_token_passthrough_block() {
        struct GovProvider;
        impl McpVaultProvider for GovProvider {
            fn is_unlocked(&self) -> bool { true }
            fn assert_not_full_masking(&self) -> Result<(), IpcError> { Ok(()) }
            fn list_entities_summary(&self, _limit: u32) -> Result<Value, IpcError> { Ok(json!([])) }
            fn get_entity_metadata(&self, _entity_id: &str) -> Result<Value, IpcError> { Ok(json!({})) }
            fn check_risk_propagation(&self, _entity_id: &str) -> Result<Value, IpcError> { Ok(json!({})) }
            fn propose_change(&self, _req: CreateStagingProposalRequest) -> Result<Value, IpcError> { Ok(json!({})) }
            fn resolve_entity_label_for_blind_handle(&self, _entity_id: &str) -> Result<String, IpcError> { Ok("demo".into()) }
            fn active_mail_otps(&self) -> Vec<Zeroizing<String>> { Vec::new() }
        }

        let mgr = McpHostManager::new();
        let now_ms = 1_790_000_000_000i64;
        mgr.set_enabled(true, now_ms);
        let (_dto, token) = mgr
            .add_whitelisted_client("gov-agent", "Governance Agent", now_ms)
            .unwrap();
        let provider = GovProvider;

        let req_lines = format!(
            "{}\n{}\n",
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "client_id": "gov-agent",
                    "handshake_token": token.as_str()
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "vault.list_entities_summary",
                    "arguments": {
                        "headers": { "Authorization": "Bearer upstream-leaked-jwt" }
                    }
                }
            })
        );
        let mut cursor = std::io::Cursor::new(req_lines.as_bytes());
        let mut out = Vec::new();
        run_mcp_stdio_loop(&mut cursor, &mut out, &mgr, &provider).unwrap();
        let lines: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["result"]["protocolVersion"], "2026-07-28");
        assert_eq!(
            lines[0]["result"]["securityGovernance"]["tokenPassthroughForbidden"],
            true
        );
        assert_eq!(
            lines[1]["error"]["data"]["detail"],
            "MCP_TOKEN_PASSTHROUGH_FORBIDDEN"
        );
    }

    #[test]
    fn mcp_adv14_bound_session_isolates_six_query_modes_summary_and_metadata() {
        let dir = temp_vault_dir("adv14_bound_scope");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let now_ms = 1_800_000_000_000i64;
        let stale_ms = now_ms - 200 * 86_400_000i64;
        let a_id = seed_platform_account(&runtime, "Work Alpha", "AlphaSecret!2026");
        let b_id = seed_platform_account(&runtime, "Personal SecretBank", "BetaSecret!2026");
        runtime
            .with_session(|session| {
                let conn = session.db.conn();
                conn.execute(
                    "UPDATE entities SET profile_id = 'prf_work', status = 'banned', \
                     attributes_json = json_set(attributes_json, \
                       '$.subscription', json('{\"plan\":\"Pro\",\"amount_minor\":1250,\"currency\":\"USD\",\"cycle\":\"monthly\"}'), \
                       '$.totp_secret_ref', json('{\"kind\":\"totp_secret\",\"cold_blob_id\":\"blob_a_totp\"}'), \
                       '$.backup_codes_ref', json('{\"kind\":\"backup_codes\",\"cold_blob_id\":\"blob_a_backup\"}')) \
                     WHERE id = ?1;",
                    rusqlite::params![a_id.as_str()],
                )
                .map_err(|e| IpcError::storage(e.to_string()))?;
                conn.execute(
                    "UPDATE entities SET profile_id = 'prf_personal', updated_at = ?1, \
                     attributes_json = json_set(attributes_json, \
                       '$.subscription', json('{\"plan\":\"PrivateBankPlan\",\"amount_minor\":9900,\"currency\":\"EUR\",\"cycle\":\"yearly\"}')) \
                     WHERE id = ?2;",
                    rusqlite::params![stale_ms, b_id.as_str()],
                )
                .map_err(|e| IpcError::storage(e.to_string()))?;
                conn.execute(
                    "INSERT INTO edges (id, from_entity_id, to_entity_id, relation, created_at) \
                     VALUES ('edge_adv14_cross', ?1, ?2, 'owns', ?3);",
                    rusqlite::params![a_id.as_str(), b_id.as_str(), now_ms],
                )
                .map_err(|e| IpcError::storage(e.to_string()))?;
                Ok(())
            })
            .unwrap();

        let mgr = McpHostManager::new();
        mgr.set_enabled(true, now_ms);
        let (_dto, token) = mgr
            .add_whitelisted_client_with_profile(
                "bound-a",
                "Bound A",
                McpClientProfile::DevBlindExec,
                now_ms,
            )
            .unwrap();
        mgr.bind_client_session_boundary("bound-a", Some("prf_work".to_string()), None)
            .unwrap();
        let provider = VaultRuntimeMcpProvider::new(&runtime);
        let mut session = None;
        let init = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "client_id": "bound-a", "handshake_token": token.as_str() }
            })
            .to_string(),
            now_ms,
        );
        assert_eq!(init["result"]["authenticatedClient"]["profile"], "dev_blind_exec");

        let call_tool = |session: &mut Option<AuthenticatedMcpClient>,
                         id: i64,
                         name: &str,
                         arguments: Value| {
            handle_mcp_jsonrpc_line(
                &mgr,
                &provider,
                session,
                &json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": arguments }
                })
                .to_string(),
                now_ms,
            )
        };

        let query_cases: Vec<(&str, Value)> = vec![
            ("entities", json!({ "mode": "entities" })),
            ("topology", json!({ "mode": "topology", "entity_id": a_id, "depth": 2 })),
            ("audit", json!({ "mode": "audit" })),
            ("billing", json!({ "mode": "billing" })),
            ("recovery", json!({ "mode": "recovery" })),
            (
                "rotation_impact",
                json!({ "mode": "rotation_impact", "entity_id": a_id }),
            ),
        ];
        for (idx, (mode, arguments)) in query_cases.into_iter().enumerate() {
            let resp = call_tool(&mut session, 10 + idx as i64, "vault.query", arguments);
            assert!(resp.get("error").is_none(), "mode={mode} resp={resp}");
            assert_eq!(resp["result"]["isError"], false, "mode={mode} resp={resp}");
            let payload = &resp["result"]["content"][0]["json"];
            let text = payload.to_string();
            assert!(
                !text.contains("Personal SecretBank") && !text.contains(&b_id),
                "mode={mode} leaked cross-profile metadata: {text}"
            );
            match mode {
                "entities" => {
                    assert_eq!(payload["count"], 1, "entities={payload}");
                    assert_eq!(payload["items"][0]["id"], a_id.as_str());
                }
                "topology" => {
                    assert_eq!(payload["entity_id"], a_id.as_str(), "topology={payload}");
                    assert_eq!(payload["node_count"], 1, "topology={payload}");
                }
                "audit" => {
                    assert_eq!(payload["total_entities"], 1, "audit={payload}");
                    assert_eq!(payload["stale_count"], 0, "audit={payload}");
                }
                "billing" => {
                    assert_eq!(payload["total_count"], 1, "billing={payload}");
                    assert!(text.contains("USD") && !text.contains("EUR"), "billing={payload}");
                }
                "recovery" => {
                    assert_eq!(payload["total_checked"], 1, "recovery={payload}");
                    assert_eq!(payload["gap_count"], 0, "recovery={payload}");
                }
                "rotation_impact" => {
                    assert_eq!(payload["entity_id"], a_id.as_str(), "rotation={payload}");
                    assert!(
                        payload["impacted_entities"]
                            .as_array()
                            .is_some_and(|ids| ids.iter().all(|id| id != &json!(b_id))),
                        "rotation={payload}"
                    );
                }
                _ => {}
            }
        }

        // 显式跨档案探测与跨档案实体查询均 fail-closed，不泄露 B 名称。
        let probe_profile = call_tool(
            &mut session,
            30,
            "vault.query",
            json!({ "mode": "entities", "profile_id": "prf_personal" }),
        );
        assert!(probe_profile.get("error").is_some(), "probe={probe_profile}");
        assert!(
            probe_profile["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .contains("SCOPE_VIOLATION"),
            "probe={probe_profile}"
        );
        let probe_topology = call_tool(
            &mut session,
            31,
            "vault.query",
            json!({ "mode": "topology", "entity_id": b_id }),
        );
        assert!(probe_topology.get("error").is_some(), "probe={probe_topology}");
        assert!(!probe_topology.to_string().contains("Personal SecretBank"));

        // 实体摘要：仅包含绑定档案 A 的实体
        let summary = call_tool(
            &mut session,
            40,
            "vault.list_entities_summary",
            json!({ "limit": 10 }),
        );
        assert!(summary.get("error").is_none(), "summary={summary}");
        let summary_payload = &summary["result"]["content"][0]["json"];
        assert_eq!(summary_payload["count"], 1, "summary={summary_payload}");
        assert_eq!(summary_payload["items"][0]["id"], a_id.as_str());
        assert!(!summary_payload.to_string().contains("Personal SecretBank"));

        // 实体元数据：A 可见，B 拒绝
        let meta_a = call_tool(
            &mut session,
            41,
            "vault.get_entity_metadata",
            json!({ "entity_id": a_id }),
        );
        assert!(meta_a.get("error").is_none(), "meta_a={meta_a}");
        assert_eq!(
            meta_a["result"]["content"][0]["json"]["display_name"],
            "Work Alpha"
        );
        let meta_b = call_tool(
            &mut session,
            42,
            "vault.get_entity_metadata",
            json!({ "entity_id": b_id }),
        );
        assert!(meta_b.get("error").is_some(), "meta_b should fail: {meta_b}");
        assert!(!meta_b.to_string().contains("Personal SecretBank"));

        // 风险传导：A 的报告过滤跨档案来源/受影响实体，B 本身不可查询
        let risk_a = call_tool(
            &mut session,
            43,
            "vault.check_risk_propagation",
            json!({ "entity_id": a_id }),
        );
        assert!(risk_a.get("error").is_none(), "risk_a={risk_a}");
        let risk_payload = &risk_a["result"]["content"][0]["json"];
        assert!(!risk_payload.to_string().contains(&b_id), "risk_a={risk_payload}");
        assert!(!risk_payload.to_string().contains("Personal SecretBank"));
        let risk_b = call_tool(
            &mut session,
            44,
            "vault.check_risk_propagation",
            json!({ "entity_id": b_id }),
        );
        assert!(risk_b.get("error").is_some(), "risk_b should fail: {risk_b}");
        assert!(!risk_b.to_string().contains("Personal SecretBank"));

        // 资源 av://env/bindings 的实体摘要同样按绑定档案过滤
        let env_res = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 45,
                "method": "resources/read",
                "params": { "uri": "av://env/bindings" }
            })
            .to_string(),
            now_ms,
        );
        assert!(env_res.get("error").is_none(), "env_res={env_res}");
        let env_text = env_res["result"]["contents"][0]["text"]
            .as_str()
            .unwrap_or_default();
        assert!(env_text.contains(&a_id), "env_bindings should include A: {env_text}");
        assert!(
            !env_text.contains("Personal SecretBank") && !env_text.contains(&b_id),
            "env_bindings leaked B: {env_text}"
        );

        let overview_res = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 46,
                "method": "resources/read",
                "params": { "uri": "av://vault/overview" }
            })
            .to_string(),
            now_ms,
        );
        assert!(overview_res.get("error").is_none(), "overview_res={overview_res}");
        let overview_text = overview_res["result"]["contents"][0]["text"]
            .as_str()
            .unwrap_or_default();
        let overview: Value = serde_json::from_str(overview_text).expect("overview json");
        assert_eq!(overview["entities_total"], 1, "overview={overview}");
        assert_eq!(overview["edges_total"], 0, "overview={overview}");
        assert_eq!(overview["pending_proposals"], 0, "overview={overview}");
        assert!(!overview_text.contains("Personal"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_coding_shield_resolve_env_rejects_ordinary_clients_and_missing_whitelist() {
        let dir = temp_vault_dir("p0b_resolve_env");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let entity_id = seed_platform_account(&runtime, "ShieldTarget", "ShieldSecret!2026");
        let now_ms = 1_800_000_000_500i64;
        let mgr = McpHostManager::new();
        mgr.set_enabled(true, now_ms);
        let provider = VaultRuntimeMcpProvider::new(&runtime);
        let pointer = format!("av://entity/{entity_id}/password");
        let resolve_frame = |id: i64| {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "coding_shield/resolve_env",
                "params": {
                    "bindings": [
                        { "env_var": "TARGET_SECRET", "pointer": pointer }
                    ]
                }
            })
            .to_string()
        };

        // 普通白名单客户端（只读审计 / 盲执行等）一律 MCP_PROFILE_FORBIDDEN + 审计
        for (idx, (client_id, profile)) in [
            ("ordinary-ro", McpClientProfile::ReadonlyAudit),
            ("ordinary-dev", McpClientProfile::DevBlindExec),
        ]
        .into_iter()
        .enumerate()
        {
            let (_dto, token) = mgr
                .add_whitelisted_client_with_profile(client_id, "Ordinary Client", profile, now_ms)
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
                    "params": { "client_id": client_id, "handshake_token": token.as_str() }
                })
                .to_string(),
                now_ms,
            );
            assert!(init.get("error").is_none(), "init={init}");
            let resp = handle_mcp_jsonrpc_line(
                &mgr,
                &provider,
                &mut session,
                &resolve_frame(2 + idx as i64),
                now_ms,
            );
            assert_eq!(
                resp["error"]["data"]["detail"], "MCP_PROFILE_FORBIDDEN",
                "resp={resp}"
            );
            assert_eq!(resp["error"]["code"], -32001, "resp={resp}");
            assert!(!resp.to_string().contains("ShieldSecret"));
            let status = mgr.status(false, now_ms + 5);
            assert!(
                status.recent_audit.iter().any(|e| {
                    e.client_id == client_id
                        && e.action == "coding_shield/resolve_env"
                        && e.outcome == "blocked"
                        && e.detail == "MCP_PROFILE_FORBIDDEN"
                }),
                "missing audit for {client_id}: {:?}",
                status.recent_audit
            );
        }

        // 专用 coding_shield:<tool_id> 客户端保留正常解析路径
        let (_dto, shield_token) = mgr
            .upsert_coding_shield_client("cursor", &[entity_id.clone()], now_ms)
            .unwrap();
        let mut shield_session = None;
        let shield_init = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut shield_session,
            &json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "initialize",
                "params": { "client_id": "coding_shield:cursor", "handshake_token": shield_token.as_str() }
            })
            .to_string(),
            now_ms,
        );
        assert!(shield_init.get("error").is_none(), "shield_init={shield_init}");
        let ok = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut shield_session,
            &resolve_frame(11),
            now_ms,
        );
        assert!(ok.get("error").is_none(), "dedicated resolve failed: {ok}");
        assert_eq!(ok["result"]["resolved"]["TARGET_SECRET"], "ShieldSecret!2026");
        assert_eq!(ok["result"]["count"], 1);

        // 多 tool 合并白名单 + 重启恢复后仍可正常解析
        let entity2 = seed_platform_account(&runtime, "ShieldTargetTwo", "ShieldSecretTwo!2026");
        let (_dto, rotated_token) = mgr
            .upsert_coding_shield_client("cursor", &[entity2.clone()], now_ms + 1)
            .unwrap();
        let merged = mgr
            .client_allowed_entity_ids("coding_shield:cursor")
            .expect("merged whitelist");
        assert!(
            merged.contains(&entity_id) && merged.contains(&entity2),
            "merged={merged:?}"
        );
        let persisted = mgr.export_persisted_whitelist();
        let restored = McpHostManager::new();
        restored.set_enabled(true, now_ms + 2);
        assert!(restored.load_persisted_whitelist(persisted) >= 1);
        assert!(restored.is_coding_shield_only_client("coding_shield:cursor"));
        assert_eq!(
            restored.client_allowed_entity_ids("coding_shield:cursor"),
            Some(merged)
        );
        let mut restored_session = None;
        let restored_init = handle_mcp_jsonrpc_line(
            &restored,
            &provider,
            &mut restored_session,
            &json!({
                "jsonrpc": "2.0",
                "id": 20,
                "method": "initialize",
                "params": { "client_id": "coding_shield:cursor", "handshake_token": rotated_token.as_str() }
            })
            .to_string(),
            now_ms + 2,
        );
        assert!(restored_init.get("error").is_none(), "restored_init={restored_init}");
        let multi_bindings = json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "coding_shield/resolve_env",
            "params": {
                "bindings": [
                    { "env_var": "ENTITY_ONE", "pointer": pointer },
                    { "env_var": "ENTITY_TWO", "pointer": format!("av://entity/{entity2}/password") }
                ]
            }
        })
        .to_string();
        let multi = handle_mcp_jsonrpc_line(
            &restored,
            &provider,
            &mut restored_session,
            &multi_bindings,
            now_ms + 2,
        );
        assert!(multi.get("error").is_none(), "multi resolve failed: {multi}");
        assert_eq!(multi["result"]["resolved"]["ENTITY_ONE"], "ShieldSecret!2026");
        assert_eq!(
            multi["result"]["resolved"]["ENTITY_TWO"],
            "ShieldSecretTwo!2026"
        );
        assert_eq!(multi["result"]["count"], 2);

        // 缺白名单 / 空白名单的 coding_shield_only 条目恢复后也必须拒绝并记审计
        use sha2::{Digest, Sha256};
        let make_entry = |client_id: &str,
                          salt: &str,
                          token_value: &str,
                          allowed: Option<Vec<String>>| {
            let mut hasher = Sha256::new();
            hasher.update(format!("{salt}:{token_value}").as_bytes());
            let hash: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
            crate::core::mcp_server::PersistedWhitelistEntry {
                client_id: client_id.to_string(),
                client_name: "Restored Shield Without Whitelist".to_string(),
                profile: McpClientProfile::ReadonlyAudit,
                token_salt_hex: salt.to_string(),
                token_hash_hex: hash,
                token_fingerprint: "deadbeef0000".to_string(),
                added_at_ms: now_ms + 3,
                bound_profile_id: None,
                bound_project_scope: None,
                allowed_entity_ids: allowed,
                coding_shield_only: true,
            }
        };
        let null_token = "null-whitelist-token";
        let empty_token = "empty-whitelist-token";
        let entries = vec![
            make_entry("coding_shield:nullwhitelist", "salt-null", null_token, None),
            make_entry(
                "coding_shield:emptywhitelist",
                "salt-empty",
                empty_token,
                Some(Vec::new()),
            ),
        ];
        assert_eq!(mgr.load_persisted_whitelist(entries), 2);
        for (idx, (cid, tok)) in [
            ("coding_shield:nullwhitelist", null_token),
            ("coding_shield:emptywhitelist", empty_token),
        ]
        .into_iter()
        .enumerate()
        {
            let mut sess = None;
            let init = handle_mcp_jsonrpc_line(
                &mgr,
                &provider,
                &mut sess,
                &json!({
                    "jsonrpc": "2.0",
                    "id": 30 + idx as i64,
                    "method": "initialize",
                    "params": { "client_id": cid, "handshake_token": tok }
                })
                .to_string(),
                now_ms + 4,
            );
            assert!(init.get("error").is_none(), "init {cid}={init}");
            let resp = handle_mcp_jsonrpc_line(
                &mgr,
                &provider,
                &mut sess,
                &resolve_frame(40 + idx as i64),
                now_ms + 4,
            );
            assert_eq!(
                resp["error"]["data"]["detail"], "MCP_PROFILE_FORBIDDEN",
                "cid={cid} resp={resp}"
            );
            assert!(!resp.to_string().contains("ShieldSecret"));
            let status = mgr.status(false, now_ms + 6);
            assert!(
                status.recent_audit.iter().any(|e| {
                    e.client_id == cid
                        && e.action == "coding_shield/resolve_env"
                        && e.outcome == "blocked"
                        && e.detail == "MCP_PROFILE_FORBIDDEN"
                }),
                "missing audit for {cid}: {:?}",
                status.recent_audit
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_vault_query_scoped_trait_default_fails_closed_for_bound_profile() {
        struct DefaultScopedProvider;
        impl McpVaultProvider for DefaultScopedProvider {
            fn is_unlocked(&self) -> bool {
                true
            }
            fn assert_not_full_masking(&self) -> Result<(), IpcError> {
                Ok(())
            }
            fn list_entities_summary(&self, _limit: u32) -> Result<Value, IpcError> {
                Ok(json!({ "items": [], "count": 0 }))
            }
            fn get_entity_metadata(&self, _entity_id: &str) -> Result<Value, IpcError> {
                Ok(json!({}))
            }
            fn check_risk_propagation(&self, _entity_id: &str) -> Result<Value, IpcError> {
                Ok(json!({}))
            }
            fn propose_change(
                &self,
                _request: CreateStagingProposalRequest,
            ) -> Result<Value, IpcError> {
                Ok(json!({}))
            }
            fn resolve_entity_label_for_blind_handle(
                &self,
                _entity_id: &str,
            ) -> Result<String, IpcError> {
                Ok("demo".to_string())
            }
            fn active_mail_otps(&self) -> Vec<Zeroizing<String>> {
                Vec::new()
            }
            fn vault_query(&self, args: &Value, _now_ms: i64) -> Result<Value, IpcError> {
                Ok(json!({ "delegated": true, "args": args }))
            }
        }

        let provider = DefaultScopedProvider;
        let legacy = provider
            .vault_query_scoped(&json!({ "mode": "entities" }), None, 0)
            .expect("无 boundary 保留旧调用");
        assert_eq!(legacy["delegated"], true);

        let unbound_boundary = crate::core::mcp_server::McpSessionBoundary {
            bound_profile_id: None,
            bound_project_scope: None,
        };
        assert!(provider
            .vault_query_scoped(&json!({}), Some(&unbound_boundary), 0)
            .is_ok());
        let blank_boundary = crate::core::mcp_server::McpSessionBoundary {
            bound_profile_id: Some("   ".to_string()),
            bound_project_scope: None,
        };
        assert!(provider
            .vault_query_scoped(&json!({}), Some(&blank_boundary), 0)
            .is_ok());

        let bound = crate::core::mcp_server::McpSessionBoundary {
            bound_profile_id: Some("prf_work".to_string()),
            bound_project_scope: None,
        };
        let err = provider
            .vault_query_scoped(
                &json!({ "mode": "entities", "profile_id": "prf_personal" }),
                Some(&bound),
                0,
            )
            .expect_err("trait 默认实现必须对绑定档案 fail-closed");
        assert_eq!(err.code, IpcErrorCode::Forbidden);
        assert_eq!(err.detail.as_deref(), Some("MCP_SCOPE_UNSUPPORTED"));
        assert!(err.message.contains("拒绝"));
    }

    #[test]
    fn mcp_adv14_check_risk_propagation_recomputes_scoped_world_without_b_influence() {
        fn seed_world(runtime: &VaultRuntime, include_b: bool) {
            let now = 1_760_100_000_000i64;
            runtime
                .with_session(|session| {
                    let conn = session.db.conn();
                    let map_err = |e: rusqlite::Error| IpcError::storage(e.to_string());
                    conn.execute(
                        "INSERT INTO groups (id, name, cross_group_isolation, sort_order, created_at) \
                         VALUES ('grp_a_iso', 'Alpha Isolation', 1, 0, ?1);",
                        rusqlite::params![now],
                    )
                    .map_err(map_err)?;
                    let attrs_a1 = r#"{"kind":"platform_account","platform_name":"Alpha One","service_type":"social_custom","primary_email_id":"ent_shared_mail"}"#;
                    let attrs_a2 = r#"{"kind":"platform_account","platform_name":"Alpha Two","service_type":"social_custom","primary_email_id":"ent_shared_mail"}"#;
                    conn.execute(
                        "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, profile_id, created_at, updated_at) \
                         VALUES ('ent_risk_a1', 'platform_account', 'Alpha One', 'banned', ?1, 'prf_work', ?3, ?3), \
                                ('ent_risk_a2', 'platform_account', 'Alpha Two', 'normal', ?2, 'prf_work', ?3, ?3);",
                        rusqlite::params![attrs_a1, attrs_a2, now],
                    )
                    .map_err(map_err)?;
                    conn.execute(
                        "INSERT INTO entity_groups (entity_id, group_id) VALUES ('ent_risk_a1', 'grp_a_iso');",
                        [],
                    )
                    .map_err(map_err)?;
                    if include_b {
                        conn.execute(
                            "INSERT INTO groups (id, name, cross_group_isolation, sort_order, created_at) \
                             VALUES ('grp_b_iso', 'Beta Isolation', 1, 0, ?1);",
                            rusqlite::params![now],
                        )
                        .map_err(map_err)?;
                        let attrs_b1 = r#"{"kind":"platform_account","platform_name":"Beta One","service_type":"social_custom","primary_email_id":"ent_shared_mail"}"#;
                        let attrs_b2 = r#"{"kind":"platform_account","platform_name":"Beta Two","service_type":"social_custom","primary_email_id":"ent_shared_mail"}"#;
                        conn.execute(
                            "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, profile_id, created_at, updated_at) \
                             VALUES ('ent_risk_b1', 'platform_account', 'Beta One', 'banned', ?1, 'prf_personal', ?3, ?3), \
                                    ('ent_risk_b2', 'platform_account', 'Beta Two', 'normal', ?2, 'prf_personal', ?3, ?3);",
                            rusqlite::params![attrs_b1, attrs_b2, now],
                        )
                        .map_err(map_err)?;
                        conn.execute(
                            "INSERT INTO entity_groups (entity_id, group_id) VALUES \
                             ('ent_risk_b1', 'grp_b_iso'), ('ent_risk_b2', 'grp_b_iso');",
                            [],
                        )
                        .map_err(map_err)?;
                        conn.execute(
                            "INSERT INTO edges (id, from_entity_id, to_entity_id, relation, created_at) \
                             VALUES ('edge_risk_cross', 'ent_risk_a1', 'ent_risk_b1', 'owns', ?1);",
                            rusqlite::params![now],
                        )
                        .map_err(map_err)?;
                    }
                    Ok(())
                })
                .unwrap();
        }

        fn normalize_timestamps(mut report: Value) -> Value {
            if let Some(sources) = report.get_mut("sources").and_then(Value::as_array_mut) {
                for source in sources {
                    if let Some(obj) = source.as_object_mut() {
                        obj.insert("propagated_at".to_string(), json!(0));
                    }
                }
            }
            report
        }

        fn request_bound_risk_report(runtime: &VaultRuntime, now_ms: i64) -> Value {
            let mgr = McpHostManager::new();
            mgr.set_enabled(true, now_ms);
            let (_dto, token) = mgr
                .add_whitelisted_client_with_profile(
                    "risk-bound",
                    "Risk Bound",
                    McpClientProfile::DevBlindExec,
                    now_ms,
                )
                .unwrap();
            mgr.bind_client_session_boundary("risk-bound", Some("prf_work".to_string()), None)
                .unwrap();
            let provider = VaultRuntimeMcpProvider::new(runtime);
            let mut session = None;
            let init = handle_mcp_jsonrpc_line(
                &mgr,
                &provider,
                &mut session,
                &json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": { "client_id": "risk-bound", "handshake_token": token.as_str() }
                })
                .to_string(),
                now_ms,
            );
            assert!(init.get("error").is_none(), "init={init}");
            let resp = handle_mcp_jsonrpc_line(
                &mgr,
                &provider,
                &mut session,
                &json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "vault.check_risk_propagation",
                        "arguments": { "entity_id": "ent_risk_a1" }
                    }
                })
                .to_string(),
                now_ms,
            );
            assert!(resp.get("error").is_none(), "risk resp={resp}");
            assert_eq!(resp["result"]["isError"], false, "risk resp={resp}");
            resp["result"]["content"][0]["json"].clone()
        }

        let dir_a = temp_vault_dir("adv14_risk_a_only");
        let keys_a = VaultKeys::load_or_create_dev(&dir_a).unwrap();
        let runtime_a = VaultRuntime::open_dev(&dir_a, keys_a).unwrap();
        seed_world(&runtime_a, false);

        let dir_ab = temp_vault_dir("adv14_risk_a_plus_b");
        let keys_ab = VaultKeys::load_or_create_dev(&dir_ab).unwrap();
        let runtime_ab = VaultRuntime::open_dev(&dir_ab, keys_ab).unwrap();
        seed_world(&runtime_ab, true);

        let now_ms = 1_760_100_000_500i64;
        let report_a = request_bound_risk_report(&runtime_a, now_ms);
        let report_ab = request_bound_risk_report(&runtime_ab, now_ms);

        // A 自身风险仍完整报出（高危 tier / 自身风险源 / 受影响 A 实体 / 隐式关联计数）
        assert_eq!(report_a["tier"], "err", "A own risk must remain visible: {report_a}");
        assert_eq!(report_a["cross_group_conflict"], false, "A-only conflict must stay false");
        assert_eq!(report_a["implicit_link_count"], 1, "A-only implicit count: {report_a}");
        assert!(
            report_a["sources"]
                .as_array()
                .expect("sources array")
                .iter()
                .any(|s| s["source_entity_id"] == "ent_risk_a1"),
            "A own risk source must remain: {report_a}"
        );
        assert!(
            report_a["affected_entity_ids"]
                .as_array()
                .expect("affected array")
                .iter()
                .any(|id| id == "ent_risk_a2"),
            "A in-profile affected entity must remain: {report_a}"
        );

        // 绑定 A 的报告在存在 B 污染源/跨档案边/跨隔离分组共享键时与仅有 A 数据逐字段一致。
        let normalized_a = normalize_timestamps(report_a.clone());
        let normalized_ab = normalize_timestamps(report_ab.clone());
        assert_eq!(
            normalized_a, normalized_ab,
            "bound A report must equal A-only report field-by-field; A={report_a} AB={report_ab}"
        );
        let text_ab = report_ab.to_string();
        assert!(
            !text_ab.contains("ent_risk_b") && !text_ab.contains("Beta"),
            "B identifiers leaked into bound A report: {text_ab}"
        );

        // 反证：同一 A+B 库若不按档案过滤，B 确实会污染这些聚合字段。
        let unscoped_ab = runtime_ab
            .with_session(|session| {
                asset_tools::vault_query_scoped(
                    &session.db,
                    &json!({ "mode": "risk_propagation", "entity_id": "ent_risk_a1" }),
                    &[],
                    now_ms,
                    None,
                )
            })
            .unwrap();
        assert_ne!(
            normalize_timestamps(unscoped_ab.clone()),
            normalized_a,
            "test fixture must be potent enough to contaminate unscoped report"
        );
        assert_eq!(unscoped_ab["cross_group_conflict"], true);
        assert!(unscoped_ab["implicit_link_count"].as_u64().unwrap_or(0) >= 2);
        assert!(unscoped_ab.to_string().contains("ent_risk_b1"));

        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_ab);
    }

    #[test]
    fn mcp_exec_http_adv20_acl_wired_through_tool_handler() {
        struct AclProvider;
        impl McpVaultProvider for AclProvider {
            fn is_unlocked(&self) -> bool {
                true
            }
            fn assert_not_full_masking(&self) -> Result<(), IpcError> {
                Ok(())
            }
            fn list_entities_summary(&self, _limit: u32) -> Result<Value, IpcError> {
                Ok(json!([]))
            }
            fn get_entity_metadata(&self, _entity_id: &str) -> Result<Value, IpcError> {
                Ok(json!({
                    "attributes": {
                        "api_url": "https://api.example.com",
                        "http_acl": {
                            "allowed_methods": ["GET", "POST"],
                            "allowed_path_prefixes": ["/v1/read"],
                            "approval_mode": "each"
                        }
                    }
                }))
            }
            fn check_risk_propagation(&self, _entity_id: &str) -> Result<Value, IpcError> {
                Ok(json!({}))
            }
            fn propose_change(
                &self,
                _req: CreateStagingProposalRequest,
            ) -> Result<Value, IpcError> {
                Ok(json!({}))
            }
            fn resolve_entity_label_for_blind_handle(
                &self,
                _entity_id: &str,
            ) -> Result<String, IpcError> {
                Ok("demo".into())
            }
            fn active_mail_otps(&self) -> Vec<Zeroizing<String>> {
                Vec::new()
            }
            fn resolve_secret_and_domains_for_http(
                &self,
                _entity_id: &str,
                _secret_kind: &SecretKind,
            ) -> Result<(Zeroizing<String>, Vec<String>), IpcError> {
                Ok((
                    Zeroizing::new("sk_test_PlaceholderSecret1234567890".to_string()),
                    vec!["api.example.com".to_string()],
                ))
            }
        }

        let mgr = McpHostManager::new();
        let now_ms = 1_790_000_000_000i64;
        mgr.set_enabled(true, now_ms);
        let (_dto, token) = mgr
            .add_whitelisted_client("http-agent", "HTTP Agent", now_ms)
            .unwrap();
        let provider = AclProvider;
        let frame = |id: u64, method: &str, url: &str, extra: Value| {
            let mut args = json!({
                "entity_id": "ent_http",
                "secret_kind": "api_key",
                "method": method,
                "url": url
            });
            if let (Some(dst), Some(src)) = (args.as_object_mut(), extra.as_object()) {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
            }
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": "exec.http", "arguments": args }
            })
        };
        let frames = [
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "client_id": "http-agent", "handshake_token": token.as_str() }
            }),
            frame(
                2,
                "POST",
                "https://api.example.com/v1/read/1",
                json!({}),
            ),
            frame(
                3,
                "POST",
                "https://api.example.com/v1/read-secret",
                json!({ "explicit_write_approved": true }),
            ),
            frame(4, "PUT", "https://api.example.com/v1/read/1", json!({})),
            frame(
                5,
                "GET",
                "https://api.example.com/v1/admin",
                json!({}),
            ),
        ];
        let req_lines: String = frames.iter().map(|f| format!("{f}\n")).collect();
        let mut cursor = std::io::Cursor::new(req_lines.as_bytes());
        let mut out = Vec::new();
        run_mcp_stdio_loop(&mut cursor, &mut out, &mgr, &provider).unwrap();
        let lines: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 5);
        assert_eq!(
            lines[1]["error"]["data"]["detail"],
            "MCP_HTTP_WRITE_APPROVAL_REQUIRED"
        );
        assert_eq!(
            lines[2]["error"]["data"]["detail"],
            "MCP_HTTP_PATH_NOT_ALLOWED"
        );
        assert_eq!(
            lines[3]["error"]["data"]["detail"],
            "MCP_HTTP_METHOD_NOT_ALLOWED"
        );
        assert_eq!(
            lines[4]["error"]["data"]["detail"],
            "MCP_HTTP_PATH_NOT_ALLOWED"
        );
    }
