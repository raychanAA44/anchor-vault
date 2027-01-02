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
        // 现代 2026-07-28 会话（initialize 未声明旧版本）：DevBlindExec 19 个可见工具隐藏 5 个弃用工具 = 14。
        assert_eq!(lines[1]["result"]["tools"].as_array().unwrap().len(), 14);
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
                "params": {
                    "protocolVersion": "2025-11-25",
                    "client_id": "dev-client",
                    "handshake_token": dev_token.as_str()
                }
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
        assert_eq!(dev_tools.len(), 19);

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
                "params": {
                    "protocolVersion": "2025-11-25",
                    "client_id": "audit-client",
                    "handshake_token": ro_token.as_str()
                }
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

        // 专用 coding_shield:<tool_id> 客户端：省略 argv 必须 Fail-Closed（ARGV_BINDING_REQUIRED），
        // 携带规范化 argv/哈希并持有有效 session 租约后正常解析。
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
        let missing_argv = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut shield_session,
            &resolve_frame(11),
            now_ms,
        );
        assert_eq!(
            missing_argv["error"]["data"]["detail"], "ARGV_BINDING_REQUIRED",
            "missing_argv={missing_argv}"
        );
        assert!(!missing_argv.to_string().contains("ShieldSecret"));

        let leased_argv = vec!["node".to_string(), "worker.js".to_string()];
        let leased_argv_sha = blind_exec::argv_sha256_from_array(&leased_argv).unwrap();
        let single_binding_sha = blind_exec::session_binding_sha256(
            &leased_argv_sha,
            &[format!("TARGET_SECRET={pointer}")],
        )
        .unwrap();
        mgr.issue_session_approval_lease(
            "coding_shield:cursor",
            http_proxy::SESSION_LEASE_SCOPE_INJECT_ENV,
            &single_binding_sha,
            15 * 60 * 1000,
            now_ms,
            "node worker.js",
        )
        .unwrap();
        let ok = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut shield_session,
            &json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "coding_shield/resolve_env",
                "params": {
                    "bindings": [
                        { "env_var": "TARGET_SECRET", "pointer": pointer }
                    ],
                    "argv": leased_argv,
                    "argv_sha256": leased_argv_sha,
                    "binding_sha256": single_binding_sha,
                    "approval_tier": "session"
                }
            })
            .to_string(),
            now_ms,
        );
        assert!(ok.get("error").is_none(), "dedicated resolve failed: {ok}");
        assert_eq!(ok["result"]["resolved"]["TARGET_SECRET"], "ShieldSecret!2026");
        assert_eq!(ok["result"]["count"], 1);

        // 多 tool 合并白名单 + 重启恢复后，签发对应 session 租约可正常解析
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
        let pointer2 = format!("av://entity/{entity2}/password");
        let multi_binding_sha = blind_exec::session_binding_sha256(
            &leased_argv_sha,
            &[
                format!("ENTITY_ONE={pointer}"),
                format!("ENTITY_TWO={pointer2}"),
            ],
        )
        .unwrap();
        restored
            .issue_session_approval_lease(
                "coding_shield:cursor",
                http_proxy::SESSION_LEASE_SCOPE_INJECT_ENV,
                &multi_binding_sha,
                15 * 60 * 1000,
                now_ms + 2,
                "node worker.js multi",
            )
            .unwrap();
        let multi_bindings = json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "coding_shield/resolve_env",
            "params": {
                "bindings": [
                    { "env_var": "ENTITY_ONE", "pointer": pointer },
                    { "env_var": "ENTITY_TWO", "pointer": pointer2 }
                ],
                "argv": leased_argv,
                "argv_sha256": leased_argv_sha,
                "binding_sha256": multi_binding_sha,
                "approval_tier": "session"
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

    fn meta_v2026_auth(client_id: &str, token: &str) -> Value {
        json!({
            "protocolVersion": "2026-07-28",
            "client_id": client_id,
            "handshake_token": token,
            "clientInfo": { "name": "stateless-host", "version": "2.0.0" }
        })
    }

    fn meta_v2026_only() -> Value {
        json!({ "protocolVersion": "2026-07-28" })
    }

    #[test]
    fn mcp_era_adapter_negotiates_dual_era_versions() {
        assert_eq!(
            McpEraAdapter::negotiate_initialize_version(Some("2025-11-25")),
            "2025-11-25"
        );
        assert_eq!(
            McpEraAdapter::negotiate_initialize_version(Some("2024-11-05")),
            "2024-11-05"
        );
        assert_eq!(
            McpEraAdapter::negotiate_initialize_version(None),
            MCP_PROTOCOL_VERSION
        );
        assert!(McpEraAdapter::is_stateless_request(
            &json!({ "_meta": { "protocolVersion": "2026-07-28" } })
        ));
        assert!(!McpEraAdapter::is_stateless_request(
            &json!({ "_meta": { "protocolVersion": "2025-11-25" } })
        ));
        assert!(!McpEraAdapter::is_stateless_request(&json!({})));
    }

    #[test]
    fn mcp_2026_07_28_stateless_no_handshake_end_to_end() {
        let dir = temp_vault_dir("p0_02_stateless");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let entity_id = seed_platform_account(&runtime, "Stateless Target", "StatelessSecret!2026");
        let mgr = McpHostManager::new();
        let now_ms = 1_810_000_000_000i64;
        mgr.set_enabled(true, now_ms);
        let (_dto, token) = mgr
            .add_whitelisted_client_with_profile(
                "stateless-client",
                "Stateless Client",
                McpClientProfile::DevBlindExec,
                now_ms,
            )
            .unwrap();
        let (_other_dto, other_token) = mgr
            .add_whitelisted_client_with_profile(
                "stateless-other",
                "Stateless Other",
                McpClientProfile::ReadonlyAudit,
                now_ms,
            )
            .unwrap();
        let provider = VaultRuntimeMcpProvider::new(&runtime);
        let mut session = None;

        // 1) 跳过 initialize：仅携带 `_meta.protocolVersion = 2026-07-28` 调 server/discover。
        let discover = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "server/discover",
                "params": { "_meta": meta_v2026_only() }
            })
            .to_string(),
            now_ms,
        );
        assert!(discover.get("error").is_none(), "discover={discover}");
        assert_eq!(discover["result"]["protocolVersion"], "2026-07-28");
        assert_eq!(discover["result"]["securityGovernance"]["spec"], "2026-07-28");
        assert_eq!(
            discover["result"]["securityGovernance"]["tokenPassthroughForbidden"],
            true
        );
        assert_eq!(
            discover["result"]["securityGovernance"]["sessionIsolation"],
            "per_client_per_handle"
        );
        assert!(discover["result"]["capabilities"]["tools"].is_object());
        assert!(discover["result"]["capabilities"]["inputRequired"].is_object());
        let hash = discover["result"]["catalog_sha256"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(hash.len(), 64);
        assert!(
            hash.chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
            "catalog_sha256 必须为 64 位小写 hex: {hash}"
        );
        assert!(session.is_none(), "匿名 discover 不应建立会话");

        // 2) 无 initialize，仅 `_meta` 逐请求鉴权直接 tools/list。
        let list = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": { "_meta": meta_v2026_auth("stateless-client", token.as_str()) }
            })
            .to_string(),
            now_ms,
        );
        assert!(list.get("error").is_none(), "list={list}");
        assert_eq!(list["result"]["_meta"]["cache"]["ttlMs"], 300_000);
        assert_eq!(list["result"]["_meta"]["cache"]["cacheScope"], "private");
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 14);
        for tool in tools {
            assert_eq!(
                tool["inputSchema"]["$schema"],
                "https://json-schema.org/draft/2020-12/schema",
                "tool missing 2020-12 schema: {tool}"
            );
            let ann = &tool["annotations"];
            for key in [
                "readOnlyHint",
                "destructiveHint",
                "idempotentHint",
                "openWorldHint",
            ] {
                assert!(ann[key].is_boolean(), "missing 4-dim annotation {key}: {tool}");
            }
        }
        assert!(session.is_some(), "stateless _meta 鉴权应绑定当前管道句柄");

        // 3) 同句柄后续请求只需 `_meta.protocolVersion`（session 已绑定）。
        let res_list = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "resources/list",
                "params": { "_meta": meta_v2026_only() }
            })
            .to_string(),
            now_ms,
        );
        assert!(res_list.get("error").is_none(), "res_list={res_list}");
        assert_eq!(res_list["result"]["_meta"]["cache"]["ttlMs"], 600_000);
        assert_eq!(res_list["result"]["_meta"]["cache"]["cacheScope"], "private");

        let res_read = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "resources/read",
                "params": { "uri": "av://vault/overview", "_meta": meta_v2026_only() }
            })
            .to_string(),
            now_ms,
        );
        assert!(res_read.get("error").is_none(), "res_read={res_read}");
        assert_eq!(res_read["result"]["_meta"]["cache"]["ttlMs"], 60_000);
        assert_eq!(
            res_read["result"]["_meta"]["cache"]["cacheScope"],
            "private"
        );
        let overview: Value = serde_json::from_str(
            res_read["result"]["contents"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(overview["entities_total"], 1);

        // 4) tools/call(vault.query) 无握手全绿。
        let call = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "vault.query",
                    "arguments": { "mode": "entities" },
                    "_meta": meta_v2026_only()
                }
            })
            .to_string(),
            now_ms,
        );
        assert!(call.get("error").is_none(), "call={call}");
        assert_eq!(call["result"]["isError"], false);
        assert_eq!(
            call["result"]["content"][0]["json"]["items"][0]["id"],
            entity_id.as_str()
        );

        // 5) per_client_per_handle 隔离：同句柄冒充其它客户端被拒。
        let mismatch = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/list",
                "params": { "_meta": meta_v2026_auth("stateless-other", other_token.as_str()) }
            })
            .to_string(),
            now_ms,
        );
        assert_eq!(
            mismatch["error"]["data"]["detail"],
            "MCP_SESSION_CLIENT_MISMATCH",
            "mismatch={mismatch}"
        );

        // 6) 无会话且无 `_meta` 凭据仍 fail-closed（绝不放行无状态裸请求）。
        let mut bare_session = None;
        let unauth = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut bare_session,
            &json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/list",
                "params": { "_meta": meta_v2026_only() }
            })
            .to_string(),
            now_ms,
        );
        assert_eq!(
            unauth["error"]["data"]["detail"],
            "MCP_CLIENT_NOT_WHITELISTED",
            "unauth={unauth}"
        );

        // 7) transport_loop 无握手端到端：stdio 循环无需 initialize 即可完成全链路。
        let frames = [
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/list",
                "params": { "_meta": meta_v2026_auth("stateless-client", token.as_str()) }
            })
            .to_string(),
            json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "resources/read",
                "params": { "uri": "av://schema/entities", "_meta": meta_v2026_only() }
            })
            .to_string(),
            json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "vault.query",
                    "arguments": { "mode": "entities" },
                    "_meta": meta_v2026_only()
                }
            })
            .to_string(),
            // 旧版阻塞式 wait_for_approval 在 2026-07-28 纪元不阻塞，转为 MRTR InputRequiredResult。
            json!({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "vault.request_blind_handle",
                    "arguments": {
                        "entity_id": entity_id,
                        "secret_kind": "password",
                        "env_var_name": "AV_STATELESS_WAIT",
                        "allowed_program": "node",
                        "wait_for_approval": true,
                        "wait_timeout_secs": 30
                    },
                    "_meta": meta_v2026_only()
                }
            })
            .to_string(),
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
        assert_eq!(lines.len(), 4, "无握手 stdio 必须逐帧返回响应: {lines:?}");
        assert!(lines[0]["result"]["tools"].is_array());
        assert!(lines[1]["result"]["contents"].is_array());
        assert_eq!(lines[2]["result"]["isError"], false);
        assert_eq!(lines[3]["result"]["status"], "input_required");

        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_2025_11_25_legacy_initialize_compat_and_token_passthrough_block() {
        let dir = temp_vault_dir("p0_02_legacy_compat");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let entity_id = seed_platform_account(&runtime, "Legacy Target", "LegacySecret!2026");
        let mgr = McpHostManager::new();
        let now_ms = 1_811_000_000_000i64;
        mgr.set_enabled(true, now_ms);
        let (_dto, token) = mgr
            .add_whitelisted_client_with_profile(
                "legacy-client",
                "Legacy 2025 Client",
                McpClientProfile::DevBlindExec,
                now_ms,
            )
            .unwrap();
        let provider = VaultRuntimeMcpProvider::new(&runtime);
        let mut session = None;

        // 1) 旧版 2025-11-25 initialize 握手完整兼容。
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
                    "capabilities": {},
                    "clientInfo": { "name": "legacy-2025", "version": "1.0" },
                    "client_id": "legacy-client",
                    "handshake_token": token.as_str()
                }
            })
            .to_string(),
            now_ms,
        );
        assert!(init.get("error").is_none(), "init={init}");
        assert_eq!(init["result"]["protocolVersion"], "2025-11-25");
        assert_eq!(
            init["result"]["authenticatedClient"]["profile"],
            "dev_blind_exec"
        );
        assert_eq!(
            init["result"]["securityGovernance"]["tokenPassthroughForbidden"],
            true
        );

        // notifications/initialized 无 id 静默消费。
        let notif = handle_mcp_jsonrpc_line_opt(
            &mgr,
            &provider,
            &mut session,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            now_ms,
        );
        assert!(notif.is_none(), "notification 不得回包");

        // 2) tools/list → tools/call 全绿，且仍携带 2026-07-28 规范字段。
        let list = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            now_ms,
        );
        assert!(list.get("error").is_none(), "list={list}");
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 19);
        assert_eq!(list["result"]["_meta"]["cache"]["ttlMs"], 300_000);

        let call = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "vault.query", "arguments": { "mode": "entities" } }
            })
            .to_string(),
            now_ms,
        );
        assert!(call.get("error").is_none(), "call={call}");
        assert_eq!(call["result"]["isError"], false);

        // 3) reject_mcp_token_passthrough 100% 拦截（旧版会话 + 无状态纪元双路径）。
        let tp_legacy = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "vault.query",
                    "arguments": {
                        "mode": "entities",
                        "headers": { "Authorization": "Bearer upstream-leaked-jwt" }
                    }
                }
            })
            .to_string(),
            now_ms,
        );
        assert_eq!(
            tp_legacy["error"]["data"]["detail"],
            "MCP_TOKEN_PASSTHROUGH_FORBIDDEN",
            "tp_legacy={tp_legacy}"
        );

        let mut stateless_session = None;
        let tp_stateless = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut stateless_session,
            &json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "vault.query",
                    "arguments": {
                        "mode": "entities",
                        "upstream_token": "sk-upstream-should-never-pass"
                    },
                    "_meta": meta_v2026_auth("legacy-client", token.as_str())
                }
            })
            .to_string(),
            now_ms,
        );
        assert_eq!(
            tp_stateless["error"]["data"]["detail"],
            "MCP_TOKEN_PASSTHROUGH_FORBIDDEN",
            "tp_stateless={tp_stateless}"
        );

        // 4) Coding Shield 专用客户端最小方法白名单：仅新增放行 server/discover。
        let (_shield_dto, shield_token) = mgr
            .upsert_coding_shield_client("cursor", &[entity_id.clone()], now_ms)
            .unwrap();
        let mut shield_session = None;
        let shield_init = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut shield_session,
            &json!({
                "jsonrpc": "2.0",
                "id": 20,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "client_id": "coding_shield:cursor",
                    "handshake_token": shield_token.as_str()
                }
            })
            .to_string(),
            now_ms,
        );
        assert!(shield_init.get("error").is_none(), "shield_init={shield_init}");
        let shield_discover = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut shield_session,
            r#"{"jsonrpc":"2.0","id":21,"method":"server/discover"}"#,
            now_ms,
        );
        assert!(
            shield_discover.get("error").is_none(),
            "coding shield 客户端应允许 server/discover: {shield_discover}"
        );
        assert_eq!(
            shield_discover["result"]["authenticatedClient"]["client_id"],
            "coding_shield:cursor"
        );
        for (idx, method) in ["tools/list", "tools/call", "resources/list"].iter().enumerate() {
            let frame = match *method {
                "tools/call" => json!({
                    "jsonrpc": "2.0",
                    "id": 30 + idx,
                    "method": "tools/call",
                    "params": { "name": "vault.query", "arguments": {} }
                }),
                _ => json!({ "jsonrpc": "2.0", "id": 30 + idx, "method": *method }),
            };
            let blocked = handle_mcp_jsonrpc_line(
                &mgr,
                &provider,
                &mut shield_session,
                &frame.to_string(),
                now_ms,
            );
            assert_eq!(
                blocked["error"]["data"]["detail"], "MCP_PROFILE_FORBIDDEN",
                "method={method} resp={blocked}"
            );
            assert_eq!(blocked["error"]["code"], -32001, "resp={blocked}");
        }

        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_2026_07_28_discover_hash_errors_and_mrtr_request_state() {
        let dir = temp_vault_dir("p0_02_discover_mrtr");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let entity_id = seed_platform_account(&runtime, "MRTR Target", "MrtrSecret!2026");
        let mgr = McpHostManager::new();
        let now_ms = 1_812_000_000_000i64;
        mgr.set_enabled(true, now_ms);
        let (_dto, token) = mgr
            .add_whitelisted_client_with_profile(
                "mrtr-client",
                "MRTR Client",
                McpClientProfile::DevBlindExec,
                now_ms,
            )
            .unwrap();
        let (_other_dto, other_token) = mgr
            .add_whitelisted_client_with_profile(
                "mrtr-other",
                "MRTR Other",
                McpClientProfile::DevBlindExec,
                now_ms,
            )
            .unwrap();
        let provider = VaultRuntimeMcpProvider::new(&runtime);
        let mut session = None;

        // 无握手建立会话。
        let list = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list",
                "params": { "_meta": meta_v2026_auth("mrtr-client", token.as_str()) }
            })
            .to_string(),
            now_ms,
        );
        assert!(list.get("error").is_none(), "list={list}");

        // 1) server/discover 的 catalog_sha256 确定性（64-hex 且两次一致、匹配目录指纹）。
        let discover1 = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "server/discover",
                "params": { "_meta": meta_v2026_only() }
            })
            .to_string(),
            now_ms,
        );
        let discover2 = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "server/discover",
                "params": { "_meta": meta_v2026_only() }
            })
            .to_string(),
            now_ms + 5,
        );
        let h1 = discover1["result"]["catalog_sha256"].as_str().unwrap();
        let h2 = discover2["result"]["catalog_sha256"].as_str().unwrap();
        assert_eq!(h1.len(), 64);
        assert_eq!(h1, h2, "catalog_sha256 必须跨请求确定性一致");
        assert_eq!(
            h1,
            super::catalog::mcp_catalog_sha256(McpClientProfile::DevBlindExec).as_str(),
            "discover hash 必须钉选当前 Profile 的规范目录指纹"
        );
        assert_eq!(
            discover1["result"]["authenticatedClient"]["client_id"],
            "mrtr-client"
        );

        // 2) 未知 / 越界资源 URI 精确返回 -32602，且不泄露跨档案实体存在性。
        for uri in [
            "av://entity/prf_personal/PersonalSecret",
            "av://vault/unknown-resource",
            "",
        ] {
            let bad = handle_mcp_jsonrpc_line(
                &mgr,
                &provider,
                &mut session,
                &json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "resources/read",
                    "params": { "uri": uri, "_meta": meta_v2026_only() }
                })
                .to_string(),
                now_ms,
            );
            assert_eq!(
                bad["error"]["code"], -32602,
                "uri={uri} resp={bad}"
            );
            assert!(
                !bad.to_string().contains("PersonalSecret"),
                "不得回显未知/越界实体线索: {bad}"
            );
        }

        // 3) SEP-2322 MRTR：人类审批路径首次返回 InputRequiredResult（含 HMAC requestState）。
        let mrtr_req = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "vault.request_blind_handle",
                "arguments": {
                    "entity_id": entity_id,
                    "secret_kind": "password",
                    "env_var_name": "AV_MRTR_SECRET",
                    "allowed_program": "node",
                    "action_summary": "MRTR 审批验证"
                },
                "_meta": meta_v2026_only()
            }
        });
        let input_required = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &mrtr_req.to_string(),
            now_ms,
        );
        assert_eq!(
            input_required["result"]["status"], "input_required",
            "input_required={input_required}"
        );
        let request_state = input_required["result"]["requestState"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            request_state.starts_with("mrtr1.") && request_state.len() > 80,
            "requestState={request_state}"
        );
        assert!(
            input_required["result"]["prompt"]
                .as_str()
                .unwrap_or_default()
                .contains("requestState"),
            "prompt 必须说明澄清重试方式: {input_required}"
        );

        // 4) 篡改 requestState 100% 拒收（-32602 / MCP_MRTR_REQUEST_STATE_INVALID）。
        let tampered = if request_state.ends_with('0') {
            format!("{}1", &request_state[..request_state.len() - 1])
        } else {
            format!("{}0", &request_state[..request_state.len() - 1])
        };
        let mut tampered_req = mrtr_req.clone();
        tampered_req["params"]["_meta"]["requestState"] = json!(tampered);
        let rejected = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &tampered_req.to_string(),
            now_ms,
        );
        assert_eq!(rejected["error"]["code"], -32602, "rejected={rejected}");
        assert_eq!(
            rejected["error"]["data"]["detail"],
            "MCP_MRTR_REQUEST_STATE_INVALID"
        );
        // 跨客户端冒用同一 requestState 也必须拒收。
        let mut cross_client_req = mrtr_req.clone();
        cross_client_req["params"]["_meta"] = meta_v2026_auth("mrtr-other", other_token.as_str());
        cross_client_req["params"]["_meta"]["requestState"] = json!(request_state.as_str());
        // 使用全新会话句柄，避免先被 per_client_per_handle 隔离拦截，确保真正命中 HMAC client_id 绑定校验。
        let mut cross_client_session: Option<AuthenticatedMcpClient> = None;
        let cross_rejected = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut cross_client_session,
            &cross_client_req.to_string(),
            now_ms,
        );
        assert_eq!(
            cross_client_session
                .as_ref()
                .map(|c| c.client_id.as_str()),
            Some("mrtr-other"),
            "cross_rejected={cross_rejected}"
        );
        assert_eq!(cross_rejected["error"]["code"], -32602, "cross_rejected={cross_rejected}");
        assert_eq!(
            cross_rejected["error"]["data"]["detail"],
            "MCP_MRTR_REQUEST_STATE_INVALID",
            "cross_rejected={cross_rejected}"
        );

        // 5) 未篡改且未过期 → 正常继续进入人工审批挂起流程。
        let mut resumed_req = mrtr_req.clone();
        resumed_req["params"]["_meta"]["requestState"] = json!(request_state.as_str());
        let resumed = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &resumed_req.to_string(),
            now_ms,
        );
        assert!(resumed.get("error").is_none(), "resumed={resumed}");
        assert_eq!(
            resumed["result"]["content"][0]["json"]["status"],
            "pending_approval"
        );

        // 6) 补参澄清骨架：缺少必要参数时 prompt 明确列出待补字段。
        let missing_args = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "vault.request_blind_handle",
                    "arguments": {},
                    "_meta": meta_v2026_only()
                }
            })
            .to_string(),
            now_ms,
        );
        assert_eq!(missing_args["result"]["status"], "input_required");
        let prompt = missing_args["result"]["prompt"].as_str().unwrap();
        assert!(prompt.contains("entity_id") && prompt.contains("secret_kind"), "prompt={prompt}");

        // 7) TTL 过期 / 边界变更绑定：直接验证 manager 的签发与校验。
        let short_state =
            mgr.mint_mrtr_request_state("mrtr-client", "vault.request_blind_handle", now_ms, 1_000);
        assert!(mgr
            .verify_mrtr_request_state("mrtr-client", "vault.request_blind_handle", &short_state, now_ms + 999)
            .is_ok());
        let expired = mgr
            .verify_mrtr_request_state(
                "mrtr-client",
                "vault.request_blind_handle",
                &short_state,
                now_ms + 1_001,
            )
            .expect_err("过期 requestState 必须拒收");
        assert_eq!(
            expired.detail.as_deref(),
            Some("MCP_MRTR_REQUEST_STATE_EXPIRED")
        );
        let boundary_state =
            mgr.mint_mrtr_request_state("mrtr-client", "vault.request_blind_handle", now_ms, 60_000);
        mgr.bind_client_session_boundary("mrtr-client", Some("prf_work".to_string()), None)
            .unwrap();
        let boundary_err = mgr
            .verify_mrtr_request_state(
                "mrtr-client",
                "vault.request_blind_handle",
                &boundary_state,
                now_ms + 1,
            )
            .expect_err("边界变更后旧 requestState 必须失效");
        assert_eq!(
            boundary_err.detail.as_deref(),
            Some("MCP_MRTR_REQUEST_STATE_INVALID")
        );

        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_db27_l0_readonly_paths_and_readonly_profile_block_writes_at_engine_layer() {
        use std::sync::{Arc, Mutex};

        struct WriteProbeProvider<'a> {
            runtime: &'a VaultRuntime,
            probe_errors: Arc<Mutex<Vec<String>>>,
        }

        impl WriteProbeProvider<'_> {
            fn attempt_write(&self) -> Result<(), IpcError> {
                self.runtime.with_session(|session| {
                    let batch_err = session
                        .db
                        .execute_batch(
                            "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at)\
                             VALUES ('ent_db27_injected', 'identity', 'DB27 Blocked', 'normal', '{}', 99, 99);",
                        )
                        .expect_err("DB-27：L0 只读路径上的写语句必须被 SQLCipher 拒绝");
                    self.probe_errors
                        .lock()
                        .unwrap()
                        .push(batch_err.to_string());
                    let conn_err = session
                        .db
                        .conn()
                        .execute("DELETE FROM entities;", [])
                        .expect_err("DB-27：只读孪生连接上的裸 conn() 写语句必须被拒绝");
                    self.probe_errors
                        .lock()
                        .unwrap()
                        .push(conn_err.to_string());
                    Ok(())
                })
            }
        }

        impl McpVaultProvider for WriteProbeProvider<'_> {
            fn is_unlocked(&self) -> bool {
                true
            }
            fn assert_not_full_masking(&self) -> Result<(), IpcError> {
                Ok(())
            }
            fn list_entities_summary(&self, _limit: u32) -> Result<Value, IpcError> {
                self.attempt_write()?;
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
                Ok("probe".to_string())
            }
            fn active_mail_otps(&self) -> Vec<Zeroizing<String>> {
                Vec::new()
            }
            fn vault_query_scoped(
                &self,
                _args: &Value,
                _boundary: Option<&crate::core::mcp_server::McpSessionBoundary>,
                _now_ms: i64,
            ) -> Result<Value, IpcError> {
                self.attempt_write()?;
                Ok(json!({ "mode": "entities", "items": [], "count": 0 }))
            }
            fn policy_query(
                &self,
                _profile: McpClientProfile,
                _args: &Value,
                _now_ms: i64,
            ) -> Result<Value, IpcError> {
                self.attempt_write()?;
                Ok(json!({ "action": "list", "policies": [] }))
            }
            fn vault_overview(&self) -> Result<Value, IpcError> {
                self.attempt_write()?;
                Ok(json!({ "entities_total": 0, "edges_total": 0, "pending_proposals": 0 }))
            }
            fn env_bindings_summary(&self) -> Result<Value, IpcError> {
                self.attempt_write()?;
                Ok(json!({ "bindings": [], "count": 0 }))
            }
            fn policies_summary(&self, _now_ms: i64) -> Result<Value, IpcError> {
                self.attempt_write()?;
                Ok(json!({ "total_policies": 0, "policies": [] }))
            }
        }

        let dir = temp_vault_dir("p0_02_db27");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let entity_id = seed_platform_account(&runtime, "DB27 Target", "Db27Secret!2026");
        let mgr = McpHostManager::new();
        let now_ms = 1_813_000_000_000i64;
        mgr.set_enabled(true, now_ms);
        let (_dto, token) = mgr
            .add_whitelisted_client_with_profile(
                "ro-db27",
                "Readonly DB27 Client",
                McpClientProfile::ReadonlyAudit,
                now_ms,
            )
            .unwrap();
        let probe_errors = Arc::new(Mutex::new(Vec::new()));
        let provider = WriteProbeProvider {
            runtime: &runtime,
            probe_errors: Arc::clone(&probe_errors),
        };
        let mut session = None;
        let init = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "client_id": "ro-db27", "handshake_token": token.as_str() }
            })
            .to_string(),
            now_ms,
        );
        assert!(init.get("error").is_none(), "init={init}");

        // vault.query（DB-27 L0 只读路径）
        let q = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "vault.query", "arguments": { "mode": "entities" } }
            })
            .to_string(),
            now_ms,
        );
        assert!(q.get("error").is_none(), "vault.query={q}");
        assert_eq!(q["result"]["isError"], false);

        // resources/read（L0 只读路径）
        let r = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "resources/read",
                "params": { "uri": "av://vault/overview" }
            })
            .to_string(),
            now_ms,
        );
        assert!(r.get("error").is_none(), "resources/read={r}");

        // ReadonlyAudit Profile 的其它工具调用同样走只读连接句柄。
        let s = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "vault.list_entities_summary", "arguments": { "limit": 5 } }
            })
            .to_string(),
            now_ms,
        );
        assert!(s.get("error").is_none(), "summary={s}");

        let errors = probe_errors.lock().unwrap().clone();
        assert_eq!(
            errors.len(),
            6,
            "3 路径（vault.query / resources/read / ReadonlyAudit summary）× (execute_batch + conn()) 均应触发引擎层写阻断: {errors:?}"
        );
        for err in &errors {
            let lower = err.to_lowercase();
            assert!(
                lower.contains("readonly") || lower.contains("read-only") || lower.contains("query_only"),
                "预期 SQLCipher query_only 阻断错误，实际: {err}"
            );
        }

        // 真实数据库未发生任何注入写入。
        let count = runtime
            .with_session(|session| {
                session
                    .db
                    .query_i64("SELECT count(*) FROM entities;")
                    .map_err(|e| IpcError::storage(e.to_string()))
            })
            .unwrap();
        assert_eq!(count, 1, "注入写语句必须全部被引擎层阻断");
        let _ = entity_id;

        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn init_p0_03_session(
        mgr: &McpHostManager,
        provider: &VaultRuntimeMcpProvider<'_>,
        client_id: &str,
        client_name: &str,
        profile: McpClientProfile,
        now_ms: i64,
    ) -> Option<AuthenticatedMcpClient> {
        mgr.set_enabled(true, now_ms);
        let (_dto, token) = mgr
            .add_whitelisted_client_with_profile(client_id, client_name, profile, now_ms)
            .unwrap();
        let mut session = None;
        let init = handle_mcp_jsonrpc_line(
            mgr,
            provider,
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
        assert!(init.get("error").is_none(), "init failed: {init}");
        session
    }

    fn call_p0_03_tool(
        mgr: &McpHostManager,
        provider: &VaultRuntimeMcpProvider<'_>,
        session: &mut Option<AuthenticatedMcpClient>,
        id: u64,
        name: &str,
        arguments: Value,
        now_ms: i64,
    ) -> Value {
        handle_mcp_jsonrpc_line(
            mgr,
            provider,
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
    }

    #[test]
    fn p0_03_standing_forbidden_for_mutation_tools_and_standing_readonly_audited() {
        let _reset = MaskingResetGuard;
        let _ = crate::commands_ch02::set_masking_mode_inner(
            crate::commands_ch02::V6MaskingMode::Balanced,
        );
        let dir = temp_vault_dir("p0_03_standing");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let now_ms = 1_810_000_000_000i64;
        let provider = VaultRuntimeMcpProvider::new(&runtime);
        let mgr = McpHostManager::new();
        let mut session = init_p0_03_session(
            &mgr,
            &provider,
            "p003-admin",
            "P003 Admin",
            McpClientProfile::AdminCurator,
            now_ms,
        );

        let forbidden_cases: Vec<(&str, Value)> = vec![
            (
                "vault.stage",
                json!({ "proposal": {}, "approval_tier": "standing" }),
            ),
            (
                "payment.spend_request",
                json!({
                    "idempotency_key": "p003-pay-standing",
                    "merchant_name": "Example Shop",
                    "merchant_origin": "https://shop.example.com",
                    "currency": "USD",
                    "amount_major": "12.34",
                    "approval_tier": "standing"
                }),
            ),
            (
                "exec.cli",
                json!({ "program": "git", "args": ["status"], "approval_tier": "standing" }),
            ),
            (
                "vault.browser_autofill",
                json!({ "target_url": "https://example.com/login", "approval_tier": "standing" }),
            ),
            (
                "vault.request_blind_handle",
                json!({
                    "entity_id": "ent_x",
                    "secret_kind": "password",
                    "env_var_name": "AV_X",
                    "allowed_program": "git",
                    "approval_tier": "standing"
                }),
            ),
            (
                "exec.http",
                json!({
                    "entity_id": "ent_x",
                    "secret_kind": "api_key",
                    "method": "POST",
                    "url": "https://api.example.com/v1/read",
                    "approval_tier": "standing"
                }),
            ),
        ];
        for (idx, (tool, args)) in forbidden_cases.into_iter().enumerate() {
            let resp = call_p0_03_tool(
                &mgr,
                &provider,
                &mut session,
                10 + idx as u64,
                tool,
                args,
                now_ms,
            );
            assert_eq!(
                resp["error"]["data"]["ipc_code"], "validation_failed",
                "tool={tool} resp={resp}"
            );
            assert_eq!(
                resp["error"]["data"]["detail"], "STANDING_FORBIDDEN_FOR_MUTATION",
                "tool={tool} resp={resp}"
            );
        }

        // L0 唯读 vault.query 允许 standing 免弹，并写非敏 audit_chain_events
        let query_resp = call_p0_03_tool(
            &mgr,
            &provider,
            &mut session,
            30,
            "vault.query",
            json!({ "mode": "entities", "approval_tier": "standing" }),
            now_ms,
        );
        assert!(
            query_resp.get("error").is_none(),
            "standing vault.query failed: {query_resp}"
        );
        let audited = runtime
            .with_session(|s| {
                s.db.query_i64(
                    "SELECT COUNT(*) FROM audit_chain_events WHERE action_kind = 'mcp_standing_auto_readonly';",
                )
                .map_err(|e| IpcError::storage(e.to_string()))
            })
            .unwrap();
        assert_eq!(
            audited, 1,
            "standing L0 must append non-sensitive audit_chain_events"
        );
        let status = mgr.status(false, now_ms + 10);
        assert!(
            status
                .recent_audit
                .iter()
                .any(|e| e.action == "vault.query" && e.outcome == "standing_auto"),
            "missing standing_auto audit: {:?}",
            status.recent_audit
        );

        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p0_03_payment_spend_request_fixed_point_amount_dual_column_guard() {
        let _reset = MaskingResetGuard;
        let _ = crate::commands_ch02::set_masking_mode_inner(
            crate::commands_ch02::V6MaskingMode::Balanced,
        );
        let dir = temp_vault_dir("p0_03_payment");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let now_ms = 1_811_000_000_000i64;
        runtime
            .with_session(|s| {
                crate::core::spend_guard::set_spend_guard_limits(
                    &s.db,
                    &crate::core::spend_guard::SpendGuardLimitsInput {
                        single_tx_limit_minor: 1_000_000,
                        daily_limit_minor: 5_000_000,
                        currency: "USD".to_string(),
                        allowed_merchant_origins: vec!["https://shop.example.com".to_string()],
                        blocked_merchant_origins: Vec::new(),
                    },
                    now_ms,
                )?;
                Ok(())
            })
            .unwrap();
        let provider = VaultRuntimeMcpProvider::new(&runtime);
        let mgr = McpHostManager::new();
        let mut session = init_p0_03_session(
            &mgr,
            &provider,
            "p003-pay",
            "P003 Pay",
            McpClientProfile::AdminCurator,
            now_ms,
        );

        let ok = call_p0_03_tool(
            &mgr,
            &provider,
            &mut session,
            2,
            "payment.spend_request",
            json!({
                "idempotency_key": "p003-pay-0001",
                "merchant_name": "Example Shop",
                "merchant_origin": "https://shop.example.com",
                "currency": "USD",
                "amount_major": "12.34"
            }),
            now_ms,
        );
        assert!(ok.get("error").is_none(), "payment ok failed: {ok}");
        let payload = &ok["result"]["content"][0]["json"];
        assert_eq!(payload["amount_minor"], 1234);
        assert_eq!(payload["amount_major"], "12.34");
        assert_eq!(payload["currency"], "USD");
        assert_eq!(payload["status"], "pending");
        let db_minor = runtime
            .with_session(|s| {
                s.db.query_i64(
                    "SELECT amount_minor FROM spend_requests WHERE idempotency_key = 'p003-pay-0001';",
                )
                .map_err(|e| IpcError::storage(e.to_string()))
            })
            .unwrap();
        assert_eq!(db_minor, 1234);
        let audited = runtime
            .with_session(|s| {
                s.db.query_i64(
                    "SELECT COUNT(*) FROM audit_chain_events WHERE action_kind = 'mcp_payment_spend_request';",
                )
                .map_err(|e| IpcError::storage(e.to_string()))
            })
            .unwrap();
        assert_eq!(audited, 1);

        let mismatch = call_p0_03_tool(
            &mgr,
            &provider,
            &mut session,
            3,
            "payment.spend_request",
            json!({
                "idempotency_key": "p003-pay-0002",
                "merchant_name": "Example Shop",
                "merchant_origin": "https://shop.example.com",
                "currency": "USD",
                "amount_major": "12.34",
                "amount_minor": 123400
            }),
            now_ms,
        );
        assert_eq!(
            mismatch["error"]["data"]["ipc_code"], "validation_failed",
            "mismatch={mismatch}"
        );
        assert_eq!(mismatch["error"]["data"]["detail"], "AMOUNT_UNIT_MISMATCH");

        let jpy = call_p0_03_tool(
            &mgr,
            &provider,
            &mut session,
            4,
            "payment.spend_request",
            json!({
                "idempotency_key": "p003-pay-0003",
                "merchant_name": "Example Shop",
                "merchant_origin": "https://shop.example.com",
                "currency": "JPY",
                "amount_major": "100.5"
            }),
            now_ms,
        );
        assert_eq!(jpy["error"]["data"]["ipc_code"], "validation_failed", "jpy={jpy}");
        assert_eq!(jpy["error"]["data"]["detail"], "AMOUNT_PRECISION_INVALID");

        let consistent = call_p0_03_tool(
            &mgr,
            &provider,
            &mut session,
            5,
            "payment.spend_request",
            json!({
                "idempotency_key": "p003-pay-0004",
                "merchant_name": "Example Shop",
                "merchant_origin": "https://shop.example.com",
                "currency": "USD",
                "amount_major": "12.34",
                "amount_minor": 1234
            }),
            now_ms,
        );
        assert!(consistent.get("error").is_none(), "consistent failed: {consistent}");
        let standing = call_p0_03_tool(
            &mgr,
            &provider,
            &mut session,
            6,
            "payment.spend_request",
            json!({
                "idempotency_key": "p003-pay-0005",
                "merchant_name": "Example Shop",
                "merchant_origin": "https://shop.example.com",
                "currency": "USD",
                "amount_major": "12.34",
                "approval_tier": "standing"
            }),
            now_ms,
        );
        assert_eq!(
            standing["error"]["data"]["detail"],
            "STANDING_FORBIDDEN_FOR_MUTATION"
        );
        let rows = runtime
            .with_session(|s| {
                s.db.query_i64("SELECT COUNT(*) FROM spend_requests;")
                    .map_err(|e| IpcError::storage(e.to_string()))
            })
            .unwrap();
        assert_eq!(rows, 2, "only the two accepted requests should persist");

        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p0_03_exec_cli_session_lease_binds_argv_and_clears_on_lock() {
        let _reset = MaskingResetGuard;
        let _ = crate::commands_ch02::set_masking_mode_inner(
            crate::commands_ch02::V6MaskingMode::Balanced,
        );
        let dir = temp_vault_dir("p0_03_exec_cli_lease");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let entity_id = seed_platform_account(&runtime, "Git Session Target", "DummyGitSecret!2026");
        let now_ms = 1_812_000_000_000i64;
        let provider = VaultRuntimeMcpProvider::new(&runtime);
        let mgr = McpHostManager::new();
        let mut session = init_p0_03_session(
            &mgr,
            &provider,
            "p003-cli",
            "P003 CLI",
            McpClientProfile::DevBlindExec,
            now_ms,
        );

        let req = call_p0_03_tool(
            &mgr,
            &provider,
            &mut session,
            2,
            "vault.request_blind_handle",
            json!({
                "entity_id": entity_id,
                "secret_kind": "password",
                "env_var_name": "AV_P003_SESSION_SECRET",
                "allowed_program": "git",
                "args": ["status"],
                "action_summary": "验收：绑定 git status 会话租约",
                "approval_tier": "session"
            }),
            now_ms,
        );
        assert!(req.get("error").is_none(), "request_blind_handle failed: {req}");
        let request_id = req["result"]["content"][0]["json"]["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        let pending = mgr.list_pending_auth(now_ms);
        assert_eq!(pending.len(), 1);
        let summary = pending[0].action_summary.clone();
        assert!(summary.contains("[av:tier=session]"), "summary={summary}");
        assert!(summary.contains("[av:argv_sha256="), "summary={summary}");
        assert!(summary.contains("[av:session_hash="), "summary={summary}");
        let resolved = mgr
            .resolve_pending_auth_with_lease(&request_id, true, None, Some(15), now_ms + 1)
            .unwrap();
        assert!(resolved.approved);
        let leases = mgr.list_session_approval_leases(now_ms + 1);
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].scope, http_proxy::SESSION_LEASE_SCOPE_EXEC_CLI);

        let exec_args = |argv: Vec<&str>, program: &str| {
            json!({
                "program": program,
                "args": argv,
                "entity_id": entity_id,
                "secret_kind": "password",
                "env_var_name": "AV_P003_SESSION_SECRET",
                "approval_tier": "session",
                "timeout_secs": 20
            })
        };
        let ok = call_p0_03_tool(
            &mgr,
            &provider,
            &mut session,
            3,
            "exec.cli",
            exec_args(vec!["status"], "git"),
            now_ms + 2,
        );
        assert!(ok.get("error").is_none(), "exec.cli session lease failed: {ok}");
        assert_eq!(ok["result"]["content"][0]["json"]["exit_code"], 0);
        let status = mgr.status(false, now_ms + 3);
        assert!(
            status.recent_audit.iter().any(|e| {
                e.action == "exec.cli" && e.outcome == "ok" && e.detail.contains("session 租约")
            }),
            "recent={:?}",
            status.recent_audit
        );
        let audited = runtime
            .with_session(|s| {
                s.db.query_i64(
                    "SELECT COUNT(*) FROM audit_chain_events WHERE action_kind = 'mcp_exec_cli_session_lease';",
                )
                .map_err(|e| IpcError::storage(e.to_string()))
            })
            .unwrap();
        assert_eq!(audited, 1, "session lease exec must append audit_chain_events");

        let changed_flag = call_p0_03_tool(
            &mgr,
            &provider,
            &mut session,
            4,
            "exec.cli",
            exec_args(vec!["status", "--ignored"], "git"),
            now_ms + 4,
        );
        assert_eq!(
            changed_flag["error"]["data"]["ipc_code"], "forbidden",
            "changed_flag={changed_flag}"
        );
        assert_eq!(
            changed_flag["error"]["data"]["detail"],
            "SESSION_APPROVAL_REQUIRED"
        );
        let changed_program = call_p0_03_tool(
            &mgr,
            &provider,
            &mut session,
            5,
            "exec.cli",
            exec_args(vec!["status"], "curl"),
            now_ms + 5,
        );
        assert_eq!(
            changed_program["error"]["data"]["detail"],
            "SESSION_APPROVAL_REQUIRED"
        );

        mgr.stop(now_ms + 10);
        assert!(mgr.list_session_approval_leases(now_ms + 10).is_empty());
        assert!(!mgr.has_active_session_approval_scope(
            "p003-cli",
            http_proxy::SESSION_LEASE_SCOPE_EXEC_CLI,
            now_ms + 10
        ));
        let after_lock = call_p0_03_tool(
            &mgr,
            &provider,
            &mut session,
            6,
            "exec.cli",
            exec_args(vec!["status"], "git"),
            now_ms + 11,
        );
        assert_eq!(
            after_lock["error"]["data"]["detail"], "MCP_HOST_DISABLED",
            "after_lock={after_lock}"
        );

        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p0_03_vault_stage_request_key_idempotency_and_expected_etag_optimistic_lock() {
        let _reset = MaskingResetGuard;
        let _ = crate::commands_ch02::set_masking_mode_inner(
            crate::commands_ch02::V6MaskingMode::Balanced,
        );
        let dir = temp_vault_dir("p0_03_stage_etag");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let entity_id = seed_platform_account(&runtime, "Stage Target", "StageSecret!2026");
        let now_ms = 1_813_000_000_000i64;
        let etag_v1 = runtime
            .with_session(|s| crate::core::staging::entity_etag(s.db.conn(), &entity_id))
            .unwrap();
        assert!(etag_v1.starts_with("etag_v1_"), "etag={etag_v1}");
        let provider = VaultRuntimeMcpProvider::new(&runtime);
        let mgr = McpHostManager::new();
        let mut session = init_p0_03_session(
            &mgr,
            &provider,
            "p003-stage",
            "P003 Stage",
            McpClientProfile::AdminCurator,
            now_ms,
        );

        let proposal = |expected_rev: &str| {
            json!({
                "source": "mcp",
                "actor": "agent",
                "action": "update",
                "payload": {
                    "entity_items": [{
                        "item_id": "item_p003_stage",
                        "action": "update",
                        "target_entity_id": entity_id,
                        "expected_target_revision": expected_rev,
                        "entity_type": "platform_account",
                        "field_patches": [{
                            "field_path": "attributes.notes",
                            "op": "set",
                            "value": "staged by p0-03"
                        }]
                    }],
                    "edge_items": [],
                    "note": "p0-03 stage"
                }
            })
        };
        let stage_args = |req_key: &str, etag: &str, rev: &str| {
            json!({
                "request_key": req_key,
                "expected_etag": etag,
                "proposal": proposal(rev)
            })
        };

        let first = call_p0_03_tool(
            &mgr,
            &provider,
            &mut session,
            2,
            "vault.stage",
            stage_args("p003-stage-0001", &etag_v1, "rev_1"),
            now_ms,
        );
        assert!(first.get("error").is_none(), "first stage failed: {first}");
        let first_json = &first["result"]["content"][0]["json"];
        let proposal_id = first_json["proposal_id"].as_str().unwrap().to_string();
        assert_eq!(first_json["deduplicated"], false);
        assert_eq!(first_json["request_key"], "p003-stage-0001");
        assert_eq!(first_json["etag"], etag_v1);

        let second = call_p0_03_tool(
            &mgr,
            &provider,
            &mut session,
            3,
            "vault.stage",
            stage_args("p003-stage-0001", &etag_v1, "rev_1"),
            now_ms + 1,
        );
        assert!(second.get("error").is_none(), "replay stage failed: {second}");
        assert_eq!(
            second["result"]["content"][0]["json"]["proposal_id"],
            proposal_id
        );
        assert_eq!(
            second["result"]["content"][0]["json"]["deduplicated"],
            true
        );
        let staged_rows = runtime
            .with_session(|s| {
                s.db.query_i64(&format!(
                    "SELECT COUNT(*) FROM staging_proposals WHERE id = '{proposal_id}';"
                ))
                .map_err(|e| IpcError::storage(e.to_string()))
            })
            .unwrap();
        assert_eq!(staged_rows, 1);

        for (idx, bad_key) in ["default", "static", "global", "const", "retry", "abc", ""]
            .into_iter()
            .enumerate()
        {
            let resp = call_p0_03_tool(
                &mgr,
                &provider,
                &mut session,
                10 + idx as u64,
                "vault.stage",
                json!({
                    "request_key": bad_key,
                    "expected_etag": etag_v1,
                    "proposal": proposal("rev_1")
                }),
                now_ms + 2,
            );
            assert_eq!(
                resp["error"]["data"]["ipc_code"], "validation_failed",
                "key={bad_key} resp={resp}"
            );
            assert_eq!(
                resp["error"]["data"]["detail"], "STAGE_REQUEST_KEY_INVALID",
                "key={bad_key}"
            );
        }

        // 人类原地编辑 -> 旧 expected_etag 暂存 100% Conflict(STALE_ENTITY_ETAG)
        runtime
            .with_session(|s| {
                s.db.conn()
                    .execute(
                        "UPDATE entities SET version = version + 1, updated_at = updated_at + 1 WHERE id = ?1;",
                        rusqlite::params![entity_id.as_str()],
                    )
                    .map_err(|e| IpcError::storage(e.to_string()))?;
                Ok(())
            })
            .unwrap();
        let stale_stage = call_p0_03_tool(
            &mgr,
            &provider,
            &mut session,
            20,
            "vault.stage",
            stage_args("p003-stage-0002", &etag_v1, "rev_1"),
            now_ms + 3,
        );
        assert_eq!(
            stale_stage["error"]["data"]["ipc_code"], "conflict",
            "stale_stage={stale_stage}"
        );
        assert_eq!(
            stale_stage["error"]["data"]["detail"],
            "STALE_ENTITY_ETAG"
        );

        // 提交端：先用新 etag 暂存，再原地编辑实体，批准时 100% Conflict(STALE_ENTITY_ETAG)
        let etag_v2 = runtime
            .with_session(|s| crate::core::staging::entity_etag(s.db.conn(), &entity_id))
            .unwrap();
        let staged_v2 = call_p0_03_tool(
            &mgr,
            &provider,
            &mut session,
            21,
            "vault.stage",
            stage_args("p003-stage-0003", &etag_v2, "rev_2"),
            now_ms + 4,
        );
        assert!(staged_v2.get("error").is_none(), "stage v2 failed: {staged_v2}");
        let proposal_id_v2 = staged_v2["result"]["content"][0]["json"]["proposal_id"]
            .as_str()
            .unwrap()
            .to_string();
        runtime
            .with_session(|s| {
                s.db.conn()
                    .execute(
                        "UPDATE entities SET version = version + 1 WHERE id = ?1;",
                        rusqlite::params![entity_id.as_str()],
                    )
                    .map_err(|e| IpcError::storage(e.to_string()))?;
                Ok(())
            })
            .unwrap();
        let commit_err = runtime
            .with_session(|s| {
                crate::core::staging::resolve_staging_proposal(
                    &s.db,
                    &s.cold,
                    &crate::ipc::ResolveStagingRequest {
                        proposal_id: proposal_id_v2.clone(),
                        action: crate::ipc::ResolveStagingAction::Approve,
                        selection: None,
                        expected_target_revision: Some("rev_2".to_string()),
                        resolved_by: None,
                        note: None,
                        conflict_resolutions: Vec::new(),
                    },
                )
            })
            .unwrap_err();
        assert_eq!(commit_err.code, crate::ipc::IpcErrorCode::Conflict);
        assert_eq!(commit_err.detail.as_deref(), Some("STALE_ENTITY_ETAG"));
        let total_staged = runtime
            .with_session(|s| {
                s.db.query_i64("SELECT COUNT(*) FROM staging_proposals;")
                    .map_err(|e| IpcError::storage(e.to_string()))
            })
            .unwrap();
        assert_eq!(total_staged, 2, "stale stage must not insert dirty rows");

        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p0_03_inject_env_session_lease_binds_argv_and_binding_pointers() {
        let _reset = MaskingResetGuard;
        let _ = crate::commands_ch02::set_masking_mode_inner(
            crate::commands_ch02::V6MaskingMode::Balanced,
        );
        let dir = temp_vault_dir("p0_03_inject_env_lease");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let entity_id = seed_platform_account(&runtime, "Bridge Target", "BridgeSecret!2026");
        let now_ms = 1_814_000_000_000i64;
        let provider = VaultRuntimeMcpProvider::new(&runtime);
        let mgr = McpHostManager::new();
        mgr.set_enabled(true, now_ms);
        let (_dto, token) = mgr
            .upsert_coding_shield_client("cursor", &[entity_id.clone()], now_ms)
            .unwrap();
        let client_id = crate::core::mcp_server::coding_shield_client_id("cursor");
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

        let pointer = format!("av://{entity_id}/password");
        let bindings = vec![format!("OPENAI_API_KEY={pointer}")];
        let argv = vec!["git".to_string(), "status".to_string()];
        let argv_sha = blind_exec::argv_sha256_from_array(&argv).unwrap();
        let binding_sha = blind_exec::session_binding_sha256(&argv_sha, &bindings).unwrap();

        let resolve_frame = |id: u64,
                             argv: &[&str],
                             claimed_argv_sha: Option<&str>,
                             claimed_binding_sha: Option<&str>,
                             ptr: &str| {
            let argv_vec: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
            let computed_argv = blind_exec::argv_sha256_from_array(&argv_vec).unwrap();
            let computed_binding = blind_exec::session_binding_sha256(
                &computed_argv,
                &[format!("OPENAI_API_KEY={ptr}")],
            )
            .unwrap();
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "coding_shield/resolve_env",
                "params": {
                    "bindings": [{ "env_var": "OPENAI_API_KEY", "pointer": ptr }],
                    "argv": argv_vec,
                    "argv_sha256": claimed_argv_sha.unwrap_or(computed_argv.as_str()),
                    "binding_sha256": claimed_binding_sha.unwrap_or(computed_binding.as_str()),
                    "approval_tier": "session"
                }
            })
            .to_string()
        };

        // 0. 严格 Fail-Closed：从未签发 session 租约时必须硬拒 SESSION_APPROVAL_REQUIRED，绝不回退放行
        let no_lease = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &resolve_frame(100, &["git", "status"], None, None, &pointer),
            now_ms,
        );
        assert_eq!(no_lease["error"]["data"]["ipc_code"], "forbidden", "no_lease={no_lease}");
        assert_eq!(no_lease["error"]["data"]["detail"], "SESSION_APPROVAL_REQUIRED");
        assert!(!no_lease.to_string().contains("BridgeSecret"));

        // 0b. 尝试将 coding_shield/resolve_env 降级为 standing 必须硬拒 STANDING_FORBIDDEN_FOR_MUTATION
        let standing_try = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &json!({
                "jsonrpc": "2.0",
                "id": 101,
                "method": "coding_shield/resolve_env",
                "params": {
                    "bindings": [{ "env_var": "OPENAI_API_KEY", "pointer": pointer }],
                    "argv": argv,
                    "argv_sha256": argv_sha,
                    "binding_sha256": binding_sha,
                    "approval_tier": "standing"
                }
            })
            .to_string(),
            now_ms,
        );
        assert_eq!(
            standing_try["error"]["data"]["detail"], "STANDING_FORBIDDEN_FOR_MUTATION",
            "standing_try={standing_try}"
        );
        assert!(!standing_try.to_string().contains("BridgeSecret"));

        mgr.issue_session_approval_lease(
            &client_id,
            http_proxy::SESSION_LEASE_SCOPE_INJECT_ENV,
            &binding_sha,
            15 * 60 * 1000,
            now_ms,
            "bridge inject-env git status",
        )
        .unwrap();

        // 1. 即使持有活跃租约，省略 argv / argv_sha256 / binding_sha256 任一字段均必拒 ARGV_BINDING_REQUIRED
        for (idx, omitted_params) in [
            json!({
                "bindings": [{ "env_var": "OPENAI_API_KEY", "pointer": pointer }]
            }),
            json!({
                "bindings": [{ "env_var": "OPENAI_API_KEY", "pointer": pointer }],
                "argv": argv,
                "binding_sha256": binding_sha
            }),
            json!({
                "bindings": [{ "env_var": "OPENAI_API_KEY", "pointer": pointer }],
                "argv": argv,
                "argv_sha256": argv_sha
            }),
        ]
        .into_iter()
        .enumerate()
        {
            let omitted_resp = handle_mcp_jsonrpc_line(
                &mgr,
                &provider,
                &mut session,
                &json!({
                    "jsonrpc": "2.0",
                    "id": 110 + idx as u64,
                    "method": "coding_shield/resolve_env",
                    "params": omitted_params
                })
                .to_string(),
                now_ms + 1,
            );
            assert_eq!(
                omitted_resp["error"]["data"]["ipc_code"], "invalid_argument",
                "omitted_idx={idx} resp={omitted_resp}"
            );
            assert_eq!(
                omitted_resp["error"]["data"]["detail"], "ARGV_BINDING_REQUIRED",
                "omitted_idx={idx} resp={omitted_resp}"
            );
            assert!(!omitted_resp.to_string().contains("BridgeSecret"));
        }

        let ok = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &resolve_frame(2, &["git", "status"], None, None, &pointer),
            now_ms + 1,
        );
        assert!(ok.get("error").is_none(), "resolve_env ok failed: {ok}");
        assert_eq!(ok["result"]["resolved"]["OPENAI_API_KEY"], "BridgeSecret!2026");

        let changed = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &resolve_frame(
                3,
                &["git", "status", "--ignored"],
                None,
                None,
                &pointer,
            ),
            now_ms + 2,
        );
        assert_eq!(
            changed["error"]["data"]["ipc_code"], "forbidden",
            "changed={changed}"
        );
        assert_eq!(
            changed["error"]["data"]["detail"],
            "SESSION_APPROVAL_REQUIRED"
        );

        let forged = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &resolve_frame(
                4,
                &["git", "status", "--ignored"],
                Some(&argv_sha),
                None,
                &pointer,
            ),
            now_ms + 3,
        );
        assert_eq!(forged["error"]["data"]["detail"], "ARGV_HASH_MISMATCH");

        let forged_binding = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &resolve_frame(
                41,
                &["git", "status"],
                None,
                Some("0000000000000000000000000000000000000000000000000000000000000000"),
                &pointer,
            ),
            now_ms + 3,
        );
        assert_eq!(
            forged_binding["error"]["data"]["detail"], "SESSION_HASH_MISMATCH",
            "forged_binding={forged_binding}"
        );

        let other_pointer = format!("av://{entity_id}/api_key");
        let other_ptr_resp = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &resolve_frame(5, &["git", "status"], None, None, &other_pointer),
            now_ms + 4,
        );
        assert_eq!(
            other_ptr_resp["error"]["data"]["detail"], "SESSION_APPROVAL_REQUIRED",
            "other_ptr={other_ptr_resp}"
        );

        // TTL 到期后必须硬拒 SESSION_APPROVAL_REQUIRED（零回退）
        let expired_resp = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &resolve_frame(55, &["git", "status"], None, None, &pointer),
            now_ms + 15 * 60 * 1000 + 1,
        );
        assert_eq!(
            expired_resp["error"]["data"]["ipc_code"], "forbidden",
            "expired={expired_resp}"
        );
        assert_eq!(
            expired_resp["error"]["data"]["detail"], "SESSION_APPROVAL_REQUIRED",
            "expired={expired_resp}"
        );
        assert!(!expired_resp.to_string().contains("BridgeSecret"));

        // 重签后锁屏 stop() 瞬间租约清零：重新启用后必须硬拒 SESSION_APPROVAL_REQUIRED（严禁回退放行）
        mgr.issue_session_approval_lease(
            &client_id,
            http_proxy::SESSION_LEASE_SCOPE_INJECT_ENV,
            &binding_sha,
            15 * 60 * 1000,
            now_ms + 40,
            "bridge inject-env git status reissued",
        )
        .unwrap();
        mgr.stop(now_ms + 50);
        assert!(mgr.list_session_approval_leases(now_ms + 50).is_empty());
        assert!(!mgr.has_active_session_approval_scope(
            &client_id,
            http_proxy::SESSION_LEASE_SCOPE_INJECT_ENV,
            now_ms + 50
        ));
        mgr.set_enabled(true, now_ms + 51);
        let after_stop = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &resolve_frame(6, &["git", "status"], None, None, &pointer),
            now_ms + 51,
        );
        assert_eq!(
            after_stop["error"]["data"]["ipc_code"], "forbidden",
            "after stop must fail closed: {after_stop}"
        );
        assert_eq!(
            after_stop["error"]["data"]["detail"], "SESSION_APPROVAL_REQUIRED",
            "after stop must require re-approval: {after_stop}"
        );
        assert!(!after_stop.to_string().contains("BridgeSecret"));
        let stop_status = mgr.status(false, now_ms + 52);
        assert!(
            stop_status.recent_audit.iter().any(|e| {
                e.action == "coding_shield/resolve_env"
                    && e.outcome == "blocked"
                    && e.detail == "SESSION_APPROVAL_REQUIRED"
            }),
            "blocked audit after stop missing: {:?}",
            stop_status.recent_audit
        );

        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p0_03_admin_curator_catalog_registers_payment_spend_request_with_schema_and_hash() {
        let catalog = super::catalog::mcp_tools_catalog(McpClientProfile::AdminCurator);
        let tools = catalog["tools"].as_array().unwrap();
        assert_eq!(
            tools.len(),
            20,
            "AdminCurator 单源目录配额 20 工具（vault.propose_change 与 payment.spend_request 同时投影）"
        );
        let payment = tools
            .iter()
            .find(|t| t["name"] == "payment.spend_request")
            .expect("payment.spend_request must be registered");
        assert_eq!(
            payment["inputSchema"]["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
        let ann = &payment["annotations"];
        for key in [
            "readOnlyHint",
            "destructiveHint",
            "idempotentHint",
            "openWorldHint",
        ] {
            assert!(ann[key].is_boolean(), "missing 4-dim annotation {key}: {payment}");
        }
        assert_eq!(ann["readOnlyHint"], false);
        assert_eq!(ann["destructiveHint"], true);
        assert_eq!(ann["openWorldHint"], false);
        assert_eq!(
            payment["inputSchema"]["properties"]["amount_major"]["type"],
            json!(["string", "number"])
        );
        // 单源一致：AdminCurator 的白名单与目录投影同时包含 legacy propose_change 与 payment.spend_request。
        assert!(super::catalog::is_tool_allowed_for_profile(
            "vault.propose_change",
            McpClientProfile::AdminCurator
        ));
        assert!(super::catalog::is_tool_allowed_for_profile(
            "payment.spend_request",
            McpClientProfile::AdminCurator
        ));
        assert!(super::catalog::is_tool_allowed_for_profile(
            "payment.spend_request",
            McpClientProfile::DevBlindExec
        ));
        assert!(!super::catalog::is_tool_allowed_for_profile(
            "payment.spend_request",
            McpClientProfile::ReadonlyAudit
        ));

        // DevBlindExec 单源目录 19 工具：payment.spend_request 与白名单一致地投影（不再让位）。
        let dev = super::catalog::mcp_tools_catalog(McpClientProfile::DevBlindExec);
        let dev_tools = dev["tools"].as_array().unwrap();
        assert_eq!(dev_tools.len(), 19);
        assert!(dev_tools.iter().any(|t| t["name"] == "payment.spend_request"));
        let ro = super::catalog::mcp_tools_catalog(McpClientProfile::ReadonlyAudit);
        assert_eq!(ro["tools"].as_array().unwrap().len(), 8);

        // catalog_sha256 确定性（AdminCurator 新增工具后 64-hex 稳定）
        let h1 = super::catalog::mcp_catalog_sha256(McpClientProfile::AdminCurator);
        let h2 = super::catalog::mcp_catalog_sha256(McpClientProfile::AdminCurator);
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);
        assert!(h1.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    // ---- WO-UX-W1-01 · NoticeBar 防呆 + inject-env 首跑自动入队/租约闭环 ----

    fn w1_extract_pending_id(resp: &Value) -> Option<String> {
        let msg = resp["error"]["message"].as_str()?;
        let rest = msg.split("pending_request_id=").nth(1)?;
        rest.split_whitespace().next().map(|s| s.to_string())
    }

    fn w1_resolve_env_frame(id: u64, argv: &[&str], env_var: &str, ptr: &str) -> String {
        let argv_vec: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
        let computed_argv = blind_exec::argv_sha256_from_array(&argv_vec).unwrap();
        let computed_binding =
            blind_exec::session_binding_sha256(&computed_argv, &[format!("{env_var}={ptr}")])
                .unwrap();
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "coding_shield/resolve_env",
            "params": {
                "bindings": [{ "env_var": env_var, "pointer": ptr }],
                "argv": argv_vec,
                "argv_sha256": computed_argv,
                "binding_sha256": computed_binding,
                "approval_tier": "session"
            }
        })
        .to_string()
    }

    fn w1_setup_inject_env_session(
        tag: &str,
        now_ms: i64,
    ) -> (
        std::path::PathBuf,
        VaultRuntime,
        McpHostManager,
        String,
        Option<AuthenticatedMcpClient>,
    ) {
        let _reset = MaskingResetGuard;
        let _ = crate::commands_ch02::set_masking_mode_inner(
            crate::commands_ch02::V6MaskingMode::Balanced,
        );
        let dir = temp_vault_dir(tag);
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let entity_id = seed_platform_account(&runtime, "Bridge Target", "BridgeSecret!2026");
        let mgr = McpHostManager::new();
        mgr.set_enabled(true, now_ms);
        let (_dto, token) = mgr
            .upsert_coding_shield_client("cursor", &[entity_id.clone()], now_ms)
            .unwrap();
        let client_id = crate::core::mcp_server::coding_shield_client_id("cursor");
        let mut session = None;
        let init = handle_mcp_jsonrpc_line(
            &mgr,
            &VaultRuntimeMcpProvider::new(&runtime),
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
        (dir, runtime, mgr, entity_id, session)
    }

    #[test]
    fn resolve_pending_auth_rejects_lease_grant_on_each_only_tier() {
        let mgr = McpHostManager::new();
        let now_ms = 1_815_000_000_000i64;
        let pending = mgr
            .enqueue_pending_auth(
                "cursor-1",
                "Cursor IDE",
                "ent-gh-01",
                "GitHub Prod",
                crate::core::entities::SecretKind::ApiKey,
                "GH_TOKEN",
                "gh",
                "批准盲执行 gh [av:tier=each] [av:argv_sha256=abc]",
                now_ms,
            )
            .expect("enqueue each pending");
        let err = mgr
            .resolve_pending_auth_with_lease(&pending.request_id, true, Some(60), Some(15), now_ms)
            .expect_err("each-only pending must reject lease grant");
        assert_eq!(err.code, IpcErrorCode::ValidationFailed, "err={err:?}");
        assert_eq!(err.detail.as_deref(), Some("EACH_APPROVAL_REQUIRED"));
        assert!(mgr.list_all_leases(now_ms).is_empty());
        assert!(mgr.list_session_approval_leases(now_ms).is_empty());
        let status = mgr.status(false, now_ms);
        assert_eq!(status.active_blind_handles_count, 0);
        assert!(
            mgr.list_pending_auth(now_ms)
                .iter()
                .any(|p| p.request_id == pending.request_id),
            "待审项不得被非法租约请求吞掉"
        );
        assert!(
            status.recent_audit.iter().any(|e| {
                e.action == "resolve_auth"
                    && e.outcome == "blocked"
                    && e.detail == "EACH_APPROVAL_REQUIRED"
            }),
            "missing blocked audit: {:?}",
            status.recent_audit
        );

        // 缺失 tier 标记按安全默认回退 each：同样硬拒
        let no_tier = mgr
            .enqueue_pending_auth(
                "cursor-1",
                "Cursor IDE",
                "ent-gh-01",
                "GitHub Prod",
                crate::core::entities::SecretKind::ApiKey,
                "GH_TOKEN",
                "gh",
                "批准盲执行 gh",
                now_ms + 1,
            )
            .expect("enqueue untiered pending");
        let err2 = mgr
            .resolve_pending_auth_with_lease(
                &no_tier.request_id,
                true,
                Some(60),
                Some(15),
                now_ms + 1,
            )
            .expect_err("missing tier must default to each and reject lease grant");
        assert_eq!(err2.code, IpcErrorCode::ValidationFailed);
        assert_eq!(err2.detail.as_deref(), Some("EACH_APPROVAL_REQUIRED"));
        assert!(mgr
            .list_pending_auth(now_ms + 1)
            .iter()
            .any(|p| p.request_id == no_tier.request_id));
        assert!(mgr.list_all_leases(now_ms + 1).is_empty());
        assert!(mgr.list_session_approval_leases(now_ms + 1).is_empty());
    }

    #[test]
    fn resolve_pending_auth_rejects_lease_grant_on_spend_amount_major() {
        let mgr = McpHostManager::new();
        let now_ms = 1_815_100_000_000i64;
        let hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let summary = format!(
            "支付消费审批 [av:tier=session] [av:scope=payment.spend_request] [av:session_scope=exec.cli] [av:session_hash={hash}] [av:amount_major=12.34]"
        );
        let pending = mgr
            .enqueue_pending_auth(
                "cursor-pay",
                "Cursor Pay",
                "ent-pay-01",
                "Example Shop",
                crate::core::entities::SecretKind::ApiKey,
                "PAY_KEY",
                "gh",
                &summary,
                now_ms,
            )
            .expect("enqueue spend pending");
        let err = mgr
            .resolve_pending_auth_with_lease(&pending.request_id, true, Some(60), Some(60), now_ms)
            .expect_err("amount_major spend approval must reject lease grant");
        assert_eq!(err.code, IpcErrorCode::ValidationFailed, "err={err:?}");
        assert_eq!(err.detail.as_deref(), Some("EACH_APPROVAL_REQUIRED"));
        assert!(mgr.list_all_leases(now_ms).is_empty());
        assert!(mgr.list_session_approval_leases(now_ms).is_empty());
        assert_eq!(mgr.status(false, now_ms).active_blind_handles_count, 0);
        assert!(mgr
            .list_pending_auth(now_ms)
            .iter()
            .any(|p| p.request_id == pending.request_id));
    }

    #[test]
    fn coding_shield_resolve_env_miss_enqueues_pending_auth_and_dedups_retries() {
        let now_ms = 1_816_000_000_000i64;
        let (dir, runtime, mgr, entity_id, mut session) =
            w1_setup_inject_env_session("w1_inject_env_dedup", now_ms);
        let provider = VaultRuntimeMcpProvider::new(&runtime);
        let pointer = format!("av://{entity_id}/password");
        let bindings = vec![format!("OPENAI_API_KEY={pointer}")];
        let argv = vec!["git".to_string(), "status".to_string()];
        let argv_sha = blind_exec::argv_sha256_from_array(&argv).unwrap();
        let binding_sha = blind_exec::session_binding_sha256(&argv_sha, &bindings).unwrap();

        let first = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &w1_resolve_env_frame(10, &["git", "status"], "OPENAI_API_KEY", &pointer),
            now_ms,
        );
        assert_eq!(
            first["error"]["data"]["ipc_code"], "forbidden",
            "first={first}"
        );
        assert_eq!(first["error"]["data"]["detail"], "SESSION_APPROVAL_REQUIRED");
        let first_pid =
            w1_extract_pending_id(&first).expect("pending_request_id in error message");
        assert!(first_pid.starts_with("mcpreq_"), "pid={first_pid}");
        let pending_list = mgr.list_pending_auth(now_ms);
        assert_eq!(pending_list.len(), 1, "pending={pending_list:?}");
        let pending = &pending_list[0];
        assert_eq!(pending.request_id, first_pid);
        assert_eq!(pending.client_id, "coding_shield:cursor");
        assert_eq!(pending.entity_id, entity_id);
        assert_eq!(pending.allowed_program, "git");
        assert_eq!(pending.env_var_name, "OPENAI_API_KEY");
        assert!(!pending.target_entity_label.is_empty());
        let summary = pending.action_summary.clone();
        assert!(summary.contains("[av:tier=session]"), "summary={summary}");
        assert!(
            summary.contains(&format!("[av:argv_sha256={argv_sha}]")),
            "summary={summary}"
        );
        assert!(
            summary.contains("[av:session_scope=inject_env]"),
            "summary={summary}"
        );
        assert!(
            summary.contains(&format!("[av:session_hash={binding_sha}]")),
            "summary={summary}"
        );
        assert!(!first.to_string().contains("BridgeSecret"));

        // 同 (client_id, session_scope=inject_env, session_hash) 重试：复用同 request_id，不重复堆叠队列
        let retry = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &w1_resolve_env_frame(11, &["git", "status"], "OPENAI_API_KEY", &pointer),
            now_ms + 1,
        );
        assert_eq!(retry["error"]["data"]["detail"], "SESSION_APPROVAL_REQUIRED");
        assert_eq!(
            w1_extract_pending_id(&retry).as_deref(),
            Some(first_pid.as_str())
        );
        assert_eq!(mgr.list_pending_auth(now_ms + 1).len(), 1);

        // 小写 env_var 不满足盲句柄严格大写展示规范时安全回退 AV_INJECT_ENV，仍不吞 SESSION_APPROVAL_REQUIRED
        let lower = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &w1_resolve_env_frame(12, &["git", "status"], "openai_api_key", &pointer),
            now_ms + 2,
        );
        assert_eq!(lower["error"]["data"]["detail"], "SESSION_APPROVAL_REQUIRED");
        let lower_pid = w1_extract_pending_id(&lower).expect("lower pending id");
        let lower_pending = mgr
            .list_pending_auth(now_ms + 2)
            .into_iter()
            .find(|p| p.request_id == lower_pid)
            .expect("lower pending dto");
        assert_eq!(lower_pending.env_var_name, "AV_INJECT_ENV");
        assert_eq!(mgr.list_pending_auth(now_ms + 2).len(), 2);

        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn coding_shield_resolve_env_approving_15m_or_60m_lease_unblocks_next_call() {
        let now_ms = 1_816_100_000_000i64;
        let (dir, runtime, mgr, entity_id, mut session) =
            w1_setup_inject_env_session("w1_inject_env_lease", now_ms);
        let provider = VaultRuntimeMcpProvider::new(&runtime);
        let pointer = format!("av://{entity_id}/password");
        let bindings = vec![format!("OPENAI_API_KEY={pointer}")];
        let argv = vec!["git".to_string(), "status".to_string()];
        let argv_sha = blind_exec::argv_sha256_from_array(&argv).unwrap();
        let binding_sha = blind_exec::session_binding_sha256(&argv_sha, &bindings).unwrap();

        // 1. 首跑未命中租约：Fail-Closed + 自动入队
        let first = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &w1_resolve_env_frame(10, &["git", "status"], "OPENAI_API_KEY", &pointer),
            now_ms,
        );
        assert_eq!(first["error"]["data"]["detail"], "SESSION_APPROVAL_REQUIRED");
        let pending_id = w1_extract_pending_id(&first).expect("pending_request_id");
        assert_eq!(mgr.list_pending_auth(now_ms).len(), 1);

        // 2. 桌面批准 15m：签发 canonical inject_env 会话租约
        let approved = mgr
            .resolve_pending_auth_with_lease(&pending_id, true, Some(60), Some(15), now_ms + 1)
            .expect("approve 15m lease");
        assert!(approved.approved && approved.blind_handle.is_some());
        let lease15 = mgr
            .list_session_approval_leases(now_ms + 1)
            .into_iter()
            .find(|l| l.target_hash == binding_sha)
            .expect("15m session approval lease");
        assert_eq!(lease15.scope, http_proxy::SESSION_LEASE_SCOPE_INJECT_ENV);
        assert_eq!(lease15.expires_at_ms - lease15.created_at_ms, 15 * 60 * 1000);
        assert!(mgr
            .list_all_leases(now_ms + 1)
            .iter()
            .any(|l| l.scope == format!("blind_exec:{entity_id}:git")));

        // 3. 同 argv + 同绑定重试即命中租约放行
        let ok15 = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &w1_resolve_env_frame(11, &["git", "status"], "OPENAI_API_KEY", &pointer),
            now_ms + 2,
        );
        assert!(ok15.get("error").is_none(), "ok15={ok15}");
        assert_eq!(
            ok15["result"]["resolved"]["OPENAI_API_KEY"],
            "BridgeSecret!2026"
        );

        // 4. 改参数（argv 变化）再次硬拒并入队；批准 60m 后放行
        let changed_argv = vec![
            "git".to_string(),
            "status".to_string(),
            "--ignored".to_string(),
        ];
        let changed_argv_sha = blind_exec::argv_sha256_from_array(&changed_argv).unwrap();
        let changed_binding_sha =
            blind_exec::session_binding_sha256(&changed_argv_sha, &bindings).unwrap();
        let changed = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &w1_resolve_env_frame(
                12,
                &["git", "status", "--ignored"],
                "OPENAI_API_KEY",
                &pointer,
            ),
            now_ms + 3,
        );
        assert_eq!(
            changed["error"]["data"]["detail"], "SESSION_APPROVAL_REQUIRED"
        );
        let changed_pid = w1_extract_pending_id(&changed).expect("changed pending id");
        assert_ne!(changed_pid, pending_id);
        let approved60 = mgr
            .resolve_pending_auth_with_lease(&changed_pid, true, Some(60), Some(60), now_ms + 4)
            .expect("approve 60m lease");
        assert!(approved60.approved);
        let lease60 = mgr
            .list_session_approval_leases(now_ms + 4)
            .into_iter()
            .find(|l| l.target_hash == changed_binding_sha)
            .expect("60m session approval lease");
        assert_eq!(lease60.scope, http_proxy::SESSION_LEASE_SCOPE_INJECT_ENV);
        assert_eq!(lease60.expires_at_ms - lease60.created_at_ms, 60 * 60 * 1000);
        let ok60 = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &w1_resolve_env_frame(
                13,
                &["git", "status", "--ignored"],
                "OPENAI_API_KEY",
                &pointer,
            ),
            now_ms + 5,
        );
        assert!(ok60.get("error").is_none(), "ok60={ok60}");
        assert_eq!(
            ok60["result"]["resolved"]["OPENAI_API_KEY"],
            "BridgeSecret!2026"
        );

        // 5. 锁屏 stop() 清零全部会话租约：重启用后同请求再次硬拒 SESSION_APPROVAL_REQUIRED
        mgr.stop(now_ms + 10);
        assert!(mgr.list_session_approval_leases(now_ms + 10).is_empty());
        mgr.set_enabled(true, now_ms + 11);
        let after_stop = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut session,
            &w1_resolve_env_frame(
                14,
                &["git", "status", "--ignored"],
                "OPENAI_API_KEY",
                &pointer,
            ),
            now_ms + 12,
        );
        assert_eq!(
            after_stop["error"]["data"]["detail"], "SESSION_APPROVAL_REQUIRED",
            "after_stop={after_stop}"
        );
        assert!(!after_stop.to_string().contains("BridgeSecret"));

        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn resolve_pending_auth_rejects_lease_grant_when_ttl_exceeds_60m() {
        let mgr = McpHostManager::new();
        let now_ms = 1_816_200_000_000i64;
        let hash = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let summary = format!(
            "--inject-env 请求授权 [av:tier=session] [av:argv_sha256={hash}] [av:session_scope=inject_env] [av:session_hash={hash}]"
        );
        let pending = mgr
            .enqueue_pending_auth(
                "coding_shield:cursor",
                "Cursor Shield",
                "ent-ttl-01",
                "Bridge Target",
                crate::core::entities::SecretKind::Password,
                "AV_INJECT_ENV",
                "git",
                &summary,
                now_ms,
            )
            .expect("enqueue valid session pending");

        let err = mgr
            .resolve_pending_auth_with_lease(&pending.request_id, true, Some(60), Some(61), now_ms)
            .expect_err("61m lease must be rejected by 1..=60 bound");
        assert_eq!(err.code, IpcErrorCode::ValidationFailed, "err={err:?}");
        assert_eq!(err.detail.as_deref(), Some("LEASE_TTL_OUT_OF_RANGE"));
        assert!(mgr.list_all_leases(now_ms).is_empty());
        assert!(mgr.list_session_approval_leases(now_ms).is_empty());
        let status = mgr.status(false, now_ms);
        assert_eq!(status.active_blind_handles_count, 0);
        assert!(
            mgr.list_pending_auth(now_ms)
                .iter()
                .any(|p| p.request_id == pending.request_id),
            "超限拒绝不得吞掉原待审项"
        );
        assert!(
            status.recent_audit.iter().any(|e| {
                e.action == "resolve_auth"
                    && e.outcome == "blocked"
                    && e.detail == "LEASE_TTL_OUT_OF_RANGE"
            }),
            "missing blocked audit: {:?}",
            status.recent_audit
        );
    }

    #[test]
    fn coding_shield_resolve_env_forbidden_shell_argv0_does_not_enqueue_pending_auth() {
        let now_ms = 1_816_300_000_000i64;
        let (dir, runtime, mgr, entity_id, mut session) =
            w1_setup_inject_env_session("w1_inject_env_shell_block", now_ms);
        let provider = VaultRuntimeMcpProvider::new(&runtime);
        let pointer = format!("av://{entity_id}/password");
        let dummy_sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

        for shell_bin in ["powershell.exe", "cmd.exe", "bash"] {
            let frame = json!({
                "jsonrpc": "2.0",
                "id": 20,
                "method": "coding_shield/resolve_env",
                "params": {
                    "bindings": [{ "env_var": "OPENAI_API_KEY", "pointer": pointer }],
                    "argv": [shell_bin, "-c", "echo hi"],
                    "argv_sha256": dummy_sha,
                    "binding_sha256": dummy_sha,
                    "approval_tier": "session"
                }
            })
            .to_string();
            let resp = handle_mcp_jsonrpc_line(&mgr, &provider, &mut session, &frame, now_ms);
            assert_eq!(
                resp["error"]["data"]["ipc_code"], "forbidden",
                "shell={shell_bin} resp={resp}"
            );
            assert_eq!(
                resp["error"]["data"]["detail"], "MCP_BLIND_EXEC_SHELL_FORBIDDEN",
                "shell={shell_bin} resp={resp}"
            );
            assert!(
                w1_extract_pending_id(&resp).is_none(),
                "被禁 Shell `{shell_bin}` 不得生成 pending_request_id: {resp}"
            );
            assert!(
                !resp.to_string().contains("BridgeSecret"),
                "不得泄露明文: {resp}"
            );
        }
        assert!(
            mgr.list_pending_auth(now_ms).is_empty(),
            "被禁 Shell 严禁入队 pending_auth"
        );

        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn coding_shield_seal_from_command_acl_shell_block_idempotency_and_zero_plaintext() {
        let now_ms = 1_816_400_000_000i64;
        let (dir, runtime, mgr, _entity_id, mut session) =
            w1_setup_inject_env_session("v2603_seal_from_command", now_ms);
        let provider = VaultRuntimeMcpProvider::new(&runtime);
        let secret = "sk-live-SealFromCommandSecret9988776655";

        // 1. 普通白名单客户端硬拒 MCP_PROFILE_FORBIDDEN 且记审计
        let (_dto, ordinary_token) = mgr
            .add_whitelisted_client("ordinary-client", "Ordinary Client", now_ms)
            .unwrap();
        let mut ordinary_session = None;
        let ordinary_init = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut ordinary_session,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "client_id": "ordinary-client", "handshake_token": ordinary_token.as_str() }
            })
            .to_string(),
            now_ms,
        );
        assert!(ordinary_init.get("error").is_none(), "init={ordinary_init}");
        let ordinary_call = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut ordinary_session,
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "coding_shield/seal_from_command",
                "params": {
                    "title": "Stripe Billing",
                    "field": "api_key",
                    "service": "stripe",
                    "secret_value": secret,
                    "source_argv": ["git", "status"],
                    "request_key": "seal_ordinary_forbidden_0001"
                }
            })
            .to_string(),
            now_ms,
        );
        assert_eq!(
            ordinary_call["error"]["data"]["detail"], "MCP_PROFILE_FORBIDDEN",
            "ordinary_call={ordinary_call}"
        );
        assert!(!ordinary_call.to_string().contains(secret));
        assert!(mgr.status(false, now_ms).recent_audit.iter().any(|e| {
            e.client_id == "ordinary-client"
                && e.action == "coding_shield/seal_from_command"
                && e.outcome == "blocked"
                && e.detail == "MCP_PROFILE_FORBIDDEN"
        }));

        // 2. Shell 解释器 argv[0] 硬阻断，不落任何提案
        for shell_bin in ["powershell.exe", "cmd.exe", "bash"] {
            let blocked = handle_mcp_jsonrpc_line(
                &mgr,
                &provider,
                &mut session,
                &json!({
                    "jsonrpc": "2.0",
                    "id": 20,
                    "method": "coding_shield/seal_from_command",
                    "params": {
                        "title": "Blocked Shell",
                        "field": "token",
                        "secret_value": secret,
                        "source_argv": [shell_bin, "-c", "echo hi"],
                        "request_key": format!("seal_shell_blocked_{shell_bin}")
                    }
                })
                .to_string(),
                now_ms,
            );
            assert_eq!(
                blocked["error"]["data"]["detail"], "SHELL_INTERPRETER_FORBIDDEN",
                "shell={shell_bin} blocked={blocked}"
            );
            assert!(!blocked.to_string().contains(secret));
        }
        let pending_after_shell = runtime
            .with_session(|s| {
                Ok(s.db
                    .conn()
                    .query_row(
                        "SELECT COUNT(1) FROM staging_proposals WHERE status = 'pending';",
                        [],
                        |row| row.get::<_, i64>(0),
                    )
                    .unwrap_or(0))
            })
            .unwrap();
        assert_eq!(pending_after_shell, 0, "blocked calls must not stage anything");

        // 3. 合法盲封：落为待审提案 + 零明文回执 + 审计链零明文
        let seal_frame = |id: i64| {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "coding_shield/seal_from_command",
                "params": {
                    "title": "Stripe Billing",
                    "field": "api_key",
                    "service": "stripe",
                    "secret_value": secret,
                    "source_argv": ["git", "status"],
                    "request_key": "seal_v2603_valid_0001"
                }
            })
            .to_string()
        };
        let first = handle_mcp_jsonrpc_line(&mgr, &provider, &mut session, &seal_frame(30), now_ms);
        assert!(first.get("error").is_none(), "first={first}");
        let first_result = &first["result"];
        assert_eq!(first_result["status"], "staged_pending_approval");
        assert_eq!(first_result["title"], "Stripe Billing");
        assert_eq!(first_result["field"], "api_key");
        let proposal_id = first_result["proposal_id"].as_str().unwrap().to_string();
        assert!(!proposal_id.is_empty());
        let expected_full = crate::core::crypto::sha256_hex(secret.as_bytes());
        let expected_prefix: String = expected_full.chars().take(12).collect();
        assert_eq!(first_result["fingerprint_prefix"], expected_prefix);
        assert_eq!(first_result["deduplicated"], false);
        let first_json = first.to_string();
        assert!(
            !first_json.contains(secret),
            "seal response must be zero-plaintext: {first_json}"
        );

        // 待审箱确实落盘了提案（SQLCipher 加密载荷），且审计链/内存审计零明文
        let (pending_count, payload_json): (i64, String) = runtime
            .with_session(|s| {
                let count = s
                    .db
                    .conn()
                    .query_row(
                        "SELECT COUNT(1) FROM staging_proposals WHERE status = 'pending';",
                        [],
                        |row| row.get::<_, i64>(0),
                    )
                    .unwrap();
                let payload = s
                    .db
                    .conn()
                    .query_row(
                        "SELECT payload_json FROM staging_proposals WHERE id = ?1;",
                        rusqlite::params![proposal_id],
                        |row| row.get::<_, String>(0),
                    )
                    .unwrap();
                Ok((count, payload))
            })
            .unwrap();
        assert_eq!(pending_count, 1);
        assert!(
            payload_json.contains(secret),
            "pending proposal must carry sealed credential value for HITL approval"
        );

        let audit_rows = runtime
            .with_session(|s| {
                crate::core::audit_chain::list_audit_chain_events(s.db.conn(), 50)
                    .map_err(crate::ipc::IpcError::from)
            })
            .unwrap();
        let audit_json = serde_json::to_string(&audit_rows).unwrap();
        assert!(!audit_json.contains(secret), "audit chain must be zero-plaintext");
        assert!(
            audit_json.contains("coding_shield_seal_from_command"),
            "audit chain must record coding_shield_seal_from_command"
        );
        let status = mgr.status(false, now_ms);
        assert!(status.recent_audit.iter().any(|e| {
            e.action == "coding_shield/seal_from_command" && e.outcome == "ok"
        }));
        assert!(!serde_json::to_string(&status).unwrap().contains(secret));

        // 4. 相同 request_key 幂等重放：deduplicated=true 且不新建提案
        let replay =
            handle_mcp_jsonrpc_line(&mgr, &provider, &mut session, &seal_frame(31), now_ms + 1);
        assert!(replay.get("error").is_none(), "replay={replay}");
        assert_eq!(replay["result"]["deduplicated"], true);
        assert_eq!(replay["result"]["proposal_id"], proposal_id);
        assert!(!replay.to_string().contains(secret));
        let pending_after_replay = runtime
            .with_session(|s| {
                Ok(s.db
                    .conn()
                    .query_row(
                        "SELECT COUNT(1) FROM staging_proposals WHERE status = 'pending';",
                        [],
                        |row| row.get::<_, i64>(0),
                    )
                    .unwrap_or(0))
            })
            .unwrap();
        assert_eq!(pending_after_replay, 1, "idempotent replay must not duplicate");

        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_auth_raw_payload_preserves_tail_beyond_256_chars_and_redacts_sensitive_keys() {
        let dir = temp_vault_dir("pending_raw_payload");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let _entity_id = seed_platform_account(&runtime, "RawPayloadTarget", "RawSecret-Token-123!");
        let mgr = McpHostManager::new();
        let now_ms = 1_780_100_000_000;
        mgr.set_enabled(true, now_ms);
        let (_, client_token) = mgr
            .add_whitelisted_client("cli-agent", "CLI Agent", now_ms)
            .unwrap();
        let provider = VaultRuntimeMcpProvider::new(&runtime);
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

        let tail_marker = "TAIL_MARKER_AFTER_256_CHARS_VISIBLE";
        let long_summary = format!("{}{}", "A".repeat(300), tail_marker);
        let req_blind = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "vault.request_blind_handle",
                "arguments": {
                    "entity_id": _entity_id,
                    "secret_kind": "password",
                    "env_var_name": "AV_RAW_PAYLOAD_TEST",
                    "allowed_program": "node",
                    "action_summary": long_summary,
                    "password": "PlainPasswordShouldNotLeak",
                    "nested": {
                        "api_token": "PlainTokenShouldNotLeak",
                        "safe_note": tail_marker
                    }
                }
            }
        })
        .to_string();
        let resp = handle_mcp_jsonrpc_line(&mgr, &provider, &mut session, &req_blind, now_ms + 1);
        assert_eq!(
            resp["result"]["content"][0]["json"]["status"],
            "pending_approval",
            "resp={resp}"
        );
        let pending = mgr
            .list_pending_auth(now_ms + 1)
            .into_iter()
            .next()
            .expect("pending auth dto");
        assert!(
            !pending.action_summary.contains(tail_marker),
            "摘要仍须 256 字符截断: {}",
            pending.action_summary
        );
        let raw = pending
            .raw_payload_json
            .expect("raw_payload_json must be present");
        assert!(raw.contains(tail_marker), "raw={raw}");
        assert!(raw.contains("\"action_summary\""), "raw={raw}");
        assert!(raw.contains("[REDACTED]"), "raw={raw}");
        assert!(!raw.contains("PlainPasswordShouldNotLeak"));
        assert!(!raw.contains("PlainTokenShouldNotLeak"));
        assert!(!resp.to_string().contains("PlainPasswordShouldNotLeak"));

        runtime.lock();
        let _ = std::fs::remove_dir_all(&dir);
    }
