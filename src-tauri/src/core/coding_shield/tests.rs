use std::fs;
use std::path::PathBuf;

use crate::core::audit_chain;
use crate::core::entities::{
    EntityAttributes, PlatformAccountAttributes, SecretKind, SecretRef, ServiceType,
};
use crate::core::staging;
use crate::core::storage::keys::VaultKeys;
use crate::core::storage::sqlcipher::repo;
use crate::ipc::{
    IpcErrorCode, ResolveStagingAction, ResolveStagingRequest, StagingSource, UpsertEntityRequest,
};
use crate::runtime::VaultRuntime;

use super::*;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "av-r53-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct TestHarness {
    dir: PathBuf,
    vault_dir: PathBuf,
    host: CodingHostPaths,
    runtime: VaultRuntime,
    guard_bin: PathBuf,
}

impl TestHarness {
    fn new(tag: &str) -> Self {
        let dir = temp_dir(tag);
        let vault_dir = dir.join("vault");
        fs::create_dir_all(&vault_dir).unwrap();
        let keys = VaultKeys::load_or_create_dev(&vault_dir).unwrap();
        let runtime = VaultRuntime::open_dev(&vault_dir, keys).unwrap();

        let home_dir = dir.join("home");
        let appdata_dir = dir.join("appdata");
        let local_appdata_dir = dir.join("localappdata");
        fs::create_dir_all(&home_dir).unwrap();
        fs::create_dir_all(&appdata_dir).unwrap();
        fs::create_dir_all(&local_appdata_dir).unwrap();

        let guard_bin = dir.join("anchor-mcp-bridge.exe");
        fs::write(&guard_bin, b"stub-guard").unwrap();

        Self {
            dir,
            vault_dir,
            host: CodingHostPaths {
                home_dir,
                appdata_dir,
                local_appdata_dir,
            },
            runtime,
            guard_bin,
        }
    }
}

impl Drop for TestHarness {
    fn drop(&mut self) {
        self.runtime.lock();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn adv12_detect_install_guard_block_and_lossless_uninstall() {
    let h = TestHarness::new("adv12");

    // 仅创建 Claude Code 与 Cursor 目录，其余 5 款未安装工具绝不虚报为已安装
    let claude_dir = h.host.home_dir.join(".claude");
    let cursor_dir = h.host.home_dir.join(".cursor");
    fs::create_dir_all(&claude_dir).unwrap();
    fs::create_dir_all(&cursor_dir).unwrap();

    let orig_settings = serde_json::json!({
        "theme": "dark",
        "hooks": {
            "PreToolUse": [
                { "matcher": "Write", "hooks": [{ "type": "command", "command": "echo user-hook" }] }
            ]
        }
    });
    let orig_bytes = format!("{}\n", serde_json::to_string_pretty(&orig_settings).unwrap());
    let settings_path = claude_dir.join("settings.json");
    fs::write(&settings_path, orig_bytes.as_bytes()).unwrap();

    let detected = detect_coding_tools(&h.vault_dir, &h.host, false);
    assert_eq!(detected.len(), 7);
    assert!(detected[0].installed && detected[1].installed);
    assert!(detected[2..].iter().all(|t| !t.installed));
    assert_eq!(detected[0].status, ToolProtectionStatus::Unprotected);

    // 装配 Claude Code 护盾
    let res = h
        .runtime
        .with_session(|s| {
            install_coding_shield(
                s.db.conn(),
                &h.vault_dir,
                CodingToolId::ClaudeCode,
                &h.guard_bin,
                &h.host,
                1_000,
            )
        })
        .unwrap();
    assert_eq!(res.status, ToolProtectionStatus::Protected);

    // 用户原有 hook 与字段完整保留
    let after_install: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
    assert_eq!(after_install["theme"], "dark");
    assert_eq!(after_install["hooks"]["PreToolUse"].as_array().unwrap().len(), 2);

    let detected2 = detect_coding_tools(&h.vault_dir, &h.host, false);
    assert_eq!(detected2[0].status, ToolProtectionStatus::Protected);
    assert!(detected2[0].backup_available);

    // ADV-12：硬拦截 .env / 私钥 / 云凭据，并输出机器可读替代指引
    for blocked_event in [
        r#"{"tool_name":"Read","tool_input":{"file_path":"D:/proj/.env"}}"#,
        r#"{"tool_name":"Read","tool_input":{"file_path":"C:/Users/dev/.ssh/id_rsa"}}"#,
        r#"{"tool_name":"Bash","tool_input":{"command":"cat ~/.aws/credentials"}}"#,
    ] {
        let dec = evaluate_coding_guard_event(blocked_event);
        assert!(dec.blocked, "must block: {blocked_event}");
        assert_eq!(dec.decision, "block");
        assert_eq!(
            dec.reason_code.as_deref(),
            Some("ANCHOR_VAULT_SECRETLESS_BLOCK")
        );
        let rem = dec.remediation.expect("remediation required");
        assert!(rem.suggested_tools.contains(&"vault.query".to_string()));
        assert!(rem.suggested_tools.contains(&"exec.cli".to_string()));
        assert_eq!(rem.pointer_format, "av://<entity_id>/<field>");
    }

    // 放行安全模板与源码
    for allowed_event in [
        r#"{"tool_name":"Read","tool_input":{"file_path":"D:/proj/.env.example"}}"#,
        r#"{"tool_name":"Read","tool_input":{"file_path":"C:/Users/dev/.ssh/id_ed25519.pub"}}"#,
        r#"{"tool_name":"Read","tool_input":{"file_path":"D:/proj/src/main.rs"}}"#,
    ] {
        let dec = evaluate_coding_guard_event(allowed_event);
        assert!(!dec.blocked, "must allow: {allowed_event}");
    }

    h.runtime
        .with_session(|s| {
            record_guard_intercept_audit(s.db.conn(), "claude_code", "env_file", 1_100)
        })
        .unwrap();

    // 一键卸载并 100% 字节级还原
    let unres = h
        .runtime
        .with_session(|s| {
            uninstall_coding_shield(
                s.db.conn(),
                &h.vault_dir,
                CodingToolId::ClaudeCode,
                &h.host,
                1_200,
            )
        })
        .unwrap();
    assert!(unres.restored_exact_bytes);
    assert_eq!(fs::read(&settings_path).unwrap(), orig_bytes.as_bytes());

    let integrity = h
        .runtime
        .with_session(|s| audit_chain::verify_audit_chain(s.db.conn(), 1_300))
        .unwrap();
    assert_eq!(integrity.status, "ok");
    assert_eq!(integrity.checked_count, 3);
}

#[test]
fn config_takeover_three_keys_staging_nhi_rewrite_and_rollback() {
    let h = TestHarness::new("takeover");
    let cursor_dir = h.host.home_dir.join(".cursor");
    fs::create_dir_all(&cursor_dir).unwrap();
    let mcp_path = cursor_dir.join("mcp.json");

    let s1 = "sk-proj-TestOpenAIKey1234567890abcd";
    let s2 = "sk-ant-TestAnthropicKey1234567890ab";
    let s3 = "ghp_TestGitHubPat1234567890abcdef1234";

    let orig_mcp = serde_json::json!({
        "mcpServers": {
            "llm-tools": {
                "command": "npx",
                "args": ["-y", "@acme/llm-mcp"],
                "env": {
                    "OPENAI_API_KEY": s1,
                    "ANTHROPIC_API_KEY": s2
                }
            },
            "github": {
                "command": "node",
                "args": ["gh-mcp.js"],
                "env": {
                    "GITHUB_TOKEN": s3
                }
            }
        }
    });
    let orig_bytes = format!("{}\n", serde_json::to_string_pretty(&orig_mcp).unwrap());
    fs::write(&mcp_path, orig_bytes.as_bytes()).unwrap();

    // 1. 扫描 3 处明文配置，预览严格脱敏
    let findings = h
        .runtime
        .with_session(|s| Ok(scan_plaintext_configs(&s.pwd_hmac, &h.host, &[])))
        .unwrap();
    assert_eq!(findings.len(), 3);
    for f in &findings {
        assert!(!f.masked_preview.contains(s1));
        assert!(!f.masked_preview.contains(s2));
        assert!(!f.masked_preview.contains(s3));
    }

    // 2. 送入「待审变更」队列，source 为 coding_shield
    let staged = h
        .runtime
        .with_session(|s| {
            stage_config_takeover_proposals(
                &s.db,
                &s.cold,
                &s.pwd_hmac,
                &h.host,
                &[],
                &[],
            )
        })
        .unwrap();
    assert_eq!(staged.staged_count, 3);
    assert!(staged.proposal_id.is_some());

    // 未批准前强行改写必须被拒
    let unapproved_err = h
        .runtime
        .with_session(|s| {
            apply_config_takeover_rewrite(
                s.db.conn(),
                &h.vault_dir,
                &h.guard_bin,
                &[ApplyTakeoverItem {
                    config_path: mcp_path.to_string_lossy().to_string(),
                    json_pointer: findings[0].json_pointer.clone(),
                    key_name: findings[0].key_name.clone(),
                    entity_id: "ent_nonexistent".to_string(),
                    server_name: findings[0].server_name.clone(),
                }],
                2_000,
            )
        })
        .unwrap_err();
    assert_eq!(unapproved_err.code, IpcErrorCode::ValidationFailed);

    // 3. 人工批准全部 3 个待审提案 -> 自动写入实体并归档 machine_identities
    let mut apply_items = Vec::new();
    for (idx, pid) in staged.staged_proposal_ids.iter().enumerate() {
        let resp = h
            .runtime
            .with_session(|s| {
                staging::resolve_staging_proposal_with_pwd_hmac(
                    &s.db,
                    &s.cold,
                    Some(&s.pwd_hmac),
                    &ResolveStagingRequest {
                        proposal_id: pid.clone(),
                        action: ResolveStagingAction::Approve,
                        expected_target_revision: None,
                        selection: None,
                        conflict_resolutions: Vec::new(),
                        note: Some("approve coding shield takeover".to_string()),
                        resolved_by: None,
                    },
                )
            })
            .unwrap();
        assert_eq!(resp.proposal.source, StagingSource::CodingShield);
        let eid = resp.applied_entity_ids[0].clone();
        let f = &findings[idx];
        apply_items.push(ApplyTakeoverItem {
            config_path: f.config_path.clone(),
            json_pointer: f.json_pointer.clone(),
            key_name: f.key_name.clone(),
            entity_id: eid,
            server_name: f.server_name.clone(),
        });
    }

    let nhis = h
        .runtime
        .with_session(|s| audit_chain::list_machine_identities(s.db.conn()))
        .unwrap();
    assert_eq!(nhis.len(), 3);
    assert!(nhis.iter().all(|n| n.status == "active"));

    // 4. 改写磁盘配置为按需内存注入模式 -> 磁盘零明文残留
    let applied = h
        .runtime
        .with_session(|s| {
            apply_config_takeover_rewrite(
                s.db.conn(),
                &h.vault_dir,
                &h.guard_bin,
                &apply_items,
                2_100,
            )
        })
        .unwrap();
    assert_eq!(applied.replaced_keys_count, 3);

    let disk_after = fs::read_to_string(&mcp_path).unwrap();
    assert!(!disk_after.contains(s1));
    assert!(!disk_after.contains(s2));
    assert!(!disk_after.contains(s3));
    assert!(disk_after.contains("--inject-env"));
    assert!(disk_after.contains("av://"));
    let remaining = h
        .runtime
        .with_session(|s| Ok(scan_plaintext_configs(&s.pwd_hmac, &h.host, &[])))
        .unwrap();
    assert_eq!(remaining.len(), 0);

    // 5. 撤回接管 -> 100% 字节级还原
    let rb = h
        .runtime
        .with_session(|s| {
            rollback_config_takeover(
                s.db.conn(),
                &h.vault_dir,
                &mcp_path.to_string_lossy(),
                2_200,
            )
        })
        .unwrap();
    assert!(rb.restored_exact_bytes);
    assert_eq!(fs::read(&mcp_path).unwrap(), orig_bytes.as_bytes());
}

#[test]
fn dlp_scan_zero_plaintext_and_vault_matching() {
    let h = TestHarness::new("dlp");

    // 1. 金库中先存入一条受管 OpenAI 密钥实体
    let managed_secret = "sk-proj-ManagedVaultSecret998877665544";
    let orphan_aws = "AKIAIOSFODNN7EXAMPLE";
    let orphan_pem = "-----BEGIN OPENSSH PRIVATE KEY-----";

    let entity = h
        .runtime
        .with_session(|s| {
            let blob = s
                .cold
                .put(managed_secret.as_bytes(), Some("text/plain"))
                .unwrap();
            repo::upsert_entity(
                &s.db,
                &s.cold,
                &UpsertEntityRequest {
                    id: None,
                    display_name: "Production OpenAI Key".to_string(),
                    region_code: None,
                    group_ids: Vec::new(),
                    status: None,
                    tags: vec!["machine_identity".to_string()],
                    attributes: EntityAttributes::PlatformAccount(PlatformAccountAttributes {
                        platform_name: "openai".to_string(),
                        service_type: ServiceType::DevOps,
                        login_url: None,
                        login_method: None,
                        primary_email_id: None,
                        handle: Some("OPENAI_API_KEY".to_string()),
                        password_ref: Some(SecretRef {
                            kind: SecretKind::Password,
                            cold_blob_id: blob.blob_id,
                            hint: None,
                        }),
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
                        notes: None,
                    }),
                    change_source: None,
                    note: None,
                },
            )
            .map_err(crate::ipc::IpcError::from)
        })
        .unwrap();

    // 2. 构造模拟泄露的对话历史与 PowerShell 终端历史
    let claude_proj = h.host.home_dir.join(".claude").join("projects").join("demo");
    fs::create_dir_all(&claude_proj).unwrap();
    let transcript = claude_proj.join("session.jsonl");
    fs::write(
        &transcript,
        format!(
            "{{\"role\":\"user\",\"content\":\"here is my key {managed_secret}\"}}\n\
             {{\"role\":\"assistant\",\"content\":\"ok\"}}\n"
        ),
    )
    .unwrap();

    let ps_dir = h
        .host
        .appdata_dir
        .join("Microsoft")
        .join("Windows")
        .join("PowerShell")
        .join("PSReadLine");
    fs::create_dir_all(&ps_dir).unwrap();
    let ps_hist = ps_dir.join("ConsoleHost_history.txt");
    fs::write(
        &ps_hist,
        format!(
            "git status\n\
             $env:AWS_ACCESS_KEY_ID=\"{orphan_aws}\"\n\
             echo \"{orphan_pem}\"\n"
        ),
    )
    .unwrap();

    // 3. 执行只读 DLP 巡检
    let report = h
        .runtime
        .with_session(|s| {
            scan_transcript_and_shell_dlp(s.db.conn(), &s.cold, &s.pwd_hmac, &h.host, &[])
        })
        .unwrap();

    assert!(report.elapsed_ms < 10_000);
    assert_eq!(report.scanned_files_count, 2);
    assert_eq!(report.total_findings_count, 3);
    assert_eq!(report.managed_match_count, 1);
    assert_eq!(report.orphan_leak_count, 2);

    let matched = report
        .findings
        .iter()
        .find(|f| f.matched_entity_id.as_deref() == Some(entity.id.as_str()))
        .expect("must match managed entity");
    assert_eq!(matched.match_status, "managed_rotate_recommended");
    assert_eq!(matched.next_action, "rotate_in_vault");
    assert_eq!(matched.line_number, 1);
    assert_eq!(matched.severity, "critical");

    // 4. 零明文二次污染校验：报告 JSON 与审计表绝不含任何泄露明文
    let report_json = serde_json::to_string(&report).unwrap();
    assert!(!report_json.contains(managed_secret));
    assert!(!report_json.contains(orphan_aws));
    assert!(!report_json.contains(orphan_pem));

    let audit_rows = h
        .runtime
        .with_session(|s| audit_chain::list_audit_chain_events(s.db.conn(), 20))
        .unwrap();
    let audit_json = serde_json::to_string(&audit_rows).unwrap();
    assert!(!audit_json.contains(managed_secret));
    assert!(!audit_json.contains(orphan_aws));
    assert!(!audit_json.contains(orphan_pem));
}

#[test]
fn rejected_takeover_tombstone_prevents_reflow_and_lock_gate_blocks() {
    let h = TestHarness::new("tombstone-lock");
    let cursor_dir = h.host.home_dir.join(".cursor");
    fs::create_dir_all(&cursor_dir).unwrap();
    let mcp_path = cursor_dir.join("mcp.json");
    fs::write(
        &mcp_path,
        r#"{"mcpServers":{"demo":{"command":"node","args":["s.js"],"env":{"OPENAI_API_KEY":"sk-proj-RejectedKey1234567890abcd"}}}}"#,
    )
    .unwrap();

    let first = h
        .runtime
        .with_session(|s| {
            stage_config_takeover_proposals(&s.db, &s.cold, &s.pwd_hmac, &h.host, &[], &[])
        })
        .unwrap();
    assert_eq!(first.staged_count, 1);

    h.runtime
        .with_session(|s| {
            staging::resolve_staging_proposal_with_pwd_hmac(
                &s.db,
                &s.cold,
                Some(&s.pwd_hmac),
                &ResolveStagingRequest {
                    proposal_id: first.staged_proposal_ids[0].clone(),
                    action: ResolveStagingAction::Reject,
                    expected_target_revision: None,
                    selection: None,
                    conflict_resolutions: Vec::new(),
                    note: Some("reject takeover".to_string()),
                    resolved_by: None,
                },
            )
        })
        .unwrap();

    // 再次扫描并送审 -> 命中 R5-1 墓碑，绝不重复回流
    let second = h
        .runtime
        .with_session(|s| {
            stage_config_takeover_proposals(&s.db, &s.cold, &s.pwd_hmac, &h.host, &[], &[])
        })
        .unwrap();
    assert_eq!(second.staged_count, 0);
    assert_eq!(second.skipped_tombstoned_ids.len(), 1);
    assert!(second.already_staged);

    // 锁屏硬门禁：锁屏后无法进入 with_session 执行任何读写操作
    h.runtime.lock();
    let lock_err = h.runtime.with_session(|_| Ok(())).unwrap_err();
    assert_eq!(lock_err.code, IpcErrorCode::CryptoLocked);
}
