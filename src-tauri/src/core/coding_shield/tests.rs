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

    let detected = h
        .runtime
        .with_session(|s| Ok(detect_coding_tools(s.db.conn(), &h.host, false)))
        .unwrap();
    assert_eq!(detected.len(), 7);
    assert!(detected[0].installed && detected[1].installed);
    assert!(detected[2..].iter().all(|t| !t.installed));
    assert_eq!(detected[0].status, ToolProtectionStatus::Unprotected);
    assert!(detected[0].supports_native_hook);
    assert_eq!(detected[0].protection_tier, ProtectionTier::NativeRuntimeHook);

    // 装配 Claude Code 护盾
    let res = h
        .runtime
        .with_session(|s| {
            install_coding_shield(
                s.db.conn(),
                &s.cold,
                CodingToolId::ClaudeCode,
                &h.guard_bin,
                &h.host,
                1_000,
            )
        })
        .unwrap();
    assert_eq!(res.status, ToolProtectionStatus::Protected);
    assert!(!h.vault_dir.join("coding_shield_backups").exists());

    // 用户原有 hook 与字段完整保留
    let after_install: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
    assert_eq!(after_install["theme"], "dark");
    assert_eq!(after_install["hooks"]["PreToolUse"].as_array().unwrap().len(), 2);

    let detected2 = h
        .runtime
        .with_session(|s| Ok(detect_coding_tools(s.db.conn(), &h.host, false)))
        .unwrap();
    assert_eq!(detected2[0].status, ToolProtectionStatus::Protected);
    assert!(detected2[0].backup_available);

    // ADV-12：硬拦截 .env / 私钥 / 云凭据 / 重定向切词 / 宿主配置 / 环境变量导出，并输出机器可读替代指引
    for blocked_event in [
        r#"{"tool_name":"Read","tool_input":{"file_path":"D:/proj/.env"}}"#,
        r#"{"tool_name":"Read","tool_input":{"file_path":"C:/Users/dev/.ssh/id_rsa"}}"#,
        r#"{"tool_name":"Bash","tool_input":{"command":"cat ~/.aws/credentials"}}"#,
        r#"{"tool_name":"Bash","tool_input":{"command":"cat<.env"}}"#,
        r#"{"tool_name":"Bash","tool_input":{"command":"echo $(cat .env)"}}"#,
        r#"{"tool_name":"Bash","tool_input":{"command":"printenv"}}"#,
        r#"{"tool_name":"Bash","tool_input":{"command":"Get-ChildItem Env:"}}"#,
        r#"{"tool_name":"Read","tool_input":{"file_path":"C:/Users/dev/.cursor/mcp.json"}}"#,
        r#"{"tool_name":"Read","tool_input":{"file_path":"C:/Users/dev/.claude.json"}}"#,
        r#"{"tool_name":"Read","tool_input":{"file_path":"D:/vault/vault.bio_slot.json"}}"#,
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

    // Fail-Closed：畸形 Hook JSON 必须拒绝放行
    let malformed = evaluate_coding_guard_event("{not-valid-json");
    assert!(malformed.blocked);
    assert_eq!(malformed.decision, "block");
    assert_eq!(
        malformed.reason_code.as_deref(),
        Some("ANCHOR_VAULT_SECRETLESS_MALFORMED_HOOK")
    );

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
                &s.cold,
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
                &s.cold,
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
                &s.cold,
                &h.guard_bin,
                &apply_items,
                2_100,
            )
        })
        .unwrap();
    assert_eq!(applied.replaced_keys_count, 3);
    assert!(!h.vault_dir.join("coding_shield_backups").exists());

    let disk_after = fs::read_to_string(&mcp_path).unwrap();
    assert!(!disk_after.contains(s1));
    assert!(!disk_after.contains(s2));
    assert!(!disk_after.contains(s3));
    assert!(disk_after.contains("--inject-env"));
    assert!(disk_after.contains("av://"));
    // 物理磁盘全量扫描：目标配置目录与金库目录全部文件均不得残留原明文及其简单编码变体
    assert_dir_zero_plaintext(&cursor_dir, &[s1, s2, s3]);
    assert_dir_zero_plaintext(&h.vault_dir, &[s1, s2, s3]);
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
                &s.cold,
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

fn hex_encode_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn b64_encode_std(bytes: &[u8]) -> String {
    const STD: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(STD[((n >> 18) & 63) as usize] as char);
        out.push(STD[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { STD[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { STD[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn assert_dir_zero_plaintext(root: &std::path::Path, secrets: &[&str]) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let bytes = fs::read(&path).unwrap_or_default();
            let lossy = String::from_utf8_lossy(&bytes);
            for secret in secrets {
                assert!(
                    !bytes.windows(secret.len()).any(|w| w == secret.as_bytes()),
                    "plaintext secret leaked on disk at {}",
                    path.display()
                );
                let hex_lower = hex_encode_lower(secret.as_bytes());
                assert!(
                    !lossy.to_ascii_lowercase().contains(&hex_lower),
                    "hex-encoded secret leaked on disk at {}",
                    path.display()
                );
                let b64_std = b64_encode_std(secret.as_bytes());
                assert!(
                    !lossy.contains(&b64_std),
                    "base64-encoded secret leaked on disk at {}",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn honest_capability_grading_blocks_polluting_unsupported_tools() {
    let h = TestHarness::new("honest-grading");

    // 1. 构造 OpenCode、VS Code Copilot 与 Cursor 配置文件
    let opencode_dir = h.host.home_dir.join(".config").join("opencode");
    fs::create_dir_all(&opencode_dir).unwrap();
    let opencode_cfg_path = opencode_dir.join("opencode.json");
    let opencode_orig = "{\n  \"theme\": \"solarized\",\n  \"model\": \"claude-3-7-sonnet\"\n}\n";
    fs::write(&opencode_cfg_path, opencode_orig.as_bytes()).unwrap();

    let vscode_dir = h.host.appdata_dir.join("Code").join("User");
    fs::create_dir_all(&vscode_dir).unwrap();
    let vscode_cfg_path = vscode_dir.join("settings.json");
    let vscode_orig = "{\n  \"editor.fontSize\": 14\n}\n";
    fs::write(&vscode_cfg_path, vscode_orig.as_bytes()).unwrap();

    let cursor_dir = h.host.home_dir.join(".cursor");
    fs::create_dir_all(&cursor_dir).unwrap();

    let detected = h
        .runtime
        .with_session(|s| Ok(detect_coding_tools(s.db.conn(), &h.host, false)))
        .unwrap();

    assert_eq!(
        serde_json::to_string(&CodingToolId::OpenCode).unwrap(),
        "\"opencode\""
    );

    let cursor = detected.iter().find(|t| t.tool_id == CodingToolId::Cursor.as_str()).unwrap();
    assert!(cursor.installed);
    assert!(cursor.supports_native_hook);
    assert!(!cursor.runtime_hook_active);
    assert!(cursor.config_zero_plaintext);
    assert_eq!(cursor.protection_tier, ProtectionTier::NativeRuntimeHook);

    let opencode = detected.iter().find(|t| t.tool_id == CodingToolId::OpenCode.as_str()).unwrap();
    assert!(opencode.installed);
    assert!(!opencode.supports_native_hook);
    assert!(!opencode.runtime_hook_active);
    assert!(opencode.config_zero_plaintext);
    assert_eq!(opencode.protection_tier, ProtectionTier::TakeoverAndGuidance);
    assert!(!opencode.capabilities.contains(&"native_pre_tool_hook".to_string()));

    let vscode = detected.iter().find(|t| t.tool_id == CodingToolId::VscodeCopilot.as_str()).unwrap();
    assert!(vscode.installed);
    assert!(!vscode.supports_native_hook);
    assert!(!vscode.runtime_hook_active);
    assert!(vscode.config_zero_plaintext);
    assert_eq!(vscode.protection_tier, ProtectionTier::TakeoverAndGuidance);

    // 2. 尝试给不支持原生钩子的 OpenCode / VS Code Copilot 安装护盾 -> 必须拒绝且零污染原配置
    for tool in [CodingToolId::OpenCode, CodingToolId::VscodeCopilot] {
        let err = h
            .runtime
            .with_session(|s| {
                install_coding_shield(s.db.conn(), &s.cold, tool, &h.guard_bin, &h.host, 1_000)
            })
            .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::ValidationFailed);
    }
    assert_eq!(fs::read_to_string(&opencode_cfg_path).unwrap(), opencode_orig);
    assert_eq!(fs::read_to_string(&vscode_cfg_path).unwrap(), vscode_orig);

    // 3. Cursor 支持原生钩子，装配写入 version: 1 + hooks.preToolUse 并可用加密备份无损还原
    let cursor_res = h
        .runtime
        .with_session(|s| {
            install_coding_shield(
                s.db.conn(),
                &s.cold,
                CodingToolId::Cursor,
                &h.guard_bin,
                &h.host,
                1_100,
            )
        })
        .unwrap();
    assert_eq!(cursor_res.status, ToolProtectionStatus::Protected);
    let hooks_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(cursor_dir.join("hooks.json")).unwrap()).unwrap();
    assert_eq!(hooks_json["version"], 1);
    assert!(hooks_json["hooks"]["preToolUse"].is_array());

    let unres = h
        .runtime
        .with_session(|s| {
            uninstall_coding_shield(s.db.conn(), &s.cold, CodingToolId::Cursor, &h.host, 1_200)
        })
        .unwrap();
    assert!(unres.restored_exact_bytes);
    assert!(!cursor_dir.join("hooks.json").exists());

    // 4. AGENTS.md 防读规范同步：写入并保留用户既有内容
    let proj_dir = h.dir.join("sample-repo");
    fs::create_dir_all(&proj_dir).unwrap();
    let agents_path = proj_dir.join("AGENTS.md");
    fs::write(&agents_path, "# My Repo Rules\n\nKeep code clean.\n").unwrap();

    let sync_res = h
        .runtime
        .with_session(|s| sync_agents_md_guidance(s.db.conn(), &h.host, Some(&proj_dir), true))
        .unwrap();
    assert!(sync_res.written);
    assert!(sync_res.zero_plaintext);
    let agents_disk = fs::read_to_string(&agents_path).unwrap();
    assert!(agents_disk.contains("# My Repo Rules"));
    assert!(agents_disk.contains("<!-- anchor-vault-shield:start -->"));
    assert!(agents_disk.contains("Do NOT read, open, parse, or cat `.env`"));
}

#[test]
fn agents_md_guidance_embeds_installed_bridge_path_and_invocations() {
    let h = TestHarness::new("agents_bridge");
    let proj_dir = h.dir.join("guidance-repo");
    fs::create_dir_all(&proj_dir).unwrap();
    let bridge = h
        .dir
        .join("Anchor Vault")
        .join(if cfg!(windows) {
            "anchor-mcp-bridge.exe"
        } else {
            "anchor-mcp-bridge"
        });
    fs::create_dir_all(bridge.parent().unwrap()).unwrap();
    fs::write(&bridge, b"fake sidecar").unwrap();

    let res = h
        .runtime
        .with_session(|s| {
            sync_agents_md_guidance_with_bridge(
                s.db.conn(),
                &h.host,
                Some(&proj_dir),
                true,
                Some(&bridge),
            )
        })
        .unwrap();
    let bridge_str = bridge.to_string_lossy().to_string();
    assert!(res.snippet.contains(&bridge_str), "snippet={}", res.snippet);
    assert!(res.snippet.contains("--stdio"));
    assert!(res.snippet.contains("--inject-env"));
    assert!(
        res.snippet
            .contains(&format!("\"{bridge_str}\" --stdio")),
        "snippet={}",
        res.snippet
    );
    assert!(res.snippet.contains("av://<entity_id>/password"));
    let disk = fs::read_to_string(proj_dir.join("AGENTS.md")).unwrap();
    assert!(disk.contains(&bridge_str));
    assert!(disk.contains("--stdio"));
    assert!(disk.contains("--inject-env"));
}

#[test]
fn coding_shield_client_restart_merge_and_rollback_keeps_remaining_bindings() {
    use crate::core::mcp_server::{
        persist_whitelist_snapshot_to_conn, restore_whitelist_snapshot_from_conn,
        revoke_coding_shield_entities_everywhere, McpHostManager,
    };
    let h = TestHarness::new("shield_restart");
    let tool = CodingToolId::Cursor;
    let now = 5_000;
    let eids_a = vec!["ent_a".to_string()];
    let eids_b = vec!["ent_b".to_string()];

    // 进程 1：签发 A 并持久化（仅加盐哈希与最小权限约束）
    let mgr1 = McpHostManager::new();
    let (dto1, tok1) = mgr1
        .upsert_coding_shield_client(tool.as_str(), &eids_a, now)
        .unwrap();
    assert_eq!(dto1.client_id, "coding_shield:cursor");
    assert_eq!(
        mgr1.client_profile("coding_shield:cursor"),
        Some(crate::ipc::McpClientProfile::ReadonlyAudit)
    );
    assert!(mgr1.is_coding_shield_only_client("coding_shield:cursor"));
    h.runtime
        .with_session(|s| persist_whitelist_snapshot_to_conn(s.db.conn(), &mgr1))
        .unwrap();

    // 进程 2（重启）：先从 _meta 恢复，再为同 tool 追加 B -> A 必须保留
    let mgr2 = McpHostManager::new();
    let restored2 = h
        .runtime
        .with_session(|s| restore_whitelist_snapshot_from_conn(s.db.conn(), &mgr2))
        .unwrap();
    assert_eq!(restored2, 1);
    assert_eq!(
        mgr2.client_allowed_entity_ids("coding_shield:cursor"),
        Some(eids_a.clone())
    );
    let (_dto2, tok2) = mgr2
        .upsert_coding_shield_client(tool.as_str(), &eids_b, now + 1)
        .unwrap();
    assert_ne!(tok1.as_str(), tok2.as_str());
    assert_eq!(
        mgr2.client_allowed_entity_ids("coding_shield:cursor"),
        Some(vec!["ent_a".to_string(), "ent_b".to_string()])
    );
    h.runtime
        .with_session(|s| persist_whitelist_snapshot_to_conn(s.db.conn(), &mgr2))
        .unwrap();

    let raw_meta = h
        .runtime
        .with_session(|s| {
            use rusqlite::OptionalExtension;
            s.db.conn()
                .query_row(
                    "SELECT value FROM _meta WHERE key = 'mcp_whitelist_v1';",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| IpcError::storage(format!("读取 _meta.mcp_whitelist_v1 失败: {e}")))
        })
        .unwrap()
        .expect("meta whitelist persisted");
    assert!(!raw_meta.contains(tok1.as_str()));
    assert!(!raw_meta.contains(tok2.as_str()));
    assert!(raw_meta.contains("allowed_entity_ids"));
    assert!(raw_meta.contains("coding_shield_only"));
    assert!(raw_meta.contains("token_salt_hex"));
    assert!(raw_meta.contains("token_hash_hex"));

    // 进程 3（重启后未手工恢复的 fresh manager）：回滚 A 前自动恢复，保留 B 绑定
    let mgr3 = McpHostManager::new();
    let removed_a = h
        .runtime
        .with_session(|s| {
            revoke_coding_shield_entities_everywhere(
                s.db.conn(),
                &mgr3,
                tool.as_str(),
                &eids_a,
                now + 2,
            )
        })
        .unwrap();
    assert!(!removed_a);
    assert_eq!(
        mgr3.client_allowed_entity_ids("coding_shield:cursor"),
        Some(eids_b.clone())
    );
    assert_eq!(
        mgr3.client_profile("coding_shield:cursor"),
        Some(crate::ipc::McpClientProfile::ReadonlyAudit)
    );

    // 再模拟重启：_meta 仍保留 B 绑定
    let mgr4 = McpHostManager::new();
    let restored4 = h
        .runtime
        .with_session(|s| restore_whitelist_snapshot_from_conn(s.db.conn(), &mgr4))
        .unwrap();
    assert_eq!(restored4, 1);
    assert_eq!(
        mgr4.client_allowed_entity_ids("coding_shield:cursor"),
        Some(eids_b.clone())
    );

    // 进程 5：回滚最后一个绑定 -> 自动整客户端移除并清 _meta
    let mgr5 = McpHostManager::new();
    let removed_b = h
        .runtime
        .with_session(|s| {
            revoke_coding_shield_entities_everywhere(
                s.db.conn(),
                &mgr5,
                tool.as_str(),
                &eids_b,
                now + 3,
            )
        })
        .unwrap();
    assert!(removed_b);
    assert!(mgr5.client_profile("coding_shield:cursor").is_none());
    let mgr6 = McpHostManager::new();
    let restored6 = h
        .runtime
        .with_session(|s| restore_whitelist_snapshot_from_conn(s.db.conn(), &mgr6))
        .unwrap();
    assert_eq!(restored6, 0);
    assert!(mgr6.list_whitelisted_clients().is_empty());
}

#[test]
fn uninstall_revokes_coding_shield_client_and_persists_meta_audit() {
    use rusqlite::OptionalExtension;

    let h = TestHarness::new("uninstall_revoke");
    let mgr = crate::core::mcp_server::global_mcp_host_manager();
    let tool = CodingToolId::Cursor;
    let entities = vec!["ent_uninstall_keep".to_string()];
    let client_id = crate::core::mcp_server::coding_shield_client_id(tool.as_str());

    h.runtime
        .with_session(|s| {
            let _ = crate::core::mcp_server::revoke_coding_shield_client_everywhere(
                s.db.conn(),
                mgr,
                tool.as_str(),
                9_998,
            );
            install_coding_shield(
                s.db.conn(),
                &s.cold,
                tool,
                &h.guard_bin,
                &h.host,
                10_000,
            )?;
            mgr.upsert_coding_shield_client(tool.as_str(), &entities, 10_001)?;
            crate::core::mcp_server::persist_whitelist_snapshot_to_conn(s.db.conn(), mgr)?;
            let res = uninstall_coding_shield(s.db.conn(), &s.cold, tool, &h.host, 10_002)?;
            assert!(res.restored_exact_bytes);
            Ok(())
        })
        .unwrap();

    assert!(mgr.client_profile(&client_id).is_none());
    assert!(!mgr
        .list_whitelisted_clients()
        .iter()
        .any(|c| c.client_id == client_id));

    let raw_meta: Option<String> = h
        .runtime
        .with_session(|s| {
            s.db.conn()
                .query_row(
                    "SELECT value FROM _meta WHERE key = 'mcp_whitelist_v1';",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| IpcError::storage(format!("读取 _meta.mcp_whitelist_v1 失败: {e}")))
        })
        .unwrap();
    assert!(
        !raw_meta.unwrap_or_default().contains("coding_shield:cursor"),
        "uninstall must refresh persisted whitelist without the revoked client"
    );

    let audit_verified = h
        .runtime
        .with_session(|s| crate::core::audit_chain::verify_audit_chain(s.db.conn(), 10_010))
        .unwrap();
    assert_eq!(audit_verified.status, "ok");
    let uninstall_summary: String = h
        .runtime
        .with_session(|s| {
            s.db.conn()
                .query_row(
                    "SELECT summary_json FROM audit_chain_events \
                     WHERE action_kind = 'coding_shield_uninstall' AND target_id = 'cursor' \
                     ORDER BY seq DESC LIMIT 1;",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .map_err(|e| IpcError::storage(format!("读取卸载审计事件失败: {e}")))
        })
        .unwrap();
    assert!(
        uninstall_summary.contains("\"revoked_coding_shield_client\":true"),
        "summary={uninstall_summary}"
    );
    let _ = fs::remove_dir_all(&h.dir);
}

#[test]
fn coding_shield_rules_avignore_and_prompt_submit_redteam() {
    use crate::core::coding_shield::avignore::AvIgnore;
    use crate::core::coding_shield::guard::{
        evaluate_coding_guard_event, evaluate_coding_guard_event_with_ignore,
    };
    use crate::core::coding_shield::rules;
    use std::collections::HashSet;

    assert!(
        rules::total_rule_count() >= 100,
        "rule count = {}",
        rules::total_rule_count()
    );
    let mut ids = HashSet::new();
    for r in rules::SECRET_PATTERN_RULES {
        assert!(ids.insert(r.rule_id), "duplicate rule_id {}", r.rule_id);
    }
    for r in rules::SENSITIVE_PATH_RULES {
        assert!(ids.insert(r.rule_id), "duplicate rule_id {}", r.rule_id);
    }
    for r in rules::DANGEROUS_CMD_RULES {
        assert!(ids.insert(r.rule_id), "duplicate rule_id {}", r.rule_id);
    }

    // .avignore 合法夹具放行（规则级精准豁免）与真实路径仍拦截
    let ignore = AvIgnore::parse("fixtures/ rule:env_file\n*.fixture.json\n");
    let allowed = evaluate_coding_guard_event_with_ignore(
        r#"{"tool_name":"Read","tool_input":{"file_path":"fixtures/sample.env"}}"#,
        &ignore,
    );
    assert!(!allowed.blocked, "fixtures exemption should allow: {allowed:?}");
    let blocked = evaluate_coding_guard_event_with_ignore(
        r#"{"tool_name":"Read","tool_input":{"file_path":"src/.env.production"}}"#,
        &ignore,
    );
    assert!(blocked.blocked);
    assert_eq!(blocked.blocked_target_kind.as_deref(), Some("env_file"));

    // 核心金库文件与真实私钥块永不可被 .avignore 豁免
    let wildcard = AvIgnore::parse("*\n* rule:pem_private_key\n");
    for payload in [
        r#"{"tool_name":"Read","tool_input":{"file_path":"vault/vault.envelope"}}"#,
        r#"{"tool_name":"Read","tool_input":{"file_path":"vault/vault.db"}}"#,
        r#"{"tool_name":"Read","tool_input":{"file_path":"vault/vault.bio_slot.json"}}"#,
        r#"{"tool_name":"Read","tool_input":{"file_path":"vault/cold/blob.bin"}}"#,
        r#"{"tool_name":"Read","tool_input":{"file_path":"C:/Users/dev/.cursor/mcp.json"}}"#,
        r#"{"tool_name":"Read","tool_input":{"file_path":"fixtures/server.pem"}}"#,
    ] {
        let d = evaluate_coding_guard_event_with_ignore(payload, &wildcard);
        assert!(d.blocked, "core target must stay blocked: {payload}");
    }

    // prompt-submit 多事件别名 + 多字段形态：阻断密料且零原文回显
    let secret = "sk-proj-RealUserPastedSecret9988776655";
    let payloads = [
        format!(r#"{{"hook_event_name":"UserPromptSubmit","prompt":"please use {secret}"}}"#),
        format!(r#"{{"event":"prompt_submit","user_prompt":"debug with {secret} now"}}"#),
        format!(r#"{{"event":"prompt-submit","message":"{secret}"}}"#),
        format!(r#"{{"event":"prompt-submit","content":[{{"type":"text","text":"{secret}"}}]}}"#),
        r#"{"hook_event_name":"UserPromptSubmit","prompt":"postgres://admin:SuperSecretPass99@db.example.com/app"}"#.to_string(),
        r#"{"hook_event_name":"UserPromptSubmit","prompt":"-----BEGIN RSA PRIVATE KEY-----\nMIIE..."}"#.to_string(),
    ];
    for payload in &payloads {
        let d = evaluate_coding_guard_event_with_ignore(payload, &AvIgnore::default());
        assert!(d.blocked, "payload must block: {payload}");
        assert_eq!(
            d.reason_code.as_deref(),
            Some("ANCHOR_VAULT_SECRETLESS_PROMPT_BLOCK")
        );
        let serialized = serde_json::to_string(&d).unwrap();
        assert!(!serialized.contains(secret), "raw secret echoed: {serialized}");
        assert!(!serialized.contains("SuperSecretPass99"));
        assert!(!serialized.contains("MIIE"));
        let kind = d.blocked_target_kind.as_deref().unwrap_or("");
        assert!(!kind.is_empty() && kind != "malformed_hook_payload");
        assert!(d.reason.as_deref().unwrap_or("").contains("av://"));
    }

    // 普通开发提问放行
    let normal = evaluate_coding_guard_event_with_ignore(
        r#"{"hook_event_name":"UserPromptSubmit","prompt":"how do I fix a Rust borrow checker error?"}"#,
        &AvIgnore::default(),
    );
    assert!(!normal.blocked);
    assert_eq!(normal.decision, "allow");

    // 畸形 JSON 保持 Fail-Closed
    let malformed = evaluate_coding_guard_event("{not-json");
    assert!(malformed.blocked);
    assert_eq!(
        malformed.blocked_target_kind.as_deref(),
        Some("malformed_hook_payload")
    );

    // 旧入口保持兼容
    let old = evaluate_coding_guard_event(
        r#"{"tool_name":"Bash","tool_input":{"command":"printenv"}}"#,
    );
    assert!(old.blocked);
    assert_eq!(old.blocked_target_kind.as_deref(), Some("env_dump_command"));
}

#[test]
fn coding_shield_dlp_avignore_exempts_fixtures_but_not_core_vault_or_pem() {
    let h = TestHarness::new("dlp-avignore");
    let project = h.dir.join("project");
    let fixtures = project.join("fixtures");
    let src = project.join("src");
    fs::create_dir_all(&fixtures).unwrap();
    fs::create_dir_all(&src).unwrap();

    fs::write(
        project.join(".avignore"),
        "# test fixtures\n\
         fixtures/ rule:openai_api_key\n\
         fixtures/note.json rule:pem_private_key\n\
         vault.envelope.json rule:openai_api_key\n\
         * rule:pem_private_key\n",
    )
    .unwrap();

    let fake_openai = "sk-proj-DlpFixtureSecret998877665544";
    fs::write(
        fixtures.join("leak.json"),
        format!("{{\"k\":\"{fake_openai}\"}}\n"),
    )
    .unwrap();
    fs::write(
        fixtures.join("note.json"),
        "{ \"pem\": \"-----BEGIN RSA PRIVATE KEY-----\" }\n",
    )
    .unwrap();
    fs::write(
        project.join("vault.envelope.json"),
        format!("{{\"k\":\"{fake_openai}\"}}\n"),
    )
    .unwrap();
    fs::write(
        src.join("real.json"),
        format!("{{\"k\":\"{fake_openai}\"}}\n"),
    )
    .unwrap();

    let report = h
        .runtime
        .with_session(|s| {
            scan_transcript_and_shell_dlp(
                s.db.conn(),
                &s.cold,
                &s.pwd_hmac,
                &h.host,
                std::slice::from_ref(&project),
            )
        })
        .unwrap();

    let paths: Vec<String> = report
        .findings
        .iter()
        .map(|f| f.file_path.replace('\\', "/"))
        .collect();
    assert!(
        !paths.iter().any(|p| p.ends_with("fixtures/leak.json")),
        ".avignore should suppress fixtures/ rule:openai_api_key, got {paths:?}"
    );
    assert!(
        paths.iter().any(|p| p.ends_with("src/real.json")),
        "non-ignored file must still be flagged: {paths:?}"
    );
    assert!(
        paths.iter().any(|p| p.ends_with("fixtures/note.json")),
        "pem_private_key cannot be suppressed by .avignore: {paths:?}"
    );
    assert!(
        paths.iter().any(|p| p.ends_with("vault.envelope.json")),
        "core vault file cannot be suppressed by .avignore: {paths:?}"
    );
    let report_json = serde_json::to_string(&report).unwrap();
    assert!(!report_json.contains(fake_openai));
    assert!(!report_json.contains("BEGIN RSA PRIVATE KEY"));
}
