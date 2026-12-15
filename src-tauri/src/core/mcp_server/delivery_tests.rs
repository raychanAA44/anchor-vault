//! Wave R4-9 · M04 v3.0 原语 3（密料交付）+ 原语 5（多客户端控制面、自发现与锁屏强杀）零信任测试套件。

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use zeroize::Zeroizing;

fn test_b64_encode(bytes: &[u8], url_safe: bool, pad: bool) -> String {
    const STD: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let table = if url_safe { URL } else { STD };
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(table[((n >> 18) & 63) as usize] as char);
        out.push(table[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(table[((n >> 6) & 63) as usize] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(table[(n & 63) as usize] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}

use crate::core::entities::{
    ChangeSource, EmailAttributes, EntityAttributes, PlatformAccountAttributes, RiskStatus,
    SecretKind, SecretRef, ServiceType,
};
use crate::core::mcp_server::blind_exec::{
    execute_blind_command, kill_all_active_children, scrub_secret_four_encodings,
};
use crate::core::mcp_server::http_proxy::{
    assert_host_matches_whitelist, execute_domain_locked_http, execute_http_over_plain_stream,
};
use crate::core::mcp_server::protocol::{
    build_approval_progress_notification, handle_mcp_jsonrpc_line, VaultRuntimeMcpProvider,
};
use crate::core::mcp_server::McpHostManager;
use crate::core::storage::keys::VaultKeys;
use crate::core::storage::sqlcipher::repo;
use crate::core::totp;
use crate::ipc::{IpcErrorCode, McpClientProfile, UpsertEntityRequest};
use crate::runtime::VaultRuntime;

fn open_temp_runtime(tag: &str) -> (std::path::PathBuf, VaultRuntime) {
    let dir = std::env::temp_dir().join(format!(
        "anchor_vault_r49_{tag}_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::create_dir_all(&dir);
    let keys = VaultKeys::load_or_create_dev(&dir).expect("dev keys");
    let runtime = VaultRuntime::open_dev(&dir, keys).expect("open runtime");
    (dir, runtime)
}

#[test]
fn blind_exec_four_encoding_anti_echo_scrubs_raw_base64_url_hex() {
    let secret = "Sk-Test+Secret/2026=!";
    let b64_std = test_b64_encode(secret.as_bytes(), false, true);
    let b64_url = test_b64_encode(secret.as_bytes(), true, false);
    let hex_lower: String = secret.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let hex_upper: String = secret.as_bytes().iter().map(|b| format!("{b:02X}")).collect();
    let url_enc = "Sk-Test%2BSecret%2F2026%3D%21";

    let raw_output = format!(
        "raw={secret}\nb64={b64_std}\nb64u={b64_url}\nurl={url_enc}\nhexl={hex_lower}\nhexu={hex_upper}"
    );
    let (cleaned, count) = scrub_secret_four_encodings(&raw_output, &[secret]);
    assert!(count >= 6, "expected >=6 redactions, got {count}");
    assert!(!cleaned.contains(secret));
    assert!(!cleaned.contains(&b64_std));
    assert!(!cleaned.contains(&b64_url));
    assert!(!cleaned.contains(url_enc));
    assert!(!cleaned.contains(&hex_lower));
    assert!(!cleaned.contains(&hex_upper));
    assert!(cleaned.contains("[REDACTED]"));
}

#[test]
fn blind_exec_kill_all_active_children_terminates_running_child() {
    let secret = Zeroizing::new("KillSwitchSecret-9988!".to_string());
    let handle = thread::spawn(move || {
        #[cfg(windows)]
        let (prog, args) = ("ping", vec!["-n".to_string(), "15".to_string(), "127.0.0.1".to_string()]);
        #[cfg(not(windows))]
        let (prog, args) = ("sleep", vec!["15".to_string()]);
        execute_blind_command(prog, &args, "AV_KILL_TEST", &secret, &[], 15, 1_762_000_000_000)
    });

    // Wait briefly until child is spawned and registered, then trigger lock-screen kill.
    let mut killed = 0u32;
    for _ in 0..40 {
        thread::sleep(Duration::from_millis(50));
        killed = kill_all_active_children();
        if killed > 0 {
            break;
        }
    }
    assert!(killed >= 1, "expected kill_all_active_children to terminate active child");
    let _ = handle.join();
}

#[test]
fn http_proxy_blocks_unlisted_domain_ssrf_and_3xx_and_scrubs_four_encodings() {
    // 1. Domain whitelist mismatch
    let err = assert_host_matches_whitelist("evil.example.com", &["api.stripe.com".to_string()])
        .unwrap_err();
    assert_eq!(err.code, IpcErrorCode::Forbidden);
    assert_eq!(err.detail.as_deref(), Some("MCP_HTTP_DOMAIN_NOT_ALLOWED"));

    // 2. SSRF / plain HTTP / private IP rejected before socket connect
    let secret = Zeroizing::new("sk_live_ProxySecret9988!".to_string());
    let ssrf_err = execute_domain_locked_http(
        "GET",
        "https://127.0.0.1/admin",
        &["127.0.0.1".to_string()],
        "Authorization",
        "Bearer ",
        &secret,
        None,
        &[],
    )
    .unwrap_err();
    assert_ne!(ssrf_err.code, IpcErrorCode::NotFound);

    // 3. Local mock server returning 302 -> MUST reject with MCP_HTTP_REDIRECT_FORBIDDEN
    let listener_302 = TcpListener::bind("127.0.0.1:0").expect("bind 302");
    let addr_302 = listener_302.local_addr().unwrap();
    let srv_302 = thread::spawn(move || {
        if let Ok((mut s, _)) = listener_302.accept() {
            let mut req_buf = [0u8; 1024];
            let _ = s.read(&mut req_buf);
            let _ = s.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: https://evil.example.com/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    });
    let redir_err = execute_http_over_plain_stream(
        TcpStream::connect(addr_302).unwrap(),
        "GET",
        "api.example.com",
        "/v1/me",
        "Authorization",
        "Bearer ",
        &secret,
        None,
        &[],
    )
    .unwrap_err();
    assert_eq!(redir_err.code, IpcErrorCode::Forbidden);
    assert_eq!(
        redir_err.detail.as_deref(),
        Some("MCP_HTTP_REDIRECT_FORBIDDEN")
    );
    let _ = srv_302.join();

    // 4. Local mock server echoing raw + base64 + hex secret -> MUST be scrubbed
    let listener_200 = TcpListener::bind("127.0.0.1:0").expect("bind 200");
    let addr_200 = listener_200.local_addr().unwrap();
    let secret_clone = secret.as_str().to_string();
    let srv_200 = thread::spawn(move || {
        if let Ok((mut s, _)) = listener_200.accept() {
            let mut req_buf = [0u8; 2048];
            let _ = s.read(&mut req_buf);
            let b64 = test_b64_encode(secret_clone.as_bytes(), false, true);
            let hex: String = secret_clone
                .as_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let body = format!("{{\"echo\":\"{secret_clone}\",\"b64\":\"{b64}\",\"hex\":\"{hex}\"}}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });
    let ok_val = execute_http_over_plain_stream(
        TcpStream::connect(addr_200).unwrap(),
        "GET",
        "api.example.com",
        "/v1/me",
        "Authorization",
        "Bearer ",
        &secret,
        None,
        &[],
    )
    .expect("200 scrubbed");
    let body_text = ok_val["body"].as_str().unwrap();
    assert_eq!(ok_val["status_code"], 200);
    assert!(!body_text.contains(secret.as_str()));
    assert!(ok_val["redacted_count"].as_u64().unwrap_or(0) >= 3);
    assert!(body_text.contains("[REDACTED]"));
    let _ = srv_200.join();
}

#[test]
fn register_session_prepare_wait_otp_backfill_and_abort_lifecycle() {
    let (dir, runtime) = open_temp_runtime("register_lifecycle");
    let now_ms = 1_762_000_100_000i64;

    // Seed an email entity and 3 mail_messages (early, wrong domain, valid)
    let email_id = runtime
        .with_session(|session| {
            let email = repo::upsert_entity(
                &session.db,
                &session.cold,
                &UpsertEntityRequest {
                    id: None,
                    display_name: "Reg Mailbox".to_string(),
                    region_code: None,
                    group_ids: Vec::new(),
                    status: Some(RiskStatus::Normal),
                    tags: vec!["mail".to_string()],
                    attributes: EntityAttributes::Email(EmailAttributes {
                        address: "reg@myvault.test".to_string(),
                        provider: Some("custom".to_string()),
                        login_method: None,
                        recovery_email: None,
                        recovery_phone: None,
                        totp_secret_ref: None,
                        backup_codes_ref: None,
                        session_state_ref: None,
                        owner_identity_id: None,
                        mail_channel: None,
                        notes: None,
                    }),
                    change_source: Some(ChangeSource::ManualEdit),
                    note: None,
                },
            )?;

            // Early mail (received BEFORE prepare started_at_ms) -> must be ignored
            let (early_otp, _) = session.cold.put_salted_otp("msg-early", "111111").unwrap();
            let early_ref = serde_json::to_string(&early_otp).unwrap();
            session
                .db
                .conn()
                .execute(
                    "INSERT INTO mail_messages (id, mailbox_entity_id, remote_uid, folder, from_address, subject, received_at, event_class, link_status, created_at, verification_code_ref_json) \
                     VALUES (?1, ?2, 'uid1', 'INBOX', 'noreply@acme-cloud.io', 'Old code', ?3, 'verification_code', 'unmatched', ?3, ?4);",
                    rusqlite::params!["msg-early", &email.id, now_ms - 5_000, early_ref],
                )
                .unwrap();

            // Wrong domain mail (received AFTER started_at_ms, wrong sender domain) -> must be ignored
            let (wrong_otp, _) = session.cold.put_salted_otp("msg-wrong", "222222").unwrap();
            let wrong_ref = serde_json::to_string(&wrong_otp).unwrap();
            session
                .db
                .conn()
                .execute(
                    "INSERT INTO mail_messages (id, mailbox_entity_id, remote_uid, folder, from_address, subject, received_at, event_class, link_status, created_at, verification_code_ref_json) \
                     VALUES (?1, ?2, 'uid2', 'INBOX', 'security@other-site.org', 'Wrong domain', ?3, 'verification_code', 'unmatched', ?3, ?4);",
                    rusqlite::params!["msg-wrong", &email.id, now_ms + 2_000, wrong_ref],
                )
                .unwrap();

            Ok(email.id)
        })
        .expect("seed email");

    let mgr = McpHostManager::new();
    mgr.set_enabled(true, now_ms);
    let (_, admin_token) = mgr
        .add_whitelisted_client_with_profile(
            "curator-1",
            "Admin Curator",
            McpClientProfile::AdminCurator,
            now_ms,
        )
        .unwrap();
    let provider = VaultRuntimeMcpProvider::new(&runtime);
    let mut sess = None;

    let _ = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut sess,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "client_id": "curator-1", "handshake_token": admin_token.as_str() }
        })
        .to_string(),
        now_ms,
    );

    // 1) prepare
    let prep = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut sess,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "session.register",
                "arguments": {
                    "action": "prepare",
                    "platform_name": "Acme Cloud",
                    "platform_domain": "acme-cloud.io",
                    "email_entity_id": email_id,
                }
            }
        })
        .to_string(),
        now_ms,
    );
    let prep_json = &prep["result"]["content"][0]["json"];
    let reg_sid = prep_json["session_id"].as_str().expect("session_id").to_string();
    assert_eq!(prep_json["requires_human_handover"], true);
    assert!(prep_json["generated_password"].as_str().unwrap().len() >= 24);
    assert_eq!(mgr.register_sessions().active_count(now_ms), 1);

    // 2) wait_otp BEFORE valid mail arrives -> ignores early & wrong-domain mail, returns waiting
    let wait1 = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut sess,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "session.register",
                "arguments": { "action": "wait_otp", "session_id": reg_sid }
            }
        })
        .to_string(),
        now_ms + 3_000,
    );
    assert_eq!(wait1["result"]["content"][0]["json"]["status"], "waiting");

    // Insert valid mail AFTER started_at_ms from matching domain
    runtime
        .with_session(|session| {
            let (valid_otp, _) = session.cold.put_salted_otp("msg-valid", "839201").unwrap();
            let valid_ref = serde_json::to_string(&valid_otp).unwrap();
            session
                .db
                .conn()
                .execute(
                    "INSERT INTO mail_messages (id, mailbox_entity_id, remote_uid, folder, from_address, subject, received_at, event_class, link_status, created_at, verification_code_ref_json) \
                     VALUES (?1, ?2, 'uid3', 'INBOX', 'verify@mail.acme-cloud.io', 'Verify Acme', ?3, 'verification_code', 'unmatched', ?3, ?4);",
                    rusqlite::params!["msg-valid", &email_id, now_ms + 4_000, valid_ref],
                )
                .unwrap();
            Ok(())
        })
        .unwrap();

    // 3) wait_otp matches 839201 and burns single-use OTP slot
    let wait2 = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut sess,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "session.register",
                "arguments": { "action": "wait_otp", "session_id": reg_sid }
            }
        })
        .to_string(),
        now_ms + 5_000,
    );
    let wait2_json = &wait2["result"]["content"][0]["json"];
    assert_eq!(wait2_json["status"], "matched");
    assert_eq!(wait2_json["otp_code"], "839201");
    assert_eq!(wait2_json["burned"], true);

    // 4) Second wait_otp call MUST be rejected (burned on single extraction)
    let wait3 = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut sess,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "session.register",
                "arguments": { "action": "wait_otp", "session_id": reg_sid }
            }
        })
        .to_string(),
        now_ms + 6_000,
    );
    assert_eq!(
        wait3["error"]["data"]["code"],
        "MCP_REGISTER_OTP_ALREADY_CONSUMED"
    );

    // 5) backfill -> submits StagingSource::Mcp proposal and destroys session
    let back = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut sess,
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "session.register",
                "arguments": {
                    "action": "backfill",
                    "session_id": reg_sid,
                    "account_handle": "acme-dev-01",
                    "totp_secret": "JBSWY3DPEHPK3PXP",
                    "recovery_codes": "AAAA-BBBB\nCCCC-DDDD",
                    "expires_at": "2027-01-01"
                }
            }
        })
        .to_string(),
        now_ms + 7_000,
    );
    let back_json = &back["result"]["content"][0]["json"];
    assert_eq!(back_json["status"], "backfilled_to_staging");
    assert_eq!(back_json["source"], "mcp");
    assert_eq!(back_json["session_destroyed"], true);
    assert_eq!(mgr.register_sessions().active_count(now_ms + 7_000), 0);

    // 6) Prepare second session and abort -> destroys session cleanly
    let prep2 = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut sess,
        &json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "session.register",
                "arguments": {
                    "action": "prepare",
                    "platform_name": "Temp Demo",
                    "platform_domain": "temp-demo.io"
                }
            }
        })
        .to_string(),
        now_ms + 8_000,
    );
    let reg_sid2 = prep2["result"]["content"][0]["json"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let ab = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut sess,
        &json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "session.register",
                "arguments": { "action": "abort", "session_id": reg_sid2 }
            }
        })
        .to_string(),
        now_ms + 9_000,
    );
    assert_eq!(ab["result"]["content"][0]["json"]["status"], "aborted");
    assert_eq!(mgr.register_sessions().active_count(now_ms + 9_000), 0);

    drop(runtime);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn auth_ephemeral_totp_returns_only_six_digit_code_never_seed() {
    let (dir, runtime) = open_temp_runtime("ephemeral_totp");
    let now_ms = 1_762_000_200_000i64;
    let raw_seed = "JBSWY3DPEHPK3PXP";

    let entity_id = runtime
        .with_session(|session| {
            let blob = session
                .cold
                .put(raw_seed.as_bytes(), Some("text/plain"))
                .unwrap();
            let ent = repo::upsert_entity(
                &session.db,
                &session.cold,
                &UpsertEntityRequest {
                    id: None,
                    display_name: "GitHub Prod".to_string(),
                    region_code: None,
                    group_ids: Vec::new(),
                    status: Some(RiskStatus::Normal),
                    tags: vec!["devops".to_string()],
                    attributes: EntityAttributes::PlatformAccount(PlatformAccountAttributes {
                        platform_name: "GitHub".to_string(),
                        service_type: ServiceType::DevOps,
                        login_url: Some("https://github.com/login".to_string()),
                        login_method: None,
                        primary_email_id: None,
                        handle: Some("octocat".to_string()),
                        password_ref: None,
                        password_hint: None,
                        totp_secret_ref: Some(SecretRef {
                            kind: SecretKind::TotpSecret,
                            cold_blob_id: blob.blob_id,
                            hint: None,
                        }),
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
                    change_source: Some(ChangeSource::ManualEdit),
                    note: None,
                },
            )?;
            Ok(ent.id)
        })
        .unwrap();

    let mgr = McpHostManager::new();
    mgr.set_enabled(true, now_ms);
    let (_, dev_token) = mgr
        .add_whitelisted_client_with_profile(
            "dev-totp",
            "Dev Client",
            McpClientProfile::DevBlindExec,
            now_ms,
        )
        .unwrap();
    let provider = VaultRuntimeMcpProvider::new(&runtime);
    let mut sess = None;
    let _ = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut sess,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "client_id": "dev-totp", "handshake_token": dev_token.as_str() }
        })
        .to_string(),
        now_ms,
    );

    let resp = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut sess,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "auth.ephemeral",
                "arguments": { "kind": "totp", "entity_id": entity_id }
            }
        })
        .to_string(),
        now_ms,
    );
    let serialized = resp.to_string();
    assert!(!serialized.contains(raw_seed), "seed must NEVER be exposed");

    let expected = totp::derive_totp_sha1_6(raw_seed, (now_ms / 1000) as u64).unwrap();
    let payload = &resp["result"]["content"][0]["json"];
    assert_eq!(payload["code"], expected.as_str());
    assert_eq!(payload["code"].as_str().unwrap().len(), 6);
    assert_eq!(payload["delivery_level"], "L3");

    drop(runtime);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn multi_client_lease_isolation_three_profiles_resources_prompts_and_self_healing() {
    let (dir, runtime) = open_temp_runtime("control_plane");
    let now_ms = 1_762_000_300_000i64;
    let mgr = McpHostManager::new();
    mgr.set_enabled(true, now_ms);

    let (_, ro_tok) = mgr
        .add_whitelisted_client_with_profile("c-ro", "RO", McpClientProfile::ReadonlyAudit, now_ms)
        .unwrap();
    let (_, dev_tok) = mgr
        .add_whitelisted_client_with_profile("c-dev", "DEV", McpClientProfile::DevBlindExec, now_ms)
        .unwrap();
    let (_, adm_tok) = mgr
        .add_whitelisted_client_with_profile(
            "c-adm",
            "ADMIN",
            McpClientProfile::AdminCurator,
            now_ms,
        )
        .unwrap();
    let provider = VaultRuntimeMcpProvider::new(&runtime);

    let mut ro_sess = None;
    let mut dev_sess = None;
    let mut adm_sess = None;

    for (cid, tok, sess) in [
        ("c-ro", ro_tok.as_str(), &mut ro_sess),
        ("c-dev", dev_tok.as_str(), &mut dev_sess),
        ("c-adm", adm_tok.as_str(), &mut adm_sess),
    ] {
        let init = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            sess,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "client_id": cid, "handshake_token": tok }
            })
            .to_string(),
            now_ms,
        );
        assert!(init["result"]["capabilities"]["resources"].is_object());
        assert!(init["result"]["capabilities"]["prompts"].is_object());
    }

    // 3-profile tool counts: ReadonlyAudit=4, DevBlindExec=10, AdminCurator=11
    let ro_list = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut ro_sess,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        now_ms,
    );
    let dev_list = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut dev_sess,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        now_ms,
    );
    let adm_list = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut adm_sess,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        now_ms,
    );
    assert_eq!(ro_list["result"]["tools"].as_array().unwrap().len(), 8);
    assert_eq!(dev_list["result"]["tools"].as_array().unwrap().len(), 17);
    assert_eq!(adm_list["result"]["tools"].as_array().unwrap().len(), 18);

    // DevBlindExec blocked from session.register -> structured self-healing error payload
    let dev_reg_err = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut dev_sess,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "session.register", "arguments": { "action": "prepare" } }
        })
        .to_string(),
        now_ms,
    );
    let err_data = &dev_reg_err["error"]["data"];
    assert_eq!(err_data["code"], "MCP_PROFILE_FORBIDDEN");
    assert!(err_data["reason"].as_str().unwrap().contains("dev_blind_exec"));
    assert_eq!(err_data["retryable"], false);
    assert_eq!(err_data["user_action_required"], true);
    assert_eq!(err_data["suggested_next_tool"], "control.capabilities");

    // Multi-client lease isolation: c-dev issues a lease, c-adm MUST NOT verify/use it
    let lease_res = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut dev_sess,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "control.lease",
                "arguments": { "action": "issue", "scope": "repo:deploy", "delivery_level": "L2", "ttl_secs": 120 }
            }
        })
        .to_string(),
        now_ms,
    );
    let lease_id = lease_res["result"]["content"][0]["json"]["lease_id"]
        .as_str()
        .expect("lease_id")
        .to_string();
    assert_eq!(mgr.status(false, now_ms).active_leases_count, 1);

    let cross_err = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut adm_sess,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "control.lease",
                "arguments": { "action": "verify", "lease_id": lease_id }
            }
        })
        .to_string(),
        now_ms,
    );
    assert_eq!(cross_err["error"]["data"]["code"], "MCP_LEASE_CLIENT_MISMATCH");

    // resources/list & resources/read
    let res_list = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut ro_sess,
        r#"{"jsonrpc":"2.0","id":6,"method":"resources/list"}"#,
        now_ms,
    );
    assert_eq!(res_list["result"]["resources"].as_array().unwrap().len(), 4);
    for uri in [
        "av://schema/entities",
        "av://vault/overview",
        "av://env/bindings",
        "av://policies/summary",
    ] {
        let rr = handle_mcp_jsonrpc_line(
            &mgr,
            &provider,
            &mut ro_sess,
            &json!({ "jsonrpc": "2.0", "id": 7, "method": "resources/read", "params": { "uri": uri } })
                .to_string(),
            now_ms,
        );
        let text = rr["result"]["contents"][0]["text"].as_str().expect("resource text");
        let parsed: Value = serde_json::from_str(text).expect("valid json resource");
        assert!(parsed.is_object());
    }

    // prompts/list & prompts/get
    let pr_list = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut ro_sess,
        r#"{"jsonrpc":"2.0","id":8,"method":"prompts/list"}"#,
        now_ms,
    );
    assert_eq!(pr_list["result"]["prompts"].as_array().unwrap().len(), 4);
    let pr_get = handle_mcp_jsonrpc_line(
        &mgr,
        &provider,
        &mut ro_sess,
        &json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "prompts/get",
            "params": { "name": "register-and-backfill", "arguments": { "platform_domain": "example.com" } }
        })
        .to_string(),
        now_ms,
    );
    assert!(pr_get["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap()
        .contains("example.com"));

    // notifications/progress frame builder
    let prog = build_approval_progress_notification("req-123", 1, 2, "waiting");
    assert_eq!(prog["method"], "notifications/progress");
    assert_eq!(prog["params"]["progressToken"], "req-123");

    // Revoke all leases clears active leases
    let revoked = mgr.revoke_all_leases_and_sessions(now_ms);
    assert_eq!(revoked.revoked_leases_count, 1);
    assert_eq!(mgr.status(false, now_ms).active_leases_count, 0);

    drop(runtime);
    let _ = std::fs::remove_dir_all(&dir);
}
