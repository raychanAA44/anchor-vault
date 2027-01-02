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
    test_active_children_guard,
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

fn setup_runtime_with_entity() -> (std::path::PathBuf, VaultRuntime, String) {
    let (dir, runtime) = open_temp_runtime("r412_wait");
    let entity_id = runtime
        .with_session(|session| {
            let blob = session
                .cold
                .put(b"ghp_r412_wait_secret_99887766", Some("text/plain"))
                .unwrap();
            let ent = repo::upsert_entity(
                &session.db,
                &session.cold,
                &UpsertEntityRequest {
                    id: None,
                    display_name: "R4-12 Test Entity".to_string(),
                    region_code: None,
                    group_ids: Vec::new(),
                    status: Some(RiskStatus::Normal),
                    tags: vec![],
                    attributes: EntityAttributes::PlatformAccount(PlatformAccountAttributes {
                        platform_name: "GitHub".to_string(),
                        service_type: ServiceType::DevOps,
                        login_url: Some("https://github.com/login".to_string()),
                        login_method: None,
                        primary_email_id: None,
                        handle: Some("r412".to_string()),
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
                    change_source: Some(ChangeSource::ManualEdit),
                    note: None,
                },
            )?;
            Ok(ent.id)
        })
        .expect("seed r4_12 entity");
    (dir, runtime, entity_id)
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
    let _guard = test_active_children_guard();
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
    // WO-AG-01：initialize 未声明旧版本 ⇒ 协商为 2026-07-28 现代纪元，tools/list 默认隐藏 5 个弃用旧工具，
    // 单源目录投影（含 payment.spend_request）扣除弃用后的可见配额为 5 / 14 / 15。
    assert_eq!(ro_list["result"]["tools"].as_array().unwrap().len(), 5);
    assert_eq!(dev_list["result"]["tools"].as_array().unwrap().len(), 14);
    assert_eq!(adm_list["result"]["tools"].as_array().unwrap().len(), 15);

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

#[test]
fn r4_12_notifications_are_silent_and_ping_returns_empty_result() {
    let (dir, runtime, _entity_id) = setup_runtime_with_entity();
    let mgr = McpHostManager::new();
    let now_ms = crate::mail::parser::now_millis();
    mgr.set_enabled(true, now_ms);
    let (_, token) = mgr
        .add_whitelisted_client_with_profile(
            "claude-std",
            "Claude Desktop",
            McpClientProfile::ReadonlyAudit,
            now_ms,
        )
        .unwrap();
    let provider = VaultRuntimeMcpProvider::new(&runtime);

    let input_frames = format!(
        "{}\n{}\n{}\n{}\n{}\n",
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "client_id": "claude-std",
                "handshake_token": token.as_str()
            }
        }),
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":99}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}"#,
    );

    let mut reader = std::io::Cursor::new(input_frames.into_bytes());
    let mut writer: Vec<u8> = Vec::new();
    let processed =
        crate::core::mcp_server::protocol::run_mcp_stdio_loop(&mut reader, &mut writer, &mgr, &provider)
            .expect("stdio loop ok");
    assert_eq!(processed, 5);

    let output = String::from_utf8(writer).expect("utf8");
    let resp_lines: Vec<Value> = output
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("valid json line"))
        .collect();
    // 2 条无 id 通知帧绝不回包，因此严格仅有 3 条响应
    assert_eq!(resp_lines.len(), 3);
    assert_eq!(resp_lines[0]["id"], 1);
    assert!(resp_lines[0]["result"]["authenticatedClient"].is_object());
    assert_eq!(resp_lines[1]["id"], 2);
    assert_eq!(resp_lines[1]["result"], json!({}));
    assert_eq!(resp_lines[2]["id"], 3);
    assert!(resp_lines[2]["result"]["tools"].is_array());

    drop(runtime);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn r4_12_wait_for_approval_emits_progress_heartbeats_and_handles_approve_reject_timeout() {
    use std::sync::Arc;
    use std::time::Duration;

    let (dir, runtime, entity_id) = setup_runtime_with_entity();
    let mgr = Arc::new(McpHostManager::new());
    let now_ms = crate::mail::parser::now_millis();
    mgr.set_enabled(true, now_ms);
    let (_, token) = mgr
        .add_whitelisted_client_with_profile(
            "cursor-wait",
            "Cursor IDE",
            McpClientProfile::DevBlindExec,
            now_ms,
        )
        .unwrap();
    let provider = VaultRuntimeMcpProvider::new(&runtime);

    // 1) 批准路径：后台线程 80ms 后批准，期间 25ms 心跳应至少发出 1 帧 notifications/progress
    let mgr_for_approve = Arc::clone(&mgr);
    let approve_thread = std::thread::spawn(move || {
        for _ in 0..40 {
            let pending = mgr_for_approve.list_pending_auth(crate::mail::parser::now_millis());
            if let Some(first) = pending.first() {
                std::thread::sleep(Duration::from_millis(70));
                mgr_for_approve
                    .resolve_pending_auth(
                        &first.request_id,
                        true,
                        Some(60),
                        crate::mail::parser::now_millis(),
                    )
                    .expect("approve ok");
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("pending auth never appeared for approve");
    });

    let init_line = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "client_id": "cursor-wait", "handshake_token": token.as_str() }
    })
    .to_string();
    let req_approve_line = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "vault.request_blind_handle",
            "arguments": {
                "entity_id": entity_id,
                "secret_kind": "api_key",
                "env_var_name": "AV_WAIT_KEY",
                "allowed_program": "node",
                "wait_for_approval": true,
                "wait_timeout_secs": 5
            }
        }
    })
    .to_string();

    let mut reader = std::io::Cursor::new(format!("{init_line}\n{req_approve_line}\n").into_bytes());
    let mut writer: Vec<u8> = Vec::new();
    crate::core::mcp_server::protocol::run_mcp_stdio_loop_with_heartbeat(
        &mut reader,
        &mut writer,
        &mgr,
        &provider,
        Duration::from_millis(25),
    )
    .expect("approve loop ok");
    approve_thread.join().expect("approve thread joined");

    let frames: Vec<Value> = String::from_utf8(writer)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    let progress_count = frames
        .iter()
        .filter(|f| f.get("method").and_then(|v| v.as_str()) == Some("notifications/progress"))
        .count();
    assert!(progress_count >= 1, "expected at least 1 progress heartbeat frame");
    let final_resp = frames.last().expect("final response");
    assert_eq!(final_resp["id"], 2);
    assert_eq!(final_resp["result"]["content"][0]["json"]["approved"], true);
    assert!(final_resp["result"]["content"][0]["json"]["blind_handle"]["handle_token"]
        .as_str()
        .unwrap_or_default()
        .starts_with("avh_"));

    // 2) 拒绝路径：后台线程拒绝，立即返回 MCP_APPROVAL_REJECTED
    let mgr_for_reject = Arc::clone(&mgr);
    let reject_thread = std::thread::spawn(move || {
        for _ in 0..40 {
            let pending = mgr_for_reject.list_pending_auth(crate::mail::parser::now_millis());
            if let Some(first) = pending.first() {
                mgr_for_reject
                    .resolve_pending_auth(
                        &first.request_id,
                        false,
                        None,
                        crate::mail::parser::now_millis(),
                    )
                    .expect("reject ok");
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("pending auth never appeared for reject");
    });

    let mut reader2 =
        std::io::Cursor::new(format!("{init_line}\n{req_approve_line}\n").into_bytes());
    let mut writer2: Vec<u8> = Vec::new();
    crate::core::mcp_server::protocol::run_mcp_stdio_loop_with_heartbeat(
        &mut reader2,
        &mut writer2,
        &mgr,
        &provider,
        Duration::from_millis(25),
    )
    .expect("reject loop ok");
    reject_thread.join().expect("reject thread joined");
    let frames2: Vec<Value> = String::from_utf8(writer2)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    let reject_resp = frames2.last().expect("reject response");
    assert_eq!(reject_resp["error"]["data"]["detail"], "MCP_APPROVAL_REJECTED");
    assert!(mgr.list_pending_auth(crate::mail::parser::now_millis()).is_empty());

    // 3) 超时路径：1s 超时返回 MCP_APPROVAL_TIMEOUT 并自动清理挂起单
    let req_timeout_line = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "vault.request_blind_handle",
            "arguments": {
                "entity_id": entity_id,
                "secret_kind": "api_key",
                "env_var_name": "AV_WAIT_KEY",
                "allowed_program": "node",
                "wait_for_approval": true,
                "wait_timeout_secs": 1
            }
        }
    })
    .to_string();
    let mut reader3 =
        std::io::Cursor::new(format!("{init_line}\n{req_timeout_line}\n").into_bytes());
    let mut writer3: Vec<u8> = Vec::new();
    crate::core::mcp_server::protocol::run_mcp_stdio_loop_with_heartbeat(
        &mut reader3,
        &mut writer3,
        &mgr,
        &provider,
        Duration::from_millis(200),
    )
    .expect("timeout loop ok");
    let frames3: Vec<Value> = String::from_utf8(writer3)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert!(frames3
        .iter()
        .any(|f| f.get("method").and_then(|v| v.as_str()) == Some("notifications/progress")));
    let timeout_resp = frames3.last().expect("timeout response");
    assert_eq!(timeout_resp["id"], 3);
    assert_eq!(timeout_resp["error"]["data"]["detail"], "MCP_APPROVAL_TIMEOUT");
    assert!(mgr.list_pending_auth(crate::mail::parser::now_millis()).is_empty());

    drop(runtime);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn r4_12_salted_whitelist_export_and_reload_never_exposes_plaintext_token() {
    let now_ms = 1_762_200_000_000;
    let mgr1 = McpHostManager::new();
    let (_, plain_token) = mgr1
        .add_whitelisted_client_with_profile(
            "opencode-1",
            "OpenCode CLI",
            McpClientProfile::AdminCurator,
            now_ms,
        )
        .expect("add client");
    let exported = mgr1.export_persisted_whitelist();
    assert_eq!(exported.len(), 1);
    let serialized = serde_json::to_string(&exported).unwrap();
    assert!(!serialized.contains(plain_token.as_str()));
    assert_eq!(exported[0].token_hash_hex.len(), 64);
    assert!(!exported[0].token_salt_hex.is_empty());

    let mgr2 = McpHostManager::new();
    assert_eq!(mgr2.load_persisted_whitelist(exported), 1);
    let (name, profile) = mgr2
        .authenticate_client("opencode-1", plain_token.as_str(), now_ms + 500)
        .expect("salted auth ok");
    assert_eq!(name, "OpenCode CLI");
    assert_eq!(profile, McpClientProfile::AdminCurator);
    assert!(mgr2
        .authenticate_client("opencode-1", "avm_invalid", now_ms + 500)
        .is_err());
}

#[test]
fn r4_15_av_pointer_and_zero_downtime_secret_rotation_emits_audit_without_plaintext() {
    use crate::core::mcp_server::blind_exec::resolve_entity_secret_for_blind_exec;
    use crate::core::mcp_server::http_proxy::{
        execute_http_over_plain_stream_with_rotation, resolve_http_credential_target,
    };
    use crate::core::mcp_server::{compute_credential_sha256_12, parse_av_pointer};

    let (dir, runtime) = open_temp_runtime("r415_rotation");
    let now_ms = 1_763_100_000_000i64;
    let old_secret = "sk-live-r415-old-secret-0001";
    let new_secret = "sk-live-r415-new-secret-9999";
    let old_fp = compute_credential_sha256_12(old_secret);
    let new_fp = compute_credential_sha256_12(new_secret);
    assert_ne!(old_fp, new_fp);

    let entity_id = runtime
        .with_session(|session| {
            let blob = session
                .cold
                .put(old_secret.as_bytes(), Some("text/plain"))
                .unwrap();
            let ent = repo::upsert_entity(
                &session.db,
                &session.cold,
                &UpsertEntityRequest {
                    id: None,
                    display_name: "OpenAI Rotatable".to_string(),
                    region_code: None,
                    group_ids: Vec::new(),
                    status: Some(RiskStatus::Normal),
                    tags: vec!["r4-15".to_string()],
                    attributes: EntityAttributes::PlatformAccount(PlatformAccountAttributes {
                        platform_name: "OpenAI".to_string(),
                        service_type: ServiceType::DevOps,
                        login_url: Some("https://api.openai.com/v1/models".to_string()),
                        login_method: None,
                        primary_email_id: None,
                        handle: Some("r415".to_string()),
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
                    change_source: Some(ChangeSource::ManualEdit),
                    note: None,
                },
            )?;
            Ok(ent.id)
        })
        .expect("create rotatable entity");

    let canonical_ref = format!("av://entity/{entity_id}/password");
    let legacy_ref = format!("av://{entity_id}/password");
    assert_eq!(parse_av_pointer(&canonical_ref).unwrap().entity_id, entity_id);
    assert_eq!(parse_av_pointer(&legacy_ref).unwrap().entity_id, entity_id);

    let (resolved_eid, resolved_field, resolved_kind) =
        resolve_http_credential_target(Some(&canonical_ref), None, SecretKind::ApiKey)
            .expect("resolve av:// pointer");
    assert_eq!(resolved_eid, entity_id);
    assert_eq!(resolved_field, "password");
    assert_eq!(resolved_kind, SecretKind::Password);

    let mgr = McpHostManager::new();
    mgr.set_enabled(true, now_ms);

    let run_mock_http = |secret: &Zeroizing<String>, ts: i64| -> (Value, String) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
        let addr = listener.local_addr().unwrap();
        let server_handle = thread::spawn(move || {
            let (mut srv, _) = listener.accept().expect("accept");
            let mut req_buf = [0u8; 4096];
            let n = srv.read(&mut req_buf).unwrap_or(0);
            let received = String::from_utf8_lossy(&req_buf[..n]).to_string();
            let body = r#"{"ok":true}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = srv.write_all(resp.as_bytes());
            let _ = srv.flush();
            received
        });
        let client_stream = TcpStream::connect(addr).expect("connect mock");
        let out = execute_http_over_plain_stream_with_rotation(
            &mgr,
            "cursor-agent",
            ts,
            Some(&canonical_ref),
            None,
            SecretKind::Password,
            client_stream,
            "GET",
            "api.openai.com",
            "/v1/models",
            "Authorization",
            "Bearer ",
            secret,
            None,
            &[],
        )
        .expect("mock http ok");
        let wire = server_handle.join().expect("server join");
        (out, wire)
    };

    // 1) 首次调用：使用旧密料，记录基线 12-hex 前缀，credential_rotated == false
    let sec1 = runtime
        .with_session(|s| resolve_entity_secret_for_blind_exec(&s.db, &s.cold, &entity_id, &resolved_kind))
        .expect("resolve old secret");
    let (resp1, wire1) = run_mock_http(&sec1, now_ms + 1_000);
    assert_eq!(resp1["status_code"], 200);
    assert_eq!(resp1["credential_rotated"], false);
    assert_eq!(resp1["cred_sha256_prefix"], old_fp);
    assert!(wire1.contains(&format!("Authorization: Bearer {old_secret}")));
    assert!(mgr
        .status(false, now_ms + 1_100)
        .recent_audit
        .iter()
        .all(|a| a.action != "secret_rotated"));

    // 2) 金库内原地改密（外部 Agent 指针 av://entity/<id>/password 保持零修改）
    runtime
        .with_session(|session| {
            let new_blob = session
                .cold
                .put(new_secret.as_bytes(), Some("text/plain"))
                .unwrap();
            let _ = repo::upsert_entity(
                &session.db,
                &session.cold,
                &UpsertEntityRequest {
                    id: Some(entity_id.clone()),
                    display_name: "OpenAI Rotatable".to_string(),
                    region_code: None,
                    group_ids: Vec::new(),
                    status: Some(RiskStatus::Normal),
                    tags: vec!["r4-15".to_string()],
                    attributes: EntityAttributes::PlatformAccount(PlatformAccountAttributes {
                        platform_name: "OpenAI".to_string(),
                        service_type: ServiceType::DevOps,
                        login_url: Some("https://api.openai.com/v1/models".to_string()),
                        login_method: None,
                        primary_email_id: None,
                        handle: Some("r415".to_string()),
                        password_ref: Some(SecretRef {
                            kind: SecretKind::Password,
                            cold_blob_id: new_blob.blob_id,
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
                    change_source: Some(ChangeSource::ManualEdit),
                    note: None,
                },
            )?;
            Ok(())
        })
        .expect("rotate entity secret");

    // 3) 二次调用：沿用同一 av:// 指针无缝注入新密料并自动触发 secret_rotated 审计（零明文）
    let sec2 = runtime
        .with_session(|s| resolve_entity_secret_for_blind_exec(&s.db, &s.cold, &entity_id, &resolved_kind))
        .expect("resolve new secret");
    let (resp2, wire2) = run_mock_http(&sec2, now_ms + 3_000);
    assert_eq!(resp2["status_code"], 200);
    assert_eq!(resp2["credential_rotated"], true);
    assert_eq!(resp2["cred_sha256_prefix"], new_fp);
    assert!(wire2.contains(&format!("Authorization: Bearer {new_secret}")));

    let resp2_text = resp2.to_string();
    assert!(!resp2_text.contains(old_secret));
    assert!(!resp2_text.contains(new_secret));

    let audit = mgr
        .status(false, now_ms + 3_100)
        .recent_audit
        .into_iter()
        .find(|a| a.action == "secret_rotated")
        .expect("secret_rotated audit must be recorded");
    assert_eq!(audit.client_id, "cursor-agent");
    assert!(audit.detail.contains(&entity_id));
    assert!(audit.detail.contains("password"));
    assert!(audit.detail.contains(&old_fp));
    assert!(audit.detail.contains(&new_fp));
    assert!(!audit.detail.contains(old_secret));
    assert!(!audit.detail.contains(new_secret));

    drop(runtime);
    let _ = std::fs::remove_dir_all(&dir);
}
