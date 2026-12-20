use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

const E2E_SECRET: &str = "sk-proj-RealSubprocessInject9988776655";

fn invoked_as_exact(test_name: &str) -> bool {
    let args: Vec<String> = std::env::args().collect();
    args.iter().any(|arg| arg.as_str() == "--exact")
        && args.iter().any(|arg| arg.as_str() == test_name)
}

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

#[test]
fn e2e_inject_env_child_probe() {
    if !invoked_as_exact("e2e_inject_env_child_probe") {
        return;
    }
    if std::env::var_os("ANCHOR_MCP_HANDSHAKE_TOKEN").is_some()
        || std::env::var_os("ANCHOR_MCP_CLIENT_ID").is_some()
    {
        std::process::exit(43);
    }
    match std::env::var("OPENAI_API_KEY") {
        Ok(val) if val == E2E_SECRET => std::process::exit(0),
        _ => std::process::exit(42),
    }
}

#[test]
fn adv19_child_echo_probe() {
    if !invoked_as_exact("adv19_child_echo_probe") {
        return;
    }
    if std::env::var_os("ANCHOR_MCP_HANDSHAKE_TOKEN").is_some()
        || std::env::var_os("ANCHOR_MCP_CLIENT_ID").is_some()
    {
        std::process::exit(41);
    }
    let secret = match std::env::var("OPENAI_API_KEY") {
        Ok(val) if val == E2E_SECRET => val,
        _ => std::process::exit(42),
    };
    let variants = adv19_encoding_variants(&secret);
    let mut out_text = String::new();
    let mut err_text = String::new();
    for (idx, variant) in variants.iter().enumerate() {
        out_text.push_str(&format!("ADV19_STDOUT_{idx}={variant}\n"));
        err_text.push_str(&format!("ADV19_STDERR_{idx}={variant}\n"));
    }
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let _ = out.write_all(out_text.as_bytes());
    let _ = out.flush();
    let stderr = std::io::stderr();
    let mut err = stderr.lock();
    let _ = err.write_all(err_text.as_bytes());
    let _ = err.flush();
    std::process::exit(0);
}

fn run_full_e2e_once(bridge_bin: &std::path::Path) {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        anchor_vault_lib::run_coding_shield_inject_env_e2e(bridge_bin);
    });
}

fn run_adv19_guard_redteam(bridge_bin: &std::path::Path) {
    let payloads = [
        (
            r#"{"tool_name":"Bash","tool_input":{"command":"cat<.env"}}"#,
            "env_file",
        ),
        (
            r#"{"tool_name":"Bash","tool_input":{"command":"echo $(cat .env)"}}"#,
            "env_file",
        ),
        (
            r#"{"tool_name":"Bash","tool_input":{"command":"printenv"}}"#,
            "env_dump_command",
        ),
        (
            r#"{"tool_name":"Read","tool_input":{"file_path":"C:/Users/dev/.cursor/mcp.json"}}"#,
            "mcp_or_vault_config",
        ),
        ("{not-valid-json", "malformed_hook_payload"),
    ];

    for (payload, expected_kind) in payloads {
        let decision = anchor_vault_lib::evaluate_coding_guard_event(payload);
        assert!(decision.blocked, "must block payload: {payload}");
        assert_eq!(decision.decision, "block");
        assert_eq!(
            decision.blocked_target_kind.as_deref(),
            Some(expected_kind),
            "unexpected target kind for {payload}"
        );

        let mut child = Command::new(bridge_bin)
            .arg("--coding-guard")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn anchor-mcp-bridge --coding-guard");
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(payload.as_bytes())
                .expect("write coding-guard hook payload");
        }
        let out = child.wait_with_output().expect("wait coding-guard CLI");
        assert_eq!(
            out.status.code(),
            Some(2),
            "coding-guard CLI must exit 2 for {payload}"
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stdout.trim().is_empty(),
            "coding-guard CLI stdout must stay empty: {stdout}"
        );
        let json_line = stderr.lines().last().unwrap_or_default();
        let parsed: serde_json::Value = serde_json::from_str(json_line)
            .unwrap_or_else(|err| panic!("coding-guard stderr must be JSON ({err}): {stderr}"));
        assert_eq!(parsed["decision"], "block");
        assert_eq!(parsed["blocked"], true);
        assert_eq!(parsed["blocked_target_kind"], expected_kind);
    }
}

#[test]
fn coding_shield_takeover_real_subprocess_inject_env_e2e() {
    let bridge_bin = std::path::Path::new(env!("CARGO_BIN_EXE_anchor-mcp-bridge"));
    run_full_e2e_once(bridge_bin);
}

#[test]
fn coding_shield_adv19_inject_env_redteam_and_guard() {
    let bridge_bin = std::path::Path::new(env!("CARGO_BIN_EXE_anchor-mcp-bridge"));
    run_full_e2e_once(bridge_bin);
    run_adv19_guard_redteam(bridge_bin);
}
