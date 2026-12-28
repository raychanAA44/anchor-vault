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

/// 解析工作区独立侧车 `anchor-mcp-bridge` 可执行文件路径；
/// 缺失时以工作区根目录调用一次 `cargo build` 生成后再返回。
fn resolve_anchor_mcp_bridge_bin() -> &'static std::path::Path {
    static BRIDGE_BIN: OnceLock<std::path::PathBuf> = OnceLock::new();
    BRIDGE_BIN.get_or_init(|| {
        let exe_name = if cfg!(windows) {
            "anchor-mcp-bridge.exe"
        } else {
            "anchor-mcp-bridge"
        };
        let test_exe = std::env::current_exe().expect("resolve current test exe path");
        // 优先按 `deps/..` 约定定位 `<target_dir>/debug/`。
        let conventional_debug_dir = test_exe
            .parent()
            .and_then(|deps| deps.parent())
            .map(std::path::Path::to_path_buf);
        if let Some(dir) = conventional_debug_dir.as_deref() {
            let candidate = dir.join(exe_name);
            if candidate.is_file() {
                return candidate;
            }
        }
        // 兼容新版 Cargo 将测试产物置于 `debug/build/<pkg>/<hash>/out/` 的布局。
        let profile_debug_dir = test_exe
            .ancestors()
            .skip(1)
            .find(|ancestor| {
                ancestor
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.eq_ignore_ascii_case("debug"))
                    && (ancestor.join("deps").is_dir() || ancestor.join("build").is_dir())
            })
            .map(std::path::Path::to_path_buf);
        if let Some(dir) = profile_debug_dir.as_deref() {
            let candidate = dir.join(exe_name);
            if candidate.is_file() {
                return candidate;
            }
        }
        let debug_dir = profile_debug_dir
            .or(conventional_debug_dir)
            .unwrap_or_else(|| test_exe.parent().expect("test exe dir").to_path_buf());
        let workspace_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("locate workspace root")
            .to_path_buf();
        let target_dir = debug_dir
            .parent()
            .expect("locate cargo target dir")
            .to_path_buf();
        let status = Command::new("cargo")
            .current_dir(&workspace_root)
            .args([
                "build",
                "--bin",
                "anchor-mcp-bridge",
                "-p",
                "anchor-mcp-bridge",
                "--target-dir",
            ])
            .arg(&target_dir)
            .status()
            .expect("invoke cargo build for anchor-mcp-bridge sidecar");
        assert!(
            status.success(),
            "cargo build anchor-mcp-bridge sidecar failed: {status}"
        );
        let candidate = debug_dir.join(exe_name);
        assert!(
            candidate.is_file(),
            "anchor-mcp-bridge binary missing after build: {}",
            candidate.display()
        );
        candidate
    })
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
    let bridge_bin = resolve_anchor_mcp_bridge_bin();
    run_full_e2e_once(bridge_bin);
}

#[test]
fn coding_shield_adv19_inject_env_redteam_and_guard() {
    let bridge_bin = resolve_anchor_mcp_bridge_bin();
    run_full_e2e_once(bridge_bin);
    run_adv19_guard_redteam(bridge_bin);
}

fn run_coding_guard_cli(
    bridge_bin: &std::path::Path,
    payload: &str,
    cwd: Option<&std::path::Path>,
) -> std::process::Output {
    let mut cmd = Command::new(bridge_bin);
    cmd.arg("--coding-guard")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let mut child = cmd.spawn().expect("spawn anchor-mcp-bridge --coding-guard");
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(payload.as_bytes())
            .expect("write coding-guard payload");
    }
    child.wait_with_output().expect("wait coding-guard CLI")
}

#[test]
fn coding_shield_r6b_prompt_submit_avignore_and_rules_e2e() {
    use std::fs;

    let bridge_bin = resolve_anchor_mcp_bridge_bin();

    // 1. 百条规则库抽样：跨类别代表性真实密料全部在 prompt-submit 前阻断且零原文回显
    let stripe_prompt = format!(
        r#"{{"hook_event_name":"UserPromptSubmit","content":"{}_{}_{}"}}"#,
        "sk", "live", "51abcdefghijklmnopqrstuvwx"
    );
    let secret_payloads: [(&str, &str, &str); 6] = [
        (
            "aws",
            r#"{"hook_event_name":"UserPromptSubmit","prompt":"AKIAIOSFODNN7REALKEY"}"#,
            "aws_access_key",
        ),
        (
            "gemini",
            r#"{"event":"prompt_submit","user_prompt":"AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"}"#,
            "gemini_api_key",
        ),
        (
            "github",
            r#"{"event":"prompt-submit","message":"ghp_abcdefghijklmnopqrstuvwxyz0123456789"}"#,
            "github_pat",
        ),
        ("stripe", stripe_prompt.as_str(), "stripe_live_secret"),
        (
            "postgres",
            r#"{"hook_event_name":"UserPromptSubmit","prompt":"postgres://admin:SuperSecretPass99@db.example.com/app"}"#,
            "postgres_uri",
        ),
        (
            "pem",
            r#"{"hook_event_name":"UserPromptSubmit","prompt":"-----BEGIN OPENSSH PRIVATE KEY-----"}"#,
            "pem_private_key",
        ),
    ];
    for (label, payload, expected_rule) in secret_payloads {
        let out = run_coding_guard_cli(bridge_bin, payload, None);
        assert_eq!(out.status.code(), Some(2), "{label} must exit 2");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stdout.trim().is_empty(), "{label} stdout must stay empty");
        let json_line = stderr.lines().last().unwrap_or_default();
        let parsed: serde_json::Value = serde_json::from_str(json_line)
            .unwrap_or_else(|err| panic!("{label} stderr must be JSON ({err}): {stderr}"));
        assert_eq!(parsed["decision"], "block");
        assert_eq!(parsed["blocked"], true);
        assert_eq!(parsed["reason_code"], "ANCHOR_VAULT_SECRETLESS_PROMPT_BLOCK");
        assert_eq!(parsed["blocked_target_kind"], expected_rule, "{label}: {stderr}");
        assert!(stderr.contains("av://"), "{label} must include av:// remediation");
    }

    let unique_secret = "sk-proj-SuperUniqueE2ESecret99887766";
    let payload = format!(r#"{{"hook_event_name":"UserPromptSubmit","prompt":"use {unique_secret}"}}"#);
    let out = run_coding_guard_cli(bridge_bin, &payload, None);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains(unique_secret),
        "prompt-submit block output must never echo pasted secret: {stderr}"
    );

    // 普通开发提问 EXIT=0；畸形 JSON Fail-Closed EXIT=2
    let normal = run_coding_guard_cli(
        bridge_bin,
        r#"{"hook_event_name":"UserPromptSubmit","prompt":"explain Rust lifetimes"}"#,
        None,
    );
    assert_eq!(normal.status.code(), Some(0));
    let malformed = run_coding_guard_cli(bridge_bin, "{broken", None);
    assert_eq!(malformed.status.code(), Some(2));

    // 2. 工作目录 .avignore 自动加载 + 核心金库不可豁免
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let temp = std::env::temp_dir().join(format!("av-r6b-e2e-{}-{nanos}", std::process::id()));
    fs::create_dir_all(temp.join("fixtures")).unwrap();
    fs::write(temp.join(".avignore"), "fixtures/ rule:env_file\n").unwrap();
    fs::write(temp.join("fixtures").join("sample.env"), "DEMO=1\n").unwrap();

    let read_fixture = serde_json::json!({
        "tool_name": "Read",
        "tool_input": { "file_path": "fixtures/sample.env" }
    })
    .to_string();
    let out = run_coding_guard_cli(bridge_bin, &read_fixture, Some(&temp));
    assert_eq!(
        out.status.code(),
        Some(0),
        ".avignore from process cwd must allow fixture env read: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 事件 cwd 字段 + 绝对路径同样自动加载 .avignore
    let abs_fixture = temp.join("fixtures").join("sample.env");
    let read_fixture_with_cwd = serde_json::json!({
        "tool_name": "Read",
        "cwd": temp.to_string_lossy(),
        "tool_input": { "file_path": abs_fixture.to_string_lossy() }
    })
    .to_string();
    let out = run_coding_guard_cli(bridge_bin, &read_fixture_with_cwd, None);
    assert_eq!(
        out.status.code(),
        Some(0),
        ".avignore from event cwd must allow fixture env read: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let read_real = serde_json::json!({
        "tool_name": "Read",
        "tool_input": { "file_path": "src/.env.production" }
    })
    .to_string();
    let out = run_coding_guard_cli(bridge_bin, &read_real, Some(&temp));
    assert_eq!(out.status.code(), Some(2));

    // 通配 .avignore 也永远不能豁免 vault.envelope / .pem
    fs::write(temp.join(".avignore"), "*\n* rule:pem_private_key\n").unwrap();
    for target in ["vault.envelope", "fixtures/server.pem"] {
        let read_core = serde_json::json!({
            "tool_name": "Read",
            "tool_input": { "file_path": target }
        })
        .to_string();
        let out = run_coding_guard_cli(bridge_bin, &read_core, Some(&temp));
        assert_eq!(out.status.code(), Some(2), "core target {target} must stay blocked");
    }
    let _ = fs::remove_dir_all(&temp);
}
