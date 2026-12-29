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

const E2E_SEAL_SECRET: &str = "sk-proj-SealFromCommandE2ESecret9988";

fn e2e_temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "av-v2603-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn verify_post_tool_use_guard(bridge_bin: &std::path::Path) {
    use std::fs;
    let secret = "sk-proj-PostToolUseGuardE2ESecret9988";
    let blocking_payload = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_response": { "stdout": format!("API_KEY={secret}") }
    })
    .to_string();
    let out = run_coding_guard_cli(bridge_bin, &blocking_payload, None);
    assert_eq!(out.status.code(), Some(2), "PostToolUse leak must exit 2");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stdout.trim().is_empty(), "stdout must stay empty: {stdout}");
    assert!(!stderr.contains(secret), "PostToolUse stderr must not echo secret");
    let json_line = stderr.lines().last().unwrap_or_default();
    let parsed: serde_json::Value = serde_json::from_str(json_line)
        .unwrap_or_else(|e| panic!("stderr must be JSON ({e}): {stderr}"));
    assert_eq!(parsed["decision"], "block");
    assert_eq!(parsed["blocked"], true);
    assert_eq!(parsed["reason_code"], "ANCHOR_VAULT_SECRETLESS_POST_TOOL_LEAK");
    assert_eq!(parsed["blocked_target_kind"], "post_tool_secret_leak");

    for event_name in ["post_tool_use", "postToolUse", "AfterToolUse"] {
        let payload = serde_json::json!({
            "event": event_name,
            "output": format!("token {secret}")
        })
        .to_string();
        let out = run_coding_guard_cli(bridge_bin, &payload, None);
        assert_eq!(out.status.code(), Some(2), "event {event_name} must block");
    }

    let benign = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "tool_response": { "stdout": "cargo build ok" }
    })
    .to_string();
    let ok_out = run_coding_guard_cli(bridge_bin, &benign, None);
    assert_eq!(ok_out.status.code(), Some(0), "benign PostToolUse must allow");

    // .avignore 仅豁免对应路径+非核心规则；PEM 核心规则永不可豁免
    let temp = e2e_temp_dir("posttool-avignore");
    fs::create_dir_all(temp.join("fixtures")).unwrap();
    fs::write(temp.join(".avignore"), "fixtures/ rule:openai_api_key\n").unwrap();
    let fixture_payload = serde_json::json!({
        "event": "PostToolUse",
        "file_path": "fixtures/sample.txt",
        "tool_response": { "stdout": secret }
    })
    .to_string();
    let fixture_out = run_coding_guard_cli(bridge_bin, &fixture_payload, Some(&temp));
    assert_eq!(
        fixture_out.status.code(),
        Some(0),
        "ignored fixture output must allow: {}",
        String::from_utf8_lossy(&fixture_out.stderr)
    );
    let pem_payload = serde_json::json!({
        "event": "PostToolUse",
        "file_path": "fixtures/note.txt",
        "tool_response": { "stdout": "-----BEGIN RSA PRIVATE KEY-----" }
    })
    .to_string();
    let pem_out = run_coding_guard_cli(bridge_bin, &pem_payload, Some(&temp));
    assert_eq!(pem_out.status.code(), Some(2), "PEM leak is never suppressible");
    let _ = fs::remove_dir_all(&temp);
}

fn init_git_repo(repo: &std::path::Path) {
    let status = Command::new("git")
        .arg("init")
        .arg(repo)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("spawn git init");
    assert!(status.success());
}

fn git_cmd(repo: &std::path::Path, args: &[&str]) {
    let status = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("spawn git");
    assert!(status.success(), "git {args:?} failed");
}

fn git_head(repo: &std::path::Path) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "HEAD"])
        .stdin(Stdio::null())
        .output()
        .expect("run git rev-parse HEAD");
    assert!(
        out.status.success(),
        "git rev-parse HEAD failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn verify_git_pre_commit_and_hook(bridge_bin: &std::path::Path) {
    use std::fs;

    // 1. 暂存区密料拦截 + .avignore 豁免 + 敏感文件名拦截
    let repo = e2e_temp_dir("git-precommit");
    init_git_repo(&repo);
    fs::write(repo.join(".avignore"), "fixtures/ rule:aws_access_key\n").unwrap();
    fs::create_dir_all(repo.join("fixtures")).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("fixtures/sample.txt"),
        "AWS=AKIAIOSFODNN7REALKEY\n",
    )
    .unwrap();
    git_cmd(&repo, &["add", ".avignore", "fixtures/sample.txt"]);
    let clean_out = Command::new(bridge_bin)
        .arg("--git-pre-commit")
        .arg("--repo")
        .arg(&repo)
        .arg("--json")
        .output()
        .expect("run bridge --git-pre-commit");
    assert_eq!(
        clean_out.status.code(),
        Some(0),
        "avignore fixture must pass pre-commit: {}",
        String::from_utf8_lossy(&clean_out.stderr)
    );

    let secret = "sk-proj-GitE2ESecret9988776655443322";
    fs::write(repo.join("src/leak.txt"), format!("OPENAI_API_KEY={secret}\n")).unwrap();
    git_cmd(&repo, &["add", "src/leak.txt"]);
    let blocked_out = Command::new(bridge_bin)
        .arg("--git-pre-commit")
        .arg("--repo")
        .arg(&repo)
        .arg("--json")
        .output()
        .expect("run bridge --git-pre-commit");
    assert_eq!(blocked_out.status.code(), Some(2), "staged secret must exit 2");
    let stdout = String::from_utf8_lossy(&blocked_out.stdout);
    let stderr = String::from_utf8_lossy(&blocked_out.stderr);
    assert!(!stdout.contains(secret), "pre-commit stdout must be zero-plaintext");
    assert!(!stderr.contains(secret), "pre-commit stderr must be zero-plaintext");
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["findings"][0]["file_path"], "src/leak.txt");
    assert_eq!(parsed["findings"][0]["rule_id"], "openai_api_key");
    assert_eq!(parsed["findings"][0]["kind"], "secret_leak");

    // 敏感文件名 .env
    let repo2 = e2e_temp_dir("git-precommit-env");
    init_git_repo(&repo2);
    fs::write(repo2.join(".env"), "DEMO=1\n").unwrap();
    git_cmd(&repo2, &["add", ".env"]);
    let env_out = Command::new(bridge_bin)
        .arg("--git-pre-commit")
        .arg("--repo")
        .arg(&repo2)
        .output()
        .expect("run bridge --git-pre-commit");
    assert_eq!(env_out.status.code(), Some(2), "staged .env must exit 2");
    assert!(
        String::from_utf8_lossy(&env_out.stderr).contains("sensitive_filename"),
        "stderr={}",
        String::from_utf8_lossy(&env_out.stderr)
    );

    // git 非仓库 Fail-Closed -> exit 1
    let non_repo = e2e_temp_dir("git-notrepo");
    let non_repo_out = Command::new(bridge_bin)
        .arg("--git-pre-commit")
        .arg("--repo")
        .arg(&non_repo)
        .output()
        .expect("run bridge --git-pre-commit");
    assert_eq!(non_repo_out.status.code(), Some(1), "non-repo must exit 1");

    // 2. --install-git-hook 幂等围栏与无损卸载
    let repo3 = e2e_temp_dir("git-hook");
    init_git_repo(&repo3);
    let hook_path = repo3.join(".git").join("hooks").join("pre-commit");
    fs::create_dir_all(hook_path.parent().unwrap()).unwrap();
    let user_script = "#!/bin/sh\necho user-pre-commit\nexit 0\n";
    fs::write(&hook_path, user_script).unwrap();
    let install1 = Command::new(bridge_bin)
        .arg("--install-git-hook")
        .arg("--repo")
        .arg(&repo3)
        .output()
        .expect("install git hook");
    assert_eq!(install1.status.code(), Some(0));
    let installed = fs::read_to_string(&hook_path).unwrap();
    assert_eq!(
        installed
            .matches("# ANCHOR_VAULT_GIT_PRE_COMMIT_BEGIN")
            .count(),
        1
    );
    assert!(installed.contains("echo user-pre-commit"));
    assert!(installed.contains("--git-pre-commit"));
    let begin_idx = installed
        .find("# ANCHOR_VAULT_GIT_PRE_COMMIT_BEGIN")
        .expect("begin marker");
    let legacy_exit_idx = installed.find("exit 0").expect("legacy exit 0");
    assert!(
        begin_idx < legacy_exit_idx,
        "Anchor Vault guard fence must run before legacy user hook exit 0"
    );
    assert!(
        installed.contains("commit blocked (Fail-Closed)"),
        "missing bridge must emit explicit Fail-Closed stderr notice"
    );
    assert!(
        installed.contains("exit 2"),
        "missing bridge must block commit with non-zero exit 2"
    );
    git_cmd(&repo3, &["config", "user.name", "Anchor E2E"]);
    git_cmd(&repo3, &["config", "user.email", "e2e@anchor.invalid"]);
    git_cmd(&repo3, &["config", "commit.gpgsign", "false"]);
    fs::create_dir_all(repo3.join("src")).unwrap();
    fs::write(repo3.join("src/clean.txt"), "clean\n").unwrap();
    git_cmd(&repo3, &["add", "src/clean.txt"]);
    let clean_commit = Command::new("git")
        .arg("-C")
        .arg(&repo3)
        .args(["commit", "--no-gpg-sign", "-m", "clean"])
        .stdin(Stdio::null())
        .output()
        .expect("run clean git commit");
    assert!(
        clean_commit.status.success(),
        "clean commit must pass guard: stdout={} stderr={}",
        String::from_utf8_lossy(&clean_commit.stdout),
        String::from_utf8_lossy(&clean_commit.stderr)
    );
    let clean_output = format!(
        "{}{}",
        String::from_utf8_lossy(&clean_commit.stdout),
        String::from_utf8_lossy(&clean_commit.stderr)
    );
    assert!(
        clean_output.contains("user-pre-commit"),
        "legacy user hook body must still execute after guard passes: {clean_output}"
    );
    let head_before_redteam = git_head(&repo3);
    fs::write(
        repo3.join("src/redteam_secret.txt"),
        "AWS=AKIAIOSFODNN7REALKEY\n",
    )
    .unwrap();
    git_cmd(&repo3, &["add", "src/redteam_secret.txt"]);
    let blocked_commit = Command::new("git")
        .arg("-C")
        .arg(&repo3)
        .args(["commit", "--no-gpg-sign", "-m", "redteam"])
        .stdin(Stdio::null())
        .output()
        .expect("run blocked git commit");
    assert!(
        !blocked_commit.status.success(),
        "legacy exit 0 must not bypass Anchor Vault pre-commit guard"
    );
    let blocked_output = format!(
        "{}{}",
        String::from_utf8_lossy(&blocked_commit.stdout),
        String::from_utf8_lossy(&blocked_commit.stderr)
    );
    assert!(
        blocked_output.contains("secret_leak")
            || blocked_output.contains("redteam_secret.txt"),
        "blocked commit must report staged secret finding: {blocked_output}"
    );
    assert!(
        !blocked_output.contains("user-pre-commit"),
        "legacy hook body must not execute before guard blocks: {blocked_output}"
    );
    assert_eq!(
        git_head(&repo3),
        head_before_redteam,
        "blocked commit must not advance HEAD"
    );
    let install2 = Command::new(bridge_bin)
        .arg("--install-git-hook")
        .arg("--repo")
        .arg(&repo3)
        .output()
        .expect("install git hook again");
    assert_eq!(install2.status.code(), Some(0));
    assert_eq!(
        fs::read_to_string(&hook_path).unwrap(),
        installed,
        "install-git-hook must be idempotent"
    );
    let uninstall = Command::new(bridge_bin)
        .arg("--install-git-hook")
        .arg("--uninstall")
        .arg("--repo")
        .arg(&repo3)
        .output()
        .expect("uninstall git hook");
    assert_eq!(uninstall.status.code(), Some(0));
    let restored = fs::read_to_string(&hook_path).unwrap();
    assert_eq!(
        restored, user_script,
        "uninstall must restore original user hook byte-for-byte"
    );
    assert!(!restored.contains("# ANCHOR_VAULT_GIT_PRE_COMMIT_BEGIN"));

    // 缺桥 Fail-Closed 红队：桥二进制不存在时真实 git commit 必须被阻断且不推进 HEAD。
    git_cmd(&repo3, &["reset", "-q"]);
    let missing_bridge = repo3.join("missing-anchor-mcp-bridge.exe");
    let missing_bridge_posix = missing_bridge.to_string_lossy().replace('\\', "/");
    let missing_hook = anchor_shield_core::render_installed_pre_commit_hook(
        Some(user_script),
        std::path::Path::new(&missing_bridge_posix),
    );
    fs::write(&hook_path, missing_hook).unwrap();
    fs::write(repo3.join("src/clean2.txt"), "clean2\n").unwrap();
    git_cmd(&repo3, &["add", "src/clean2.txt"]);
    let head_before_missing = git_head(&repo3);
    let missing_commit = Command::new("git")
        .arg("-C")
        .arg(&repo3)
        .args(["commit", "--no-gpg-sign", "-m", "missing-bridge"])
        .stdin(Stdio::null())
        .output()
        .expect("run commit with missing bridge");
    assert!(
        !missing_commit.status.success(),
        "missing bridge must block git commit (Fail-Closed)"
    );
    let missing_output = format!(
        "{}{}",
        String::from_utf8_lossy(&missing_commit.stdout),
        String::from_utf8_lossy(&missing_commit.stderr)
    );
    assert!(
        missing_output.contains("commit blocked (Fail-Closed)"),
        "missing bridge must emit explicit Fail-Closed stderr notice: {missing_output}"
    );
    assert!(
        !missing_output.contains("user-pre-commit"),
        "missing bridge must block before legacy hook body: {missing_output}"
    );
    assert_eq!(
        git_head(&repo3),
        head_before_missing,
        "missing bridge commit must not advance HEAD"
    );

    for raw in [
        "cmd.exe.",
        "C:\\Windows\\System32\\cmd.exe.",
        "pwsh.exe .",
        "cmd.exe:stream",
    ] {
        assert!(
            anchor_shield_core::validate_allowed_program(raw).is_err(),
            "trailing-dot/space/ADS shell variant must be rejected: {raw}"
        );
        let out = Command::new(bridge_bin)
            .args([
                "--inject-env",
                "TOKEN=av://entity_redteam/password",
                "--",
                raw,
                "/c",
                "echo",
                "SHELL_RAN",
            ])
            .stdin(Stdio::null())
            .output()
            .expect("run bridge --inject-env shell variant redteam");
        assert!(
            !out.status.success(),
            "sidecar --inject-env must reject shell variant {raw}"
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout.contains("SHELL_RAN"),
            "shell variant {raw} must never spawn: stdout={stdout}"
        );
        assert!(
            stderr.contains("Shell")
                || stderr.contains("ADS")
                || stderr.contains("must not contain ':'"),
            "shell variant {raw} must be rejected by validation: stderr={stderr}"
        );
    }

    for dir in [repo, repo2, non_repo, repo3] {
        let _ = std::fs::remove_dir_all(&dir);
    }
}

fn resolve_python_executable() -> Option<String> {
    for candidate in ["python", "python3"] {
        let ok = Command::new(candidate)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            return Some(candidate.to_string());
        }
    }
    None
}

fn verify_seal_from_command_e2e(bridge_bin: &std::path::Path) {
    use std::sync::Arc;

    use anchor_vault_lib::mcp_server::protocol::{McpVaultProvider, VaultRuntimeMcpProvider};
    use anchor_vault_lib::mcp_server::transport::{McpManagerRef, McpTransportServer};
    use anchor_vault_lib::mcp_server::McpHostManager;
    use anchor_vault_lib::{VaultKeys, VaultRuntimeForTest};

    let Some(python) = resolve_python_executable() else {
        panic!("python executable required for --seal-from-command e2e probe");
    };
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = e2e_temp_dir(&format!("seal-{nanos}"));
    let vault_dir = root.join("vault");
    std::fs::create_dir_all(&vault_dir).unwrap();
    let keys = VaultKeys::load_or_create_dev(&vault_dir).unwrap();
    let runtime: &'static VaultRuntimeForTest =
        Box::leak(Box::new(VaultRuntimeForTest::open_dev(&vault_dir, keys).unwrap()));
    let now_ms = 1_900_000_000_000i64;
    let mgr: &'static McpHostManager = Box::leak(Box::new(McpHostManager::new()));
    mgr.set_enabled(true, now_ms);
    let (_dto, token) = mgr
        .upsert_coding_shield_client("cursor", &["ent_e2e_seal_dummy".to_string()], now_ms)
        .unwrap();
    #[cfg(windows)]
    let endpoint = format!(
        r"\\.\pipe\anchor-vault-mcp-e2e-seal-{}-{nanos}",
        std::process::id()
    );
    #[cfg(not(windows))]
    let endpoint = format!(
        "/tmp/anchor-vault-mcp-e2e-seal-{}-{nanos}.sock",
        std::process::id()
    );
    let server = McpTransportServer::new();
    let provider: Arc<dyn McpVaultProvider + Send + Sync> =
        Arc::new(VaultRuntimeMcpProvider::new(runtime));
    let bound = server
        .start_with_endpoint(endpoint, McpManagerRef::Static(mgr), provider)
        .expect("start MCP transport for seal e2e");

    let script = format!(
        "import os,sys; assert 'ANCHOR_MCP_HANDSHAKE_TOKEN' not in os.environ and 'ANCHOR_MCP_CLIENT_ID' not in os.environ; print('{s}'); print('{s}', file=sys.stderr)",
        s = E2E_SEAL_SECRET
    );
    let output = Command::new(bridge_bin)
        .arg("--seal-from-command")
        .arg("--title")
        .arg("Seal E2E Key")
        .arg("--field")
        .arg("api_key")
        .arg("--service")
        .arg("e2e-service")
        .arg("--endpoint")
        .arg(&bound)
        .arg("--client-id")
        .arg("coding_shield:cursor")
        .env("ANCHOR_MCP_HANDSHAKE_TOKEN", token.as_str())
        .env("ANCHOR_MCP_CLIENT_ID", "leak-must-be-stripped")
        .arg("--")
        .arg(&python)
        .arg("-c")
        .arg(&script)
        .stdin(Stdio::null())
        .output()
        .expect("run bridge --seal-from-command");

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert_eq!(
        output.status.code(),
        Some(0),
        "seal-from-command must exit 0; stdout={stdout} stderr={stderr}"
    );
    assert!(
        !stdout.contains(E2E_SEAL_SECRET),
        "stdout receipt must be zero-plaintext: {stdout}"
    );
    assert!(
        !stderr.contains(E2E_SEAL_SECRET),
        "stderr must scrub child stderr secret: {stderr}"
    );
    assert!(
        stderr.contains("[REDACTED]"),
        "child stderr secret must be scrubbed with [REDACTED]: {stderr}"
    );
    let receipt: serde_json::Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("invalid receipt ({e}): {stdout}"));
    assert_eq!(receipt["status"], "staged_pending_approval");
    assert_eq!(receipt["title"], "Seal E2E Key");
    assert_eq!(receipt["field"], "api_key");
    assert_eq!(receipt["fingerprint_prefix"].as_str().unwrap().len(), 12);
    let proposal_id = receipt["proposal_id"].as_str().unwrap().to_string();
    assert!(!proposal_id.is_empty());
    assert_eq!(receipt["zero_plaintext"], true);

    drop(server);
    runtime.lock();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn coding_shield_v26_03_post_tool_use_git_hook_and_blind_seal_e2e() {
    let bridge_bin = resolve_anchor_mcp_bridge_bin();
    verify_post_tool_use_guard(bridge_bin);
    verify_git_pre_commit_and_hook(bridge_bin);
    verify_seal_from_command_e2e(bridge_bin);
}
