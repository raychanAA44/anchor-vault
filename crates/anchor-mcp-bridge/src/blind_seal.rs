//! Wave V26-03 · `--seal-from-command` 洁净室子进程执行、stdout 盲捕与零明文回执模块。

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};

use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::{
    bridge_sha256_hex, format_vault_rpc_error, inject_initialize_auth, send_and_recv_jsonrpc,
    validate_inject_target_program, BridgeConfig, ENV_CLIENT_ID, ENV_HANDSHAKE_TOKEN,
};

pub(crate) const MAX_SEAL_STDOUT_BYTES: usize = 65_536;
const MAX_SEAL_STDERR_BYTES: usize = 65_536;
const ALLOWED_SEAL_FIELDS: &[&str] = &["password", "api_key", "token", "secret"];

/// 校验并规范化 `--seal-from-command` 参数（title 必填 <=160；field 缺省 secret）。
pub(crate) fn normalize_seal_params(
    title: Option<&str>,
    field: Option<&str>,
    service: Option<&str>,
) -> Result<(String, String, Option<String>), String> {
    let title = title
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "--seal-from-command requires non-empty --title".to_string())?;
    if title.chars().count() > 160 {
        return Err("--title must be <= 160 characters".to_string());
    }
    let field = field
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "secret".to_string());
    if !ALLOWED_SEAL_FIELDS.contains(&field.as_str()) {
        return Err(format!(
            "--field must be one of password|api_key|token|secret, got: {field}"
        ));
    }
    let service = service
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.chars().count() > 160 {
                Err("--service must be <= 160 characters".to_string())
            } else {
                Ok(s.to_string())
            }
        })
        .transpose()?;
    Ok((title.to_string(), field, service))
}

fn spawn_bounded_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
    limit: usize,
) -> std::thread::JoinHandle<Result<(Vec<u8>, bool), String>> {
    std::thread::spawn(move || {
        let Some(pipe) = pipe else {
            return Ok((Vec::new(), false));
        };
        let mut reader = pipe.take((limit as u64) + 1);
        let mut out = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    out.extend_from_slice(&chunk[..n]);
                    if out.len() > limit {
                        return Ok((out, true));
                    }
                }
                Err(err) => return Err(format!("读取封存子进程输出失败: {err}")),
            }
        }
        Ok((out, false))
    })
}

fn scrub_and_forward_stderr(stderr_text: &str, secret_hint: Option<&str>) {
    if stderr_text.is_empty() {
        return;
    }
    let scrubbed = match secret_hint.filter(|s| s.len() >= 3) {
        Some(secret) => {
            anchor_shield_core::scrub_secret_four_encodings(stderr_text, &[secret]).0
        }
        None => stderr_text.to_string(),
    };
    if !scrubbed.is_empty() {
        eprint!("{scrubbed}");
        if !scrubbed.ends_with('\n') {
            eprintln!();
        }
    }
}

/// 在洁净室中执行命令并盲捕 stdout（<= 65,536 B，trim 末尾换行，非空校验），
/// stderr 经四编码密料清洗后转发（防止子进程报错把新秘钥带回终端）。
pub(crate) fn capture_cleanroom_stdout(
    exec_command: &[String],
) -> Result<Zeroizing<String>, String> {
    if exec_command.is_empty() {
        return Err("缺少待封存的目标子命令".to_string());
    }
    let program = validate_inject_target_program(exec_command)?;
    let mut cmd = Command::new(&program);
    if exec_command.len() > 1 {
        cmd.args(&exec_command[1..]);
    }
    anchor_shield_core::apply_cleanroom_env(&mut cmd);
    // 双保险：显式剥离桥接自身握手凭据，绝不透传给目标子进程。
    cmd.env_remove(ENV_HANDSHAKE_TOKEN).env_remove(ENV_CLIENT_ID);
    anchor_shield_core::configure_isolated_process_group(&mut cmd);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("启动封存子进程 `{program}` 失败: {e}"))?;
    let job = anchor_shield_core::JobHandle::new_kill_on_close()
        .map_err(|e| format!("创建进程树隔离 Job 失败: {e}"))?;
    job.assign_child(&child)
        .map_err(|e| format!("绑定进程树隔离 Job 失败: {e}"))?;

    let stdout_handle = spawn_bounded_reader(child.stdout.take(), MAX_SEAL_STDOUT_BYTES);
    let stderr_handle = spawn_bounded_reader(child.stderr.take(), MAX_SEAL_STDERR_BYTES);
    let wait_result = child.wait();
    let stdout_join = stdout_handle
        .join()
        .map_err(|_| "读取封存子进程 stdout 线程异常".to_string())?;
    let stderr_join = stderr_handle
        .join()
        .map_err(|_| "读取封存子进程 stderr 线程异常".to_string())?;
    drop(job);

    let (stdout_bytes, stdout_overflow) = stdout_join?;
    let (stderr_bytes, _stderr_overflow) = stderr_join?;
    let stderr_text = String::from_utf8_lossy(&stderr_bytes).to_string();
    let stdout_zeroizing = Zeroizing::new(stdout_bytes);

    let status = wait_result.map_err(|e| format!("等待封存子进程 `{program}` 退出失败: {e}"))?;
    if !status.success() {
        let code = status.code().unwrap_or(1);
        let partial = String::from_utf8_lossy(stdout_zeroizing.as_slice()).to_string();
        let partial_trimmed = partial.trim_end_matches(&['\r', '\n'][..]);
        scrub_and_forward_stderr(
            &stderr_text,
            if partial_trimmed.len() >= 3 {
                Some(partial_trimmed)
            } else {
                None
            },
        );
        return Err(format!(
            "封存子进程 `{program}` 退出码非零 ({code})，已原地清零并拒绝提交不完整输出"
        ));
    }
    if stdout_overflow {
        scrub_and_forward_stderr(&stderr_text, None);
        return Err(format!(
            "封存子进程 stdout 超过 {MAX_SEAL_STDOUT_BYTES} 字节上限，已 Fail-Closed 拒收"
        ));
    }
    let stdout_text = std::str::from_utf8(stdout_zeroizing.as_slice())
        .map_err(|_| "封存子进程 stdout 非合法 UTF-8，已拒收".to_string())?
        .to_string();
    let secret = Zeroizing::new(
        stdout_text
            .trim_end_matches(&['\r', '\n'][..])
            .to_string(),
    );
    if secret.is_empty() {
        scrub_and_forward_stderr(&stderr_text, None);
        return Err("封存子进程 stdout 为空，拒绝提交空凭据".to_string());
    }
    scrub_and_forward_stderr(&stderr_text, Some(secret.as_str()));
    Ok(secret)
}

/// 确定性幂等键：`title + field + source_argv + sha256(secret)`。
pub(crate) fn compute_seal_request_key(
    title: &str,
    field: &str,
    source_argv: &[String],
    secret: &str,
) -> String {
    let secret_sha = bridge_sha256_hex(secret.as_bytes());
    let material = format!(
        "{title}\u{0}{field}\u{0}{}\u{0}{secret_sha}",
        source_argv.join("\u{1f}")
    );
    let digest = bridge_sha256_hex(material.as_bytes());
    format!("seal_{}", &digest[..32])
}

/// 走与 `--inject-env` 一致的双纪元 initialize 握手并调用 `coding_shield/seal_from_command`。
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_seal_sequence<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    config: &BridgeConfig,
    title: &str,
    field: &str,
    service: Option<&str>,
    secret: &str,
    source_argv: &[String],
) -> Result<Value, String> {
    let init_raw = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {
                "name": "anchor-mcp-bridge-seal-from-command",
                "version": env!("CARGO_PKG_VERSION"),
            }
        }
    })
    .to_string();
    let init_frame = inject_initialize_auth(
        &init_raw,
        config.client_id.as_deref(),
        config.handshake_token.as_deref(),
    );
    let init_resp = send_and_recv_jsonrpc(reader, writer, &init_frame, "initialize")?;
    if let Some(err) = init_resp.get("error") {
        return Err(format_vault_rpc_error(err, "initialize"));
    }

    let request_key = compute_seal_request_key(title, field, source_argv, secret);
    let seal_frame = format!(
        "{}\n",
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "coding_shield/seal_from_command",
            "params": {
                "title": title,
                "field": field,
                "service": service,
                "secret_value": secret,
                "source_argv": source_argv,
                "request_key": request_key,
            }
        })
    );
    let seal_resp =
        send_and_recv_jsonrpc(reader, writer, &seal_frame, "coding_shield/seal_from_command")?;
    if let Some(err) = seal_resp.get("error") {
        return Err(format_vault_rpc_error(err, "coding_shield/seal_from_command"));
    }
    let result = seal_resp
        .get("result")
        .cloned()
        .ok_or_else(|| "桌面金库返回的盲封响应缺少 result 字段".to_string())?;
    Ok(result)
}

/// 仅输出白名单标量字段的零明文回执，绝不携带 secret_value 或其任何编码形态。
pub(crate) fn render_seal_receipt(result: &Value) -> Result<String, String> {
    let scalar = |key: &str| -> Value {
        match result.get(key) {
            Some(Value::String(s)) => Value::String(s.clone()),
            Some(Value::Bool(b)) => Value::Bool(*b),
            Some(Value::Number(n)) => Value::Number(n.clone()),
            _ => Value::Null,
        }
    };
    let receipt = json!({
        "status": result
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("staged_pending_approval"),
        "proposal_id": scalar("proposal_id"),
        "title": scalar("title"),
        "field": scalar("field"),
        "fingerprint_prefix": scalar("fingerprint_prefix"),
        "deduplicated": scalar("deduplicated"),
        "zero_plaintext": true,
        "message": result
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("已盲封进待审箱，等待人工确认后方可入库"),
    });
    serde_json::to_string(&receipt).map_err(|e| format!("序列化盲封回执失败: {e}"))
}

#[cfg(windows)]
fn call_seal_host(
    config: &BridgeConfig,
    title: &str,
    field: &str,
    service: Option<&str>,
    secret: &str,
    source_argv: &[String],
) -> Result<Value, String> {
    let endpoint = &config.endpoint;
    let pipe = super::win_client::OverlappedPipe::connect(endpoint).map_err(|e| {
        format!(
            "无法连接 Anchor Vault 本地管道 (`{endpoint}`): {e}。\
             请确认桌面金库已启动、已解锁、未处于公共防窥模式，且已开启本地 MCP 管道。"
        )
    })?;
    let mut reader = BufReader::new(super::win_client::PipeReader(std::sync::Arc::clone(&pipe)));
    let mut writer = super::win_client::PipeWriter(std::sync::Arc::clone(&pipe));
    let result = execute_seal_sequence(
        &mut reader,
        &mut writer,
        config,
        title,
        field,
        service,
        secret,
        source_argv,
    );
    pipe.cancel_io();
    drop(reader);
    drop(writer);
    drop(pipe);
    result
}

#[cfg(not(windows))]
fn call_seal_host(
    config: &BridgeConfig,
    title: &str,
    field: &str,
    service: Option<&str>,
    secret: &str,
    source_argv: &[String],
) -> Result<Value, String> {
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;

    let endpoint = &config.endpoint;
    let stream = UnixStream::connect(endpoint).map_err(|e| {
        format!(
            "无法连接 Anchor Vault 本地套接字 (`{endpoint}`): {e}。\
             请确认桌面金库已启动、已解锁、未处于公共防窥模式，且已开启本地 MCP 管道。"
        )
    })?;
    let mut writer = stream
        .try_clone()
        .map_err(|e| format!("克隆本地套接字失败: {e}"))?;
    let mut reader = BufReader::new(stream);
    let result = execute_seal_sequence(
        &mut reader,
        &mut writer,
        config,
        title,
        field,
        service,
        secret,
        source_argv,
    );
    let _ = writer.shutdown(Shutdown::Both);
    result
}

/// 独立侧车 CLI 入口：洁净室盲捕 → 管道提交待审 → stdout 仅打印零明文回执。
pub(crate) fn run_blind_seal_cli(config: &BridgeConfig) -> Result<(), String> {
    let title = config
        .seal_title
        .as_deref()
        .ok_or_else(|| "内部参数缺失: seal title".to_string())?;
    let field = config
        .seal_field
        .as_deref()
        .ok_or_else(|| "内部参数缺失: seal field".to_string())?;
    let service = config.seal_service.as_deref();
    let secret = capture_cleanroom_stdout(&config.exec_command)?;
    let result = call_seal_host(
        config,
        title,
        field,
        service,
        secret.as_str(),
        &config.exec_command,
    )
    .map_err(|err| {
        // 若宿主返回错误文本意外夹带秘钥，亦在出口做四编码清洗，确保终端零明文。
        let scrubbed = anchor_shield_core::scrub_secret_four_encodings(&err, &[secret.as_str()]).0;
        format!("盲封提交失败: {scrubbed}")
    })?;
    let receipt = render_seal_receipt(&result)?;
    if receipt.contains(secret.as_str()) {
        return Err("盲封回执自检判定含明文，已拒绝输出".to_string());
    }
    println!("{receipt}");
    Ok(())
}

#[cfg(test)]
mod blind_seal_tests {
    use super::*;
    use std::io::Cursor;

    fn test_config(client_id: Option<&str>, token: Option<&str>) -> BridgeConfig {
        BridgeConfig {
            endpoint: r"\\.\pipe\anchor-vault-mcp".to_string(),
            client_id: client_id.map(str::to_string),
            handshake_token: token.map(str::to_string),
            doctor: false,
            coding_guard: false,
            scan_dir: None,
            json_output: false,
            inject_envs: Vec::new(),
            exec_command: Vec::new(),
            git_pre_commit: false,
            git_hook_install: false,
            git_hook_uninstall: false,
            repo_dir: None,
            seal_from_command: true,
            seal_title: None,
            seal_field: None,
            seal_service: None,
        }
    }

    #[test]
    fn normalize_seal_params_validates_title_field_and_service() {
        assert!(normalize_seal_params(None, None, None).is_err());
        assert!(normalize_seal_params(Some("  "), None, None).is_err());
        assert!(normalize_seal_params(Some(&"x".repeat(161)), None, None).is_err());
        assert!(normalize_seal_params(Some("T"), Some("bogus"), None).is_err());
        let (title, field, service) =
            normalize_seal_params(Some(" Stripe Key "), Some("API_KEY"), Some(" stripe "))
                .unwrap();
        assert_eq!(title, "Stripe Key");
        assert_eq!(field, "api_key");
        assert_eq!(service.as_deref(), Some("stripe"));
        let (_, default_field, _) = normalize_seal_params(Some("T"), None, None).unwrap();
        assert_eq!(default_field, "secret");
    }

    #[test]
    fn forbidden_shell_is_blocked_before_spawn() {
        for shell in ["powershell.exe", "cmd.exe", "bash", "zsh", "pwsh"] {
            let argv = vec![shell.to_string(), "-c".to_string(), "echo hi".to_string()];
            let err = capture_cleanroom_stdout(&argv).unwrap_err();
            assert!(
                err.contains("Shell") || err.contains("禁止"),
                "shell `{shell}` must be blocked, err={err}"
            );
        }
    }

    #[test]
    fn seal_sequence_uses_initialize_and_emits_zero_plaintext_receipt() {
        let secret = "sk-proj-SealSeqUnitSecret9988776655";
        let init_resp =
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2024-11-05\"}}\n";
        let seal_resp = "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"status\":\"staged_pending_approval\",\"proposal_id\":\"prop_seal_1\",\"title\":\"Stripe\",\"field\":\"api_key\",\"fingerprint_prefix\":\"abcdef123456\",\"deduplicated\":false,\"message\":\"ok\"}}\n";
        let input = Cursor::new(format!("{init_resp}{seal_resp}").into_bytes());
        let mut reader = BufReader::new(input);
        let mut writer: Vec<u8> = Vec::new();
        let cfg = test_config(Some("coding_shield:cursor"), Some("tok_123"));
        let argv = vec!["git".to_string(), "status".to_string()];
        let result = execute_seal_sequence(
            &mut reader,
            &mut writer,
            &cfg,
            "Stripe",
            "api_key",
            Some("stripe"),
            secret,
            &argv,
        )
        .unwrap();
        let sent = String::from_utf8(writer).unwrap();
        assert!(sent.contains("coding_shield/seal_from_command"), "sent={sent}");
        assert!(sent.contains("\"secret_value\""), "sent={sent}");
        assert!(sent.contains("coding_shield:cursor"));
        assert!(sent.contains("tok_123"));
        let request_key = compute_seal_request_key("Stripe", "api_key", &argv, secret);
        assert!(sent.contains(&request_key), "sent={sent}");
        assert!(request_key.starts_with("seal_"));
        assert_eq!(request_key.len(), 5 + 32);

        let receipt = render_seal_receipt(&result).unwrap();
        assert!(receipt.contains("prop_seal_1"));
        assert!(receipt.contains("abcdef123456"));
        assert!(receipt.contains("staged_pending_approval"));
        assert!(!receipt.contains(secret), "receipt must be zero-plaintext");
    }

    #[test]
    fn request_key_is_deterministic_and_changes_with_secret_or_argv() {
        let argv = vec!["git".to_string(), "status".to_string()];
        let a = compute_seal_request_key("T", "api_key", &argv, "secret-a");
        let b = compute_seal_request_key("T", "api_key", &argv, "secret-a");
        let c = compute_seal_request_key("T", "api_key", &argv, "secret-b");
        let d = compute_seal_request_key(
            "T",
            "api_key",
            &["git".to_string(), "log".to_string()],
            "secret-a",
        );
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
    }
}
