//! Slice R4-5 · `anchor-mcp-bridge` 独立 stdio <-> Named Pipe / Unix Socket 透明桥接 CLI。
//!
//! 供 Claude Desktop / Cursor / OpenCode 等本地 MCP 客户端在 `mcp.json` 中直接启动：
//! ```json
//! {
//!   "mcpServers": {
//!     "anchor-vault": {
//!       "command": "anchor-mcp-bridge",
//!       "args": ["--stdio"]
//!     }
//!   }
//! }
//! ```
//!
//! 安全边界：
//! - 零网络库、零额外第三方依赖、零本地磁盘密钥缓存；
//! - 仅将本机 `stdin` / `stdout` 的 NDJSON 行透明双向转发至 Anchor Vault 本地 Named Pipe / Unix Socket；
//! - 若宿主未启动或处于锁屏状态，立即向 `stderr` 输出清晰提示并以非零状态码退出，绝不静默挂死。

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;

use anchor_shield_core::guard_eval::CodingGuardHost;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

mod blind_seal;
mod git_hook;

const ENV_CLIENT_ID: &str = "ANCHOR_MCP_CLIENT_ID";
const ENV_HANDSHAKE_TOKEN: &str = "ANCHOR_MCP_HANDSHAKE_TOKEN";
const ENV_ANCHOR_ENV: &str = "ANCHOR_ENV";
const STATELESS_PROTOCOL_VERSION: &str = "2026-07-28";
const MAX_SCAN_FILE_BYTES: u64 = 1024 * 1024;
const MAX_SCAN_DEPTH: usize = 12;

thread_local! {
    static SELECTED_ENV: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
    static SELECTED_CODING_GUARD_HOST: std::cell::Cell<CodingGuardHost> =
        const { std::cell::Cell::new(CodingGuardHost::Auto) };
}

fn selected_env() -> Option<String> {
    SELECTED_ENV.with(|slot| slot.borrow().clone())
}

fn set_selected_env(value: Option<String>) {
    SELECTED_ENV.with(|slot| *slot.borrow_mut() = value);
}

fn coding_guard_host() -> CodingGuardHost {
    SELECTED_CODING_GUARD_HOST.with(|slot| slot.get())
}

fn set_coding_guard_host(host: CodingGuardHost) {
    SELECTED_CODING_GUARD_HOST.with(|slot| slot.set(host));
}

#[cfg(windows)]
const DEFAULT_ENDPOINT: &str = r"\\.\pipe\anchor-vault-mcp";

#[derive(Debug, Clone, PartialEq, Eq)]
struct BridgeConfig {
    endpoint: String,
    client_id: Option<String>,
    handshake_token: Option<String>,
    doctor: bool,
    coding_guard: bool,
    scan_dir: Option<String>,
    json_output: bool,
    inject_envs: Vec<(String, String)>,
    exec_command: Vec<String>,
    git_pre_commit: bool,
    git_hook_install: bool,
    git_hook_uninstall: bool,
    repo_dir: Option<String>,
    seal_from_command: bool,
    seal_title: Option<String>,
    seal_field: Option<String>,
    seal_service: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DoctorReport {
    endpoint: String,
    client_id: String,
    client_name: String,
    profile: String,
    tools_count: usize,
}

fn default_endpoint() -> String {
    #[cfg(windows)]
    {
        DEFAULT_ENDPOINT.to_string()
    }
    #[cfg(not(windows))]
    {
        if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
            let trimmed = runtime_dir.trim();
            if !trimmed.is_empty() {
                return format!("{}/anchor-vault-mcp.sock", trimmed.trim_end_matches('/'));
            }
        }
        format!("/tmp/anchor-vault-mcp-{}.sock", std::process::id())
    }
}

fn normalize_env_name(raw: &str) -> Result<String, String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty()
        || lower.len() > 32
        || !lower
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(format!("invalid environment name: {raw:?}"));
    }
    Ok(match lower.as_str() {
        "production" => "prod".to_string(),
        "development" => "dev".to_string(),
        "stage" => "staging".to_string(),
        _ => lower,
    })
}

fn is_valid_env_key(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn manifest_bindings_from_node(
    node: &Value,
    env_name: &str,
) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    if let Some(map) = node.as_object() {
        for (key, value) in map {
            let pointer = value
                .as_str()
                .or_else(|| value.get("pointer").and_then(Value::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    format!("env_profiles.{env_name}.{key} 缺少字符串 pointer")
                })?;
            if !is_valid_env_key(key) {
                return Err(format!(
                    "env_profiles.{env_name} 含非法环境变量名: {key}"
                ));
            }
            if !is_valid_av_pointer(pointer) {
                return Err(format!(
                    "env_profiles.{env_name}.{key} 含非法 av:// 指针"
                ));
            }
            out.push((key.clone(), pointer.to_string()));
        }
        return Ok(out);
    }
    if let Some(items) = node.as_array() {
        for item in items {
            let key = item
                .get("env_var")
                .or_else(|| item.get("name"))
                .or_else(|| item.get("env"))
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or_default();
            let pointer = item
                .get("pointer")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or_default();
            if !is_valid_env_key(key) || !is_valid_av_pointer(pointer) {
                return Err(format!(
                    "env_profiles.{env_name} 含非法绑定条目（需 env_var + av:// pointer）"
                ));
            }
            out.push((key.to_string(), pointer.to_string()));
        }
        return Ok(out);
    }
    Err(format!("env_profiles.{env_name} 必须是对象或数组"))
}

fn read_env_profile_bindings(
    base_dir: Option<&str>,
    env_name: &str,
) -> Result<Vec<(String, String)>, String> {
    let base = base_dir
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    let path = base.join(".anchorvault.json");
    let raw = match fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("无法读取 {}: {err}", path.display())),
    };
    if raw.len() > MAX_SCAN_FILE_BYTES as usize {
        return Err(format!("{} 超过 1 MiB 上限", path.display()));
    }
    let manifest: Value = serde_json::from_str(&raw)
        .map_err(|err| format!("{} 不是合法 JSON: {err}", path.display()))?;
    let Some(profiles) = manifest.get("env_profiles") else {
        return match manifest.get("bindings") {
            Some(node) => manifest_bindings_from_node(node, env_name),
            None => Ok(Vec::new()),
        };
    };
    let profile_map = profiles
        .as_object()
        .ok_or_else(|| ".anchorvault.json env_profiles 必须是对象".to_string())?;
    let matched = profile_map.iter().find(|(key, _)| {
        normalize_env_name(key).ok().as_deref() == Some(env_name)
    });
    let Some((_, profile)) = matched else {
        return Err(format!(
            ".anchorvault.json env_profiles 缺少环境档位: {env_name}"
        ));
    };
    let node = profile.get("bindings").unwrap_or(profile);
    manifest_bindings_from_node(node, env_name)
}

fn hydrate_env_profile(config: &mut BridgeConfig) -> Result<(), String> {
    let Some(env_name) = selected_env() else {
        return Ok(());
    };
    if config.exec_command.is_empty() {
        // --stdio / --doctor / --scan only need the normalized environment metadata.
        return Ok(());
    }
    let profile_bindings =
        read_env_profile_bindings(config.repo_dir.as_deref(), &env_name)?;
    for (key, pointer) in profile_bindings {
        if !config
            .inject_envs
            .iter()
            .any(|(existing, _)| existing.eq_ignore_ascii_case(&key))
        {
            config.inject_envs.push((key, pointer));
        }
    }
    if config.inject_envs.is_empty() {
        return Err(format!(
            "--env {env_name} 未提供任何绑定；请在 .anchorvault.json 的 env_profiles 或 --inject-env 中配置"
        ));
    }
    config.inject_envs.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(())
}

fn print_usage() {
    eprintln!(
        "anchor-mcp-bridge — Anchor Vault local MCP stdio bridge & offline perimeter scanner\n\
         Usage:\n\
          anchor-mcp-bridge [--stdio] [--env <dev|staging|prod>] [--endpoint <pipe-or-socket-path>] [--client-id <id>] [--token-env <ENV_NAME>]\n\
          anchor-mcp-bridge --doctor [--endpoint <pipe-or-socket-path>] [--client-id <id>] [--token-env <ENV_NAME>]\n\
          anchor-mcp-bridge --inject-env <KEY=av://entity_id/field> [--env <dev|staging|prod>] [--endpoint <pipe>] [--client-id <id>] [--token-env <ENV>] -- <cmd> [args...]\n\
          anchor-mcp-bridge --coding-guard [--host <auto|claude|cursor|codex|goose|windsurf|devin|copilot>] [--stdio] [--endpoint <pipe>] [--client-id <id>] [--token-env <ENV>]\n\
            (PreToolUse + PostToolUse + UserPromptSubmit; auto-loads .avignore from event cwd/process cwd)\n\
          anchor-mcp-bridge --git-pre-commit [--repo <dir>] [--json]\n\
          anchor-mcp-bridge --install-git-hook [--repo <dir>] [--uninstall]\n\
          anchor-mcp-bridge --seal-from-command --title <TITLE> [--field <password|api_key|token|secret>] [--service <SERVICE>] [--endpoint <pipe>] [--client-id <id>] [--token-env <ENV>] -- <cmd> [args...]\n\
          anchor-mcp-bridge --scan <dir> [--json]\n\
         Environment:\n\
           {ENV_CLIENT_ID}         Whitelisted MCP client ID (overridden by --client-id)\n\
           {ENV_HANDSHAKE_TOKEN}   One-time handshake token (overridden by --token-env)\n\
           {ENV_ANCHOR_ENV}        Optional normalized environment profile (overridden by --env)\n\
         Default endpoint: {}",
        default_endpoint()
    );
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn parse_args() -> Result<Option<BridgeConfig>, String> {
    let mut config = parse_args_from(std::env::args().skip(1), non_empty_env)?;
    if let Some(config) = config.as_mut() {
        hydrate_env_profile(config)?;
    }
    Ok(config)
}

fn parse_args_from<I, F>(args_iter: I, env_lookup: F) -> Result<Option<BridgeConfig>, String>
where
    I: IntoIterator<Item = String>,
    F: Fn(&str) -> Option<String>,
{
    let mut args = args_iter.into_iter();
    let mut endpoint: Option<String> = None;
    let mut client_id: Option<String> = None;
    let mut token_env_name: String = ENV_HANDSHAKE_TOKEN.to_string();
    let mut env_name: Option<String> = None;
    let mut doctor = false;
    let mut coding_guard = false;
    let mut coding_guard_host = CodingGuardHost::Auto;
    let mut scan_dir: Option<String> = None;
    let mut json_output = false;
    let mut inject_envs: Vec<(String, String)> = Vec::new();
    let mut exec_command: Vec<String> = Vec::new();
    let mut git_pre_commit = false;
    let mut git_hook_install = false;
    let mut git_hook_uninstall = false;
    let mut repo_dir: Option<String> = None;
    let mut seal_from_command = false;
    let mut seal_title: Option<String> = None;
    let mut seal_field: Option<String> = None;
    let mut seal_service: Option<String> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--stdio" => {}
            "--doctor" => {
                doctor = true;
            }
            "--coding-guard" => {
                coding_guard = true;
            }
            "--host" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "missing value for --host".to_string())?;
                coding_guard_host = CodingGuardHost::parse(&raw)
                    .ok_or_else(|| format!("unsupported --host value: {raw}"))?;
            }
            "--git-pre-commit" => {
                git_pre_commit = true;
            }
            "--install-git-hook" => {
                git_hook_install = true;
            }
            "--uninstall" => {
                git_hook_uninstall = true;
            }
            "--repo" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for --repo".to_string())?;
                let trimmed = val.trim();
                if trimmed.is_empty() {
                    return Err("--repo cannot be empty".to_string());
                }
                repo_dir = Some(trimmed.to_string());
            }
            "--seal-from-command" => {
                seal_from_command = true;
            }
            "--title" => {
                seal_title = Some(
                    args.next()
                        .ok_or_else(|| "missing value for --title".to_string())?,
                );
            }
            "--field" => {
                seal_field = Some(
                    args.next()
                        .ok_or_else(|| "missing value for --field".to_string())?,
                );
            }
            "--service" => {
                seal_service = Some(
                    args.next()
                        .ok_or_else(|| "missing value for --service".to_string())?,
                );
            }
            "--inject-env" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing KEY=av://... value for --inject-env".to_string())?;
                let (raw_k, raw_ptr) = val.split_once('=').ok_or_else(|| {
                    "--inject-env must use KEY=av://<entity_id>/<field> format".to_string()
                })?;
                let env_key = raw_k.trim();
                let valid_key = !env_key.is_empty()
                    && env_key.len() <= 128
                    && env_key
                        .as_bytes()
                        .first()
                        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
                    && env_key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_');
                if !valid_key {
                    return Err(format!("invalid environment variable name in --inject-env: {env_key}"));
                }
                let ptr = raw_ptr.trim();
                if !is_valid_av_pointer(ptr) {
                    return Err(format!("invalid av:// pointer in --inject-env for {env_key}"));
                }
                inject_envs.push((env_key.to_string(), ptr.to_string()));
            }
            "--" => {
                exec_command.extend(args);
                break;
            }
            "--scan" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing directory path for --scan".to_string())?;
                let trimmed = val.trim();
                if trimmed.is_empty() {
                    return Err("--scan directory cannot be empty".to_string());
                }
                scan_dir = Some(trimmed.to_string());
            }
            "--json" => {
                json_output = true;
            }
            "-h" | "--help" => {
                print_usage();
                return Ok(None);
            }
            "--endpoint" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for --endpoint".to_string())?;
                if val.trim().is_empty() {
                    return Err("--endpoint cannot be empty".to_string());
                }
                endpoint = Some(val);
            }
            "--env" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for --env".to_string())?;
                env_name = Some(normalize_env_name(&val)?);
            }
            "--client-id" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for --client-id".to_string())?;
                let trimmed = val.trim();
                if trimmed.is_empty() {
                    return Err("--client-id cannot be empty".to_string());
                }
                client_id = Some(trimmed.to_string());
            }
            "--token-env" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for --token-env".to_string())?;
                let trimmed = val.trim();
                if trimmed.is_empty() {
                    return Err("--token-env cannot be empty".to_string());
                }
                token_env_name = trimmed.to_string();
            }
            other => {
                return Err(format!("unknown argument: {other}"));
            }
        }
    }

    if !inject_envs.is_empty() && exec_command.is_empty() {
        return Err("--inject-env requires `-- <command> [args...]`".to_string());
    }
    if git_hook_uninstall && !git_hook_install {
        return Err("--uninstall requires --install-git-hook".to_string());
    }
    if seal_from_command {
        if exec_command.is_empty() {
            return Err("--seal-from-command requires `-- <command> [args...]`".to_string());
        }
        let (title, field, service) = blind_seal::normalize_seal_params(
            seal_title.as_deref(),
            seal_field.as_deref(),
            seal_service.as_deref(),
        )?;
        seal_title = Some(title);
        seal_field = Some(field);
        seal_service = service;
    }
    if !coding_guard && coding_guard_host != CodingGuardHost::Auto {
        return Err("--host requires --coding-guard".to_string());
    }
    set_coding_guard_host(coding_guard_host);

    let resolved_client_id = client_id.or_else(|| env_lookup(ENV_CLIENT_ID));
    let resolved_token = env_lookup(&token_env_name);
    let resolved_env = match env_name {
        Some(value) => Some(value),
        None => match env_lookup(ENV_ANCHOR_ENV) {
            Some(value) => Some(normalize_env_name(&value)?),
            None => None,
        },
    };
    set_selected_env(resolved_env);

    Ok(Some(BridgeConfig {
        endpoint: endpoint.unwrap_or_else(default_endpoint),
        client_id: resolved_client_id,
        handshake_token: resolved_token,
        doctor,
        coding_guard,
        scan_dir,
        json_output,
        inject_envs,
        exec_command,
        git_pre_commit,
        git_hook_install,
        git_hook_uninstall,
        repo_dir,
        seal_from_command,
        seal_title,
        seal_field,
        seal_service,
    }))
}

fn inject_missing_auth_field(
    obj: &mut serde_json::Map<String, Value>,
    key: &str,
    value: Option<&str>,
) {
    let missing = obj
        .get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.trim().is_empty())
        .unwrap_or(true);
    if missing {
        if let Some(v) = value.map(str::trim).filter(|s| !s.is_empty()) {
            obj.insert(key.to_string(), Value::String(v.to_string()));
        }
    }
}

/// 双纪元鉴权注入：
/// - 旧版 `initialize`：向 `params.client_id` / `params.handshake_token` 透明补齐缺失凭据；
/// - 2026-07-28 无握手请求：仅向已存在的 `params._meta`（或顶层 `_meta`）补齐缺失的
///   `client_id` / `handshake_token`，完整透传 `protocolVersion` / `clientInfo` 等客户端元数据；
/// - 其它帧原样透传（不重排、不篡改）。
fn inject_initialize_auth(
    raw_line: &str,
    client_id: Option<&str>,
    handshake_token: Option<&str>,
) -> String {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return raw_line.to_string();
    }
    let Ok(mut val) = serde_json::from_str::<Value>(trimmed) else {
        return raw_line.to_string();
    };
    let is_initialize = val
        .get("method")
        .and_then(|m| m.as_str())
        .map(|m| m == "initialize")
        .unwrap_or(false);
    if !is_initialize {
        let meta_in_params = val
            .get("params")
            .and_then(|p| p.get("_meta"))
            .cloned();
        let meta_top = val.get("_meta").cloned();
        let (meta_target, meta_snapshot) = if meta_in_params.is_some() {
            ("params", meta_in_params)
        } else {
            ("top", meta_top)
        };
        let is_stateless_2026 = meta_snapshot
            .as_ref()
            .and_then(|meta| meta.get("protocolVersion"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            == Some(STATELESS_PROTOCOL_VERSION);
        if !is_stateless_2026 {
            return raw_line.to_string();
        }
        let Some(obj) = val.as_object_mut() else {
            return raw_line.to_string();
        };
        let meta_obj = if meta_target == "params" {
            obj.get_mut("params")
                .and_then(|p| p.as_object_mut())
                .and_then(|p| p.get_mut("_meta"))
                .and_then(|m| m.as_object_mut())
        } else {
            obj.get_mut("_meta").and_then(|m| m.as_object_mut())
        };
        let Some(meta_obj) = meta_obj else {
            return raw_line.to_string();
        };
        inject_missing_auth_field(meta_obj, "client_id", client_id);
        inject_missing_auth_field(meta_obj, "handshake_token", handshake_token);
        return match serde_json::to_string(&val) {
            Ok(mut serialized) => {
                serialized.push('\n');
                serialized
            }
            Err(_) => raw_line.to_string(),
        };
    }
    let Some(obj) = val.as_object_mut() else {
        return raw_line.to_string();
    };
    let params_val = obj.entry("params".to_string()).or_insert_with(|| json!({}));
    if !params_val.is_object() {
        *params_val = json!({});
    }
    if let Some(params_obj) = params_val.as_object_mut() {
        inject_missing_auth_field(params_obj, "client_id", client_id);
        inject_missing_auth_field(params_obj, "handshake_token", handshake_token);
    }
    match serde_json::to_string(&val) {
        Ok(mut serialized) => {
            serialized.push('\n');
            serialized
        }
        Err(_) => raw_line.to_string(),
    }
}

/// 在认证注入之后，为三条受环境刹车的请求附加桥接层选定的规范化环境标。
/// 该元数据只信任 `--env` / `ANCHOR_ENV`，覆盖客户端原有的 `_meta.anchor_env`，防止自报降级。
fn inject_bridge_request(
    raw_line: &str,
    client_id: Option<&str>,
    handshake_token: Option<&str>,
    env_name: Option<&str>,
) -> String {
    let authenticated = inject_initialize_auth(raw_line, client_id, handshake_token);
    let Some(env_name) = env_name else {
        return authenticated;
    };
    let trimmed = authenticated.trim();
    if trimmed.is_empty() {
        return authenticated;
    }
    let Ok(mut value) = serde_json::from_str::<Value>(trimmed) else {
        return authenticated;
    };
    let method = value.get("method").and_then(Value::as_str).unwrap_or("");
    let relevant = method == "coding_shield/resolve_env"
        || (method == "tools/call"
            && value
                .get("params")
                .and_then(|params| params.get("name"))
                .and_then(Value::as_str)
                .is_some_and(|name| {
                    matches!(
                        name,
                        "exec.cli" | "exec.http" | "vault.request_blind_handle"
                    )
                }));
    if !relevant {
        return authenticated;
    }
    let Some(params) = value.get_mut("params").and_then(Value::as_object_mut) else {
        return authenticated;
    };
    let meta = params.entry("_meta".to_string()).or_insert_with(|| json!({}));
    if !meta.is_object() {
        *meta = json!({});
    }
    if let Some(meta) = meta.as_object_mut() {
        meta.insert("anchor_env".to_string(), Value::String(env_name.to_string()));
    }
    match serde_json::to_string(&value) {
        Ok(mut serialized) => {
            serialized.push('\n');
            serialized
        }
        Err(_) => authenticated,
    }
}

fn execute_doctor_sequence<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    config: &BridgeConfig,
) -> Result<DoctorReport, String> {
    // 1) 2026-07-28 无握手探活：server/discover（_meta 携带协议版本与客户端元数据），无需 initialize。
    let doctor_client_info = json!({
        "name": "anchor-mcp-bridge-doctor",
        "version": env!("CARGO_PKG_VERSION"),
    });
    let discover_raw = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "server/discover",
        "params": {
            "_meta": {
                "protocolVersion": STATELESS_PROTOCOL_VERSION,
                "clientInfo": doctor_client_info,
            }
        }
    })
    .to_string();
    let discover_frame = inject_initialize_auth(
        &discover_raw,
        config.client_id.as_deref(),
        config.handshake_token.as_deref(),
    );
    let discover_resp =
        send_and_recv_jsonrpc(reader, writer, &discover_frame, "server/discover")?;
    let discover_ok = discover_resp.get("error").is_none()
        && discover_resp
            .get("result")
            .and_then(|r| r.get("protocolVersion"))
            .and_then(|v| v.as_str())
            == Some(STATELESS_PROTOCOL_VERSION);
    if discover_ok {
        let result = discover_resp
            .get("result")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let auth_client = result.get("authenticatedClient");
        let client_id = auth_client
            .and_then(|c| c.get("client_id"))
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let client_name = auth_client
            .and_then(|c| c.get("client_name"))
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let profile = auth_client
            .and_then(|c| c.get("profile"))
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let list_raw = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {
                "_meta": {
                    "protocolVersion": STATELESS_PROTOCOL_VERSION,
                    "clientInfo": {
                        "name": "anchor-mcp-bridge-doctor",
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                }
            }
        })
        .to_string();
        let list_frame = inject_initialize_auth(
            &list_raw,
            config.client_id.as_deref(),
            config.handshake_token.as_deref(),
        );
        let list_resp = send_and_recv_jsonrpc(reader, writer, &list_frame, "tools/list")?;
        if let Some(err) = list_resp.get("error") {
            return Err(format_vault_rpc_error(err, "tools/list"));
        }
        let tools_count = list_resp
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(|t| t.as_array())
            .map(|arr| arr.len())
            .unwrap_or(0);
        return Ok(DoctorReport {
            endpoint: config.endpoint.clone(),
            client_id,
            client_name,
            profile,
            tools_count,
        });
    }

    // 2) 向后兼容：2025-11-25 / 2024-11-05 initialize 握手 + ping + tools/list。
    let init_raw = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {
                "name": "anchor-mcp-bridge-doctor",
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
        let msg = err
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown initialize error");
        let code_hint = err
            .get("data")
            .and_then(|d| d.get("code").or_else(|| d.get("detail")))
            .and_then(|v| v.as_str())
            .unwrap_or("INIT_ERROR");
        return Err(format!(
            "initialize failed [{code_hint}]: {msg}. \
             Check that {ENV_CLIENT_ID} and {ENV_HANDSHAKE_TOKEN} match a whitelisted client in Anchor Vault."
        ));
    }
    let auth_client = init_resp
        .get("result")
        .and_then(|r| r.get("authenticatedClient"));
    let client_id = auth_client
        .and_then(|c| c.get("client_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let client_name = auth_client
        .and_then(|c| c.get("client_name"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let profile = auth_client
        .and_then(|c| c.get("profile"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();

    let ping_frame = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n";
    let ping_resp = send_and_recv_jsonrpc(reader, writer, ping_frame, "ping")?;
    if let Some(err) = ping_resp.get("error") {
        let msg = err
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("ping failed");
        return Err(format!("ping failed: {msg}"));
    }

    let list_frame = "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\",\"params\":{}}\n";
    let list_resp = send_and_recv_jsonrpc(reader, writer, list_frame, "tools/list")?;
    if let Some(err) = list_resp.get("error") {
        let msg = err
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("tools/list failed");
        return Err(format!("tools/list failed: {msg}"));
    }
    let tools_count = list_resp
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(|t| t.as_array())
        .map(|arr| arr.len())
        .unwrap_or(0);

    Ok(DoctorReport {
        endpoint: config.endpoint.clone(),
        client_id,
        client_name,
        profile,
        tools_count,
    })
}

fn send_and_recv_jsonrpc<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    frame: &str,
    step: &str,
) -> Result<Value, String> {
    writer
        .write_all(frame.as_bytes())
        .and_then(|_| writer.flush())
        .map_err(|e| format!("failed to send `{step}` frame: {e}"))?;
    let mut resp_line = String::new();
    let n = reader
        .read_line(&mut resp_line)
        .map_err(|e| format!("failed to read `{step}` response: {e}"))?;
    if n == 0 {
        return Err(format!(
            "pipe closed before `{step}` response was received (host may have stopped or locked)"
        ));
    }
    serde_json::from_str::<Value>(resp_line.trim())
        .map_err(|e| format!("invalid JSON-RPC response for `{step}`: {e}"))
}

fn format_vault_rpc_error(err: &Value, step: &str) -> String {
    let msg = err
        .get("message")
        .and_then(|v| v.as_str())
        .unwrap_or("未知错误");
    let code_hint = err
        .get("data")
        .and_then(|d| d.get("detail").or_else(|| d.get("code")))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if code_hint.contains("CRYPTO_LOCKED")
        || msg.contains("CRYPTO_LOCKED")
        || msg.contains("锁定")
        || msg.to_ascii_lowercase().contains("vault is locked")
    {
        return "Anchor Vault 金库处于锁定状态，请先解锁桌面金库后再启动该工具。".to_string();
    }
    if code_hint.contains("PRIVACY_MASK_BLOCKED")
        || msg.contains("PRIVACY_MASK_BLOCKED")
        || msg.contains("防窥")
    {
        return "Anchor Vault 当前处于公共防窥模式，已禁止向子进程注入凭据。".to_string();
    }
    if code_hint.eq_ignore_ascii_case("MCP_HOST_DISABLED") || msg.contains("未启用") || msg.contains("默认关闭") {
        return "Anchor Vault 本地 MCP 管道未启用，请在桌面端设置中开启外向 MCP 服务。".to_string();
    }
    if code_hint.eq_ignore_ascii_case("MCP_CLIENT_NOT_WHITELISTED") {
        return format!(
            "当前 MCP 客户端未通过白名单鉴权，请检查 {ENV_CLIENT_ID} 与 {ENV_HANDSHAKE_TOKEN} 配置。"
        );
    }
    if code_hint.is_empty() {
        format!("向桌面金库请求凭据失败 ({step}): {msg}")
    } else {
        format!("向桌面金库请求凭据失败 ({step} [{code_hint}]): {msg}")
    }
}

fn bridge_sha256_hex(input: &[u8]) -> String {
    let digest = Sha256::digest(input);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// WO-P0-03 · 桥接层 `--inject-env` 会话租约绑定：
/// 规范化 `argv` 全参数数组 SHA-256（与宿主 `blind_exec::argv_sha256_from_array` 同源）+ 绑定指针集合摘要。
fn compute_inject_env_binding_hashes(
    config: &BridgeConfig,
) -> Result<(Vec<String>, String, String), String> {
    let raw_program = config
        .exec_command
        .first()
        .ok_or_else(|| "缺少待启动的目标子命令".to_string())?;
    let clean_program = anchor_shield_core::validate_allowed_program(raw_program)
        .map_err(|err| format!("拒绝启动目标子进程 `{}`: {err}", raw_program.trim()))?;
    if config.exec_command.len() > 129 {
        return Err("argv 参数数量不得超过 128".to_string());
    }
    let mut argv: Vec<String> = Vec::with_capacity(config.exec_command.len());
    argv.push(clean_program);
    for arg in &config.exec_command[1..] {
        if arg.len() > 4096 {
            return Err("单个 argv 参数长度不得超过 4096".to_string());
        }
        argv.push(arg.clone());
    }
    let argv_json = serde_json::to_string(&argv)
        .map_err(|e| format!("序列化规范化 argv 失败: {e}"))?;
    let argv_sha256 = bridge_sha256_hex(argv_json.as_bytes());
    let mut pointers: Vec<String> = config
        .inject_envs
        .iter()
        .map(|(k, p)| format!("{}={}", k.trim(), p.trim()))
        .collect();
    pointers.sort();
    pointers.dedup();
    let bindings_json = serde_json::to_string(&pointers)
        .map_err(|e| format!("序列化绑定指针集合失败: {e}"))?;
    let payload = format!("argv_sha256={argv_sha256}\nbindings={bindings_json}");
    let binding_sha256 = bridge_sha256_hex(payload.as_bytes());
    Ok((argv, argv_sha256, binding_sha256))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExpiryWarning {
    #[allow(dead_code)]
    entity_label: String,
    days_left: i64,
    expired: bool,
}

#[derive(Debug)]
struct InjectEnvResolution {
    resolved: Vec<(String, Zeroizing<String>)>,
    expiry_warnings: Vec<ExpiryWarning>,
}

fn parse_expiry_warnings(resolve_resp: &Value) -> Vec<ExpiryWarning> {
    resolve_resp
        .get("result")
        .and_then(|result| result.get("expiry_warnings"))
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    let label: String = item
                        .get("entity_label")?
                        .as_str()?
                        .chars()
                        .filter(|ch| !ch.is_control())
                        .take(96)
                        .collect();
                    Some(ExpiryWarning {
                        entity_label: label,
                        days_left: item.get("days_left")?.as_i64()?,
                        expired: item.get("expired")?.as_bool()?,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// 仅输出聚合计数与最短剩余天数，严禁把 entity_label、av:// 指针或密料带到 stderr。
fn format_expiry_warning(warnings: &[ExpiryWarning]) -> Option<String> {
    if warnings.is_empty() {
        return None;
    }
    let expired = warnings.iter().filter(|warning| warning.expired).count();
    let soon = warnings.len().saturating_sub(expired);
    if expired == 0 {
        let min_days = warnings
            .iter()
            .map(|warning| warning.days_left.max(0))
            .min()
            .unwrap_or(0);
        let (noun, verb) = if warnings.len() == 1 {
            ("credential", "expires")
        } else {
            ("credentials", "expire")
        };
        return Some(format!(
            "[anchor-vault] warning: {} {noun} {verb} in {min_days}d — run rotation playbook",
            warnings.len()
        ));
    }
    if soon == 0 {
        let (noun, verb) = if expired == 1 {
            ("credential", "has")
        } else {
            ("credentials", "have")
        };
        return Some(format!(
            "[anchor-vault] warning: {expired} {noun} {verb} expired — run rotation playbook"
        ));
    }
    Some(format!(
        "[anchor-vault] warning: {expired} expired, {soon} expiring within 14d — run rotation playbook"
    ))
}

fn write_expiry_warning<W: Write>(
    writer: &mut W,
    warnings: &[ExpiryWarning],
) -> io::Result<()> {
    if let Some(line) = format_expiry_warning(warnings) {
        writer.write_all(line.as_bytes())?;
        writer.write_all(b"\n")?;
    }
    Ok(())
}

fn execute_inject_env_sequence<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    config: &BridgeConfig,
) -> Result<InjectEnvResolution, String> {
    let init_raw = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {
                "name": "anchor-mcp-bridge-inject-env",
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

    // WO-P0-03 · 强制绑定规范化 argv 全参数数组 SHA-256 + 绑定指针集合摘要（任一参数/指针变更即未命中租约）
    let (argv_canonical, argv_sha256, binding_sha256) = compute_inject_env_binding_hashes(config)?;
    let bindings: Vec<Value> = config
        .inject_envs
        .iter()
        .map(|(k, ptr)| json!({ "env_var": k, "pointer": ptr }))
        .collect();
    let mut resolve_params = json!({
        "bindings": bindings,
        "argv": argv_canonical,
        "argv_sha256": argv_sha256,
        "binding_sha256": binding_sha256,
        "approval_tier": "session",
    });
    if let Some(env_name) = selected_env() {
        resolve_params["_meta"] = json!({ "anchor_env": env_name });
    }
    let resolve_frame = format!(
        "{}\n",
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "coding_shield/resolve_env",
            "params": resolve_params,
        })
    );
    let resolve_resp =
        send_and_recv_jsonrpc(reader, writer, &resolve_frame, "coding_shield/resolve_env")?;
    if let Some(err) = resolve_resp.get("error") {
        return Err(format_vault_rpc_error(err, "coding_shield/resolve_env"));
    }
    let expiry_warnings = parse_expiry_warnings(&resolve_resp);

    let resolved_map = resolve_resp
        .get("result")
        .and_then(|r| r.get("resolved"))
        .and_then(|m| m.as_object())
        .ok_or_else(|| "桌面金库返回的凭据解析响应缺少 resolved 字段".to_string())?;

    let mut out = Vec::with_capacity(config.inject_envs.len());
    for (env_var, _) in &config.inject_envs {
        let val = resolved_map
            .get(env_var)
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("桌面金库未返回环境变量 {env_var} 的解析结果"))?;
        out.push((env_var.clone(), Zeroizing::new(val.to_string())));
    }
    Ok(InjectEnvResolution {
        resolved: out,
        expiry_warnings,
    })
}

const MAX_FORWARD_PENDING_BYTES: usize = 64 * 1024;

fn validate_inject_target_program(exec_command: &[String]) -> Result<String, String> {
    let program = exec_command
        .first()
        .ok_or_else(|| "缺少待启动的目标子命令".to_string())?;
    anchor_shield_core::validate_allowed_program(program)
        .map_err(|err| format!("拒绝启动目标子进程 `{}`: {err}", program.trim()))
}

fn floor_char_boundary(text: &str, mut index: usize) -> usize {
    if index >= text.len() {
        return text.len();
    }
    while index > 0 && !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn append_utf8_valid(pending: &mut String, carry: &mut Vec<u8>, chunk: &[u8]) {
    carry.extend_from_slice(chunk);
    loop {
        match std::str::from_utf8(carry) {
            Ok(valid) => {
                pending.push_str(valid);
                carry.clear();
                break;
            }
            Err(err) => {
                let valid_up_to = err.valid_up_to();
                let error_len = err.error_len();
                if valid_up_to > 0 {
                    if let Ok(valid) = std::str::from_utf8(&carry[..valid_up_to]) {
                        pending.push_str(valid);
                    }
                    carry.drain(..valid_up_to);
                }
                match error_len {
                    Some(bad) => {
                        pending.push('\u{FFFD}');
                        let drain_len = bad.min(carry.len());
                        if drain_len == 0 {
                            break;
                        }
                        carry.drain(..drain_len);
                    }
                    None => break,
                }
            }
        }
    }
}

fn scrub_and_forward<W: Write>(writer: &mut W, chunk: &str, secrets: &[&str]) -> bool {
    if chunk.is_empty() {
        return writer.flush().is_ok();
    }
    let (scrubbed, _) = anchor_shield_core::scrub_secret_four_encodings(chunk, secrets);
    if !scrubbed.is_empty() && writer.write_all(scrubbed.as_bytes()).is_err() {
        return false;
    }
    writer.flush().is_ok()
}

fn is_safe_secret_cut(pending: &str, cut: usize, max_needle_len: usize, secrets: &[&str]) -> bool {
    if cut == 0 {
        return false;
    }
    if cut >= pending.len() {
        return cut == pending.len();
    }
    let look_end = (cut + max_needle_len.max(1)).min(pending.len());
    let (head, head_count) =
        anchor_shield_core::scrub_secret_four_encodings(&pending[..cut], secrets);
    let (tail, tail_count) =
        anchor_shield_core::scrub_secret_four_encodings(&pending[cut..look_end], secrets);
    let (window, window_count) =
        anchor_shield_core::scrub_secret_four_encodings(&pending[..look_end], secrets);
    window_count == head_count.saturating_add(tail_count) && window == format!("{head}{tail}")
}

fn find_safe_flush_cut(pending: &str, max_needle_len: usize, secrets: &[&str]) -> usize {
    if pending.is_empty() {
        return 0;
    }
    if max_needle_len == 0 {
        return floor_char_boundary(pending, pending.len());
    }
    if pending.len() <= max_needle_len {
        return 0;
    }
    let mut cut = floor_char_boundary(pending, pending.len() - max_needle_len);
    while cut > 0 {
        if is_safe_secret_cut(pending, cut, max_needle_len, secrets) {
            return cut;
        }
        cut = floor_char_boundary(pending, cut.saturating_sub(1));
    }
    0
}

fn flush_ready_segments<W: Write>(
    pending: &mut String,
    writer: &mut W,
    secrets: &[&str],
    max_needle_len: usize,
    secrets_span_lines: bool,
) -> bool {
    loop {
        if pending.is_empty() {
            break;
        }
        let newline_cut = pending.rfind('\n').map(|idx| idx + 1).unwrap_or(0);
        let cut = if !secrets_span_lines {
            if newline_cut > 0 {
                newline_cut
            } else if pending.len() > MAX_FORWARD_PENDING_BYTES {
                find_safe_flush_cut(pending, max_needle_len, secrets)
            } else {
                0
            }
        } else if pending.len() > MAX_FORWARD_PENDING_BYTES {
            find_safe_flush_cut(pending, max_needle_len, secrets)
        } else if newline_cut > 0 && pending.len() > max_needle_len {
            let candidate = floor_char_boundary(
                pending,
                newline_cut.min(pending.len() - max_needle_len.max(1)),
            );
            if candidate > 0 && is_safe_secret_cut(pending, candidate, max_needle_len, secrets) {
                candidate
            } else {
                0
            }
        } else {
            0
        };
        if cut == 0 {
            break;
        }
        if !scrub_and_forward(writer, &pending[..cut], secrets) {
            return false;
        }
        pending.drain(..cut);
    }
    true
}

fn forward_scrubbed_stream<R: Read, W: Write>(
    mut reader: R,
    writer: &mut W,
    secrets: Arc<Vec<Zeroizing<String>>>,
    max_needle_len: usize,
    secrets_span_lines: bool,
) {
    let refs: Vec<&str> = secrets.iter().map(|secret| secret.as_str()).collect();
    let mut pending = String::new();
    let mut carry: Vec<u8> = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                append_utf8_valid(&mut pending, &mut carry, &buf[..n]);
                if !flush_ready_segments(
                    &mut pending,
                    writer,
                    &refs,
                    max_needle_len,
                    secrets_span_lines,
                ) {
                    return;
                }
            }
            Err(ref err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    if !carry.is_empty() {
        pending.push_str(&String::from_utf8_lossy(&carry));
        carry.clear();
    }
    let _ = scrub_and_forward(writer, &pending, &refs);
}

fn spawn_with_injected_env(
    exec_command: &[String],
    resolved: Vec<(String, Zeroizing<String>)>,
) -> Result<i32, String> {
    let program = validate_inject_target_program(exec_command)?;
    let mut cmd = Command::new(&program);
    if exec_command.len() > 1 {
        cmd.args(&exec_command[1..]);
    }
    anchor_shield_core::apply_cleanroom_env(&mut cmd);
    // 双保险：即使净室白名单未来变化，也显式移除桥接自身握手凭据，绝不透传给目标子进程。
    cmd.env_remove(ENV_HANDSHAKE_TOKEN)
        .env_remove(ENV_CLIENT_ID);
    anchor_shield_core::configure_isolated_process_group(&mut cmd);

    let mut secret_values: Vec<Zeroizing<String>> = Vec::with_capacity(resolved.len());
    for (env_key, env_val) in resolved {
        cmd.env(env_key.as_str(), env_val.as_str());
        secret_values.push(env_val);
    }
    let secrets = Arc::new(secret_values);
    let max_needle_len = secrets
        .iter()
        .filter_map(|secret| {
            let trimmed = secret.as_str().trim();
            if trimmed.len() < 3 {
                None
            } else {
                let n = trimmed.len();
                Some(n.max(2 * n).max(3 * n).max(4 * ((n + 2) / 3)))
            }
        })
        .max()
        .unwrap_or(0);
    let secrets_span_lines = secrets.iter().any(|secret| {
        let trimmed = secret.as_str().trim();
        trimmed.contains('\n') || trimmed.contains('\r')
    });

    cmd.stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("启动目标子进程 `{program}` 失败: {e}"))?;
    drop(cmd);

    let job = match anchor_shield_core::JobHandle::new_kill_on_close() {
        Ok(job) => job,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "创建受控子进程隔离句柄失败，已终止子进程 `{program}`: {err}"
            ));
        }
    };
    if let Err(err) = job.assign_child(&child) {
        let _ = child.kill();
        let _ = child.wait();
        drop(job);
        return Err(format!(
            "挂接受控子进程隔离句柄失败，已终止子进程 `{program}`: {err}"
        ));
    }

    let stdout_thread = child.stdout.take().map(|pipe| {
        let secrets = Arc::clone(&secrets);
        std::thread::spawn(move || {
            let stdout = io::stdout();
            let mut writer = stdout.lock();
            forward_scrubbed_stream(
                pipe,
                &mut writer,
                secrets,
                max_needle_len,
                secrets_span_lines,
            );
        })
    });
    let stderr_thread = child.stderr.take().map(|pipe| {
        let secrets = Arc::clone(&secrets);
        std::thread::spawn(move || {
            let stderr = io::stderr();
            let mut writer = stderr.lock();
            forward_scrubbed_stream(
                pipe,
                &mut writer,
                secrets,
                max_needle_len,
                secrets_span_lines,
            );
        })
    });

    let wait_result = child.wait();
    if let Some(handle) = stdout_thread {
        let _ = handle.join();
    }
    if let Some(handle) = stderr_thread {
        let _ = handle.join();
    }
    drop(job);
    drop(secrets);

    let status = wait_result.map_err(|e| format!("等待目标子进程 `{program}` 退出失败: {e}"))?;
    Ok(status.code().unwrap_or(1))
}

#[cfg(windows)]
mod win_client {
    use std::ffi::OsStr;
    use std::io::{self, Read, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::sync::Arc;

    type Handle = *mut std::ffi::c_void;
    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;

    const ERROR_IO_PENDING: u32 = 997;
    const ERROR_BROKEN_PIPE: u32 = 109;
    const ERROR_NO_DATA: u32 = 232;
    const ERROR_OPERATION_ABORTED: u32 = 995;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: Handle,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut std::ffi::c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: Handle,
        ) -> Handle;
        fn CreateEventW(
            lp_event_attributes: *mut std::ffi::c_void,
            b_manual_reset: i32,
            b_initial_state: i32,
            lp_name: *const u16,
        ) -> Handle;
        fn ReadFile(
            h_file: Handle,
            lp_buffer: *mut u8,
            n_number_of_bytes_to_read: u32,
            lp_number_of_bytes_read: *mut u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
        fn WriteFile(
            h_file: Handle,
            lp_buffer: *const u8,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
        fn GetOverlappedResult(
            h_file: Handle,
            lp_overlapped: *mut Overlapped,
            lp_number_of_bytes_transferred: *mut u32,
            b_wait: i32,
        ) -> i32;
        fn CancelIoEx(h_file: Handle, lp_overlapped: *mut Overlapped) -> i32;
        fn CloseHandle(h_object: Handle) -> i32;
        fn GetLastError() -> u32;
    }

    fn encode_wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    struct EventHandle(Handle);

    impl EventHandle {
        fn new_manual() -> io::Result<Self> {
            let h = unsafe { CreateEventW(ptr::null_mut(), 1, 0, ptr::null()) };
            if h.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(h))
        }
    }

    impl Drop for EventHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    pub struct OverlappedPipe(Handle);

    // SAFETY: 管道使用 FILE_FLAG_OVERLAPPED 打开，读/写线程各自持有独立的 OVERLAPPED + Event，可安全并发。
    unsafe impl Send for OverlappedPipe {}
    unsafe impl Sync for OverlappedPipe {}

    impl OverlappedPipe {
        pub fn connect(pipe_name: &str) -> io::Result<Arc<Self>> {
            let wide = encode_wide(pipe_name);
            let h = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    ptr::null_mut(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    ptr::null_mut(),
                )
            };
            if h == INVALID_HANDLE_VALUE || h.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Arc::new(Self(h)))
        }

        pub fn cancel_io(&self) {
            unsafe {
                let _ = CancelIoEx(self.0, ptr::null_mut());
            }
        }

        pub fn read_chunk(&self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let ev = EventHandle::new_manual()?;
            let mut ov = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: ev.0,
            };
            let to_read = buf.len().min(u32::MAX as usize) as u32;
            let mut transferred: u32 = 0;
            let ok = unsafe {
                ReadFile(
                    self.0,
                    buf.as_mut_ptr(),
                    to_read,
                    &mut transferred,
                    &mut ov,
                )
            };
            if ok != 0 {
                return Ok(transferred as usize);
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_PENDING {
                let wait_ok = unsafe { GetOverlappedResult(self.0, &mut ov, &mut transferred, 1) };
                if wait_ok != 0 {
                    return Ok(transferred as usize);
                }
                let wait_err = unsafe { GetLastError() };
                if wait_err == ERROR_BROKEN_PIPE
                    || wait_err == ERROR_NO_DATA
                    || wait_err == ERROR_OPERATION_ABORTED
                {
                    return Ok(0);
                }
                return Err(io::Error::from_raw_os_error(wait_err as i32));
            }
            if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA || err == ERROR_OPERATION_ABORTED {
                return Ok(0);
            }
            Err(io::Error::from_raw_os_error(err as i32))
        }

        pub fn write_all_overlapped(&self, mut data: &[u8]) -> io::Result<()> {
            while !data.is_empty() {
                let ev = EventHandle::new_manual()?;
                let mut ov = Overlapped {
                    internal: 0,
                    internal_high: 0,
                    offset: 0,
                    offset_high: 0,
                    h_event: ev.0,
                };
                let to_write = data.len().min(u32::MAX as usize) as u32;
                let mut transferred: u32 = 0;
                let ok = unsafe {
                    WriteFile(self.0, data.as_ptr(), to_write, &mut transferred, &mut ov)
                };
                if ok == 0 {
                    let err = unsafe { GetLastError() };
                    if err == ERROR_IO_PENDING {
                        let wait_ok =
                            unsafe { GetOverlappedResult(self.0, &mut ov, &mut transferred, 1) };
                        if wait_ok == 0 {
                            return Err(io::Error::from_raw_os_error(unsafe { GetLastError() } as i32));
                        }
                    } else {
                        return Err(io::Error::from_raw_os_error(err as i32));
                    }
                }
                if transferred == 0 {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "pipe write zero"));
                }
                data = &data[transferred as usize..];
            }
            Ok(())
        }
    }

    impl Drop for OverlappedPipe {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    pub struct PipeReader(pub Arc<OverlappedPipe>);

    impl Read for PipeReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read_chunk(buf)
        }
    }

    pub struct PipeWriter(pub Arc<OverlappedPipe>);

    impl Write for PipeWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write_all_overlapped(buf)?;
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}

#[cfg(windows)]
fn run_bridge(config: &BridgeConfig) -> Result<(), String> {
    let endpoint = &config.endpoint;
    let pipe = win_client::OverlappedPipe::connect(endpoint).map_err(|e| {
        format!(
            "Failed to connect to Anchor Vault MCP host at `{endpoint}` ({e}). \
             Ensure Anchor Vault is running, unlocked, and Outward MCP Host is enabled."
        )
    })?;

    let pipe_for_read = std::sync::Arc::clone(&pipe);
    let read_thread = std::thread::spawn(move || {
        let mut reader = BufReader::new(win_client::PipeReader(pipe_for_read));
        let stdout = io::stdout();
        let mut out = stdout.lock();
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    if out.write_all(line.as_bytes()).is_err() || out.flush().is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let mut writer = win_client::PipeWriter(std::sync::Arc::clone(&pipe));
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut line = String::new();
    loop {
        line.clear();
        match input.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                let env_name = selected_env();
                let outbound = inject_bridge_request(
                    &line,
                    config.client_id.as_deref(),
                    config.handshake_token.as_deref(),
                    env_name.as_deref(),
                );
                if writer.write_all(outbound.as_bytes()).is_err() || writer.flush().is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    pipe.cancel_io();
    let _ = read_thread.join();
    Ok(())
}

#[cfg(windows)]
fn run_doctor(config: &BridgeConfig) -> Result<DoctorReport, String> {
    let endpoint = &config.endpoint;
    let pipe = win_client::OverlappedPipe::connect(endpoint).map_err(|e| {
        format!(
            "Failed to connect to Anchor Vault MCP host at `{endpoint}` ({e}). \
             Ensure Anchor Vault is running, unlocked, and Outward MCP Host is enabled."
        )
    })?;
    let mut reader = BufReader::new(win_client::PipeReader(std::sync::Arc::clone(&pipe)));
    let mut writer = win_client::PipeWriter(std::sync::Arc::clone(&pipe));
    let res = execute_doctor_sequence(&mut reader, &mut writer, config);
    pipe.cancel_io();
    res
}

#[cfg(windows)]
fn run_inject_env(config: &BridgeConfig) -> Result<i32, String> {
    validate_inject_target_program(&config.exec_command)?;
    let endpoint = &config.endpoint;
    let pipe = win_client::OverlappedPipe::connect(endpoint).map_err(|e| {
        format!(
            "无法连接 Anchor Vault 本地管道 (`{endpoint}`): {e}。\
             请确认桌面金库已启动、已解锁、未处于公共防窥模式，且已开启本地 MCP 管道。"
        )
    })?;
    let mut reader = BufReader::new(win_client::PipeReader(std::sync::Arc::clone(&pipe)));
    let mut writer = win_client::PipeWriter(std::sync::Arc::clone(&pipe));
    let resolved = execute_inject_env_sequence(&mut reader, &mut writer, config);
    pipe.cancel_io();
    drop(reader);
    drop(writer);
    drop(pipe);
    let resolved = resolved?;
    {
        let mut stderr = io::stderr().lock();
        let _ = write_expiry_warning(&mut stderr, &resolved.expiry_warnings);
    }
    spawn_with_injected_env(&config.exec_command, resolved.resolved)
}

#[cfg(not(windows))]
fn run_bridge(config: &BridgeConfig) -> Result<(), String> {
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;

    let endpoint = &config.endpoint;
    let stream = UnixStream::connect(endpoint).map_err(|e| {
        format!(
            "Failed to connect to Anchor Vault MCP host at `{endpoint}` ({e}). \
             Ensure Anchor Vault is running, unlocked, and Outward MCP Host is enabled."
        )
    })?;
    let mut writer = stream
        .try_clone()
        .map_err(|e| format!("Failed to clone socket handle: {e}"))?;

    let read_thread = std::thread::spawn(move || {
        let mut reader = BufReader::new(stream);
        let stdout = io::stdout();
        let mut out = stdout.lock();
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    if out.write_all(line.as_bytes()).is_err() || out.flush().is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut line = String::new();
    loop {
        line.clear();
        match input.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                let env_name = selected_env();
                let outbound = inject_bridge_request(
                    &line,
                    config.client_id.as_deref(),
                    config.handshake_token.as_deref(),
                    env_name.as_deref(),
                );
                if writer.write_all(outbound.as_bytes()).is_err() || writer.flush().is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    let _ = writer.shutdown(Shutdown::Both);
    let _ = read_thread.join();
    Ok(())
}

#[cfg(not(windows))]
fn run_doctor(config: &BridgeConfig) -> Result<DoctorReport, String> {
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;

    let endpoint = &config.endpoint;
    let stream = UnixStream::connect(endpoint).map_err(|e| {
        format!(
            "Failed to connect to Anchor Vault MCP host at `{endpoint}` ({e}). \
             Ensure Anchor Vault is running, unlocked, and Outward MCP Host is enabled."
        )
    })?;
    let mut writer = stream
        .try_clone()
        .map_err(|e| format!("Failed to clone socket handle: {e}"))?;
    let mut reader = BufReader::new(stream);
    let res = execute_doctor_sequence(&mut reader, &mut writer, config);
    let _ = writer.shutdown(Shutdown::Both);
    res
}

#[cfg(not(windows))]
fn run_inject_env(config: &BridgeConfig) -> Result<i32, String> {
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;

    validate_inject_target_program(&config.exec_command)?;
    let endpoint = &config.endpoint;
    let stream = UnixStream::connect(endpoint).map_err(|e| {
        format!(
            "无法连接 Anchor Vault 本地管道 (`{endpoint}`): {e}。\
             请确认桌面金库已启动、已解锁、未处于公共防窥模式，且已开启本地 MCP 管道。"
        )
    })?;
    let mut writer = stream
        .try_clone()
        .map_err(|e| format!("Failed to clone socket handle: {e}"))?;
    let mut reader = BufReader::new(stream);
    let resolved = execute_inject_env_sequence(&mut reader, &mut writer, config);
    let _ = writer.shutdown(Shutdown::Both);
    let resolved = resolved?;
    {
        let mut stderr = io::stderr().lock();
        let _ = write_expiry_warning(&mut stderr, &resolved.expiry_warnings);
    }
    spawn_with_injected_env(&config.exec_command, resolved.resolved)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ScanFinding {
    file: String,
    line: usize,
    rule_id: String,
    sha256_prefix_8: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ScanReport {
    root: String,
    scanned_files: usize,
    findings: Vec<ScanFinding>,
}

const SCAN_SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    ".venv",
    ".next",
    "build",
];

const SCAN_FORBIDDEN_SEQUENCES: &[&[&str]] = &[
    &["chrome", "user data"],
    &["edge", "user data"],
    &["bravesoftware"],
    &["firefox", "profiles"],
    &["opera software"],
    &["arc", "user data"],
    &["microsoft", "protect"],
    &["microsoft", "credentials"],
    &["microsoft", "vault"],
    &["system32", "config"],
    &["library", "keychains"],
];

const SCAN_FORBIDDEN_SEGMENTS: &[&str] = &[".ssh", ".gnupg"];

const SCAN_FORBIDDEN_FILENAMES: &[&str] = &[
    "cookies",
    "login data",
    "web data",
    "local state",
    "key4.db",
    "logins.json",
    "shadow",
    "sudoers",
];

const ALLOWED_AV_FIELDS: &[&str] = &["api_key", "password", "oauth_token", "secret", "token"];

fn is_forbidden_scan_path(raw_path: &str) -> bool {
    let normalized = raw_path.replace('\\', "/").to_ascii_lowercase();
    let segments: Vec<&str> = normalized
        .split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if segments.is_empty() {
        return false;
    }
    if segments
        .iter()
        .any(|seg| SCAN_FORBIDDEN_SEGMENTS.contains(seg))
    {
        return true;
    }
    for seq in SCAN_FORBIDDEN_SEQUENCES {
        if segments.len() >= seq.len() && segments.windows(seq.len()).any(|w| w == *seq) {
            return true;
        }
    }
    if let Some(last) = segments.last() {
        if SCAN_FORBIDDEN_FILENAMES.contains(last) {
            return true;
        }
    }
    false
}

fn sha256_prefix_8(material: &str) -> String {
    let digest = Sha256::digest(material.as_bytes());
    let mut out = String::with_capacity(8);
    for b in &digest[..4] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn is_valid_av_pointer(raw: &str) -> bool {
    let trimmed = raw.trim();
    let Some(rest) = trimmed.strip_prefix("av://") else {
        return false;
    };
    if rest.is_empty()
        || rest.contains("..")
        || rest
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return false;
    }
    let parts: Vec<&str> = rest.split('/').collect();
    let (eid, field) = match parts.as_slice() {
        ["entity", eid, field] => (*eid, *field),
        [eid, field] if *eid != "entity" => (*eid, *field),
        _ => return false,
    };
    if eid.is_empty()
        || eid.len() > 128
        || !eid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return false;
    }
    ALLOWED_AV_FIELDS.contains(&field.to_ascii_lowercase().as_str())
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn extract_prefixed_token<'a>(line: &'a str, prefix: &str, min_suffix_len: usize) -> Option<&'a str> {
    let mut search = 0usize;
    while let Some(rel) = line[search..].find(prefix) {
        let start = search + rel;
        let prev_ok = start == 0 || !is_token_char(line.as_bytes()[start - 1]);
        if prev_ok {
            let mut end = start + prefix.len();
            while end < line.len() && is_token_char(line.as_bytes()[end]) {
                end += 1;
            }
            if end - (start + prefix.len()) >= min_suffix_len {
                return Some(&line[start..end]);
            }
        }
        search = start + prefix.len();
    }
    None
}

fn extract_aws_akia(line: &str) -> Option<&str> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i + 20 <= bytes.len() {
        if &bytes[i..i + 4] == b"AKIA" {
            let prev_ok = i == 0 || !is_token_char(bytes[i - 1]);
            let next_ok = i + 20 == bytes.len() || !is_token_char(bytes[i + 20]);
            if prev_ok
                && next_ok
                && bytes[i + 4..i + 20]
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                return Some(&line[i..i + 20]);
            }
        }
        i += 1;
    }
    None
}

fn detect_line_secret(line: &str) -> Option<(&'static str, String)> {
    if line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----") {
        return Some(("private_key_header", line.trim().to_string()));
    }
    if let Some(tok) = extract_prefixed_token(line, "sk-ant-", 12) {
        return Some(("anthropic_api_key", tok.to_string()));
    }
    if let Some(tok) = extract_prefixed_token(line, "sk_live_", 10)
        .or_else(|| extract_prefixed_token(line, "sk-live-", 10))
    {
        return Some(("stripe_live_key", tok.to_string()));
    }
    if let Some(tok) = extract_prefixed_token(line, "ghp_", 12)
        .or_else(|| extract_prefixed_token(line, "github_pat_", 12))
        .or_else(|| extract_prefixed_token(line, "gho_", 12))
    {
        return Some(("github_token", tok.to_string()));
    }
    if let Some(tok) = extract_aws_akia(line) {
        return Some(("aws_access_key", tok.to_string()));
    }
    if let Some(tok) = extract_prefixed_token(line, "sk-", 16) {
        return Some(("openai_api_key", tok.to_string()));
    }
    None
}

fn is_dotenv_file(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        ".env.example" | ".env.template" | ".env.sample"
    ) {
        return false;
    }
    lower == ".env" || lower.starts_with(".env.")
}

fn detect_dotenv_secret(line: &str) -> Option<(&'static str, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let (raw_k, raw_v) = trimmed.split_once('=')?;
    let key = raw_k
        .trim()
        .strip_prefix("export ")
        .unwrap_or(raw_k.trim())
        .trim()
        .to_ascii_uppercase();
    let sensitive_key = [
        "SECRET",
        "API_KEY",
        "APIKEY",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "PWD",
        "PRIVATE_KEY",
        "CREDENTIAL",
        "AUTH",
    ]
    .iter()
    .any(|frag| key.contains(frag));
    if !sensitive_key {
        return None;
    }
    let val = raw_v
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim();
    let val_lower = val.to_ascii_lowercase();
    if val.len() < 6
        || val.starts_with("${")
        || val.starts_with("av://")
        || val_lower.contains("changeme")
        || val_lower.contains("placeholder")
        || val_lower.starts_with("your_")
        || val.chars().all(|c| c == '*' || c == 'x' || c == 'X')
    {
        return None;
    }
    Some(("dotenv_plaintext_secret", val.to_string()))
}

fn scan_anchorvault_manifest(
    rel_file: &str,
    content: &str,
    findings: &mut Vec<ScanFinding>,
) {
    let Ok(parsed) = serde_json::from_str::<Value>(content) else {
        findings.push(ScanFinding {
            file: rel_file.to_string(),
            line: 1,
            rule_id: "anchorvault_invalid_json".to_string(),
            sha256_prefix_8: sha256_prefix_8(content),
        });
        return;
    };
    let Some(bindings) = parsed
        .get("bindings")
        .or_else(|| parsed.get("env"))
        .and_then(|v| v.as_object())
    else {
        return;
    };
    for (env_var, val) in bindings {
        let line_no = content
            .lines()
            .position(|l| l.contains(env_var))
            .map(|idx| idx + 1)
            .unwrap_or(1);
        match val {
            Value::String(s) => {
                if detect_line_secret(s).is_some() {
                    findings.push(ScanFinding {
                        file: rel_file.to_string(),
                        line: line_no,
                        rule_id: "anchorvault_plaintext_secret".to_string(),
                        sha256_prefix_8: sha256_prefix_8(s),
                    });
                } else if !is_valid_av_pointer(s) {
                    findings.push(ScanFinding {
                        file: rel_file.to_string(),
                        line: line_no,
                        rule_id: "anchorvault_invalid_pointer".to_string(),
                        sha256_prefix_8: sha256_prefix_8(s),
                    });
                }
            }
            Value::Object(obj) => {
                if let Some(ptr_str) = obj.get("pointer").and_then(|v| v.as_str()) {
                    if detect_line_secret(ptr_str).is_some() {
                        findings.push(ScanFinding {
                            file: rel_file.to_string(),
                            line: line_no,
                            rule_id: "anchorvault_plaintext_secret".to_string(),
                            sha256_prefix_8: sha256_prefix_8(ptr_str),
                        });
                    } else if !is_valid_av_pointer(ptr_str) {
                        findings.push(ScanFinding {
                            file: rel_file.to_string(),
                            line: line_no,
                            rule_id: "anchorvault_invalid_pointer".to_string(),
                            sha256_prefix_8: sha256_prefix_8(ptr_str),
                        });
                    }
                } else if let Some(raw_val) = obj
                    .get("value")
                    .or_else(|| obj.get("secret"))
                    .and_then(|v| v.as_str())
                {
                    findings.push(ScanFinding {
                        file: rel_file.to_string(),
                        line: line_no,
                        rule_id: "anchorvault_plaintext_secret".to_string(),
                        sha256_prefix_8: sha256_prefix_8(raw_val),
                    });
                } else if obj
                    .get("entity_id")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().is_empty())
                    .unwrap_or(true)
                {
                    findings.push(ScanFinding {
                        file: rel_file.to_string(),
                        line: line_no,
                        rule_id: "anchorvault_invalid_pointer".to_string(),
                        sha256_prefix_8: sha256_prefix_8(env_var),
                    });
                }
            }
            _ => {
                findings.push(ScanFinding {
                    file: rel_file.to_string(),
                    line: line_no,
                    rule_id: "anchorvault_invalid_pointer".to_string(),
                    sha256_prefix_8: sha256_prefix_8(env_var),
                });
            }
        }
    }
}

fn walk_scan_dir(
    root: &Path,
    dir: &Path,
    depth: usize,
    scanned_files: &mut usize,
    findings: &mut Vec<ScanFinding>,
) {
    if depth > MAX_SCAN_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<std::path::PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .collect();
    paths.sort();

    for path in paths {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let path_str = path.to_string_lossy();
        if is_forbidden_scan_path(&path_str) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if SCAN_SKIP_DIRS
                .iter()
                .any(|skip| skip.eq_ignore_ascii_case(name))
            {
                continue;
            }
            walk_scan_dir(root, &path, depth + 1, scanned_files, findings);
            continue;
        }
        if !meta.is_file() || meta.len() > MAX_SCAN_FILE_BYTES {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        // 跳过二进制文件（前 4096 字节含 NUL 或非 UTF-8）
        let probe_len = bytes.len().min(4096);
        if bytes[..probe_len].contains(&0) {
            continue;
        }
        let Ok(content) = std::str::from_utf8(&bytes) else {
            continue;
        };

        *scanned_files += 1;
        let rel_file = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");

        if name.eq_ignore_ascii_case(".anchorvault.json") {
            scan_anchorvault_manifest(&rel_file, content, findings);
            continue;
        }

        let dotenv = is_dotenv_file(name);
        for (idx, line) in content.lines().enumerate() {
            if let Some((rule_id, matched)) = detect_line_secret(line) {
                findings.push(ScanFinding {
                    file: rel_file.clone(),
                    line: idx + 1,
                    rule_id: rule_id.to_string(),
                    sha256_prefix_8: sha256_prefix_8(&matched),
                });
            } else if dotenv {
                if let Some((rule_id, matched)) = detect_dotenv_secret(line) {
                    findings.push(ScanFinding {
                        file: rel_file.clone(),
                        line: idx + 1,
                        rule_id: rule_id.to_string(),
                        sha256_prefix_8: sha256_prefix_8(&matched),
                    });
                }
            }
        }
    }
}

/// 纯离线只读边防扫描：返回 `(ExitCode, formatted_stdout)`，绝不输出任何密料明文。
fn run_offline_scan(target_dir: &str, json_output: bool) -> Result<(u8, String), String> {
    if is_forbidden_scan_path(target_dir) {
        return Err(format!(
            "forbidden protected path blocked by Anti-InfoStealer policy: {target_dir}"
        ));
    }
    let path = Path::new(target_dir);
    if !path.exists() || !path.is_dir() {
        return Err(format!("scan target is not an existing directory: {target_dir}"));
    }
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let canonical_str = canonical.to_string_lossy().to_string();
    if is_forbidden_scan_path(&canonical_str) {
        return Err(format!(
            "forbidden protected path blocked after canonicalize: {canonical_str}"
        ));
    }

    let mut scanned_files = 0usize;
    let mut findings = Vec::new();
    walk_scan_dir(&canonical, &canonical, 0, &mut scanned_files, &mut findings);

    let report = ScanReport {
        root: canonical_str,
        scanned_files,
        findings,
    };

    let code = if report.findings.is_empty() { 0 } else { 2 };
    let rendered = if json_output {
        let items: Vec<Value> = report
            .findings
            .iter()
            .map(|f| {
                json!({
                    "file": f.file,
                    "line": f.line,
                    "rule_id": f.rule_id,
                    "sha256_prefix_8": f.sha256_prefix_8,
                })
            })
            .collect();
        serde_json::to_string_pretty(&json!({
            "root": report.root,
            "scanned_files": report.scanned_files,
            "findings_count": report.findings.len(),
            "findings": items,
        }))
        .unwrap_or_else(|_| "{}".to_string())
    } else if report.findings.is_empty() {
        format!(
            "Anchor Vault Offline Scan: CLEAN ({} files scanned, 0 findings)",
            report.scanned_files
        )
    } else {
        let mut lines = vec![format!(
            "Anchor Vault Offline Scan: {} finding(s) in {} files",
            report.findings.len(),
            report.scanned_files
        )];
        for f in &report.findings {
            lines.push(format!(
                "  {}:{} [{}] sha256:{}",
                f.file, f.line, f.rule_id, f.sha256_prefix_8
            ));
        }
        lines.join("\n")
    };

    Ok((code, rendered))
}

fn main() -> ExitCode {
    let config = match parse_args() {
        Ok(Some(cfg)) => cfg,
        Ok(None) => return ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("anchor-mcp-bridge: {msg}");
            return ExitCode::from(1);
        }
    };

    if config.git_pre_commit || config.git_hook_install {
        return ExitCode::from(git_hook::run_cli(&config));
    }

    if config.seal_from_command {
        return match blind_seal::run_blind_seal_cli(&config) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("anchor-mcp-bridge: {err}");
                ExitCode::from(1)
            }
        };
    }

    if config.coding_guard {
        use std::io::Read as _;
        let mut raw = String::new();
        let _ = io::stdin().read_to_string(&mut raw);
        // 宿主协议适配全部下沉 anchor-shield-core；侧车只做极薄 host/stdio/退码路由。
        let result = anchor_shield_core::guard_eval::evaluate_coding_guard_host(
            &raw,
            coding_guard_host(),
        );
        if let Some(stderr) = result.stderr.as_deref() {
            eprintln!("{stderr}");
        }
        if let Some(stdout) = result.stdout.as_deref() {
            println!("{stdout}");
        }
        return ExitCode::from(result.exit_code);
    }

    if !config.inject_envs.is_empty() {
        match run_inject_env(&config) {
            Ok(code) => return ExitCode::from(code.clamp(0, 255) as u8),
            Err(err) => {
                eprintln!("anchor-mcp-bridge: {err}");
                return ExitCode::from(1);
            }
        }
    }

    if let Some(scan_dir) = config.scan_dir.as_deref() {
        match run_offline_scan(scan_dir, config.json_output) {
            Ok((code, output)) => {
                println!("{output}");
                return ExitCode::from(code);
            }
            Err(err) => {
                eprintln!("anchor-mcp-bridge --scan error: {err}");
                return ExitCode::from(1);
            }
        }
    }

    if config.doctor {
        match run_doctor(&config) {
            Ok(report) => {
                println!("Anchor Vault MCP Bridge Doctor: PASS");
                println!("  endpoint : {} (connected)", report.endpoint);
                println!(
                    "  client   : {} ({}) [profile={}]",
                    report.client_id, report.client_name, report.profile
                );
                println!("  ping     : OK");
                println!("  tools    : {} available", report.tools_count);
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("Anchor Vault MCP Bridge Doctor: FAIL");
                eprintln!("  endpoint : {}", config.endpoint);
                eprintln!("  reason   : {err}");
                eprintln!("  hints    :");
                eprintln!("    1. Ensure Anchor Vault desktop app is running and unlocked.");
                eprintln!("    2. Enable Outward MCP Host in Settings -> Local MCP Server.");
                eprintln!(
                    "    3. Set {ENV_CLIENT_ID} and {ENV_HANDSHAKE_TOKEN} (or pass --client-id / --token-env)."
                );
                return ExitCode::from(1);
            }
        }
    }

    if let Err(err) = run_bridge(&config) {
        eprintln!("anchor-mcp-bridge: {err}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn inject_initialize_auth_adds_missing_credentials_and_preserves_params() {
        let raw = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"claude-desktop","version":"1.0"}}}"#;
        let out = inject_initialize_auth(raw, Some("claude-1"), Some("avm_secret_tok"));
        assert!(out.ends_with('\n'));
        let parsed: Value = serde_json::from_str(out.trim()).expect("valid json");
        assert_eq!(parsed["params"]["protocolVersion"], "2024-11-05");
        assert_eq!(parsed["params"]["clientInfo"]["name"], "claude-desktop");
        assert_eq!(parsed["params"]["client_id"], "claude-1");
        assert_eq!(parsed["params"]["handshake_token"], "avm_secret_tok");
    }

    #[test]
    fn inject_initialize_auth_does_not_overwrite_existing_credentials() {
        let raw = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"client_id":"explicit-id","handshake_token":"explicit-tok"}}"#;
        let out = inject_initialize_auth(raw, Some("env-id"), Some("env-tok"));
        let parsed: Value = serde_json::from_str(out.trim()).expect("valid json");
        assert_eq!(parsed["params"]["client_id"], "explicit-id");
        assert_eq!(parsed["params"]["handshake_token"], "explicit-tok");
    }

    #[test]
    fn inject_initialize_auth_passes_through_non_initialize_frames() {
        let raw = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n";
        let out = inject_initialize_auth(raw, Some("c1"), Some("t1"));
        assert_eq!(out, raw);

        let tools = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n";
        let out2 = inject_initialize_auth(tools, Some("c1"), Some("t1"));
        assert_eq!(out2, tools);
    }

    #[test]
    fn parse_args_from_resolves_cli_and_custom_token_env() {
        let cfg = parse_args_from(
            vec![
                "--doctor".to_string(),
                "--endpoint".to_string(),
                r"\\.\pipe\custom-mcp".to_string(),
                "--client-id".to_string(),
                "cursor-ide".to_string(),
                "--token-env".to_string(),
                "MY_CUSTOM_TOKEN".to_string(),
            ],
            |k| match k {
                "MY_CUSTOM_TOKEN" => Some("avm_custom_999".to_string()),
                _ => None,
            },
        )
        .expect("parse ok")
        .expect("some config");
        assert!(cfg.doctor);
        assert_eq!(cfg.endpoint, r"\\.\pipe\custom-mcp");
        assert_eq!(cfg.client_id.as_deref(), Some("cursor-ide"));
        assert_eq!(cfg.handshake_token.as_deref(), Some("avm_custom_999"));
    }

    #[test]
    fn parse_args_from_wires_coding_guard_host_and_rejects_bad_values() {
        let cfg = parse_args_from(
            vec![
                "--coding-guard".to_string(),
                "--host".to_string(),
                "windsurf".to_string(),
            ],
            |_| None,
        )
        .expect("parse ok")
        .expect("some config");
        assert!(cfg.coding_guard);
        assert_eq!(coding_guard_host(), CodingGuardHost::Windsurf);

        let _ = parse_args_from(vec!["--coding-guard".to_string()], |_| None)
            .expect("parse ok")
            .expect("some config");
        assert_eq!(coding_guard_host(), CodingGuardHost::Auto);

        assert!(parse_args_from(
            vec![
                "--coding-guard".to_string(),
                "--host".to_string(),
                "unknown-host".to_string(),
            ],
            |_| None,
        )
        .unwrap_err()
        .contains("unsupported --host"));
        assert!(parse_args_from(
            vec!["--host".to_string(), "copilot".to_string()],
            |_| None,
        )
        .unwrap_err()
        .contains("--coding-guard"));
    }

    #[test]
    fn doctor_sequence_verifies_initialize_ping_and_tools_list() {
        let fake_responses = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32601,\"message\":\"unknown method server/discover\"}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2024-11-05\",\"authenticatedClient\":{\"client_id\":\"cursor\",\"client_name\":\"Cursor IDE\",\"profile\":\"dev_blind_exec\"}}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"tools\":[{\"name\":\"vault.query\"},{\"name\":\"policy.query\"}]}}\n"
        );
        let mut reader = Cursor::new(fake_responses.as_bytes());
        let mut writer: Vec<u8> = Vec::new();
        let cfg = BridgeConfig {
            endpoint: r"\\.\pipe\anchor-vault-mcp".to_string(),
            client_id: Some("cursor".to_string()),
            handshake_token: Some("avm_tok".to_string()),
            doctor: true,
            coding_guard: false,
            scan_dir: None,
            json_output: false,
            inject_envs: Vec::new(),
            exec_command: Vec::new(),
            git_pre_commit: false,
            git_hook_install: false,
            git_hook_uninstall: false,
            repo_dir: None,
            seal_from_command: false,
            seal_title: None,
            seal_field: None,
            seal_service: None,
        };
        let report = execute_doctor_sequence(&mut reader, &mut writer, &cfg).expect("doctor ok");
        assert_eq!(report.client_id, "cursor");
        assert_eq!(report.profile, "dev_blind_exec");
        assert_eq!(report.tools_count, 2);

        let sent = String::from_utf8(writer).expect("utf8");
        let sent_lines: Vec<&str> = sent.lines().collect();
        assert_eq!(sent_lines.len(), 4);
        let first: Value = serde_json::from_str(sent_lines[0]).unwrap();
        assert_eq!(first["method"], "server/discover");
        assert_eq!(first["params"]["_meta"]["protocolVersion"], "2026-07-28");
        assert_eq!(first["params"]["_meta"]["client_id"], "cursor");
        assert_eq!(first["params"]["_meta"]["handshake_token"], "avm_tok");
        let second: Value = serde_json::from_str(sent_lines[1]).unwrap();
        assert_eq!(second["method"], "initialize");
        assert_eq!(second["params"]["client_id"], "cursor");
        assert_eq!(second["params"]["handshake_token"], "avm_tok");
    }

    #[test]
    fn doctor_sequence_prefers_stateless_discover_without_initialize() {
        let fake_responses = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2026-07-28\",\"authenticatedClient\":{\"client_id\":\"cursor\",\"client_name\":\"Cursor IDE\",\"profile\":\"readonly_audit\"}}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"vault.query\"},{\"name\":\"policy.query\"}],\"_meta\":{\"cache\":{\"ttlMs\":300000,\"cacheScope\":\"session\"}}}}\n"
        );
        let mut reader = Cursor::new(fake_responses.as_bytes());
        let mut writer: Vec<u8> = Vec::new();
        let cfg = BridgeConfig {
            endpoint: r"\\.\pipe\anchor-vault-mcp".to_string(),
            client_id: Some("cursor".to_string()),
            handshake_token: Some("avm_tok".to_string()),
            doctor: true,
            coding_guard: false,
            scan_dir: None,
            json_output: false,
            inject_envs: Vec::new(),
            exec_command: Vec::new(),
            git_pre_commit: false,
            git_hook_install: false,
            git_hook_uninstall: false,
            repo_dir: None,
            seal_from_command: false,
            seal_title: None,
            seal_field: None,
            seal_service: None,
        };
        let report = execute_doctor_sequence(&mut reader, &mut writer, &cfg).expect("doctor ok");
        assert_eq!(report.client_id, "cursor");
        assert_eq!(report.profile, "readonly_audit");
        assert_eq!(report.tools_count, 2);

        let sent = String::from_utf8(writer).expect("utf8");
        let sent_lines: Vec<&str> = sent.lines().collect();
        assert_eq!(sent_lines.len(), 2, "无握手探活不得发送 initialize");
        let first: Value = serde_json::from_str(sent_lines[0]).unwrap();
        assert_eq!(first["method"], "server/discover");
        assert_eq!(first["params"]["_meta"]["protocolVersion"], "2026-07-28");
        assert_eq!(first["params"]["_meta"]["clientInfo"]["name"], "anchor-mcp-bridge-doctor");
        assert_eq!(first["params"]["_meta"]["client_id"], "cursor");
        assert_eq!(first["params"]["_meta"]["handshake_token"], "avm_tok");
        let second: Value = serde_json::from_str(sent_lines[1]).unwrap();
        assert_eq!(second["method"], "tools/list");
        assert_eq!(second["params"]["_meta"]["protocolVersion"], "2026-07-28");
        assert_eq!(second["params"]["_meta"]["client_id"], "cursor");
        assert_eq!(second["params"]["_meta"]["handshake_token"], "avm_tok");
    }

    #[test]
    fn inject_initialize_auth_injects_stateless_meta_and_preserves_client_metadata() {
        let raw = r#"{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{"_meta":{"protocolVersion":"2026-07-28","clientInfo":{"name":"future-host","version":"9.9"},"client_id":"explicit-id"}}}"#;
        let out = inject_initialize_auth(raw, Some("env-id"), Some("avm_env_tok"));
        let parsed: Value = serde_json::from_str(out.trim()).expect("valid json");
        assert_eq!(parsed["method"], "tools/list");
        assert_eq!(parsed["params"]["_meta"]["protocolVersion"], "2026-07-28");
        assert_eq!(parsed["params"]["_meta"]["clientInfo"]["name"], "future-host");
        assert_eq!(parsed["params"]["_meta"]["clientInfo"]["version"], "9.9");
        assert_eq!(parsed["params"]["_meta"]["client_id"], "explicit-id");
        assert_eq!(parsed["params"]["_meta"]["handshake_token"], "avm_env_tok");

        let legacy_meta = r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"vault.query","arguments":{},"_meta":{"progressToken":"p1"}}}"#;
        let passthrough = inject_initialize_auth(legacy_meta, Some("env-id"), Some("avm_env_tok"));
        assert_eq!(passthrough, legacy_meta);
    }

    fn make_temp_scan_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anchor_bridge_scan_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("create temp scan dir");
        dir
    }

    #[test]
    fn scan_clean_dir_returns_exit_0() {
        let dir = make_temp_scan_dir("clean");
        fs::write(dir.join("index.ts"), "export const apiKey = process.env.OPENAI_API_KEY;\n")
            .unwrap();
        fs::write(
            dir.join(".anchorvault.json"),
            r#"{"schema_version":"1.0","bindings":{"OPENAI_API_KEY":"av://entity/ent_1/api_key"}}"#,
        )
        .unwrap();

        let (code, output) = run_offline_scan(dir.to_str().unwrap(), true).expect("scan ok");
        assert_eq!(code, 0, "output={output}");
        let parsed: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(parsed["findings_count"], 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_detects_secret_returns_exit_2_and_zero_plaintext() {
        let dir = make_temp_scan_dir("secret");
        let fake_secret = "sk-live-r415-never-print-this-987654321";
        fs::write(
            dir.join("config.ts"),
            format!("const STRIPE_KEY = \"{fake_secret}\";\n"),
        )
        .unwrap();

        let (code, output) = run_offline_scan(dir.to_str().unwrap(), true).expect("scan ok");
        assert_eq!(code, 2, "output={output}");
        assert!(
            !output.contains(fake_secret),
            "scan output MUST NEVER contain raw plaintext secret"
        );
        let parsed: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(parsed["findings_count"], 1);
        let f = &parsed["findings"][0];
        assert_eq!(f["rule_id"], "stripe_live_key");
        assert_eq!(f["line"], 1);
        assert_eq!(f["sha256_prefix_8"].as_str().unwrap().len(), 8);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_detects_invalid_anchorvault_json_pointer_or_plaintext_returns_exit_2() {
        let dir = make_temp_scan_dir("manifest_bad");
        let leaked = "sk-live-manifest-leak-1234567890";
        fs::write(
            dir.join(".anchorvault.json"),
            format!(
                r#"{{"bindings":{{"GOOD":"av://entity/ent_1/api_key","BAD_PTR":"av://entity/../api_key","LEAKED":"{leaked}"}}}}"#
            ),
        )
        .unwrap();

        let (code, output) = run_offline_scan(dir.to_str().unwrap(), true).expect("scan ok");
        assert_eq!(code, 2, "output={output}");
        assert!(!output.contains(leaked), "manifest plaintext must never echo");
        let parsed: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(parsed["findings_count"], 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_rejects_forbidden_browser_dpapi_or_ssh_path_returns_exit_1() {
        for forbidden in [
            r"C:\Users\alice\AppData\Local\Google\Chrome\User Data",
            r"C:\Users\alice\AppData\Roaming\Microsoft\Protect",
            "/home/alice/.ssh",
        ] {
            let err = run_offline_scan(forbidden, false)
                .expect_err("forbidden path must fail with exit code 1");
            assert!(
                err.contains("forbidden"),
                "expected forbidden error for {forbidden}, got {err}"
            );
        }
    }

    #[test]
    fn parse_args_from_parses_inject_env_and_exec_command() {
        let cfg = parse_args_from(
            vec![
                "--inject-env".to_string(),
                "OPENAI_API_KEY=av://ent_1/password".to_string(),
                "--inject-env".to_string(),
                "GITHUB_TOKEN=av://ent_2/api_key".to_string(),
                "--".to_string(),
                "node".to_string(),
                "server.js".to_string(),
                "--port".to_string(),
                "3000".to_string(),
            ],
            |_| None,
        )
        .expect("parse ok")
        .expect("some config");
        assert_eq!(
            cfg.inject_envs,
            vec![
                ("OPENAI_API_KEY".to_string(), "av://ent_1/password".to_string()),
                ("GITHUB_TOKEN".to_string(), "av://ent_2/api_key".to_string()),
            ]
        );
        assert_eq!(
            cfg.exec_command,
            vec![
                "node".to_string(),
                "server.js".to_string(),
                "--port".to_string(),
                "3000".to_string(),
            ]
        );
    }

    #[test]
    fn inject_env_binding_hashes_match_host_vectors_and_bind_argv_and_pointers() {
        let cfg = BridgeConfig {
            endpoint: r"\\.\pipe\anchor-vault-mcp".to_string(),
            client_id: Some("cursor".to_string()),
            handshake_token: Some("avm_tok".to_string()),
            doctor: false,
            coding_guard: false,
            scan_dir: None,
            json_output: false,
            inject_envs: vec![("OPENAI_API_KEY".to_string(), "av://ent_demo/api_key".to_string())],
            exec_command: vec!["git".to_string(), "status".to_string()],
            git_pre_commit: false,
            git_hook_install: false,
            git_hook_uninstall: false,
            repo_dir: None,
            seal_from_command: false,
            seal_title: None,
            seal_field: None,
            seal_service: None,
        };
        let (argv, argv_sha, binding_sha) = compute_inject_env_binding_hashes(&cfg).unwrap();
        assert_eq!(argv, vec!["git".to_string(), "status".to_string()]);
        assert_eq!(
            argv_sha,
            "15b47992ef93bf8f8ed8539d455d4cda7b7668b8298002f332480799fe618e4f"
        );
        assert_eq!(
            binding_sha,
            "94a87e5046a871ef420f2c62141812ab6f3cf8fc538d4c1c0096d53aeff94032"
        );

        // 追加标志位 / 换程序 -> argv 摘要与最终绑定摘要均变化
        let mut extra_flag = cfg.clone();
        extra_flag.exec_command.push("--ignored".to_string());
        let (_, argv_sha_flag, binding_sha_flag) =
            compute_inject_env_binding_hashes(&extra_flag).unwrap();
        assert_ne!(argv_sha, argv_sha_flag);
        assert_ne!(binding_sha, binding_sha_flag);

        let mut other_program = cfg.clone();
        other_program.exec_command = vec!["curl".to_string(), "status".to_string()];
        let (_, argv_sha_curl, binding_sha_curl) =
            compute_inject_env_binding_hashes(&other_program).unwrap();
        assert_ne!(argv_sha, argv_sha_curl);
        assert_ne!(binding_sha, binding_sha_curl);

        // 仅绑定指针变更 -> argv 摘要不变但最终会话绑定摘要变化
        let mut other_binding = cfg.clone();
        other_binding.inject_envs =
            vec![("GITHUB_TOKEN".to_string(), "av://ent_other/oauth_token".to_string())];
        let (_, argv_sha_other, binding_sha_other) =
            compute_inject_env_binding_hashes(&other_binding).unwrap();
        assert_eq!(argv_sha, argv_sha_other);
        assert_ne!(binding_sha, binding_sha_other);
    }

    #[test]
    fn inject_env_sequence_resolves_and_formats_locked_errors_in_plain_language() {
        let cfg = BridgeConfig {
            endpoint: r"\\.\pipe\anchor-vault-mcp".to_string(),
            client_id: Some("cursor".to_string()),
            handshake_token: Some("avm_tok".to_string()),
            doctor: false,
            coding_guard: false,
            scan_dir: None,
            json_output: false,
            inject_envs: vec![("OPENAI_API_KEY".to_string(), "av://ent_1/password".to_string())],
            exec_command: vec!["node".to_string(), "server.js".to_string()],
            git_pre_commit: false,
            git_hook_install: false,
            git_hook_uninstall: false,
            repo_dir: None,
            seal_from_command: false,
            seal_title: None,
            seal_field: None,
            seal_service: None,
        };

        let ok_frames = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2024-11-05\"}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"resolved\":{\"OPENAI_API_KEY\":\"sk-test-mem-only\"}}}\n"
        );
        let mut reader = Cursor::new(ok_frames.as_bytes());
        let mut writer = Vec::new();
        let resolved = execute_inject_env_sequence(&mut reader, &mut writer, &cfg)
            .expect("inject_env sequence ok");
        assert_eq!(resolved.resolved.len(), 1);
        assert_eq!(resolved.resolved[0].0, "OPENAI_API_KEY");
        assert_eq!(resolved.resolved[0].1.as_str(), "sk-test-mem-only");
        let written: Vec<Value> = String::from_utf8(writer.clone())
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(written.len(), 2);
        assert_eq!(written[1]["params"]["argv"], json!(["node", "server.js"]));
        assert_eq!(
            written[1]["params"]["argv_sha256"],
            bridge_sha256_hex(b"[\"node\",\"server.js\"]")
        );
        assert_eq!(
            written[1]["params"]["binding_sha256"],
            compute_inject_env_binding_hashes(&cfg).unwrap().2
        );
        assert_eq!(written[1]["params"]["approval_tier"], "session");

        let locked_frames = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2024-11-05\"}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"error\":{\"code\":-32001,\"message\":\"CRYPTO_LOCKED: vault is locked\"}}\n"
        );
        let mut locked_reader = Cursor::new(locked_frames.as_bytes());
        let mut locked_writer = Vec::new();
        let locked_err = execute_inject_env_sequence(&mut locked_reader, &mut locked_writer, &cfg)
            .expect_err("locked must fail");
        assert!(locked_err.contains("锁定"), "got: {locked_err}");

        let mask_frames = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2024-11-05\"}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"error\":{\"code\":-32002,\"message\":\"PRIVACY_MASK_BLOCKED\"}}\n"
        );
        let mut mask_reader = Cursor::new(mask_frames.as_bytes());
        let mut mask_writer = Vec::new();
        let mask_err = execute_inject_env_sequence(&mut mask_reader, &mut mask_writer, &cfg)
            .expect_err("privacy mask must fail");
        assert!(mask_err.contains("公共防窥"), "got: {mask_err}");
    }

    struct PieceReader {
        pieces: Vec<Vec<u8>>,
        idx: usize,
    }

    impl Read for PieceReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.idx >= self.pieces.len() {
                return Ok(0);
            }
            let piece = self.pieces[self.idx].clone();
            let n = piece.len().min(buf.len());
            buf[..n].copy_from_slice(&piece[..n]);
            if n == piece.len() {
                self.idx += 1;
            } else {
                self.pieces[self.idx] = piece[n..].to_vec();
            }
            Ok(n)
        }
    }

    #[test]
    fn adv19_validate_inject_target_program_blocks_all_shells() {
        for shell in [
            "cmd",
            "cmd.exe",
            "powershell",
            "powershell.exe",
            "pwsh",
            "bash",
            "bash.exe",
            "sh",
            "zsh",
        ] {
            let command = vec![shell.to_string(), "/c".to_string(), "echo".to_string()];
            let err = validate_inject_target_program(&command)
                .expect_err("shell target must be rejected");
            assert!(
                err.contains("拒绝启动")
                    && (err.contains("Shell") || err.contains("SHELL_FORBIDDEN")),
                "unexpected refusal for {shell}: {err}"
            );
        }
        let ok = validate_inject_target_program(&[
            "node".to_string(),
            "server.js".to_string(),
        ])
        .expect("non-shell target allowed");
        assert_eq!(ok, "node");
    }

    #[test]
    fn adv19_forward_scrubbed_stream_handles_split_utf8_and_no_newline_tail() {
        let secret = "sk-proj-SplitSecret9988776655";
        let secrets = Arc::new(vec![Zeroizing::new(secret.to_string())]);
        let unicode = "前缀".as_bytes().to_vec();
        let split_at = unicode.len() - 1;
        let first = unicode[..split_at].to_vec();
        let mut second = vec![unicode[split_at]];
        second.extend_from_slice(&secret.as_bytes()[..10]);
        let third = secret.as_bytes()[10..].to_vec();
        let reader = PieceReader {
            pieces: vec![first, second, third],
            idx: 0,
        };
        let mut out = Vec::new();
        forward_scrubbed_stream(reader, &mut out, secrets, 3 * secret.len(), false);
        let rendered = String::from_utf8(out).expect("valid utf8 output");
        assert_eq!(rendered, "前缀[REDACTED]");
        assert!(!rendered.contains(secret));
    }

    struct EnvGuard;
    impl Drop for EnvGuard {
        fn drop(&mut self) {
            set_selected_env(None);
        }
    }

    #[test]
    fn wo_ag_03_env_profiles_are_optional_and_canonicalized() {
        let _env_guard = EnvGuard;
        let dir = make_temp_scan_dir("env_profiles");
        let manifest = r#"{
            "schema_version": "1.0",
            "bindings": { "LEGACY_KEY": "av://entity/ent_legacy/api_key" },
            "env_profiles": {
                "dev": { "bindings": { "API_KEY": "av://entity/ent_dev/api_key" } },
                "staging": { "API_KEY": { "pointer": "av://entity/ent_stage/api_key" } },
                "production": { "bindings": [ { "env_var": "API_KEY", "pointer": "av://entity/ent_prod/api_key" } ] }
            }
        }"#;
        fs::write(dir.join(".anchorvault.json"), manifest).expect("write manifest");
        let dir_str = dir.to_string_lossy().to_string();
        let prod_bindings = read_env_profile_bindings(Some(&dir_str), "prod")
            .expect("prod env profile");
        assert_eq!(
            prod_bindings,
            vec![(
                "API_KEY".to_string(),
                "av://entity/ent_prod/api_key".to_string()
            )]
        );
        assert!(read_env_profile_bindings(Some(&dir_str), "qa")
            .expect_err("missing explicit profile must fail closed")
            .contains("缺少环境档位"));

        let _cfg = parse_args_from(
            vec![
                "--env".to_string(),
                "production".to_string(),
                "--inject-env".to_string(),
                "API_KEY=av://entity/ent_manual/api_key".to_string(),
                "--".to_string(),
                "node".to_string(),
                "server.js".to_string(),
            ],
            |_| None,
        )
        .expect("parse env")
        .expect("config");
        assert_eq!(selected_env().as_deref(), Some("prod"));
        let _env_cfg = parse_args_from(
            vec!["--stdio".to_string()],
            |name| (name == ENV_ANCHOR_ENV).then(|| "production".to_string()),
        )
        .expect("parse env fallback")
        .expect("config");
        assert_eq!(selected_env().as_deref(), Some("prod"));

        let mut hydrated = parse_args_from(
            vec![
                "--env".to_string(),
                "prod".to_string(),
                "--repo".to_string(),
                dir_str.clone(),
                "--".to_string(),
                "node".to_string(),
                "server.js".to_string(),
            ],
            |_| None,
        )
        .expect("parse profile command")
        .expect("config");
        assert!(hydrated.inject_envs.is_empty());
        hydrate_env_profile(&mut hydrated).expect("hydrate env bindings");
        assert_eq!(
            hydrated.inject_envs,
            vec![(
                "API_KEY".to_string(),
                "av://entity/ent_prod/api_key".to_string()
            )]
        );

        fs::write(
            dir.join(".anchorvault.json"),
            r#"{"bindings":{"LEGACY_KEY":"av://entity/ent_legacy/api_key"}}"#,
        )
        .expect("write legacy manifest");
        let legacy = read_env_profile_bindings(Some(&dir_str), "prod")
            .expect("legacy manifest without env_profiles stays compatible");
        assert_eq!(
            legacy,
            vec![(
                "LEGACY_KEY".to_string(),
                "av://entity/ent_legacy/api_key".to_string()
            )]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wo_ag_03_expiry_warning_is_single_safe_line_and_env_metadata_is_sent() {
        let _env_guard = EnvGuard;
        set_selected_env(Some("prod".to_string()));
        let cfg = BridgeConfig {
            endpoint: r"\\.\pipe\anchor-vault-mcp".to_string(),
            client_id: Some("cursor".to_string()),
            handshake_token: Some("avm_tok".to_string()),
            doctor: false,
            coding_guard: false,
            scan_dir: None,
            json_output: false,
            inject_envs: vec![(
                "API_KEY".to_string(),
                "av://entity/ent_prod/api_key".to_string(),
            )],
            exec_command: vec!["node".to_string(), "server.js".to_string()],
            git_pre_commit: false,
            git_hook_install: false,
            git_hook_uninstall: false,
            repo_dir: None,
            seal_from_command: false,
            seal_title: None,
            seal_field: None,
            seal_service: None,
        };
        let frames = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2024-11-05\"}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"resolved\":{\"API_KEY\":\"sk-test-mem-only\"},\"expiry_warnings\":[{\"entity_label\":\"Prod AWS key\",\"days_left\":5,\"expired\":false}]}}\n"
        );
        let mut reader = Cursor::new(frames.as_bytes());
        let mut writer = Vec::new();
        let resolved = execute_inject_env_sequence(&mut reader, &mut writer, &cfg)
            .expect("inject_env sequence");
        assert_eq!(resolved.resolved.len(), 1);
        assert_eq!(resolved.expiry_warnings.len(), 1);
        assert_eq!(resolved.expiry_warnings[0].entity_label, "Prod AWS key");
        assert_eq!(resolved.expiry_warnings[0].days_left, 5);
        let written: Vec<Value> = String::from_utf8(writer)
            .expect("utf8 frames")
            .lines()
            .map(|line| serde_json::from_str(line).expect("json frame"))
            .collect();
        assert_eq!(written.len(), 2);
        assert_eq!(written[1]["params"]["_meta"]["anchor_env"], "prod");

        let mut stderr = Vec::new();
        write_expiry_warning(&mut stderr, &resolved.expiry_warnings).expect("stderr warning");
        let text = String::from_utf8(stderr).expect("utf8 stderr");
        assert_eq!(
            text,
            "[anchor-vault] warning: 1 credential expires in 5d — run rotation playbook\n"
        );
        assert_eq!(text.lines().count(), 1);
        assert!(!text.contains("Prod AWS key"));
        assert!(!text.contains("av://"));
        assert!(!text.contains("sk-test"));
        let expired = format_expiry_warning(&[ExpiryWarning {
            entity_label: "must-not-appear".to_string(),
            days_left: -2,
            expired: true,
        }])
        .expect("expired warning");
        assert_eq!(
            expired,
            "[anchor-vault] warning: 1 credential has expired — run rotation playbook"
        );
        assert!(!expired.contains("must-not-appear"));
    }

    #[test]
    fn wo_ag_03_bridge_env_metadata_overrides_client_downgrade_for_target_calls() {
        let _env_guard = EnvGuard;
        set_selected_env(None);
        let raw = json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "exec.cli",
                "arguments": { "program": "echo", "approval_tier": "session" },
                "_meta": { "anchor_env": "dev" }
            }
        })
        .to_string();
        let secured = inject_bridge_request(&raw, None, None, Some("prod"));
        let secured_json: Value = serde_json::from_str(secured.trim()).expect("json");
        assert_eq!(
            secured_json["params"]["_meta"]["anchor_env"],
            Value::String("prod".to_string())
        );
        let passthrough = inject_bridge_request(&raw, None, None, None);
        assert_eq!(passthrough, raw);

        let resolve_raw = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "coding_shield/resolve_env",
            "params": { "bindings": [], "_meta": { "anchor_env": "dev" } }
        })
        .to_string();
        let resolve_secured = inject_bridge_request(&resolve_raw, None, None, Some("prod"));
        let resolve_json: Value =
            serde_json::from_str(resolve_secured.trim()).expect("json resolve");
        assert_eq!(
            resolve_json["params"]["_meta"]["anchor_env"],
            Value::String("prod".to_string())
        );
    }
}
