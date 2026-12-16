use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::core::audit_chain;
use crate::core::crypto;
use crate::core::storage::envelope;
use crate::ipc::IpcError;

use super::{backups_root, takeover, CodingHostPaths, CodingToolId, ToolProtectionStatus};

const SHIELD_MARKER_KEY: &str = "anchor_vault_shield";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaintextSummaryDto {
    pub item_id: String,
    pub source_file: String,
    pub key_name: String,
    pub secret_kind: String,
    pub masked_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodingToolStatusDto {
    pub tool_id: String,
    pub display_name: String,
    pub installed: bool,
    pub status: ToolProtectionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_path: Option<String>,
    pub hook_config_path: String,
    pub config_paths: Vec<String>,
    pub backup_available: bool,
    pub plaintext_secret_count: usize,
    #[serde(default)]
    pub plaintext_summaries: Vec<PlaintextSummaryDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_kind: Option<String>,
    pub last_checked_at_ms: i64,
    pub summary_message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShieldActionResultDto {
    pub tool_id: String,
    pub status: ToolProtectionStatus,
    pub hook_config_path: String,
    pub backup_path: Option<String>,
    pub restored_exact_bytes: bool,
    pub audit_seq: u64,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodingGuardRemediation {
    pub message: String,
    pub suggested_tools: Vec<String>,
    pub pointer_format: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodingGuardDecision {
    pub decision: String,
    pub blocked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_target_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<CodingGuardRemediation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ShieldBackupRecord {
    tool_id: String,
    original_path: String,
    existed: bool,
    original_sha256: Option<String>,
    original_bytes_b64: Option<String>,
    created_at_ms: i64,
}

fn shield_backup_path(vault_dir: &Path, tool: CodingToolId) -> PathBuf {
    backups_root(vault_dir).join(format!("shield_{}.json", tool.as_str()))
}

fn cli_binary_on_path(tool: CodingToolId) -> bool {
    let names: &[&str] = match tool {
        CodingToolId::ClaudeCode => &["claude", "claude.exe", "claude.cmd"],
        CodingToolId::Cursor => &["cursor", "cursor.exe", "cursor.cmd"],
        CodingToolId::Windsurf => &["windsurf", "windsurf.exe", "windsurf.cmd"],
        CodingToolId::OpenCode => &["opencode", "opencode.exe", "opencode.cmd"],
        CodingToolId::Codex => &["codex", "codex.exe", "codex.cmd"],
        CodingToolId::Cline => &["cline", "cline.exe", "cline.cmd"],
        CodingToolId::VscodeCopilot => &["code", "code.exe", "code.cmd"],
    };
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        for name in names {
            if dir.join(name).is_file() {
                return true;
            }
        }
    }
    false
}

fn is_tool_installed(paths: &CodingHostPaths, tool: CodingToolId, probe_path: bool) -> bool {
    if paths.tool_config_dir(tool).exists() {
        return true;
    }
    if paths
        .tool_mcp_config_candidates(tool)
        .iter()
        .any(|p| p.exists())
    {
        return true;
    }
    probe_path && cli_binary_on_path(tool)
}

fn hook_entry_has_shield(val: &Value) -> Option<String> {
    let hooks = val.get("hooks")?.as_object()?;
    for key in ["PreToolUse", "preToolUse"] {
        if let Some(arr) = hooks.get(key).and_then(|v| v.as_array()) {
            for item in arr {
                if item
                    .get(SHIELD_MARKER_KEY)
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    if let Some(cmd) = item.get("command").and_then(|v| v.as_str()) {
                        return Some(cmd.to_string());
                    }
                    if let Some(inner) = item.get("hooks").and_then(|v| v.as_array()) {
                        for h in inner {
                            if let Some(cmd) = h.get("command").and_then(|v| v.as_str()) {
                                return Some(cmd.to_string());
                            }
                        }
                    }
                    return Some(String::new());
                }
            }
        }
    }
    None
}

fn command_binary_exists(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return false;
    }
    let exe_part = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else {
        trimmed.split_whitespace().next().unwrap_or("")
    };
    if exe_part.is_empty() {
        return false;
    }
    let p = Path::new(exe_part);
    if p.is_absolute() || exe_part.contains('\\') || exe_part.contains('/') {
        return p.exists();
    }
    true
}

pub fn detect_coding_tools(
    vault_dir: &Path,
    paths: &CodingHostPaths,
    probe_system_path: bool,
) -> Vec<CodingToolStatusDto> {
    let now_ms = envelope::now_millis();
    let mut installed_list = Vec::new();
    let mut uninstalled_list = Vec::new();

    for tool in CodingToolId::all() {
        let installed = is_tool_installed(paths, tool, probe_system_path);
        let hook_path = paths.tool_hook_config_path(tool);
        if !installed {
            uninstalled_list.push(CodingToolStatusDto {
                tool_id: tool.as_str().to_string(),
                display_name: tool.display_name().to_string(),
                installed: false,
                status: ToolProtectionStatus::Unprotected,
                config_path: None,
                hook_config_path: hook_path.to_string_lossy().to_string(),
                config_paths: Vec::new(),
                backup_available: false,
                plaintext_secret_count: 0,
                plaintext_summaries: Vec::new(),
                error_kind: None,
                last_checked_at_ms: now_ms,
                summary_message: format!("未检测到 {}", tool.display_name()),
            });
            continue;
        }

        let backup_available = shield_backup_path(vault_dir, tool).exists();
        let config_paths: Vec<String> = paths
            .tool_mcp_config_candidates(tool)
            .into_iter()
            .filter(|p| p.exists())
            .map(|p| p.to_string_lossy().to_string())
            .collect();
        let primary_config_path = config_paths
            .first()
            .cloned()
            .or_else(|| hook_path.exists().then(|| hook_path.to_string_lossy().to_string()));

        let plaintext_summaries = takeover::summarize_plaintext_secrets_for_tool(paths, tool);
        let plaintext_count = plaintext_summaries.len();

        let mut shield_cmd: Option<String> = None;
        let mut error_kind: Option<String> = None;
        if hook_path.exists() {
            if let Ok(meta) = fs::metadata(&hook_path) {
                if meta.permissions().readonly() {
                    error_kind = Some("read_only".to_string());
                }
            }
            match fs::read_to_string(&hook_path) {
                Ok(raw) => match serde_json::from_str::<Value>(&raw) {
                    Ok(val) => {
                        shield_cmd = hook_entry_has_shield(&val);
                    }
                    Err(_) => {
                        error_kind.get_or_insert_with(|| "parse_failed".to_string());
                    }
                },
                Err(_) => {
                    error_kind.get_or_insert_with(|| "locked_by_process".to_string());
                }
            }
        }

        let broken_shield = error_kind.is_some()
            || (backup_available && shield_cmd.is_none())
            || shield_cmd
                .as_deref()
                .is_some_and(|c| !command_binary_exists(c));
        if broken_shield && error_kind.is_none() {
            error_kind = Some("parse_failed".to_string());
        }

        let status = if broken_shield {
            ToolProtectionStatus::ConfigError
        } else if plaintext_count > 0 {
            ToolProtectionStatus::PlaintextFound
        } else if shield_cmd.is_some() {
            ToolProtectionStatus::Protected
        } else {
            ToolProtectionStatus::Unprotected
        };

        let summary_message = match status {
            ToolProtectionStatus::Protected => {
                format!("{} 已受无密运行态护盾保护", tool.display_name())
            }
            ToolProtectionStatus::PlaintextFound => format!(
                "{} 发现 {} 项明文配置，建议接管入库",
                tool.display_name(),
                plaintext_count
            ),
            ToolProtectionStatus::ConfigError => {
                format!("{} 配置受限或守卫路径失效", tool.display_name())
            }
            ToolProtectionStatus::Unprotected => {
                format!("{} 尚未开启运行态护盾", tool.display_name())
            }
        };

        installed_list.push(CodingToolStatusDto {
            tool_id: tool.as_str().to_string(),
            display_name: tool.display_name().to_string(),
            installed: true,
            status,
            config_path: primary_config_path,
            hook_config_path: hook_path.to_string_lossy().to_string(),
            config_paths,
            backup_available,
            plaintext_secret_count: plaintext_count,
            plaintext_summaries,
            error_kind,
            last_checked_at_ms: now_ms,
            summary_message,
        });
    }

    installed_list.extend(uninstalled_list);
    installed_list
}

fn quote_cli_arg(path: &Path) -> String {
    let s = path.to_string_lossy();
    if s.contains(' ') {
        format!("\"{s}\"")
    } else {
        s.to_string()
    }
}

pub fn install_coding_shield(
    conn: &Connection,
    vault_dir: &Path,
    tool: CodingToolId,
    guard_bin_path: &Path,
    paths: &CodingHostPaths,
    now_ms: i64,
) -> Result<ShieldActionResultDto, IpcError> {
    let hook_path = paths.tool_hook_config_path(tool);
    let backup_file = shield_backup_path(vault_dir, tool);

    // 1. 仅在尚未存在护盾备份时保存原始配置快照，避免重复安装覆盖用户的最初原件。
    if !backup_file.exists() {
        fs::create_dir_all(backups_root(vault_dir))
            .map_err(|e| IpcError::storage(format!("创建护盾备份目录失败: {e}")))?;
        let record = if hook_path.exists() {
            let raw_bytes = fs::read(&hook_path)
                .map_err(|e| IpcError::storage(format!("读取工具配置失败: {e}")))?;
            ShieldBackupRecord {
                tool_id: tool.as_str().to_string(),
                original_path: hook_path.to_string_lossy().to_string(),
                existed: true,
                original_sha256: Some(crypto::sha256_hex(&raw_bytes)),
                original_bytes_b64: Some(super::hex_encode(&raw_bytes)),
                created_at_ms: now_ms,
            }
        } else {
            ShieldBackupRecord {
                tool_id: tool.as_str().to_string(),
                original_path: hook_path.to_string_lossy().to_string(),
                existed: false,
                original_sha256: None,
                original_bytes_b64: None,
                created_at_ms: now_ms,
            }
        };
        let encoded = serde_json::to_vec_pretty(&record)
            .map_err(|e| IpcError::storage(format!("序列化护盾备份失败: {e}")))?;
        fs::write(&backup_file, encoded)
            .map_err(|e| IpcError::storage(format!("写入护盾备份失败: {e}")))?;
    }

    // 2. 非破坏性合并 PreToolUse 守卫条目。
    let mut root_val = if hook_path.exists() {
        let raw = fs::read_to_string(&hook_path)
            .map_err(|e| IpcError::storage(format!("读取工具配置失败: {e}")))?;
        if raw.trim().is_empty() {
            Value::Object(Map::new())
        } else {
            serde_json::from_str::<Value>(&raw).map_err(|e| {
                IpcError::validation_failed(format!(
                    "目标配置文件非合法 JSON，已安全中止以避免破坏原配置: {e}"
                ))
            })?
        }
    } else {
        Value::Object(Map::new())
    };

    let root_obj = root_val
        .as_object_mut()
        .ok_or_else(|| IpcError::validation_failed("目标配置文件根节点必须是 JSON 对象"))?;
    let hooks_val = root_obj
        .entry("hooks")
        .or_insert_with(|| Value::Object(Map::new()));
    let hooks_obj = hooks_val
        .as_object_mut()
        .ok_or_else(|| IpcError::validation_failed("目标配置 hooks 字段必须是 JSON 对象"))?;
    let pre_key = match tool {
        CodingToolId::Cursor => "preToolUse",
        _ => "PreToolUse",
    };
    let arr_val = hooks_obj
        .entry(pre_key)
        .or_insert_with(|| Value::Array(Vec::new()));
    let arr = arr_val
        .as_array_mut()
        .ok_or_else(|| IpcError::validation_failed("目标配置 PreToolUse 字段必须是数组"))?;

    // 移除旧的同标记条目（幂等重装/修复），完整保留用户其他 hooks。
    arr.retain(|item| {
        !item
            .get(SHIELD_MARKER_KEY)
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    });

    let guard_cmd = format!("{} --coding-guard", quote_cli_arg(guard_bin_path));
    arr.push(json!({
        SHIELD_MARKER_KEY: true,
        "matcher": "Read|View|Grep|Glob|Bash|Edit|Write",
        "hooks": [
            {
                "type": "command",
                "command": guard_cmd
            }
        ]
    }));

    if let Some(parent) = hook_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| IpcError::storage(format!("创建配置目录失败: {e}")))?;
    }
    let rendered = serde_json::to_string_pretty(&root_val)
        .map_err(|e| IpcError::storage(format!("序列化配置失败: {e}")))?;
    fs::write(&hook_path, format!("{rendered}\n"))
        .map_err(|e| IpcError::storage(format!("写入护盾配置失败: {e}")))?;

    let audit = audit_chain::append_audit_event(
        conn,
        "coding_shield_install",
        "human",
        Some(tool.as_str()),
        &json!({
            "tool_id": tool.as_str(),
            "hook_config_path": hook_path.to_string_lossy(),
        }),
        now_ms,
    )?;

    Ok(ShieldActionResultDto {
        tool_id: tool.as_str().to_string(),
        status: ToolProtectionStatus::Protected,
        hook_config_path: hook_path.to_string_lossy().to_string(),
        backup_path: Some(backup_file.to_string_lossy().to_string()),
        restored_exact_bytes: false,
        audit_seq: audit.seq,
        message: format!("{} 运行态护盾已装配", tool.display_name()),
    })
}

pub fn uninstall_coding_shield(
    conn: &Connection,
    vault_dir: &Path,
    tool: CodingToolId,
    paths: &CodingHostPaths,
    now_ms: i64,
) -> Result<ShieldActionResultDto, IpcError> {
    let hook_path = paths.tool_hook_config_path(tool);
    let backup_file = shield_backup_path(vault_dir, tool);
    if !backup_file.exists() {
        return Err(IpcError::not_found(format!(
            "未找到 {} 的护盾原始备份，无法执行无损还原",
            tool.display_name()
        )));
    }
    let raw_backup = fs::read(&backup_file)
        .map_err(|e| IpcError::storage(format!("读取护盾备份失败: {e}")))?;
    let record: ShieldBackupRecord = serde_json::from_slice(&raw_backup)
        .map_err(|e| IpcError::storage(format!("解析护盾备份失败: {e}")))?;

    let target_path = PathBuf::from(&record.original_path);
    if record.existed {
        let b64 = record
            .original_bytes_b64
            .as_deref()
            .ok_or_else(|| IpcError::storage("护盾备份缺少原始字节数据"))?;
        let orig_bytes = super::hex_decode(b64)?;
        if let Some(expected_sha) = record.original_sha256.as_deref() {
            if crypto::sha256_hex(&orig_bytes) != expected_sha {
                return Err(IpcError::validation_failed("护盾备份 SHA-256 校验失败"));
            }
        }
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| IpcError::storage(format!("创建还原目录失败: {e}")))?;
        }
        fs::write(&target_path, &orig_bytes)
            .map_err(|e| IpcError::storage(format!("写回原始配置失败: {e}")))?;
    } else if target_path.exists() {
        fs::remove_file(&target_path)
            .map_err(|e| IpcError::storage(format!("清理新建护盾配置失败: {e}")))?;
    }

    let _ = fs::remove_file(&backup_file);

    let audit = audit_chain::append_audit_event(
        conn,
        "coding_shield_uninstall",
        "human",
        Some(tool.as_str()),
        &json!({
            "tool_id": tool.as_str(),
            "hook_config_path": hook_path.to_string_lossy(),
            "restored_existed": record.existed,
        }),
        now_ms,
    )?;

    Ok(ShieldActionResultDto {
        tool_id: tool.as_str().to_string(),
        status: ToolProtectionStatus::Unprotected,
        hook_config_path: hook_path.to_string_lossy().to_string(),
        backup_path: None,
        restored_exact_bytes: true,
        audit_seq: audit.seq,
        message: format!("{} 护盾已卸载并 100% 无损还原原配置", tool.display_name()),
    })
}

fn collect_strings_from_value(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::String(s) => out.push(s.clone()),
        Value::Array(arr) => {
            for item in arr {
                collect_strings_from_value(item, out);
            }
        }
        Value::Object(map) => {
            for (_, v) in map {
                collect_strings_from_value(v, out);
            }
        }
        _ => {}
    }
}

fn classify_sensitive_target(candidate: &str) -> Option<&'static str> {
    let norm = candidate.replace('\\', "/").to_ascii_lowercase();
    let trimmed = norm.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 提取路径末段（兼容命令字符串里的多个 token）
    for raw_tok in trimmed.split(|c: char| c.is_whitespace() || c == '\'' || c == '"' || c == '=' || c == ';') {
        let tok = raw_tok.trim();
        if tok.is_empty() {
            continue;
        }
        let fname = tok.rsplit('/').next().unwrap_or(tok);

        // 1. 环境变量文件（放行 .env.example / .env.sample / .env.template）
        if fname == ".env"
            || (fname.starts_with(".env.")
                && !matches!(fname, ".env.example" | ".env.sample" | ".env.template"))
        {
            return Some("env_file");
        }

        // 2. 私钥文件（放行 .pub 公钥）
        if !fname.ends_with(".pub") {
            if matches!(
                fname,
                "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa" | "identity"
            ) || fname.ends_with(".pem")
                || fname.ends_with(".key")
                || fname.ends_with(".p12")
                || fname.ends_with(".pfx")
                || fname.ends_with(".ppk")
                || (tok.contains("/.ssh/")
                    && !matches!(fname, "known_hosts" | "config" | "authorized_keys"))
            {
                return Some("private_key_file");
            }
        }

        // 3. 常见云凭据与包管理器明文凭据文件
        if tok.ends_with("/.aws/credentials")
            || tok.ends_with("/.aws/config")
            || tok.ends_with("/.kube/config")
            || tok.ends_with("/.docker/config.json")
            || tok.ends_with("/.azure/accessTokens.json")
            || tok.contains("/.config/gcloud/")
            || fname == "application_default_credentials.json"
            || matches!(fname, ".netrc" | "_netrc" | ".npmrc" | ".pypirc")
        {
            return Some("cloud_or_rc_credentials");
        }
    }
    None
}

/// 评估来自 AI 编码工具 `PreToolUse` Hook 的输入 JSON。
pub fn evaluate_coding_guard_event(raw_json: &str) -> CodingGuardDecision {
    let Ok(val) = serde_json::from_str::<Value>(raw_json) else {
        return CodingGuardDecision {
            decision: "allow".to_string(),
            blocked: false,
            reason_code: None,
            reason: None,
            blocked_target_kind: None,
            remediation: None,
        };
    };

    let mut candidates = Vec::new();
    if let Some(input) = val.get("tool_input").or_else(|| val.get("input")) {
        collect_strings_from_value(input, &mut candidates);
    } else {
        collect_strings_from_value(&val, &mut candidates);
    }

    for cand in &candidates {
        if let Some(kind) = classify_sensitive_target(cand) {
            return CodingGuardDecision {
                decision: "block".to_string(),
                blocked: true,
                reason_code: Some("ANCHOR_VAULT_SECRETLESS_BLOCK".to_string()),
                reason: Some(format!(
                    "Anchor Vault 运行态护盾已拦截对高敏凭据目标 ({kind}) 的直接读取，禁止将明文密料送入模型上下文。"
                )),
                blocked_target_kind: Some(kind.to_string()),
                remediation: Some(CodingGuardRemediation {
                    message: "请勿直接读取本地 .env、私钥或云凭据文件。请改用 Anchor Vault MCP 安全引用指针 (av://) 与无明文盲执行通道 (vault.query -> exec.cli / exec.http)。".to_string(),
                    suggested_tools: vec![
                        "vault.query".to_string(),
                        "exec.cli".to_string(),
                        "exec.http".to_string(),
                    ],
                    pointer_format: "av://<entity_id>/<field>".to_string(),
                }),
            };
        }
    }

    CodingGuardDecision {
        decision: "allow".to_string(),
        blocked: false,
        reason_code: None,
        reason: None,
        blocked_target_kind: None,
        remediation: None,
    }
}

#[allow(dead_code)]
pub fn record_guard_intercept_audit(
    conn: &Connection,
    tool_id: &str,
    target_kind: &str,
    now_ms: i64,
) -> Result<u64, IpcError> {
    let audit = audit_chain::append_audit_event(
        conn,
        "coding_guard_intercept",
        "coding_guard",
        Some(tool_id),
        &json!({
            "tool_id": tool_id,
            "blocked_target_kind": target_kind,
            "decision": "block",
        }),
        now_ms,
    )?;
    Ok(audit.seq)
}
