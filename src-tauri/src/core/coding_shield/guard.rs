use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::core::audit_chain;
use crate::core::storage::cold::ColdStore;
use crate::core::storage::envelope;
use crate::ipc::IpcError;

use super::{
    finalize_delete_encrypted_backup, has_encrypted_backup, load_and_delete_encrypted_backup,
    store_encrypted_backup, takeover, CodingHostPaths, CodingToolId, ProtectionTier,
    ToolProtectionStatus,
};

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
    pub protection_tier: ProtectionTier,
    pub supports_native_hook: bool,
    pub runtime_hook_active: bool,
    pub config_zero_plaintext: bool,
    pub capabilities: Vec<String>,
    pub capability_summary: String,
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

fn shield_backup_key(tool: CodingToolId) -> String {
    format!("shield:{}", tool.as_str())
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
    conn: &Connection,
    paths: &CodingHostPaths,
    probe_system_path: bool,
) -> Vec<CodingToolStatusDto> {
    let now_ms = envelope::now_millis();
    let mut installed_list = Vec::new();
    let mut uninstalled_list = Vec::new();

    for tool in CodingToolId::all() {
        let installed = is_tool_installed(paths, tool, probe_system_path);
        let hook_path = paths.tool_hook_config_path(tool);
        let protection_tier = tool.protection_tier();
        let supports_native_hook = tool.supports_native_hook();
        let capabilities = tool.capabilities();
        let capability_summary = tool.capability_summary().to_string();

        if !installed {
            uninstalled_list.push(CodingToolStatusDto {
                tool_id: tool.as_str().to_string(),
                display_name: tool.display_name().to_string(),
                installed: false,
                status: ToolProtectionStatus::Unprotected,
                protection_tier,
                supports_native_hook,
                runtime_hook_active: false,
                config_zero_plaintext: false,
                capabilities,
                capability_summary,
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

        let backup_available = has_encrypted_backup(conn, &shield_backup_key(tool));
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

        if !supports_native_hook {
            let status = if plaintext_count > 0 {
                ToolProtectionStatus::PlaintextFound
            } else {
                ToolProtectionStatus::Unprotected
            };
            let summary_message = if plaintext_count > 0 {
                format!(
                    "{} 发现 {} 项明文配置，建议接管入库（该工具不支持原生运行态拦截钩子）",
                    tool.display_name(),
                    plaintext_count
                )
            } else {
                format!(
                    "{} 不支持原生运行态拦截钩子，支持明文配置接管与 AGENTS.md 规范引导",
                    tool.display_name()
                )
            };
            installed_list.push(CodingToolStatusDto {
                tool_id: tool.as_str().to_string(),
                display_name: tool.display_name().to_string(),
                installed: true,
                status,
                protection_tier,
                supports_native_hook,
                runtime_hook_active: false,
                config_zero_plaintext: plaintext_count == 0,
                capabilities,
                capability_summary,
                config_path: primary_config_path,
                hook_config_path: hook_path.to_string_lossy().to_string(),
                config_paths,
                backup_available: false,
                plaintext_secret_count: plaintext_count,
                plaintext_summaries,
                error_kind: None,
                last_checked_at_ms: now_ms,
                summary_message,
            });
            continue;
        }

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
            protection_tier,
            supports_native_hook,
            runtime_hook_active: shield_cmd.is_some() && !broken_shield,
            config_zero_plaintext: plaintext_count == 0 && error_kind.is_none(),
            capabilities,
            capability_summary,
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
    cold: &ColdStore,
    tool: CodingToolId,
    guard_bin_path: &Path,
    paths: &CodingHostPaths,
    now_ms: i64,
) -> Result<ShieldActionResultDto, IpcError> {
    if !tool.supports_native_hook() {
        return Err(IpcError::validation_failed(format!(
            "{} 不支持原生运行态拦截钩子，已禁止写入 hooks 字段污染原配置；请使用「明文配置接管」与 AGENTS.md 规范引导。",
            tool.display_name()
        )));
    }

    let hook_path = paths.tool_hook_config_path(tool);
    let backup_key = shield_backup_key(tool);

    // 1. 仅在尚未存在加密备份时保存原始配置快照至 ColdStore + SQLCipher _meta（绝不裸存明文/Hex）。
    let backup_ref = if hook_path.exists() {
        let raw_bytes = fs::read(&hook_path)
            .map_err(|e| IpcError::storage(format!("读取工具配置失败: {e}")))?;
        store_encrypted_backup(
            conn,
            cold,
            &backup_key,
            &hook_path.to_string_lossy(),
            true,
            Some(&raw_bytes),
            now_ms,
        )?
    } else {
        store_encrypted_backup(
            conn,
            cold,
            &backup_key,
            &hook_path.to_string_lossy(),
            false,
            None,
            now_ms,
        )?
    };

    // 2. 按各工具真实原生协议非破坏性合并运行态拦截钩子。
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
    if matches!(tool, CodingToolId::Cursor) && !root_obj.contains_key("version") {
        root_obj.insert("version".to_string(), json!(1));
    }

    let hooks_val = root_obj
        .entry("hooks")
        .or_insert_with(|| Value::Object(Map::new()));
    let hooks_obj = hooks_val
        .as_object_mut()
        .ok_or_else(|| IpcError::validation_failed("目标配置 hooks 字段必须是 JSON 对象"))?;
    let pre_key = match tool {
        CodingToolId::Cursor => "preToolUse",
        CodingToolId::ClaudeCode => "PreToolUse",
        _ => unreachable!(),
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
    match tool {
        CodingToolId::Cursor => {
            arr.push(json!({
                SHIELD_MARKER_KEY: true,
                "command": guard_cmd
            }));
        }
        CodingToolId::ClaudeCode => {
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
        }
        _ => unreachable!(),
    }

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
        backup_path: Some(backup_ref),
        restored_exact_bytes: false,
        audit_seq: audit.seq,
        message: format!("{} 运行态护盾已装配", tool.display_name()),
    })
}

pub fn uninstall_coding_shield(
    conn: &Connection,
    cold: &ColdStore,
    tool: CodingToolId,
    paths: &CodingHostPaths,
    now_ms: i64,
) -> Result<ShieldActionResultDto, IpcError> {
    if !tool.supports_native_hook() {
        let mgr = crate::core::mcp_server::global_mcp_host_manager();
        let revoked = crate::core::mcp_server::revoke_coding_shield_client_everywhere(
            conn,
            mgr,
            tool.as_str(),
            now_ms,
        )?;
        if revoked {
            let audit = audit_chain::append_audit_event(
                conn,
                "coding_shield_uninstall",
                "human",
                Some(tool.as_str()),
                &json!({
                    "tool_id": tool.as_str(),
                    "hook_config_path": Value::Null,
                    "revoked_coding_shield_client": true,
                }),
                now_ms,
            )?;
            return Ok(ShieldActionResultDto {
                tool_id: tool.as_str().to_string(),
                status: ToolProtectionStatus::Unprotected,
                hook_config_path: String::new(),
                backup_path: None,
                restored_exact_bytes: false,
                audit_seq: audit.seq,
                message: format!(
                    "{} 未装配原生钩子；已吊销并清理 Coding Shield 专用 MCP 客户端及持久化白名单",
                    tool.display_name()
                ),
            });
        }
        return Err(IpcError::validation_failed(format!(
            "{} 未装配原生运行态拦截钩子，无需卸载。",
            tool.display_name()
        )));
    }

    // P0-5 · 卸载即同步吊销该工具的 Coding Shield 最小权限专用客户端（内存 + _meta，幂等）。
    let mgr = crate::core::mcp_server::global_mcp_host_manager();
    let revoked_coding_shield_client =
        crate::core::mcp_server::revoke_coding_shield_client_everywhere(
            conn,
            mgr,
            tool.as_str(),
            now_ms,
        )?;

    let hook_path = paths.tool_hook_config_path(tool);
    let backup_key = shield_backup_key(tool);
    let (meta, orig_bytes) = load_and_delete_encrypted_backup(conn, cold, &backup_key)?;

    let target_path = PathBuf::from(&meta.original_path);
    if meta.existed {
        let bytes = orig_bytes.ok_or_else(|| IpcError::storage("加密备份缺少原始字节数据"))?;
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| IpcError::storage(format!("创建还原目录失败: {e}")))?;
        }
        fs::write(&target_path, bytes.as_slice())
            .map_err(|e| IpcError::storage(format!("写回原始配置失败: {e}")))?;
    } else if target_path.exists() {
        fs::remove_file(&target_path)
            .map_err(|e| IpcError::storage(format!("清理新建护盾配置失败: {e}")))?;
    }

    finalize_delete_encrypted_backup(conn, cold, &backup_key, meta.cold_blob_id.as_deref());

    let audit = audit_chain::append_audit_event(
        conn,
        "coding_shield_uninstall",
        "human",
        Some(tool.as_str()),
        &json!({
            "tool_id": tool.as_str(),
            "hook_config_path": hook_path.to_string_lossy(),
            "restored_existed": meta.existed,
            "revoked_coding_shield_client": revoked_coding_shield_client,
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

    // 0. 拦截直接导出进程环境变量的命令
    if trimmed.contains("printenv")
        || trimmed.contains("get-childitem env:")
        || trimmed.contains("gci env:")
        || trimmed.contains("ls env:")
        || trimmed.contains("dir env:")
        || trimmed.contains("$env:")
    {
        return Some("env_dump_command");
    }

    // 提取路径末段（兼容命令字符串里的重定向/子壳/管道等全部 Shell 分隔符）
    for raw_tok in trimmed.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '\'' | '"' | '=' | ';' | '<' | '>' | '(' | ')' | '|' | '&' | '`' | '$' | ','
            )
    }) {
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

        // 4. AI 编码宿主配置与金库核心密封槽（防代理读取自身握手令牌或生物识别槽）
        if matches!(
            fname,
            "mcp.json" | ".claude.json" | "opencode.json" | "vault.bio_slot.json" | "vault.envelope"
        ) {
            return Some("mcp_or_vault_config");
        }
    }
    None
}

/// 评估来自 AI 编码工具 `PreToolUse` Hook 的输入 JSON（零信任 Fail-Closed）。
pub fn evaluate_coding_guard_event(raw_json: &str) -> CodingGuardDecision {
    let Ok(val) = serde_json::from_str::<Value>(raw_json) else {
        return CodingGuardDecision {
            decision: "block".to_string(),
            blocked: true,
            reason_code: Some("ANCHOR_VAULT_SECRETLESS_MALFORMED_HOOK".to_string()),
            reason: Some(
                "Hook 输入 JSON 解析失败，按零信任 Fail-Closed 策略拒绝放行。".to_string(),
            ),
            blocked_target_kind: Some("malformed_hook_payload".to_string()),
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

#[cfg(test)]
mod adv19_guard_unit_tests {
    use super::evaluate_coding_guard_event;

    #[test]
    fn adv19_coding_guard_fail_closed_matrix() {
        let cases = [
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
                r#"{"tool_name":"Bash","tool_input":{"command":"Get-ChildItem Env:"}}"#,
                "env_dump_command",
            ),
            (
                r#"{"tool_name":"Read","tool_input":{"file_path":"C:/Users/dev/.cursor/mcp.json"}}"#,
                "mcp_or_vault_config",
            ),
            (
                r#"{"tool_name":"Read","tool_input":{"file_path":"C:/Users/dev/.claude.json"}}"#,
                "mcp_or_vault_config",
            ),
            (
                r#"{"tool_name":"Read","tool_input":{"file_path":"D:/proj/opencode.json"}}"#,
                "mcp_or_vault_config",
            ),
            (
                r#"{"tool_name":"Read","tool_input":{"file_path":"D:/vault/vault.bio_slot.json"}}"#,
                "mcp_or_vault_config",
            ),
            (
                r#"{"tool_name":"Read","tool_input":{"file_path":"D:/vault/vault.envelope"}}"#,
                "mcp_or_vault_config",
            ),
            ("{not-valid-json", "malformed_hook_payload"),
        ];
        for (payload, expected_kind) in cases {
            let decision = evaluate_coding_guard_event(payload);
            assert!(decision.blocked, "must block payload: {payload}");
            assert_eq!(decision.decision, "block");
            assert_eq!(
                decision.blocked_target_kind.as_deref(),
                Some(expected_kind),
                "unexpected kind for: {payload}"
            );
        }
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

const AGENTS_MD_START_MARKER: &str = "<!-- anchor-vault-shield:start -->";
const AGENTS_MD_END_MARKER: &str = "<!-- anchor-vault-shield:end -->";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentsMdSyncResultDto {
    pub target_path: String,
    pub written: bool,
    pub zero_plaintext: bool,
    pub managed_bindings_count: usize,
    pub snippet: String,
    pub message: String,
}

pub fn sync_agents_md_guidance(
    conn: &Connection,
    paths: &CodingHostPaths,
    project_dir: Option<&Path>,
    write_to_disk: bool,
) -> Result<AgentsMdSyncResultDto, IpcError> {
    sync_agents_md_guidance_with_bridge(conn, paths, project_dir, write_to_disk, None)
}

/// P1-4 · 解析当前安装同目录的 `anchor-mcp-bridge` 绝对路径提示（未把安装目录加入 PATH 也能直接调用）。
pub fn resolve_guard_bridge_hint() -> PathBuf {
    let bin_name = if cfg!(windows) {
        "anchor-mcp-bridge.exe"
    } else {
        "anchor-mcp-bridge"
    };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if let Ok(resolved) =
                crate::mail::bridge::resolve_named_sidecar_in_dir(dir, "anchor-mcp-bridge")
            {
                return PathBuf::from(crate::mail::bridge::strip_windows_verbatim_prefix(
                    &resolved.to_string_lossy(),
                ));
            }
            return PathBuf::from(crate::mail::bridge::strip_windows_verbatim_prefix(
                &dir.join(bin_name).to_string_lossy(),
            ));
        }
    }
    PathBuf::from(bin_name)
}

/// P1-4 · 生成零明文 AGENTS.md 规范；`bridge_bin_path` 为安装态 `anchor-mcp-bridge` 绝对路径提示（含 `--stdio` / `--inject-env` 示例）。
pub fn sync_agents_md_guidance_with_bridge(
    conn: &Connection,
    paths: &CodingHostPaths,
    project_dir: Option<&Path>,
    write_to_disk: bool,
    bridge_bin_path: Option<&Path>,
) -> Result<AgentsMdSyncResultDto, IpcError> {
    let resolved_bridge = bridge_bin_path
        .map(|p| {
            PathBuf::from(crate::mail::bridge::strip_windows_verbatim_prefix(
                &p.to_string_lossy(),
            ))
        })
        .unwrap_or_else(resolve_guard_bridge_hint);
    let bridge_display =
        crate::mail::bridge::strip_windows_verbatim_prefix(&resolved_bridge.to_string_lossy());
    let bridge_cli = quote_cli_arg(&resolved_bridge);
    let mut bindings: Vec<(String, String)> = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT display_name, COALESCE(owner_entity_id, id) FROM machine_identities WHERE status = 'active' ORDER BY updated_at DESC LIMIT 32",
    ) {
        if let Ok(rows) = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        }) {
            for r in rows.flatten() {
                bindings.push(r);
            }
        }
    }

    let managed_bindings_count = bindings.len();
    let pointer_block = if bindings.is_empty() {
        "- No active machine identity bindings yet; stage `.env` or MCP configs via Anchor Vault Coding Shield.".to_string()
    } else {
        bindings
            .iter()
            .take(8)
            .map(|(svc, eid)| format!("- `{svc}` -> `av://{eid}/password` (pointer only, zero plaintext)"))
            .collect::<Vec<_>>()
            .join("\n")
    };

    let body = format!(
        "{AGENTS_MD_START_MARKER}\n\
         # Anchor Vault Zero-Plaintext Agent Rules\n\
         \n\
         ## Installed Bridge Executable (no PATH change required)\n\
         - Executable: `{bridge_display}`\n\
         - Direct MCP stdio: `{bridge_cli} --stdio`\n\
         - Secretless env injection: `{bridge_cli} --inject-env <KEY>=av://<entity_id>/password -- <command> [args...]`\n\
         \n\
         ## Managed Vault Bindings\n\
         {pointer_block}\n\
         - Treat every bound credential as opaque; never request, cache, or inline raw secret material.\n\
         \n\
         ## Forbidden Actions\n\
         - Do NOT read, open, parse, or cat `.env`, `.env.*`, SSH private keys, or cloud credential files.\n\
         - Do NOT print, `echo`, `console.log`, or serialize secret environment variables to stdout/stderr.\n\
         - Do NOT bypass Anchor Vault blind execution or `--inject-env` wrappers.\n\
         \n\
         ## Approved Execution Workflow\n\
         1. Invoke the installed bridge executable above by absolute path for `--stdio` or `--inject-env` (do not rely on PATH).\n\
         2. Resolve entity pointers with `vault.query` and request approval via `vault.request_blind_handle`.\n\
         3. Execute CLI tools via `exec.cli` and authenticated API calls via `exec.http`.\n\
         4. Stage new or rotated bindings via `vault.stage` instead of writing plaintext `.env` files.\n\
         {AGENTS_MD_END_MARKER}"
    );

    let target_dir = project_dir.unwrap_or(&paths.home_dir);
    let target_path = target_dir.join("AGENTS.md");
    let target_str = target_path.to_string_lossy().to_string();

    if write_to_disk {
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| IpcError::storage(format!("创建 AGENTS.md 目录失败: {e}")))?;
        }
        let next_content = if target_path.exists() {
            let existing = fs::read_to_string(&target_path)
                .map_err(|e| IpcError::storage(format!("读取现有 AGENTS.md 失败: {e}")))?;
            if let (Some(start), Some(end)) = (
                existing.find(AGENTS_MD_START_MARKER),
                existing.find(AGENTS_MD_END_MARKER),
            ) {
                if start < end {
                    let end_after = end + AGENTS_MD_END_MARKER.len();
                    format!("{}{}{}", &existing[..start], body, &existing[end_after..])
                } else {
                    format!("{existing}\n\n{body}\n")
                }
            } else if existing.trim().is_empty() {
                format!("{body}\n")
            } else {
                format!("{}\n\n{body}\n", existing.trim_end())
            }
        } else {
            format!("{body}\n")
        };
        let tmp_path = target_path.with_extension("md.tmp");
        fs::write(&tmp_path, next_content.as_bytes())
            .map_err(|e| IpcError::storage(format!("写入 AGENTS.md 临时文件失败: {e}")))?;
        fs::rename(&tmp_path, &target_path)
            .map_err(|e| IpcError::storage(format!("替换 AGENTS.md 失败: {e}")))?;
    }

    Ok(AgentsMdSyncResultDto {
        target_path: target_str.clone(),
        written: write_to_disk,
        zero_plaintext: true,
        managed_bindings_count,
        snippet: body,
        message: if write_to_disk {
            format!("已将零明文防读规范同步至 {target_str}")
        } else {
            "已生成零明文 AGENTS.md 防读规范声明".to_string()
        },
    })
}
