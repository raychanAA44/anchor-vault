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

pub use anchor_shield_core::guard_eval::{
    evaluate_coding_guard_event, evaluate_coding_guard_event_with_ignore, CodingGuardDecision,
    CodingGuardRemediation,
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
        CodingToolId::VscodeCopilot => &[
            "code",
            "code.exe",
            "code.cmd",
            "copilot",
            "copilot.exe",
            "copilot.cmd",
        ],
        CodingToolId::Goose => &["goose", "goose.exe", "goose.cmd"],
        CodingToolId::OpenClaw => &["openclaw", "openclaw.exe", "openclaw.cmd"],
        CodingToolId::Hermes => &["hermes", "hermes.exe", "hermes.cmd"],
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
    if tool == CodingToolId::VscodeCopilot && paths.home_dir.join(".copilot").exists() {
        // 仅安装 Copilot CLI（无 VS Code 的 %APPDATA%\Code\User）时也须可检测并装配用户级 Hook。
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
    for events in hooks.values().filter_map(|v| v.as_array()) {
        for item in events {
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
    None
}

fn marked_shield_entries(root: &Value) -> Vec<&Value> {
    let mut entries = Vec::new();
    let Some(hooks) = root.get("hooks").and_then(|v| v.as_object()) else {
        return entries;
    };
    for events in hooks.values() {
        let Some(items) = events.as_array() else {
            continue;
        };
        for item in items {
            if item
                .get(SHIELD_MARKER_KEY)
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                entries.push(item);
            }
        }
    }
    entries
}

/// 既有四强各自要求由宿主在失败/超时时实际遵守的 Fail-Closed 键。
/// 缺失时只做降级告警（不自动把第三方文件改成另一个键）。
fn fail_closed_key_warning(tool: CodingToolId, root: &Value) -> Option<&'static str> {
    let required = match tool {
        CodingToolId::ClaudeCode | CodingToolId::Codex => "onFailure",
        CodingToolId::Cursor => "failClosed",
        CodingToolId::Goose => "on_failure",
        _ => return None,
    };
    let entries = marked_shield_entries(root);
    if entries.is_empty() {
        return None;
    }
    let all_ok = entries.iter().all(|item| match tool {
        CodingToolId::Cursor => {
            item.get("failClosed").and_then(|v| v.as_bool()) == Some(true)
        }
        CodingToolId::Goose => {
            item.get("on_failure").and_then(|v| v.as_str()) == Some("block")
        }
        CodingToolId::ClaudeCode | CodingToolId::Codex => {
            let outer_ok =
                item.get("onFailure").and_then(|v| v.as_str()) == Some("block");
            let inner_ok = item
                .get("hooks")
                .and_then(|v| v.as_array())
                .is_some_and(|inner| {
                    !inner.is_empty()
                        && inner.iter().all(|hook| {
                            hook.get("onFailure").and_then(|v| v.as_str()) == Some("block")
                        })
                });
            outer_ok && inner_ok
        }
        _ => true,
    });
    (!all_ok).then_some(required)
}

fn host_command_matches_template(item: &Value, host_arg: &str) -> bool {
    let command_ok = |command: &str| {
        command.contains("--coding-guard") && command.contains(host_arg)
    };
    let command = item.get("command").and_then(|v| v.as_str());
    if !command.is_some_and(command_ok) {
        return false;
    }
    if host_arg == "--host copilot" {
        return item
            .get("windows")
            .and_then(|v| v.as_str())
            .is_some_and(command_ok);
    }
    true
}

/// 新宿主必须全量装配其必需事件，且命令明确路由到该宿主协议。
fn host_hook_contract_ok(tool: CodingToolId, root: &Value) -> bool {
    let Some(hooks) = root.get("hooks").and_then(|v| v.as_object()) else {
        return matches!(
            tool,
            CodingToolId::ClaudeCode
                | CodingToolId::Cursor
                | CodingToolId::Codex
                | CodingToolId::Goose
                | CodingToolId::OpenCode
                | CodingToolId::Cline
                | CodingToolId::OpenClaw
                | CodingToolId::Hermes
        );
    };
    let marked = |item: &Value| {
        item.get(SHIELD_MARKER_KEY).and_then(|v| v.as_bool()) == Some(true)
    };
    match tool {
        CodingToolId::Windsurf => [
            "pre_read_code",
            "pre_write_code",
            "pre_run_command",
            "pre_mcp_tool_use",
        ]
        .iter()
        .all(|event| {
            hooks
                .get(*event)
                .and_then(|v| v.as_array())
                .is_some_and(|items| {
                    items.iter().any(|item| {
                        marked(item)
                            && host_command_matches_template(item, "--host windsurf")
                    })
                })
        }),
        CodingToolId::VscodeCopilot => hooks
            .get("preToolUse")
            .and_then(|v| v.as_array())
            .is_some_and(|items| {
                items.iter().any(|item| {
                    marked(item) && host_command_matches_template(item, "--host copilot")
                })
            }),
        _ => true,
    }
}

fn json_has_hook_configuration(value: &Value) -> bool {
    match value {
        Value::Object(obj) => {
            for (key, child) in obj {
                if key.to_ascii_lowercase().contains("hook") {
                    let non_empty = match child {
                        Value::Null => false,
                        Value::Bool(v) => *v,
                        Value::String(v) => !v.trim().is_empty(),
                        Value::Array(v) => !v.is_empty(),
                        Value::Object(v) => !v.is_empty(),
                        Value::Number(_) => true,
                    };
                    if non_empty {
                        return true;
                    }
                }
                if json_has_hook_configuration(child) {
                    return true;
                }
            }
            false
        }
        Value::Array(items) => items.iter().any(json_has_hook_configuration),
        _ => false,
    }
}

/// 仅探测 Devin Local 是否有 Hook 配置；永不读取/修改其内容，也不自动写该文件。
fn devin_local_hook_configured(paths: &CodingHostPaths) -> bool {
    [
        paths
            .home_dir
            .join(".config")
            .join("devin")
            .join("config.json"),
        paths.appdata_dir.join("devin").join("config.json"),
    ]
    .iter()
    .any(|path| {
        fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .is_some_and(|value| json_has_hook_configuration(&value))
    })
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
        let mut capabilities = tool.capabilities();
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
        let mut fail_closed_warning: Option<&'static str> = None;
        let mut dual_hook_conflict = false;
        let mut host_contract_incomplete = false;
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
                        fail_closed_warning = fail_closed_key_warning(tool, &val);
                        if shield_cmd.is_some() && !host_hook_contract_ok(tool, &val) {
                            host_contract_incomplete = true;
                            error_kind
                                .get_or_insert_with(|| "shield_contract_incomplete".to_string());
                        }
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
        if tool == CodingToolId::Windsurf && hook_path.exists() && devin_local_hook_configured(paths) {
            dual_hook_conflict = true;
        }
        if fail_closed_warning.is_some() {
            error_kind.get_or_insert_with(|| "fail_open_risk".to_string());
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

        let mut summary_message = match status {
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
        if let Some(required_key) = fail_closed_warning {
            capabilities.push(format!("health_warning:fail_closed:{required_key}"));
            summary_message.push_str(&format!(
                " 降级告警：{} 缺少有效的 Fail-Closed 键 {}，当前运行态存在 Fail-Open 风险。",
                tool.display_name(),
                required_key
            ));
        }
        if dual_hook_conflict {
            capabilities.push("health_warning:dual_hook_conflict:windsurf_devin".to_string());
            summary_message.push_str(
                " 双配重复触发冲突预警：同时检测到 Windsurf 与 Devin Local Hook 配置；未自动改写 Devin 配置。",
            );
        }
        if host_contract_incomplete {
            capabilities.push("health_warning:shield_contract_incomplete".to_string());
            summary_message.push_str(
                " 降级告警：宿主必需 Hook 事件或 --host 协议命令不完整，当前运行态未满足强保护契约。",
            );
        }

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
    if matches!(tool, CodingToolId::Cursor | CodingToolId::VscodeCopilot)
        && !root_obj.contains_key("version")
    {
        root_obj.insert("version".to_string(), json!(1));
    }

    let hooks_val = root_obj
        .entry("hooks")
        .or_insert_with(|| Value::Object(Map::new()));
    let hooks_obj = hooks_val
        .as_object_mut()
        .ok_or_else(|| IpcError::validation_failed("目标配置 hooks 字段必须是 JSON 对象"))?;

    fn upsert_shield_entry(
        hooks_obj: &mut Map<String, Value>,
        key: &str,
        entry: Value,
    ) -> Result<(), IpcError> {
        let arr_val = hooks_obj
            .entry(key.to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        let arr = arr_val.as_array_mut().ok_or_else(|| {
            IpcError::validation_failed(format!("目标配置 hooks.{key} 字段必须是数组"))
        })?;
        // 移除旧的同标记条目（幂等重装/修复），完整保留用户其他 hooks。
        arr.retain(|item| {
            !item
                .get(SHIELD_MARKER_KEY)
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        });
        arr.push(entry);
        Ok(())
    }

    let host_suffix = match tool {
        CodingToolId::Windsurf => " --host windsurf",
        CodingToolId::VscodeCopilot => " --host copilot",
        _ => "",
    };
    let guard_cmd = format!(
        "{} --coding-guard{}",
        quote_cli_arg(guard_bin_path),
        host_suffix
    );
    let claude_style_entry = |matcher: &str| {
        json!({
            SHIELD_MARKER_KEY: true,
            "matcher": matcher,
            "onFailure": "block",
            "hooks": [
                {
                    "type": "command",
                    "command": guard_cmd.clone(),
                    "onFailure": "block"
                }
            ]
        })
    };
    match tool {
        CodingToolId::Cursor => {
            let flat = json!({
                SHIELD_MARKER_KEY: true,
                "command": guard_cmd.clone(),
                "failClosed": true
            });
            upsert_shield_entry(hooks_obj, "preToolUse", flat.clone())?;
            upsert_shield_entry(hooks_obj, "postToolUse", flat)?;
        }
        CodingToolId::ClaudeCode | CodingToolId::Codex => {
            upsert_shield_entry(
                hooks_obj,
                "PreToolUse",
                claude_style_entry("Read|View|Grep|Glob|Bash|Edit|Write"),
            )?;
            upsert_shield_entry(
                hooks_obj,
                "PostToolUse",
                claude_style_entry("Bash|Read|View|Grep|WebFetch|mcp__.*"),
            )?;
        }
        CodingToolId::Goose => {
            let flat = json!({
                SHIELD_MARKER_KEY: true,
                "command": guard_cmd.clone(),
                "on_failure": "block"
            });
            upsert_shield_entry(hooks_obj, "pre_tool_use", flat.clone())?;
            upsert_shield_entry(hooks_obj, "post_tool_use", flat)?;
        }
        CodingToolId::Windsurf => {
            let flat = json!({
                SHIELD_MARKER_KEY: true,
                "command": guard_cmd.clone()
            });
            for event in [
                "pre_read_code",
                "pre_write_code",
                "pre_run_command",
                "pre_mcp_tool_use",
            ] {
                upsert_shield_entry(hooks_obj, event, flat.clone())?;
            }
        }
        CodingToolId::VscodeCopilot => {
            let flat = json!({
                SHIELD_MARKER_KEY: true,
                "type": "command",
                "command": guard_cmd.clone(),
                "windows": guard_cmd.clone(),
                "timeout": 30
            });
            upsert_shield_entry(hooks_obj, "preToolUse", flat)?;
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

    let mut message = format!("{} 运行态护盾已装配", tool.display_name());
    if let Some(required_key) = fail_closed_key_warning(tool, &root_val) {
        message.push_str(&format!(
            "；安装自检降级告警：Fail-Closed 键 {} 缺失或不符合要求，当前配置可能 Fail-Open",
            required_key
        ));
    }
    if tool == CodingToolId::Windsurf && devin_local_hook_configured(paths) {
        message.push_str(
            "；双配重复触发冲突预警：检测到 Devin Local Hook 配置，未自动改写其文件",
        );
    }

    Ok(ShieldActionResultDto {
        tool_id: tool.as_str().to_string(),
        status: ToolProtectionStatus::Protected,
        hook_config_path: hook_path.to_string_lossy().to_string(),
        backup_path: Some(backup_ref),
        restored_exact_bytes: false,
        audit_seq: audit.seq,
        message,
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
         - Git pre-commit guard: `{bridge_cli} --git-pre-commit` (install once with `{bridge_cli} --install-git-hook`)\n\
         - Blind-seal command output into review inbox: `{bridge_cli} --seal-from-command --title <TITLE> --field <password|api_key|token|secret> -- <command> [args...]`\n\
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
