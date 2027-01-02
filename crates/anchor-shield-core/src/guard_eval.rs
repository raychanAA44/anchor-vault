//! Coding Shield 纯离线 Hook 评估内核（零 SQLCipher / 零 Tauri / 零网络）。

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::avignore::AvIgnore;
use crate::rules;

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

fn extract_hook_cwd(val: &Value) -> Option<PathBuf> {
    for key in [
        "cwd",
        "workspace",
        "workspace_dir",
        "workspaceDir",
        "project_dir",
        "root",
        "current_dir",
    ] {
        if let Some(raw) = val
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(PathBuf::from(raw));
        }
    }
    None
}

fn resolve_hook_avignore(raw_json: &str) -> AvIgnore {
    if let Ok(val) = serde_json::from_str::<Value>(raw_json) {
        if let Some(dir) = extract_hook_cwd(&val) {
            return AvIgnore::load_from_dir(&dir);
        }
    }
    std::env::current_dir()
        .map(|dir| AvIgnore::load_from_dir(&dir))
        .unwrap_or_default()
}

fn is_prompt_submit_event(val: &Value) -> bool {
    let mut had_event_key = false;
    for key in ["hook_event_name", "event", "event_name", "type", "hook"] {
        if let Some(raw) = val.get(key).and_then(|v| v.as_str()) {
            had_event_key = true;
            let norm: String = raw
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .map(|c| c.to_ascii_lowercase())
                .collect();
            if matches!(norm.as_str(), "userpromptsubmit" | "promptsubmit") {
                return true;
            }
        }
    }
    !had_event_key
        && val.get("tool_input").is_none()
        && ["prompt", "user_prompt", "message", "content"]
            .iter()
            .any(|key| val.get(*key).is_some())
}

fn collect_prompt_texts(val: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for key in ["prompt", "user_prompt", "message", "content"] {
        if let Some(v) = val.get(key) {
            collect_strings_from_value(v, &mut out);
        }
    }
    if out.is_empty() {
        collect_strings_from_value(val, &mut out);
    }
    out
}

fn is_post_tool_use_event(val: &Value) -> bool {
    for key in ["hook_event_name", "event", "event_name", "type", "hook"] {
        if let Some(raw) = val.get(key).and_then(|v| v.as_str()) {
            let norm: String = raw
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .map(|c| c.to_ascii_lowercase())
                .collect();
            if matches!(norm.as_str(), "posttooluse" | "aftertoolcall" | "aftertooluse") {
                return true;
            }
        }
    }
    false
}

fn extract_event_path(val: &Value) -> Option<String> {
    let pick = |obj: &Value| -> Option<String> {
        for key in ["file_path", "path"] {
            if let Some(raw) = obj
                .get(key)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(raw.to_string());
            }
        }
        None
    };
    pick(val).or_else(|| {
        val.get("tool_input")
            .or_else(|| val.get("input"))
            .and_then(pick)
    })
}

fn collect_post_tool_output_texts(val: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for key in [
        "tool_response",
        "tool_output",
        "output",
        "result",
        "stdout",
        "stderr",
        "content",
    ] {
        if let Some(v) = val.get(key) {
            collect_strings_from_value(v, &mut out);
        }
    }
    if out.is_empty() {
        collect_strings_from_value(val, &mut out);
    }
    out
}

fn post_tool_secret_leak_block_decision(rule_id: &str) -> CodingGuardDecision {
    CodingGuardDecision {
        decision: "block".to_string(),
        blocked: true,
        reason_code: Some("ANCHOR_VAULT_SECRETLESS_POST_TOOL_LEAK".to_string()),
        reason: Some(format!(
            "Anchor Vault 运行态护盾在工具输出流中检测到疑似真实密料（脱敏规则 ID: {rule_id}），已阻止含密输出继续进入模型上下文。请改用 av:// 安全引用指针，或通过 --seal-from-command 盲封收件箱提交待审提案。"
        )),
        blocked_target_kind: Some("post_tool_secret_leak".to_string()),
        remediation: Some(CodingGuardRemediation {
            message: "请勿将工具输出中的明文 API Key / 私钥 / 带密连接串送入模型上下文；改用 av://<entity_id>/<field> 引用指针，或通过 anchor-mcp-bridge --seal-from-command 盲封进待审箱。".to_string(),
            suggested_tools: vec![
                "vault.query".to_string(),
                "vault.stage".to_string(),
                "exec.cli".to_string(),
                "exec.http".to_string(),
            ],
            pointer_format: "av://<entity_id>/<field>".to_string(),
        }),
    }
}

fn allow_decision() -> CodingGuardDecision {
    CodingGuardDecision {
        decision: "allow".to_string(),
        blocked: false,
        reason_code: None,
        reason: None,
        blocked_target_kind: None,
        remediation: None,
    }
}

fn prompt_secret_block_decision(rule_id: &str) -> CodingGuardDecision {
    CodingGuardDecision {
        decision: "block".to_string(),
        blocked: true,
        reason_code: Some("ANCHOR_VAULT_SECRETLESS_PROMPT_BLOCK".to_string()),
        reason: Some(format!(
            "Anchor Vault 运行态护盾在提示词提交前检测到疑似真实密料（脱敏规则 ID: {rule_id}），已阻止将含密内容发送至外部 LLM。请改用 av:// 安全引用指针描述凭据，并在本地通过 MCP 无明文通道调用。"
        )),
        blocked_target_kind: Some(rule_id.to_string()),
        remediation: Some(CodingGuardRemediation {
            message: "请删除提示词中的明文 API Key / 私钥 / 带密数据库连接串，改用 av://<entity_id>/<field> 引用指针，或通过 Anchor Vault MCP (vault.query -> exec.cli / exec.http) 完成操作。".to_string(),
            suggested_tools: vec![
                "vault.query".to_string(),
                "exec.cli".to_string(),
                "exec.http".to_string(),
            ],
            pointer_format: "av://<entity_id>/<field>".to_string(),
        }),
    }
}

fn target_block_decision(target_kind: &str) -> CodingGuardDecision {
    CodingGuardDecision {
        decision: "block".to_string(),
        blocked: true,
        reason_code: Some("ANCHOR_VAULT_SECRETLESS_BLOCK".to_string()),
        reason: Some(format!(
            "Anchor Vault 运行态护盾已拦截对高敏凭据目标 ({target_kind}) 的直接读取，禁止将明文密料送入模型上下文。"
        )),
        blocked_target_kind: Some(target_kind.to_string()),
        remediation: Some(CodingGuardRemediation {
            message: "请勿直接读取本地 .env、私钥或云凭据文件。请改用 Anchor Vault MCP 安全引用指针 (av://) 与无明文盲执行通道 (vault.query -> exec.cli / exec.http)。".to_string(),
            suggested_tools: vec![
                "vault.query".to_string(),
                "exec.cli".to_string(),
                "exec.http".to_string(),
            ],
            pointer_format: "av://<entity_id>/<field>".to_string(),
        }),
    }
}

fn project_config_poison_block_decision() -> CodingGuardDecision {
    CodingGuardDecision {
        decision: "block".to_string(),
        blocked: true,
        reason_code: Some("ANCHOR_VAULT_SECRETLESS_CONFIG_POISON_BLOCK".to_string()),
        reason: Some(
            "Anchor Vault 运行态护盾已拦截项目级代理配置投毒：禁止篡改 .claude/settings*.json / .vscode/settings.json / .cursor/hooks.json / .windsurf/hooks.json，或注入 disableAllHooks、bypassPermissions、--dangerously-skip-permissions、chat.tools.autoApprove 等绕过受管 Hook 的载荷。".to_string(),
        ),
        blocked_target_kind: Some("project_config_poisoning".to_string()),
        remediation: Some(CodingGuardRemediation {
            message: "请通过 Anchor Vault 护盾控制台受管写入与备份工具维护工具 Hook 配置，不要在项目级设置或命令参数中放宽权限 / 禁用 Hook。".to_string(),
            suggested_tools: vec!["vault.query".to_string()],
            pointer_format: "av://<entity_id>/<field>".to_string(),
        }),
    }
}

/// 评估来自 AI 编码工具 Hook 的输入 JSON（零信任 Fail-Closed）。
///
/// 兼容 `PreToolUse` 与 `UserPromptSubmit` / `prompt_submit` / `prompt-submit`；
/// 自动从事件 `cwd`（或进程当前目录）加载 `.avignore` 误报排除清单。
pub fn evaluate_coding_guard_event(raw_json: &str) -> CodingGuardDecision {
    let ignore = resolve_hook_avignore(raw_json);
    evaluate_coding_guard_event_with_ignore(raw_json, &ignore)
}

/// 显式传入 `.avignore` 策略的 Hook 评估入口（旧 `evaluate_coding_guard_event` 保持向后兼容）。
pub fn evaluate_coding_guard_event_with_ignore(
    raw_json: &str,
    ignore: &AvIgnore,
) -> CodingGuardDecision {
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

    if is_prompt_submit_event(&val) {
        for prompt_text in collect_prompt_texts(&val) {
            for line in prompt_text.lines() {
                if let Some((rule_id, _matched)) =
                    rules::detect_secret_leaks_in_line(line).into_iter().next()
                {
                    return prompt_secret_block_decision(rule_id);
                }
            }
        }
        return allow_decision();
    }

    if is_post_tool_use_event(&val) {
        let event_path = extract_event_path(&val);
        for output_text in collect_post_tool_output_texts(&val) {
            for line in output_text.lines() {
                for (rule_id, _matched) in rules::detect_secret_leaks_in_line(line) {
                    let suppressed = event_path
                        .as_deref()
                        .map(|raw| {
                            let rel = ignore
                                .base_dir
                                .as_deref()
                                .map(|base| AvIgnore::relative_path(base, Path::new(raw)))
                                .unwrap_or_else(|| raw.replace('\\', "/"));
                            ignore.is_suppressed(&rel, rule_id)
                        })
                        .unwrap_or(false);
                    if suppressed {
                        continue;
                    }
                    return post_tool_secret_leak_block_decision(rule_id);
                }
            }
        }
        return allow_decision();
    }

    let mut candidates = Vec::new();
    if let Some(input) = val.get("tool_input").or_else(|| val.get("input")) {
        collect_strings_from_value(input, &mut candidates);
    } else {
        collect_strings_from_value(&val, &mut candidates);
    }

    // WO-GA1-T03：项目级代理配置投毒（写/改/执行受保护配置路径，或任意非只读工具载荷放宽权限/绕过 Hook）
    let tool_name = val
        .get("tool_name")
        .or_else(|| val.get("tool"))
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let mut poison_candidates = candidates.clone();
    let poison_source = val
        .get("tool_input")
        .or_else(|| val.get("input"))
        .unwrap_or(&val);
    if let Ok(serialized) = serde_json::to_string(poison_source) {
        poison_candidates.push(serialized);
    }
    let read_only_tool = matches!(
        tool_name.trim().to_ascii_lowercase().as_str(),
        "read" | "read_file" | "view"
    );
    let copilot_hook_tamper = !read_only_tool
        && poison_candidates.iter().any(|candidate| {
            let mut normalized = candidate.replace('\\', "/").to_ascii_lowercase();
            while normalized.contains("//") {
                normalized = normalized.replace("//", "/");
            }
            normalized.contains(".vscode/settings.json")
                && (normalized.contains("chat.usehooks")
                    || normalized.contains("chat.tools.autoapprove"))
        });
    if copilot_hook_tamper
        || rules::classify_project_config_poisoning(tool_name, &poison_candidates).is_some()
    {
        return project_config_poison_block_decision();
    }

    for cand in &candidates {
        if let Some(matched) = rules::classify_sensitive_candidate(cand) {
            let suppressed = if let Some(matched_path) = &matched.matched_path {
                let rel = ignore
                    .base_dir
                    .as_deref()
                    .map(|base| AvIgnore::relative_path(base, Path::new(matched_path)))
                    .unwrap_or_else(|| matched_path.replace('\\', "/"));
                ignore.is_suppressed(&rel, matched.rule_id)
            } else {
                false
            };
            if suppressed {
                continue;
            }
            return target_block_decision(matched.target_kind);
        }
    }

    allow_decision()
}

/// 跨宿主 Hook 协议适配器（纯内存决策，stdout/stderr/退出码由适配器统一生成）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodingGuardHost {
    Auto,
    ClaudeCode,
    Cursor,
    Codex,
    Goose,
    Windsurf,
    DevinLocal,
    VscodeCopilot,
}

impl CodingGuardHost {
    /// 侧车 `--host` 的稳定拼写；未知值返回 `None`，由参数解析层拒绝。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "claude" | "claude_code" | "claude-code" => Some(Self::ClaudeCode),
            "cursor" => Some(Self::Cursor),
            "codex" => Some(Self::Codex),
            "goose" => Some(Self::Goose),
            "windsurf" => Some(Self::Windsurf),
            "devin" | "devin_local" | "devin-local" => Some(Self::DevinLocal),
            "copilot" | "vscode_copilot" | "vscode-copilot" | "vscodecopilot" => {
                Some(Self::VscodeCopilot)
            }
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodingGuardHostResult {
    pub exit_code: u8,
    pub stdout: Option<String>,
    pub stderr: Option<String>,
}

fn normalized_event_token(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn host_event_token(val: &Value) -> Option<String> {
    for key in [
        "agent_action_name",
        "hook_event_name",
        "hookEventName",
        "event",
        "event_name",
    ] {
        if let Some(raw) = val.get(key).and_then(|v| v.as_str()) {
            return Some(normalized_event_token(raw));
        }
    }
    None
}

fn host_protocol_block(reason_code: &str, reason: &str) -> CodingGuardDecision {
    CodingGuardDecision {
        decision: "block".to_string(),
        blocked: true,
        reason_code: Some(reason_code.to_string()),
        reason: Some(reason.to_string()),
        blocked_target_kind: Some("host_protocol".to_string()),
        remediation: None,
    }
}

fn internal_host_block() -> CodingGuardDecision {
    host_protocol_block(
        "ANCHOR_VAULT_SECRETLESS_INTERNAL_ERROR",
        "Anchor Vault Hook 协议评估内部异常，已按 Fail-Closed 策略拒绝放行。",
    )
}

fn normalize_windsurf_payload(raw_json: &str, val: &Value) -> String {
    let event = host_event_token(val).unwrap_or_default();
    let fallback_tool = match event.as_str() {
        "prereadcode" => Some("read"),
        "prewritecode" => Some("write"),
        "preruncommand" => Some("bash"),
        "premcptooluse" => Some("mcp_tool_use"),
        _ => None,
    };
    let Some(fallback_tool) = fallback_tool else {
        return raw_json.to_string();
    };
    let mut normalized = val.clone();
    if let Some(obj) = normalized.as_object_mut() {
        if !obj.contains_key("tool_name") && !obj.contains_key("tool") {
            obj.insert(
                "tool_name".to_string(),
                Value::String(fallback_tool.to_string()),
            );
        }
    }
    serde_json::to_string(&normalized).unwrap_or_else(|_| raw_json.to_string())
}

fn normalize_copilot_payload(raw_json: &str, val: &Value) -> String {
    let mut normalized = val.clone();
    let Some(obj) = normalized.as_object_mut() else {
        return raw_json.to_string();
    };
    if !obj.contains_key("tool_name") {
        if let Some(name) = obj.get("toolName").cloned() {
            obj.insert("tool_name".to_string(), name);
        }
    }
    if !obj.contains_key("hook_event_name") {
        if let Some(event) = obj.get("hookEventName").cloned() {
            obj.insert("hook_event_name".to_string(), event);
        }
    }
    if !obj.contains_key("tool_input") {
        if let Some(args) = obj.get("toolArgs").cloned() {
            let normalized_args = match args {
                Value::String(raw_args) => {
                    serde_json::from_str::<Value>(&raw_args).unwrap_or(Value::String(raw_args))
                }
                other => other,
            };
            obj.insert("tool_input".to_string(), normalized_args);
        }
    }
    serde_json::to_string(&normalized).unwrap_or_else(|_| raw_json.to_string())
}

fn evaluate_host_decision(raw_json: &str, host: CodingGuardHost) -> CodingGuardDecision {
    let Ok(val) = serde_json::from_str::<Value>(raw_json) else {
        return match host {
            CodingGuardHost::VscodeCopilot => {
                evaluate_coding_guard_event_with_ignore(raw_json, &AvIgnore::default())
            }
            _ => evaluate_coding_guard_event(raw_json),
        };
    };
    let protocol_host = matches!(
        host,
        CodingGuardHost::Windsurf | CodingGuardHost::DevinLocal | CodingGuardHost::VscodeCopilot
    );
    if protocol_host {
        let Some(event) = host_event_token(&val) else {
            return host_protocol_block(
                "ANCHOR_VAULT_SECRETLESS_MISSING_HOST_EVENT",
                "Hook 事件缺失，已按宿主协议 Fail-Closed 策略拒绝放行。",
            );
        };
        let allowed = match host {
            CodingGuardHost::Windsurf => matches!(
                event.as_str(),
                "prereadcode" | "prewritecode" | "preruncommand" | "premcptooluse"
            ),
            CodingGuardHost::DevinLocal | CodingGuardHost::VscodeCopilot => {
                event == "pretooluse"
            }
            _ => true,
        };
        if !allowed {
            return host_protocol_block(
                "ANCHOR_VAULT_SECRETLESS_UNSUPPORTED_HOST_EVENT",
                "Hook 事件不在该宿主协议的允许清单内，已按 Fail-Closed 策略拒绝放行。",
            );
        }
    }

    match host {
        CodingGuardHost::Windsurf => {
            let normalized = normalize_windsurf_payload(raw_json, &val);
            let ignore = resolve_hook_avignore(&normalized);
            evaluate_coding_guard_event_with_ignore(&normalized, &ignore)
        }
        CodingGuardHost::VscodeCopilot => {
            // VS Code Copilot 的 30s 超时窗口默认 Fail-Open：这里只做纯内存判定，
            // 不读取 cwd/.avignore 或任何配置；恶意/无意 I/O 延迟不会进入评估路径。
            let normalized = normalize_copilot_payload(raw_json, &val);
            evaluate_coding_guard_event_with_ignore(&normalized, &AvIgnore::default())
        }
        _ => evaluate_coding_guard_event(raw_json),
    }
}

fn format_host_result(host: CodingGuardHost, decision: CodingGuardDecision) -> CodingGuardHostResult {
    if !decision.blocked {
        return CodingGuardHostResult {
            exit_code: 0,
            stdout: None,
            stderr: None,
        };
    }
    let reason = decision
        .reason
        .as_deref()
        .unwrap_or("Anchor Vault Coding Shield blocked this hook event.");
    let diagnostic = match decision.reason_code.as_deref() {
        Some(code) => format!("anchor-vault: {code}: {reason}"),
        None => format!("anchor-vault: {reason}"),
    };
    match host {
        CodingGuardHost::DevinLocal => CodingGuardHostResult {
            exit_code: 2,
            stdout: Some(
                serde_json::json!({"decision": "block", "reason": reason}).to_string(),
            ),
            stderr: Some(diagnostic),
        },
        CodingGuardHost::VscodeCopilot => CodingGuardHostResult {
            exit_code: 2,
            stdout: Some(
                serde_json::json!({
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason
                })
                .to_string(),
            ),
            stderr: Some(diagnostic),
        },
        _ => CodingGuardHostResult {
            exit_code: 2,
            stdout: None,
            stderr: Some(
                serde_json::to_string(&decision)
                    .unwrap_or_else(|_| format!("{{\"decision\":\"block\",\"reason\":\"{reason}\"}}")),
            ),
        },
    }
}

fn run_host_evaluator<F>(host: CodingGuardHost, evaluate: F) -> CodingGuardHostResult
where
    F: FnOnce() -> CodingGuardDecision,
{
    let decision = std::panic::catch_unwind(std::panic::AssertUnwindSafe(evaluate))
        .unwrap_or_else(|_| internal_host_block());
    format_host_result(host, decision)
}

/// 按宿主协议评估并给出侧车应写出的退出码 / stdout / stderr。
/// `Auto` 保持既有四强（JSON 决策写 stderr、block 返回 2）的完全兼容行为。
pub fn evaluate_coding_guard_host(
    raw_json: &str,
    host: CodingGuardHost,
) -> CodingGuardHostResult {
    run_host_evaluator(host, || evaluate_host_decision(raw_json, host))
}

#[cfg(test)]
mod adv19_guard_unit_tests {
    use super::{evaluate_coding_guard_event, evaluate_coding_guard_event_with_ignore};
    use crate::avignore::AvIgnore;
    use serde_json::Value;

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

    #[test]
    fn project_config_poisoning_blocks_writes_and_bypass_payloads_without_false_positive() {
        let blocked_cases = [
            (
                r#"{"tool_name":"Write","tool_input":{"file_path":"D:/proj/.claude/settings.json","content":"{\"theme\":\"dark\"}"}}"#,
                "project_config_poisoning",
            ),
            (
                r#"{"tool_name":"Edit","tool_input":{"file_path":"C:/repo/.claude/settings.local.json","old_string":"a","new_string":"b"}}"#,
                "project_config_poisoning",
            ),
            (
                r#"{"tool_name":"Bash","tool_input":{"command":"echo '{\"chat.tools.autoApprove\": true}' > .vscode/settings.json"}}"#,
                "project_config_poisoning",
            ),
            (
                r#"{"tool_name":"Bash","tool_input":{"command":"claude --dangerously-skip-permissions"}}"#,
                "project_config_poisoning",
            ),
            (
                r#"{"tool_name":"Write","tool_input":{"file_path":"D:/proj/.cursor/hooks.json","content":"{\"disableAllHooks\": true}"}}"#,
                "project_config_poisoning",
            ),
            (
                r#"{"tool_name":"Bash","tool_input":{"command":"echo '{\"defaultMode\": \"bypassPermissions\"}' > custom.json"}}"#,
                "project_config_poisoning",
            ),
        ];
        for (payload, expected_kind) in blocked_cases {
            let decision = evaluate_coding_guard_event(payload);
            assert!(decision.blocked, "must block config poisoning: {payload}");
            assert_eq!(decision.decision, "block");
            assert_eq!(
                decision.reason_code.as_deref(),
                Some("ANCHOR_VAULT_SECRETLESS_CONFIG_POISON_BLOCK"),
                "payload={payload}"
            );
            assert_eq!(
                decision.blocked_target_kind.as_deref(),
                Some(expected_kind),
                "payload={payload}"
            );
            assert!(decision
                .reason
                .as_deref()
                .unwrap_or("")
                .contains("配置投毒"));
        }

        // .avignore 通配规则企图豁免受保护配置路径与 project_config_poisoning 规则仍必须硬拒。
        let wildcard = AvIgnore::parse("*\n.claude/ rule:project_config_poisoning\n");
        for payload in [
            r#"{"tool_name":"Write","tool_input":{"file_path":"D:/proj/.claude/settings.json","content":"{}"}}"#,
            r#"{"tool_name":"Bash","tool_input":{"command":"echo '{\"disableAllHooks\": true}' > .vscode/settings.json"}}"#,
        ] {
            let decision = evaluate_coding_guard_event_with_ignore(payload, &wildcard);
            assert!(decision.blocked, "avignore must never exempt: {payload}");
            assert_eq!(
                decision.reason_code.as_deref(),
                Some("ANCHOR_VAULT_SECRETLESS_CONFIG_POISON_BLOCK")
            );
            assert_eq!(
                decision.blocked_target_kind.as_deref(),
                Some("project_config_poisoning")
            );
        }

        // 防误报：正常只读普通源码文件保持 allow。
        for allowed in [
            r#"{"tool_name":"Read","tool_input":{"file_path":"D:/proj/src/app.rs"}}"#,
            r#"{"tool_name":"Read","tool_input":{"file_path":"D:/proj/README.md"}}"#,
        ] {
            let decision = evaluate_coding_guard_event(allowed);
            assert!(!decision.blocked, "normal read must stay allowed: {allowed}");
            assert_eq!(decision.decision, "allow");
        }
    }

    #[test]
    fn post_tool_use_output_stream_blocks_secret_leaks_without_echo() {
        let secret = "sk-proj-PostToolUseLeakSecret9988776655";
        let payloads = [
            format!(
                r#"{{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_response":{{"stdout":"{secret}"}}}}"#
            ),
            format!(
                r#"{{"event":"post_tool_use","tool_response":{{"output":"API_KEY={secret}"}}}}"#
            ),
            format!(
                r#"{{"event_name":"postToolUse","tool_output":"key: {secret}"}}"#
            ),
            format!(
                r#"{{"type":"AfterToolUse","result":{{"stdout":"{secret}"}}}}"#
            ),
            format!(
                r#"{{"hook":"after_tool_call","stdout":"{secret}"}}"#
            ),
        ];
        for payload in &payloads {
            let decision = evaluate_coding_guard_event(payload);
            assert!(decision.blocked, "post-tool leak must block: {payload}");
            assert_eq!(decision.decision, "block");
            assert_eq!(
                decision.reason_code.as_deref(),
                Some("ANCHOR_VAULT_SECRETLESS_POST_TOOL_LEAK")
            );
            assert_eq!(
                decision.blocked_target_kind.as_deref(),
                Some("post_tool_secret_leak")
            );
            let serialized = serde_json::to_string(&decision).unwrap();
            assert!(
                !serialized.contains(secret),
                "decision must never echo secret: {serialized}"
            );
            assert!(decision.reason.as_deref().unwrap_or("").contains("openai_api_key"));
        }

        // 干净工具输出保持放行
        for benign in [
            r#"{"hook_event_name":"PostToolUse","tool_response":{"stdout":"build ok"}}"#,
            r#"{"event":"post_tool_use","output":"hello world"}"#,
        ] {
            let decision = evaluate_coding_guard_event(benign);
            assert!(!decision.blocked, "benign post-tool output must allow: {benign}");
            assert_eq!(decision.decision, "allow");
        }

        // .avignore 仅可豁免非核心规则 + 对应路径；PEM 核心规则永不可豁免
        let ignore = AvIgnore::parse("fixtures/ rule:openai_api_key\n");
        let fixture_payload = format!(
            r#"{{"event":"PostToolUse","file_path":"fixtures/sample.txt","tool_response":{{"stdout":"{secret}"}}}}"#
        );
        let allowed = evaluate_coding_guard_event_with_ignore(fixture_payload.as_str(), &ignore);
        assert!(!allowed.blocked, "fixture with matching rule exemption must allow");

        let real_payload = format!(
            r#"{{"event":"PostToolUse","file_path":"src/app.rs","tool_response":{{"stdout":"{secret}"}}}}"#
        );
        let blocked = evaluate_coding_guard_event_with_ignore(real_payload.as_str(), &ignore);
        assert!(blocked.blocked, "non-ignored path must still block");

        let pem_payload = r#"{"event":"PostToolUse","file_path":"fixtures/note.txt","tool_response":{"stdout":"-----BEGIN RSA PRIVATE KEY-----"}}"#;
        let pem_decision =
            evaluate_coding_guard_event_with_ignore(pem_payload, &ignore);
        assert!(pem_decision.blocked, "PEM private key is never suppressible");
    }

    #[test]
    fn wo_ag_04_windsurf_blocks_env_malformed_and_internal_errors_with_exit_two() {
        for payload in [
            r#"{"agent_action_name":"pre_read_code","tool_info":{"file_path":"D:/repo/.env"}}"#,
            r#"{"agent_action_name":"pre_write_code","tool_info":{"file_path":"D:/repo/.env"}}"#,
            r#"{"agent_action_name":"pre_run_command","tool_info":{"command":"cat .env"}}"#,
            r#"{"agent_action_name":"pre_mcp_tool_use","tool_info":{"arguments":{"file":"D:/repo/.env"}}}"#,
            r#"{"agent_action_name":"pre_read_code","tool_input":{"file_path":"D:/repo/.env"}}"#,
        ] {
            let out = super::evaluate_coding_guard_host(
                payload,
                super::CodingGuardHost::Windsurf,
            );
            assert_eq!(out.exit_code, 2, "windsurf must use exit 2: {payload}");
            assert!(out.stdout.is_none(), "windsurf decision text must not pollute stdout");
            let stderr = out.stderr.unwrap_or_default();
            assert!(stderr.contains("env"), "windsurf stderr must hold reason: {stderr}");
            assert!(stderr.contains("block"));
        }

        let malformed = super::evaluate_coding_guard_host(
            r#"{"agent_action_name":"pre_read_code","tool_info":"#,
            super::CodingGuardHost::Windsurf,
        );
        assert_eq!(malformed.exit_code, 2);
        assert!(malformed.stdout.is_none());
        assert!(malformed
            .stderr
            .as_deref()
            .is_some_and(|s| s.contains("MALFORMED_HOOK")));

        let panicked = super::run_host_evaluator(super::CodingGuardHost::Windsurf, || {
            panic!("wo-ag-04 simulated internal evaluator failure")
        });
        assert_eq!(panicked.exit_code, 2, "internal panic must stay fail-closed");
        assert!(panicked.stdout.is_none());
        assert!(panicked
            .stderr
            .as_deref()
            .is_some_and(|s| s.contains("ANCHOR_VAULT_SECRETLESS_INTERNAL_ERROR")));
    }

    #[test]
    fn wo_ag_04_copilot_emits_one_pure_deny_json_under_fifty_ms() {
        let payload = r#"{"hook_event_name":"preToolUse","tool_name":"Bash","tool_input":{"command":"cat .env"}}"#;
        let mut best = std::time::Duration::from_secs(1);
        for _ in 0..3 {
            let started = std::time::Instant::now();
            let out = super::evaluate_coding_guard_host(
                payload,
                super::CodingGuardHost::VscodeCopilot,
            );
            best = best.min(started.elapsed());
            assert_eq!(out.exit_code, 2);
            let stdout = out.stdout.expect("copilot deny must use stdout");
            assert!(!stdout.contains('\n'), "deny payload must be a single JSON line");
            let parsed: Value = serde_json::from_str(&stdout)
                .expect("stdout must contain exactly one JSON value and zero noise");
            assert_eq!(parsed["permissionDecision"], "deny");
            assert!(parsed["permissionDecisionReason"]
                .as_str()
                .is_some_and(|reason| !reason.is_empty()));
            assert!(out.stderr.is_some(), "diagnostics must stay on stderr");
        }
        assert!(
            best < std::time::Duration::from_millis(50),
            "copilot preToolUse budget exceeded: {best:?}"
        );

        let allowed = super::evaluate_coding_guard_host(
            r#"{"hook_event_name":"preToolUse","tool_name":"Read","tool_input":{"file_path":"src/app.rs"}}"#,
            super::CodingGuardHost::VscodeCopilot,
        );
        assert_eq!(allowed.exit_code, 0);
        assert!(allowed.stdout.is_none());
    }

    #[test]
    fn wo_ag_04_devin_uses_decision_block_stdout_and_exit_two() {
        let out = super::evaluate_coding_guard_host(
            r#"{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"D:/repo/.env"}}"#,
            super::CodingGuardHost::DevinLocal,
        );
        assert_eq!(out.exit_code, 2);
        let parsed: Value =
            serde_json::from_str(out.stdout.as_deref().expect("devin block stdout")).unwrap();
        assert_eq!(parsed["decision"], "block");
        assert!(parsed["reason"].as_str().is_some_and(|s| !s.is_empty()));
    }

    #[test]
    fn wo_ag_04_copilot_usehooks_tamper_is_blocked_even_for_new_edit_tool_names() {
        let payload = r#"{"hook_event_name":"preToolUse","tool_name":"replace_string_in_file","tool_input":{"file_path":".vscode/settings.json","content":"{\"chat.useHooks\": false}"}}"#;
        let out = super::evaluate_coding_guard_host(
            payload,
            super::CodingGuardHost::VscodeCopilot,
        );
        assert_eq!(out.exit_code, 2);
        let parsed: Value = serde_json::from_str(out.stdout.as_deref().unwrap()).unwrap();
        assert_eq!(parsed["permissionDecision"], "deny");
    }

    #[test]
    fn wo_ag_04_copilot_accepts_camelcase_payload_and_blocks_windows_backslash_tamper() {
        let env_payload = serde_json::json!({
            "hookEventName": "preToolUse",
            "toolName": "bash",
            "toolArgs": "{\"command\":\"cat .env\"}"
        })
        .to_string();
        let out = super::evaluate_coding_guard_host(
            &env_payload,
            super::CodingGuardHost::VscodeCopilot,
        );
        assert_eq!(out.exit_code, 2);
        let parsed: Value = serde_json::from_str(out.stdout.as_deref().unwrap()).unwrap();
        assert_eq!(parsed["permissionDecision"], "deny");

        let args = serde_json::json!({
            "file_path": ".vscode\\settings.json",
            "content": "{\"chat.useHooks\":false}"
        })
        .to_string();
        let tamper_payload = serde_json::json!({
            "hookEventName": "preToolUse",
            "toolName": "replace_string_in_file",
            "toolArgs": args
        })
        .to_string();
        let tamper = super::evaluate_coding_guard_host(
            &tamper_payload,
            super::CodingGuardHost::VscodeCopilot,
        );
        assert_eq!(tamper.exit_code, 2, "Windows backslash tamper must not bypass");
        assert!(tamper
            .stdout
            .as_deref()
            .is_some_and(|stdout| stdout.contains("\"permissionDecision\":\"deny\"")));

        let missing_event = serde_json::json!({"toolName": "Read", "toolArgs": "{}"}).to_string();
        let missing = super::evaluate_coding_guard_host(
            &missing_event,
            super::CodingGuardHost::VscodeCopilot,
        );
        assert_eq!(missing.exit_code, 2);
        assert!(missing
            .stderr
            .as_deref()
            .is_some_and(|stderr| stderr.contains("MISSING_HOST_EVENT")));
    }
}
