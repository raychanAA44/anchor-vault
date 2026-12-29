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
    if rules::classify_project_config_poisoning(tool_name, &poison_candidates).is_some() {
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

#[cfg(test)]
mod adv19_guard_unit_tests {
    use super::{evaluate_coding_guard_event, evaluate_coding_guard_event_with_ignore};
    use crate::avignore::AvIgnore;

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
}
