use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::core::audit_chain;
use crate::core::crypto::{self, PwdHmacKey};
use crate::core::entities::{
    Actor, EntityAttributes, EntityType, PlatformAccountAttributes, SecretKind, SecretRef,
    ServiceType,
};
use crate::core::mcp_server::{
    global_mcp_host_manager, persist_whitelist_snapshot_to_conn,
    restore_whitelist_snapshot_from_conn, McpHostManager,
};
use crate::core::staging;
use crate::core::storage::cold::ColdStore;
use crate::core::storage::envelope;
use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::{
    ColdBlobPointerField, CreateStagingProposalRequest, IpcError, StagingAction,
    StagingColdBlobSlot, StagingEntityItem, StagingPayload, StagingSource,
};

use super::guard::PlaintextSummaryDto;
use super::{
    finalize_delete_encrypted_backup, load_and_delete_encrypted_backup, short_secret_fingerprint,
    store_encrypted_backup, CodingHostPaths, CodingToolId,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaintextConfigFindingDto {
    pub finding_id: String,
    pub tool_id: String,
    pub tool_name: String,
    pub config_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    pub json_pointer: String,
    pub key_name: String,
    pub issuer_hint: String,
    pub masked_preview: String,
    pub short_fingerprint: String,
    pub staging_source_label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageConfigTakeoverResultDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal_id: Option<String>,
    pub staged_proposal_ids: Vec<String>,
    pub skipped_tombstoned_ids: Vec<String>,
    pub staged_count: usize,
    pub already_staged: bool,
    pub audit_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyTakeoverItem {
    pub config_path: String,
    pub json_pointer: String,
    pub key_name: String,
    pub entity_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyTakeoverResultDto {
    pub updated_files: Vec<String>,
    pub replaced_keys_count: usize,
    pub backup_paths: Vec<String>,
    pub audit_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackTakeoverResultDto {
    pub config_path: String,
    pub restored_exact_bytes: bool,
    pub audit_seq: u64,
}

struct InternalPlaintextFinding {
    dto: PlaintextConfigFindingDto,
    secret: Zeroizing<String>,
}

fn looks_like_placeholder_or_pointer(val: &str) -> bool {
    let t = val.trim();
    if t.is_empty() || t.len() < 8 {
        return true;
    }
    let lower = t.to_ascii_lowercase();
    lower.starts_with("av://")
        || lower.starts_with("${")
        || (lower.starts_with('$') && !lower.contains(' '))
        || lower.contains("your_api_key")
        || lower.contains("your-api-key")
        || lower.contains("changeme")
        || lower.contains("placeholder")
        || lower.contains("replace_me")
        || t.chars().all(|c| c == '*')
        || lower == "anchor_vault_managed"
}

fn is_sensitive_key_name(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "apikey"
            | "api_key"
            | "api-key"
            | "token"
            | "access_token"
            | "auth_token"
            | "bearer"
            | "secret"
            | "client_secret"
            | "password"
            | "authorization"
    ) || lower.ends_with("_api_key")
        || lower.ends_with("_token")
        || lower.ends_with("_secret")
        || lower.ends_with("_password")
        || lower.ends_with("_access_key")
}

fn looks_like_secret_value(val: &str) -> bool {
    let t = val.trim();
    t.starts_with("sk-")
        || t.starts_with("AIza")
        || t.starts_with("ghp_")
        || t.starts_with("github_pat_")
        || t.starts_with("glpat-")
        || t.starts_with("AKIA")
        || t.starts_with("xox")
        || t.starts_with("Bearer ")
        || t.starts_with("-----BEGIN ")
}

fn infer_issuer_hint(key: &str, val: &str) -> String {
    let k = key.to_ascii_lowercase();
    if val.starts_with("sk-ant-") || k.contains("anthropic") {
        "anthropic".to_string()
    } else if val.starts_with("sk-") || k.contains("openai") {
        "openai".to_string()
    } else if val.starts_with("AIza") || k.contains("gemini") || k.contains("google") {
        "google_gemini".to_string()
    } else if val.starts_with("ghp_") || val.starts_with("github_pat_") || k.contains("github") {
        "github".to_string()
    } else if val.starts_with("AKIA") || k.contains("aws") {
        "aws".to_string()
    } else if k.contains("slack") || val.starts_with("xox") {
        "slack".to_string()
    } else {
        "custom_api".to_string()
    }
}

fn mask_secret_preview(val: &str) -> String {
    let chars: Vec<char> = val.trim().chars().collect();
    if chars.len() <= 6 {
        return "***".to_string();
    }
    let prefix: String = chars.iter().take(3).collect();
    let suffix: String = chars.iter().skip(chars.len() - 2).collect();
    format!("{prefix}***...{suffix}")
}

fn escape_json_pointer_seg(seg: &str) -> String {
    seg.replace('~', "~0").replace('/', "~1")
}

const BRIDGE_CLIENT_ID_ENV: &str = "ANCHOR_MCP_CLIENT_ID";
const BRIDGE_HANDSHAKE_TOKEN_ENV: &str = "ANCHOR_MCP_HANDSHAKE_TOKEN";

/// 判断某条 MCP 服务配置是否由 `anchor-mcp-bridge` 包装（仅此类条目的桥接环境元数据被扫描器忽略）。
fn is_anchor_mcp_bridge_command(cmd: &str) -> bool {
    let norm = cmd
        .trim()
        .trim_matches('"')
        .replace('\\', "/")
        .to_ascii_lowercase();
    norm == "anchor-mcp-bridge"
        || norm == "anchor-mcp-bridge.exe"
        || norm.ends_with("/anchor-mcp-bridge")
        || norm.ends_with("/anchor-mcp-bridge.exe")
}

/// P0-5 · 从目标配置文件路径推断所属编码工具（用于 `coding_shield:<tool_id>` 身份与最小权限白名单）。
fn infer_tool_id_from_config_path(config_path: &str) -> CodingToolId {
    let norm = config_path.replace('\\', "/").to_ascii_lowercase();
    let host = CodingHostPaths::detect_from_env();
    for tool in CodingToolId::all() {
        for cand in host.tool_mcp_config_candidates(tool) {
            let cand_norm = cand.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
            if cand_norm == norm {
                return tool;
            }
        }
    }
    if norm.contains("cline_mcp_settings") || norm.contains("saoudrizwan.claude-dev") {
        CodingToolId::Cline
    } else if norm.contains("/.claude/")
        || norm.ends_with("/.claude.json")
        || norm.contains("claude_desktop_config.json")
    {
        CodingToolId::ClaudeCode
    } else if norm.contains("/.cursor/") || norm.contains("cursor/user/globalstorage") {
        CodingToolId::Cursor
    } else if norm.contains("windsurf") || norm.contains("/.codeium/") {
        CodingToolId::Windsurf
    } else if norm.contains("opencode") {
        CodingToolId::OpenCode
    } else if norm.contains("/.codex/") {
        CodingToolId::Codex
    } else if norm.contains("/.config/goose/") || norm.contains("/goose/") {
        CodingToolId::Goose
    } else if norm.contains("/.openclaw/") {
        CodingToolId::OpenClaw
    } else if norm.contains("/.hermes/") {
        CodingToolId::Hermes
    } else if norm.contains("/code/user/mcp.json")
        || norm.contains("vscode")
        || norm.contains("copilot")
    {
        CodingToolId::VscodeCopilot
    } else {
        CodingToolId::ClaudeCode
    }
}

/// P0-5 · 提取配置 JSON 中全部 `av://<entity_id>/...` 指针引用的实体 ID（去重）。
fn collect_av_entity_ids(val: &Value) -> Vec<String> {
    fn walk(val: &Value, out: &mut Vec<String>) {
        match val {
            Value::String(s) => {
                let mut rest = s.as_str();
                while let Some(pos) = rest.find("av://") {
                    let after = &rest[pos + 5..];
                    let eid = after
                        .split(|c: char| c == '/' || c == '?' || c == '#' || c.is_whitespace())
                        .next()
                        .unwrap_or("")
                        .trim();
                    if !eid.is_empty() && !out.iter().any(|x| x == eid) {
                        out.push(eid.to_string());
                    }
                    rest = after;
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    walk(item, out);
                }
            }
            Value::Object(map) => {
                for v in map.values() {
                    walk(v, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(val, &mut out);
    out
}

fn walk_json_for_secrets(
    val: &Value,
    pointer: &str,
    server_name: Option<&str>,
    in_env_or_headers: bool,
    in_bridge_wrapped_env: bool,
    tool: CodingToolId,
    config_path: &Path,
    pwd_hmac: Option<&PwdHmacKey>,
    out: &mut Vec<InternalPlaintextFinding>,
) {
    match val {
        Value::Object(map) => {
            let bridge_command = map
                .get("command")
                .and_then(|v| v.as_str())
                .is_some_and(is_anchor_mcp_bridge_command);
            for (k, v) in map {
                // P0-5 · 防循环：仅忽略 anchor-mcp-bridge 包装条目自身的桥接元数据字段，
                // 其他真实明文密钥（含同条目 env 内其他 key）仍照常检出。
                if in_bridge_wrapped_env
                    && (k.eq_ignore_ascii_case(BRIDGE_CLIENT_ID_ENV)
                        || k.eq_ignore_ascii_case(BRIDGE_HANDSHAKE_TOKEN_ENV))
                {
                    continue;
                }
                let next_ptr = format!("{pointer}/{}", escape_json_pointer_seg(k));
                let next_server = if pointer == "/mcpServers" || pointer == "/mcp" {
                    Some(k.as_str())
                } else {
                    server_name
                };
                let next_env = in_env_or_headers
                    || k.eq_ignore_ascii_case("env")
                    || k.eq_ignore_ascii_case("headers");
                let next_bridge_env =
                    in_bridge_wrapped_env || (bridge_command && k.eq_ignore_ascii_case("env") && v.is_object());
                if let Value::String(s) = v {
                    let is_secret = !looks_like_placeholder_or_pointer(s)
                        && (is_sensitive_key_name(k)
                            || (in_env_or_headers && looks_like_secret_value(s))
                            || looks_like_secret_value(s));
                    if is_secret {
                        let fp = pwd_hmac
                            .map(|key| short_secret_fingerprint(key, s))
                            .unwrap_or_else(|| crypto::sha256_hex(s.as_bytes())[..16].to_string());
                        let finding_id = format!(
                            "cfg_{}",
                            &crypto::sha256_hex(
                                format!("{}:{next_ptr}:{fp}", config_path.to_string_lossy())
                                    .as_bytes()
                            )[..16]
                        );
                        out.push(InternalPlaintextFinding {
                            dto: PlaintextConfigFindingDto {
                                finding_id,
                                tool_id: tool.as_str().to_string(),
                                tool_name: tool.display_name().to_string(),
                                config_path: config_path.to_string_lossy().to_string(),
                                server_name: next_server.map(str::to_string),
                                json_pointer: next_ptr,
                                key_name: k.clone(),
                                issuer_hint: infer_issuer_hint(k, s),
                                masked_preview: mask_secret_preview(s),
                                short_fingerprint: fp,
                                staging_source_label: format!(
                                    "编码护盾接管 · {} ({})",
                                    tool.display_name(),
                                    k
                                ),
                            },
                            secret: Zeroizing::new(s.clone()),
                        });
                    }
                } else {
                    walk_json_for_secrets(
                        v,
                        &next_ptr,
                        next_server,
                        next_env,
                        next_bridge_env,
                        tool,
                        config_path,
                        pwd_hmac,
                        out,
                    );
                }
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                let next_ptr = format!("{pointer}/{idx}");
                walk_json_for_secrets(
                    item,
                    &next_ptr,
                    server_name,
                    in_env_or_headers,
                    in_bridge_wrapped_env,
                    tool,
                    config_path,
                    pwd_hmac,
                    out,
                );
            }
        }
        _ => {}
    }
}

fn scan_internal(
    pwd_hmac: Option<&PwdHmacKey>,
    paths: &CodingHostPaths,
    extra_paths: &[PathBuf],
) -> Vec<InternalPlaintextFinding> {
    let mut seen_paths = HashSet::new();
    let mut candidates: Vec<(CodingToolId, PathBuf)> = Vec::new();
    for tool in CodingToolId::all() {
        for p in paths.tool_mcp_config_candidates(tool) {
            if p.is_file() && seen_paths.insert(p.clone()) {
                candidates.push((tool, p));
            }
        }
    }
    for p in extra_paths {
        if p.is_file() && seen_paths.insert(p.clone()) {
            candidates.push((CodingToolId::ClaudeCode, p.clone()));
        }
    }

    let mut out = Vec::new();
    for (tool, path) in candidates {
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        walk_json_for_secrets(&val, "", None, false, false, tool, &path, pwd_hmac, &mut out);
    }
    out
}

pub(crate) fn summarize_plaintext_secrets_for_tool(
    paths: &CodingHostPaths,
    tool: CodingToolId,
) -> Vec<PlaintextSummaryDto> {
    let mut out = Vec::new();
    for p in paths.tool_mcp_config_candidates(tool) {
        if !p.is_file() {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                walk_json_for_secrets(&val, "", None, false, false, tool, &p, None, &mut out);
            }
        }
    }
    out.into_iter()
        .map(|f| PlaintextSummaryDto {
            item_id: f.dto.finding_id,
            source_file: f.dto.config_path,
            key_name: f.dto.key_name,
            secret_kind: f.dto.issuer_hint,
            masked_preview: f.dto.masked_preview,
        })
        .collect()
}

pub fn scan_plaintext_configs(
    pwd_hmac: &PwdHmacKey,
    paths: &CodingHostPaths,
    extra_paths: &[PathBuf],
) -> Vec<PlaintextConfigFindingDto> {
    scan_internal(Some(pwd_hmac), paths, extra_paths)
        .into_iter()
        .map(|f| f.dto)
        .collect()
}

pub fn stage_config_takeover_proposals(
    db: &SqlCipherDb,
    cold: &ColdStore,
    pwd_hmac: &PwdHmacKey,
    paths: &CodingHostPaths,
    extra_paths: &[PathBuf],
    finding_ids: &[String],
) -> Result<StageConfigTakeoverResultDto, IpcError> {
    let findings = scan_internal(Some(pwd_hmac), paths, extra_paths);
    let filter_set: HashSet<&str> = finding_ids.iter().map(String::as_str).collect();
    let selected: Vec<InternalPlaintextFinding> = if filter_set.is_empty() {
        findings
    } else {
        findings
            .into_iter()
            .filter(|f| filter_set.contains(f.dto.finding_id.as_str()))
            .collect()
    };

    let mut staged_proposal_ids = Vec::new();
    let mut skipped_tombstoned_ids = Vec::new();

    for f in selected {
        let blob_ref = cold
            .put(f.secret.as_bytes(), Some("text/plain"))
            .map_err(IpcError::storage)?;
        let display_name = if let Some(srv) = f.dto.server_name.as_deref() {
            format!("{} · {} ({})", f.dto.tool_name, srv, f.dto.key_name)
        } else {
            format!("{} · {}", f.dto.tool_name, f.dto.key_name)
        };
        let note_tag = format!(
            "coding_shield_takeover:{}:{}:{}",
            f.dto.tool_id, f.dto.key_name, f.dto.short_fingerprint
        );
        let item = StagingEntityItem {
            item_id: f.dto.finding_id.clone(),
            action: StagingAction::Create,
            target_entity_id: None,
            expected_target_revision: None,
            entity_type: EntityType::PlatformAccount,
            display_name: Some(display_name.clone()),
            region_code: None,
            group_ids: Vec::new(),
            status: None,
            tags: vec![
                "machine_identity".to_string(),
                "coding_shield".to_string(),
                format!("coding_shield_takeover:{}", f.dto.tool_id),
                format!("issuer:{}", f.dto.issuer_hint),
            ],
            attributes: Some(EntityAttributes::PlatformAccount(
                PlatformAccountAttributes {
                    platform_name: f.dto.issuer_hint.clone(),
                    service_type: ServiceType::DevOps,
                    login_url: None,
                    login_method: None,
                    primary_email_id: None,
                    handle: Some(f.dto.key_name.clone()),
                    password_ref: None,
                    password_hint: Some(f.dto.masked_preview.clone()),
                    totp_secret_ref: None,
                    backup_codes_ref: None,
                    security_questions: Vec::new(),
                    registration_identity_id: None,
                    registration_address_snapshot: None,
                    registration_postal_code: None,
                    registration_ip_snapshot_id: None,
                    registered_at: None,
                    container_id: None,
                    status: None,
                    subscription: None,
                    session_state_ref: None,
                    cookie_ttl_summary: None,
                    notes: Some(note_tag.clone()),
                },
            )),
            field_patches: Vec::new(),
            cold_blob_refs: vec![StagingColdBlobSlot {
                pointer_field: ColdBlobPointerField::PasswordRef,
                secret_ref: Some(SecretRef {
                    kind: SecretKind::Password,
                    cold_blob_id: blob_ref.blob_id,
                    hint: None,
                }),
                cold_blob_ref: None,
            }],
        };

        let req = CreateStagingProposalRequest {
            source: StagingSource::CodingShield,
            actor: Actor::System,
            target_entity_id: None,
            expected_target_revision: None,
            action: StagingAction::Create,
            payload: StagingPayload {
                entity_items: vec![item],
                edge_items: Vec::new(),
                note: Some(note_tag),
            },
            diff_summary: None,
        };

        match staging::create_staging_proposal_with_tombstone(db, cold, pwd_hmac, &req) {
            Ok(prop) => staged_proposal_ids.push(prop.id),
            Err(err) if err.message.contains("PROPOSAL_TOMBSTONED") => {
                skipped_tombstoned_ids.push(f.dto.finding_id);
            }
            Err(err) => return Err(err),
        }
    }

    let audit = audit_chain::append_audit_event(
        db.conn(),
        "coding_config_takeover_stage",
        "human",
        None,
        &json!({
            "staged_count": staged_proposal_ids.len(),
            "skipped_tombstoned_count": skipped_tombstoned_ids.len(),
        }),
        envelope::now_millis(),
    )?;

    Ok(StageConfigTakeoverResultDto {
        proposal_id: staged_proposal_ids.first().cloned(),
        staged_count: staged_proposal_ids.len(),
        already_staged: staged_proposal_ids.is_empty() && !skipped_tombstoned_ids.is_empty(),
        staged_proposal_ids,
        skipped_tombstoned_ids,
        audit_seq: audit.seq,
    })
}

fn takeover_backup_key(config_path: &Path) -> String {
    let key = &crypto::sha256_hex(config_path.to_string_lossy().as_bytes())[..16];
    format!("takeover:{key}")
}

fn set_pointer_value(root: &mut Value, pointer: &str, new_val: Value) -> bool {
    if let Some(slot) = root.pointer_mut(pointer) {
        *slot = new_val;
        return true;
    }
    false
}

/// 剥离常见的 `cmd /c <real_bin> [args...]` 包装，让合法 MCP Server 经接管后直接由桥接拉起真实可执行文件；
/// 若参数包含 Shell 元字符/内建命令/嵌套 Shell，则保持原样，交由运行期 Shell 阻断 Fail-Closed 处理。
fn strip_windows_cmd_c_wrapper(cmd: &str, args: Vec<String>) -> (String, Vec<String>) {
    let normalized = cmd
        .trim()
        .trim_matches('"')
        .replace('\\', "/")
        .to_ascii_lowercase();
    let base = normalized.rsplit('/').next().unwrap_or(normalized.as_str());
    if base != "cmd" && base != "cmd.exe" {
        return (cmd.to_string(), args);
    }

    let is_benign_switch = |arg: &str| {
        matches!(
            arg,
            "/d" | "/s"
                | "/q"
                | "/a"
                | "/u"
                | "/f"
                | "/e:on"
                | "/e:off"
                | "/f:on"
                | "/f:off"
                | "/v:on"
                | "/v:off"
        )
    };
    let contains_cmd_meta = |text: &str| {
        text.chars().any(|c| {
            matches!(
                c,
                '&' | '|' | '<' | '>' | '^' | '%' | '!' | '\r' | '\n'
            )
        })
    };

    let mut idx = 0usize;
    while idx < args.len() {
        let lower = args[idx].trim().to_ascii_lowercase();
        if lower == "/c" {
            let rest = &args[idx + 1..];
            let Some(bin_raw) = rest.first() else {
                break;
            };
            let bin = bin_raw.trim();
            if bin.is_empty()
                || bin.chars().any(|c| c.is_whitespace() || c == '"' || c == '\'')
                || contains_cmd_meta(bin)
                || contains_cmd_meta(&rest[1..].join(" "))
            {
                break;
            }
            let bin_base = bin
                .replace('\\', "/")
                .rsplit('/')
                .next()
                .unwrap_or(bin)
                .to_ascii_lowercase();
            let is_shell_or_builtin = crate::core::mcp_server::blind_exec::FORBIDDEN_SHELL_BASENAMES
                .iter()
                .any(|shell| *shell == bin_base.as_str())
                || matches!(
                    bin_base.as_str(),
                    "call"
                        | "cd"
                        | "chdir"
                        | "cls"
                        | "copy"
                        | "del"
                        | "dir"
                        | "echo"
                        | "erase"
                        | "for"
                        | "goto"
                        | "if"
                        | "md"
                        | "mkdir"
                        | "move"
                        | "pause"
                        | "popd"
                        | "pushd"
                        | "rd"
                        | "rem"
                        | "ren"
                        | "rename"
                        | "rmdir"
                        | "set"
                        | "setlocal"
                        | "shift"
                        | "start"
                        | "time"
                        | "title"
                        | "type"
                        | "ver"
                        | "verify"
                        | "vol"
                        | "exit"
                        | "break"
                        | "assoc"
                        | "attrib"
                        | "chcp"
                        | "color"
                        | "date"
                        | "endlocal"
                        | "ftype"
                        | "path"
                        | "prompt"
                        | "subst"
                        | "tree"
                );
            if is_shell_or_builtin {
                break;
            }
            let mut direct_args = Vec::with_capacity(rest.len());
            direct_args.push(bin.to_string());
            direct_args.extend_from_slice(&rest[1..]);
            return (bin.to_string(), direct_args);
        }
        if is_benign_switch(&lower) && idx < 3 {
            idx += 1;
            continue;
        }
        break;
    }
    (cmd.to_string(), args)
}

fn rewrite_mcp_server_entry(
    srv_obj: &mut Map<String, Value>,
    key_name: &str,
    entity_id: &str,
    bridge_bin_path: &Path,
    shield_client_id: &str,
    handshake_token: &str,
) -> bool {
    let inject_spec = format!("{key_name}=av://{entity_id}/password");
    let bridge_str = bridge_bin_path.to_string_lossy().to_string();

    // 从磁盘 env 中彻底移除明文密钥
    if let Some(env_obj) = srv_obj.get_mut("env").and_then(|v| v.as_object_mut()) {
        env_obj.remove(key_name);
    }

    let current_cmd = srv_obj
        .get("command")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let current_args: Vec<String> = srv_obj
        .get("args")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let (current_cmd, current_args) = strip_windows_cmd_c_wrapper(&current_cmd, current_args);

    if current_cmd == bridge_str {
        // 已包装过：在 `--` 之前幂等追加 `--inject-env <spec>`
        let mut next_args = current_args;
        if let Some(sep_pos) = next_args.iter().position(|a| a == "--") {
            if !next_args[..sep_pos].iter().any(|a| a == &inject_spec) {
                next_args.insert(sep_pos, inject_spec);
                next_args.insert(sep_pos, "--inject-env".to_string());
            }
        } else {
            next_args.push("--inject-env".to_string());
            next_args.push(inject_spec);
        }
        srv_obj.insert("args".to_string(), json!(next_args));
    } else if !current_cmd.is_empty() {
        let mut wrapped_args = vec![
            "--inject-env".to_string(),
            inject_spec,
            "--".to_string(),
            current_cmd,
        ];
        wrapped_args.extend(current_args);
        srv_obj.insert("command".to_string(), Value::String(bridge_str));
        srv_obj.insert("args".to_string(), json!(wrapped_args));
    } else {
        return false;
    }

    // P0-5 · 写入最小权限专用客户端身份与当次签发的一次性握手令牌（严禁写入原明文密钥/通用高权限令牌）
    let env_val = srv_obj
        .entry("env".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(env_obj) = env_val.as_object_mut() {
        env_obj.insert(
            BRIDGE_CLIENT_ID_ENV.to_string(),
            Value::String(shield_client_id.to_string()),
        );
        env_obj.insert(
            BRIDGE_HANDSHAKE_TOKEN_ENV.to_string(),
            Value::String(handshake_token.to_string()),
        );
    }
    true
}

/// P0-5 · 自动接管改写兼容入口：使用全局 `McpHostManager` 签发/轮换 `coding_shield:<tool_id>` 并持久化白名单快照。
pub fn apply_config_takeover_rewrite(
    conn: &Connection,
    cold: &ColdStore,
    bridge_bin_path: &Path,
    items: &[ApplyTakeoverItem],
    now_ms: i64,
) -> Result<ApplyTakeoverResultDto, IpcError> {
    apply_config_takeover_rewrite_with_manager(
        conn,
        cold,
        bridge_bin_path,
        items,
        now_ms,
        global_mcp_host_manager(),
    )
}

/// P0-5 · 自动接管改写：按目标 `tool_id` 签发/更新 `coding_shield:<tool_id>` 最小权限客户端，
/// 改写 `mcp.json` 为 `anchor-mcp-bridge --inject-env ... -- <原命令>` 并写入专用身份头与一次性握手令牌。
pub fn apply_config_takeover_rewrite_with_manager(
    conn: &Connection,
    cold: &ColdStore,
    bridge_bin_path: &Path,
    items: &[ApplyTakeoverItem],
    now_ms: i64,
    mgr: &McpHostManager,
) -> Result<ApplyTakeoverResultDto, IpcError> {
    if items.is_empty() {
        return Err(IpcError::invalid_argument("接管改写列表不能为空"));
    }

    // 1. 强校验所有 entity_id 必须已通过「待审变更」正式落入主库
    for item in items {
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM entities WHERE id = ?1);",
                params![item.entity_id],
                |row| row.get(0),
            )
            .map_err(|e| IpcError::storage(e.to_string()))?;
        if !exists {
            return Err(IpcError::validation_failed(format!(
                "实体 {} 尚未经待审变更批准落库，禁止绕过审批直接改写外部配置",
                item.entity_id
            )));
        }
    }

    // P0-5 · 进程重启后 manager 可能尚未从 `_meta` 恢复：先幂等加载（同 ID 不覆盖内存），
    // 确保同 tool 既有 allowed_entity_ids 不被覆盖丢失。
    restore_whitelist_snapshot_from_conn(conn, mgr)?;

    // P0-5 · 按目标 tool_id 自动签发/轮换最小权限专用客户端（本次接管的 entity_id 并入 allowed_entity_ids）。
    let mut tool_entities: BTreeMap<&'static str, (CodingToolId, Vec<String>)> = BTreeMap::new();
    for item in items {
        let tool = infer_tool_id_from_config_path(&item.config_path);
        let slot = tool_entities
            .entry(tool.as_str())
            .or_insert_with(|| (tool, Vec::new()));
        slot.1.push(item.entity_id.clone());
    }
    let mut shield_tokens: BTreeMap<&'static str, Zeroizing<String>> = BTreeMap::new();
    for (tool_key, (tool, mut eids)) in tool_entities {
        eids.sort();
        eids.dedup();
        let (_dto, token) = mgr.upsert_coding_shield_client(tool.as_str(), &eids, now_ms)?;
        shield_tokens.insert(tool_key, token);
    }

    let mut by_file: BTreeMap<String, Vec<&ApplyTakeoverItem>> = BTreeMap::new();
    for item in items {
        by_file
            .entry(item.config_path.clone())
            .or_default()
            .push(item);
    }

    let mut updated_files = Vec::new();
    let mut backup_paths = Vec::new();
    let mut replaced_keys_count = 0usize;

    for (path_str, file_items) in by_file {
        let path = PathBuf::from(&path_str);
        let file_tool = infer_tool_id_from_config_path(&path_str);
        let shield_client_id = crate::core::mcp_server::coding_shield_client_id(file_tool.as_str());
        let shield_token = shield_tokens
            .get(file_tool.as_str())
            .ok_or_else(|| IpcError::storage("Coding Shield 专用客户端握手令牌缺失"))?;
        let shield_token_str = shield_token.as_str();
        let raw_bytes = fs::read(&path)
            .map_err(|e| IpcError::storage(format!("读取待接管配置文件失败: {e}")))?;

        let backup_key = takeover_backup_key(&path);
        let backup_ref = store_encrypted_backup(
            conn,
            cold,
            &backup_key,
            &path_str,
            true,
            Some(&raw_bytes),
            now_ms,
        )?;
        backup_paths.push(backup_ref);

        let raw_str = String::from_utf8(raw_bytes)
            .map_err(|e| IpcError::validation_failed(format!("配置文件非 UTF-8 文本: {e}")))?;
        let mut root_val: Value = serde_json::from_str(&raw_str)
            .map_err(|e| IpcError::validation_failed(format!("配置文件 JSON 解析失败: {e}")))?;

        for item in file_items {
            let mut handled = false;
            if let Some(srv_name) = item.server_name.as_deref() {
                for container_key in ["mcpServers", "mcp"] {
                    if let Some(srv_obj) = root_val
                        .get_mut(container_key)
                        .and_then(|m| m.get_mut(srv_name))
                        .and_then(|s| s.as_object_mut())
                    {
                        if rewrite_mcp_server_entry(
                            srv_obj,
                            &item.key_name,
                            &item.entity_id,
                            bridge_bin_path,
                            &shield_client_id,
                            shield_token_str,
                        ) {
                            handled = true;
                            break;
                        }
                    }
                }
            }
            if !handled {
                let ptr_val = Value::String(format!("av://{}/password", item.entity_id));
                handled = set_pointer_value(&mut root_val, &item.json_pointer, ptr_val);
            }
            if handled {
                replaced_keys_count += 1;
                let ptr_literal = format!("av://{}/password", item.entity_id);
                let _ = crate::core::nhi::register_from_coding_takeover(
                    conn,
                    &item.entity_id,
                    &item.key_name,
                    item.server_name.as_deref(),
                    &path_str,
                    &ptr_literal,
                    now_ms,
                );
            }
        }

        let rendered = serde_json::to_string_pretty(&root_val)
            .map_err(|e| IpcError::storage(format!("序列化改写配置失败: {e}")))?;
        fs::write(&path, format!("{rendered}\n"))
            .map_err(|e| IpcError::storage(format!("写回无明文配置失败: {e}")))?;
        updated_files.push(path_str);
    }

    // P0-5 · 持久化最新白名单快照（仅加盐哈希，零明文令牌）到 SQLCipher `_meta`。
    persist_whitelist_snapshot_to_conn(conn, mgr)?;

    let audit = audit_chain::append_audit_event(
        conn,
        "coding_config_takeover_apply",
        "human",
        None,
        &json!({
            "updated_files": updated_files,
            "replaced_keys_count": replaced_keys_count,
            "coding_shield_clients": shield_tokens.keys().collect::<Vec<_>>(),
        }),
        now_ms,
    )?;

    Ok(ApplyTakeoverResultDto {
        updated_files,
        replaced_keys_count,
        backup_paths,
        audit_seq: audit.seq,
    })
}

pub fn rollback_config_takeover(
    conn: &Connection,
    cold: &ColdStore,
    config_path: &str,
    now_ms: i64,
) -> Result<RollbackTakeoverResultDto, IpcError> {
    let target = PathBuf::from(config_path);
    let tool = infer_tool_id_from_config_path(config_path);
    // P0-5 · 回滚前读取已改写配置里关联的 av:// 实体，用于同步吊销专用客户端授权。
    let bound_entities: Vec<String> = fs::read_to_string(&target)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .map(|val| collect_av_entity_ids(&val))
        .unwrap_or_default();
    let backup_key = takeover_backup_key(&target);
    let (meta, orig_bytes) = load_and_delete_encrypted_backup(conn, cold, &backup_key)?;
    let bytes = orig_bytes.ok_or_else(|| IpcError::storage("接管加密备份缺少原始字节数据"))?;
    fs::write(&target, bytes.as_slice())
        .map_err(|e| IpcError::storage(format!("还原配置文件失败: {e}")))?;
    finalize_delete_encrypted_backup(conn, cold, &backup_key, meta.cold_blob_id.as_deref());

    let mgr = global_mcp_host_manager();
    let revoked_client = crate::core::mcp_server::revoke_coding_shield_entities_everywhere(
        conn,
        mgr,
        tool.as_str(),
        &bound_entities,
        now_ms,
    )?;

    let audit = audit_chain::append_audit_event(
        conn,
        "coding_config_takeover_rollback",
        "human",
        None,
        &json!({
            "config_path": config_path,
            "tool_id": tool.as_str(),
            "revoked_entities_count": bound_entities.len(),
            "revoked_coding_shield_client": revoked_client,
        }),
        now_ms,
    )?;

    Ok(RollbackTakeoverResultDto {
        config_path: config_path.to_string(),
        restored_exact_bytes: true,
        audit_seq: audit.seq,
    })
}

#[cfg(test)]
mod adv19_cmd_wrapper_tests {
    use super::strip_windows_cmd_c_wrapper;

    #[test]
    fn adv19_strip_cmd_c_wrapper_for_real_mcp_server() {
        let (cmd, args) = strip_windows_cmd_c_wrapper(
            "cmd.exe",
            vec![
                "/c".to_string(),
                "npx.cmd".to_string(),
                "-y".to_string(),
                "@modelcontextprotocol/server-filesystem".to_string(),
            ],
        );
        assert_eq!(cmd, "npx.cmd");
        assert_eq!(
            args,
            vec![
                "npx.cmd".to_string(),
                "-y".to_string(),
                "@modelcontextprotocol/server-filesystem".to_string()
            ]
        );
    }

    #[test]
    fn adv19_cmd_c_wrapper_keeps_shell_script_fail_closed() {
        let builtin = vec!["/c".to_string(), "echo".to_string(), "hi".to_string()];
        let (cmd, args) = strip_windows_cmd_c_wrapper("cmd", builtin.clone());
        assert_eq!(cmd, "cmd");
        assert_eq!(args, builtin);

        let chained = vec![
            "/c".to_string(),
            "npx.cmd".to_string(),
            "&&".to_string(),
            "whoami".to_string(),
        ];
        let (cmd2, args2) = strip_windows_cmd_c_wrapper("CMD", chained.clone());
        assert_eq!(cmd2, "CMD");
        assert_eq!(args2, chained);

        let nested = vec![
            "/c".to_string(),
            "powershell".to_string(),
            "-Command".to_string(),
            "whoami".to_string(),
        ];
        let (cmd3, args3) = strip_windows_cmd_c_wrapper("C:\\Windows\\System32\\cmd.exe", nested.clone());
        assert_eq!(cmd3, "C:\\Windows\\System32\\cmd.exe");
        assert_eq!(args3, nested);
    }
}
