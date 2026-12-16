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
use crate::core::staging;
use crate::core::storage::cold::ColdStore;
use crate::core::storage::envelope;
use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::{
    ColdBlobPointerField, CreateStagingProposalRequest, IpcError, StagingAction,
    StagingColdBlobSlot, StagingEntityItem, StagingPayload, StagingSource,
};

use super::guard::PlaintextSummaryDto;
use super::{backups_root, short_secret_fingerprint, CodingHostPaths, CodingToolId};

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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TakeoverBackupRecord {
    original_path: String,
    original_sha256: String,
    original_bytes_b64: String,
    created_at_ms: i64,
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

fn walk_json_for_secrets(
    val: &Value,
    pointer: &str,
    server_name: Option<&str>,
    in_env_or_headers: bool,
    tool: CodingToolId,
    config_path: &Path,
    pwd_hmac: Option<&PwdHmacKey>,
    out: &mut Vec<InternalPlaintextFinding>,
) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let next_ptr = format!("{pointer}/{}", escape_json_pointer_seg(k));
                let next_server = if pointer == "/mcpServers" || pointer == "/mcp" {
                    Some(k.as_str())
                } else {
                    server_name
                };
                let next_env = in_env_or_headers
                    || k.eq_ignore_ascii_case("env")
                    || k.eq_ignore_ascii_case("headers");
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
        walk_json_for_secrets(&val, "", None, false, tool, &path, pwd_hmac, &mut out);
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
                walk_json_for_secrets(&val, "", None, false, tool, &p, None, &mut out);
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

fn takeover_backup_path(vault_dir: &Path, config_path: &Path) -> PathBuf {
    let key = &crypto::sha256_hex(config_path.to_string_lossy().as_bytes())[..16];
    backups_root(vault_dir).join(format!("takeover_{key}.json"))
}

fn set_pointer_value(root: &mut Value, pointer: &str, new_val: Value) -> bool {
    if let Some(slot) = root.pointer_mut(pointer) {
        *slot = new_val;
        return true;
    }
    false
}

fn rewrite_mcp_server_entry(
    srv_obj: &mut Map<String, Value>,
    key_name: &str,
    entity_id: &str,
    bridge_bin_path: &Path,
) -> bool {
    let inject_spec = format!("{key_name}=av://{entity_id}/password");
    let bridge_str = bridge_bin_path.to_string_lossy().to_string();

    // 从磁盘 env 中彻底移除明文密钥
    if let Some(env_obj) = srv_obj.get_mut("env").and_then(|v| v.as_object_mut()) {
        env_obj.remove(key_name);
        if env_obj.is_empty() {
            srv_obj.remove("env");
        }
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
        return true;
    }

    if !current_cmd.is_empty() {
        let mut wrapped_args = vec![
            "--inject-env".to_string(),
            inject_spec,
            "--".to_string(),
            current_cmd,
        ];
        wrapped_args.extend(current_args);
        srv_obj.insert("command".to_string(), Value::String(bridge_str));
        srv_obj.insert("args".to_string(), json!(wrapped_args));
        return true;
    }

    false
}

pub fn apply_config_takeover_rewrite(
    conn: &Connection,
    vault_dir: &Path,
    bridge_bin_path: &Path,
    items: &[ApplyTakeoverItem],
    now_ms: i64,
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

    fs::create_dir_all(backups_root(vault_dir))
        .map_err(|e| IpcError::storage(format!("创建接管备份目录失败: {e}")))?;

    for (path_str, file_items) in by_file {
        let path = PathBuf::from(&path_str);
        let raw_bytes = fs::read(&path)
            .map_err(|e| IpcError::storage(format!("读取待接管配置文件失败: {e}")))?;

        let backup_file = takeover_backup_path(vault_dir, &path);
        if !backup_file.exists() {
            let record = TakeoverBackupRecord {
                original_path: path_str.clone(),
                original_sha256: crypto::sha256_hex(&raw_bytes),
                original_bytes_b64: super::hex_encode(&raw_bytes),
                created_at_ms: now_ms,
            };
            let encoded = serde_json::to_vec_pretty(&record)
                .map_err(|e| IpcError::storage(format!("序列化接管备份失败: {e}")))?;
            fs::write(&backup_file, encoded)
                .map_err(|e| IpcError::storage(format!("写入接管备份失败: {e}")))?;
        }
        backup_paths.push(backup_file.to_string_lossy().to_string());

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
            }
        }

        let rendered = serde_json::to_string_pretty(&root_val)
            .map_err(|e| IpcError::storage(format!("序列化改写配置失败: {e}")))?;
        fs::write(&path, format!("{rendered}\n"))
            .map_err(|e| IpcError::storage(format!("写回无明文配置失败: {e}")))?;
        updated_files.push(path_str);
    }

    let audit = audit_chain::append_audit_event(
        conn,
        "coding_config_takeover_apply",
        "human",
        None,
        &json!({
            "updated_files": updated_files,
            "replaced_keys_count": replaced_keys_count,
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
    vault_dir: &Path,
    config_path: &str,
    now_ms: i64,
) -> Result<RollbackTakeoverResultDto, IpcError> {
    let target = PathBuf::from(config_path);
    let backup_file = takeover_backup_path(vault_dir, &target);
    if !backup_file.exists() {
        return Err(IpcError::not_found("未找到该配置文件的接管备份"));
    }
    let raw = fs::read(&backup_file)
        .map_err(|e| IpcError::storage(format!("读取接管备份失败: {e}")))?;
    let record: TakeoverBackupRecord = serde_json::from_slice(&raw)
        .map_err(|e| IpcError::storage(format!("解析接管备份失败: {e}")))?;
    let orig_bytes = super::hex_decode(&record.original_bytes_b64)?;
    if crypto::sha256_hex(&orig_bytes) != record.original_sha256 {
        return Err(IpcError::validation_failed("接管备份 SHA-256 校验失败"));
    }
    fs::write(&target, &orig_bytes)
        .map_err(|e| IpcError::storage(format!("还原配置文件失败: {e}")))?;
    let _ = fs::remove_file(&backup_file);

    let audit = audit_chain::append_audit_event(
        conn,
        "coding_config_takeover_rollback",
        "human",
        None,
        &json!({
            "config_path": config_path,
        }),
        now_ms,
    )?;

    Ok(RollbackTakeoverResultDto {
        config_path: config_path.to_string(),
        restored_exact_bytes: true,
        audit_seq: audit.seq,
    })
}
