//! Wave R5-4 · S5 非人类身份（NHI）一等治理台账、体检第 7 维与零停机轮换剧本引擎。
//!
//! 设计红线：
//! 1. 100% 纯本地离线运行，零外部网络请求；
//! 2. 零明文落盘与零明文审计：所有观测、体检与轮换回执仅保留脱敏指纹前缀与非敏元数据；
//! 3. 零编造指标：近 30 天使用观测严格源自 `usage_events` 与 `audit_chain_events` 真实记录；
//! 4. 双形态 `av://` 兼容：同时识别 `av://entity/<id>/<field>` 与 `av://<id>/<field>`。

use std::collections::BTreeSet;
use std::time::Instant;

use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::core::audit_chain::{self, MachineIdentityDto, UpsertMachineIdentityRequest};
use crate::core::entities::{SecretKind, SecretRef};
use crate::core::storage::cold::{ColdStore, InFlightColdGuard};
use crate::ipc::{IpcError, VerifyReauthRequest};

pub const DAY_MS: i64 = 24 * 60 * 60 * 1000;
pub const OBSERVATION_WINDOW_DAYS: i64 = 30;
pub const EXPIRING_SOON_DAYS: i64 = 14;
pub const ZOMBIE_IDLE_DAYS: i64 = 60;

const META_NHI_REF_PREFIX: &str = "nhi_ref:";
const META_NHI_SOURCE_PREFIX: &str = "nhi_source:";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NhiRiskKind {
    ScopeDrift,
    Expired,
    ExpiringSoon,
    Zombie60d,
    OrphanNoOwner,
}

impl NhiRiskKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ScopeDrift => "scope_drift",
            Self::Expired => "expired",
            Self::ExpiringSoon => "expiring_soon",
            Self::Zombie60d => "zombie_60d",
            Self::OrphanNoOwner => "orphan_no_owner",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NhiUsageObservationDto {
    pub total_calls_30d: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_call_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_actor: Option<String>,
    pub recent_channels: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NhiIdentityDetailDto {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_display_name: Option<String>,
    pub display_name: String,
    pub issuer: String,
    pub credential_kind: String,
    pub status: String,
    pub declared_scopes: Vec<String>,
    pub observed_scopes: Vec<String>,
    pub unused_declared_scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub av_pointer: Option<String>,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_observed_at_ms: Option<i64>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub usage_30d: NhiUsageObservationDto,
    pub risk_flags: Vec<NhiRiskKind>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NhiAuditFindingDto {
    pub identity_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_entity_id: Option<String>,
    pub display_name: String,
    pub issuer: String,
    pub risk_kind: NhiRiskKind,
    /// `"Err"` | `"Warn"`
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub recommended_action: String,
    pub can_zero_downtime_rotate: bool,
    /// 16-hex 非敏确定性快照指纹（状态/权限/到期一变自动变更，��止前端假清零）。
    pub snapshot_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NhiAuditReportDto {
    pub checked_count: usize,
    pub err_count: usize,
    pub warn_count: usize,
    pub latency_ms: u64,
    pub findings: Vec<NhiAuditFindingDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NhiAffectedProjectDto {
    /// `"coding_shield_takeover"` | `"anchorvault_json"` | `"mcp_client"`
    pub source_kind: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_var_name: Option<String>,
    pub requires_config_change: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NhiRotationStepDto {
    pub step_no: u8,
    pub title: String,
    pub description: String,
    pub automated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NhiRotationPlaybookDto {
    pub identity_id: String,
    pub display_name: String,
    pub issuer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub av_pointer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_fingerprint_prefix: Option<String>,
    pub recommended_scopes: Vec<String>,
    pub affected_projects: Vec<NhiAffectedProjectDto>,
    pub steps: Vec<NhiRotationStepDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateNhiSecretRequest {
    pub identity_id: String,
    pub new_secret: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_declared_scopes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_expires_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reauth: Option<VerifyReauthRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateNhiSecretResultDto {
    pub identity_id: String,
    pub owner_entity_id: String,
    pub av_pointer: String,
    pub new_fingerprint_prefix: String,
    pub zero_config_change_count: usize,
    pub audit_seq: u64,
    pub audit_entry_hash: String,
    pub resolved_risk_flags: Vec<String>,
    pub rotated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredProjectRef {
    source_kind: String,
    label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    config_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    env_var_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pointer_literal: Option<String>,
}

pub fn pointer_matches_entity(pointer: &str, entity_id: &str) -> bool {
    let trimmed = pointer.trim();
    let eid = entity_id.trim();
    if eid.is_empty() {
        return false;
    }
    let canonical_prefix = format!("av://entity/{eid}/");
    let short_prefix = format!("av://{eid}/");
    trimmed.starts_with(&canonical_prefix) || trimmed.starts_with(&short_prefix)
}

fn canonical_av_pointer(owner_entity_id: Option<&str>, credential_kind: &str) -> Option<String> {
    let eid = owner_entity_id?.trim();
    if eid.is_empty() {
        return None;
    }
    let field = match credential_kind {
        "ssh_deploy_key" => "ssh_private_key",
        "oauth_app" => "oauth_token",
        _ => "api_key",
    };
    Some(format!("av://entity/{eid}/{field}"))
}

fn compute_sha256_prefix(input: &str, hex_len: usize) -> String {
    let mut h = Sha256::new();
    h.update(input.as_bytes());
    let digest = h.finalize();
    let mut out = String::with_capacity(hex_len);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
        if out.len() >= hex_len {
            break;
        }
    }
    out.truncate(hex_len);
    out
}

pub fn compute_finding_snapshot_hash(
    identity: &MachineIdentityDto,
    risk_kind: NhiRiskKind,
) -> String {
    let mut declared = identity.declared_scopes.clone();
    declared.sort();
    let mut observed = identity.observed_scopes.clone();
    observed.sort();
    let material = format!(
        "AV_NHI_SNAP_V1|{}|{}|{}|{}|{}|{}",
        identity.id,
        risk_kind.as_str(),
        declared.join(","),
        observed.join(","),
        identity
            .expires_at
            .map(|v| v.to_string())
            .unwrap_or_else(|| "none".to_string()),
        identity.status,
    );
    compute_sha256_prefix(&material, 16)
}

fn infer_issuer_from_key_or_name(key_name: &str, fallback: &str) -> String {
    let upper = key_name.to_ascii_uppercase();
    for (needle, issuer) in [
        ("OPENAI", "OpenAI"),
        ("ANTHROPIC", "Anthropic"),
        ("CLAUDE", "Anthropic"),
        ("GITHUB", "GitHub"),
        ("GH_", "GitHub"),
        ("STRIPE", "Stripe"),
        ("AWS", "AWS"),
        ("CLOUDFLARE", "Cloudflare"),
        ("SUPABASE", "Supabase"),
        ("VERCEL", "Vercel"),
        ("LINEAR", "Linear"),
        ("SLACK", "Slack"),
        ("NOTION", "Notion"),
        ("GEMINI", "Google"),
        ("GOOGLE", "Google"),
    ] {
        if upper.contains(needle) {
            return issuer.to_string();
        }
    }
    let fb = fallback.trim();
    if fb.is_empty() {
        "local_coding_config".to_string()
    } else {
        fb.to_string()
    }
}

/// R5-3 配置接管后自动入账 S5 机器身份台账，并登记受影响项目引用。
pub fn register_from_coding_takeover(
    conn: &Connection,
    entity_id: &str,
    key_name: &str,
    server_name: Option<&str>,
    config_path: &str,
    pointer_literal: &str,
    now_ms: i64,
) -> Result<MachineIdentityDto, IpcError> {
    let existing_id: Option<String> = conn
        .query_row(
            "SELECT id FROM machine_identities WHERE owner_entity_id = ?1 ORDER BY updated_at DESC LIMIT 1;",
            params![entity_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| IpcError::storage(format!("查询既有机器身份失败: {e}")))?;

    let display_name = match server_name.map(str::trim).filter(|s| !s.is_empty()) {
        Some(srv) => format!("{srv} · {key_name}"),
        None => key_name.trim().to_string(),
    };
    let issuer = infer_issuer_from_key_or_name(key_name, server_name.unwrap_or("coding_shield"));

    let dto = if let Some(eid) = existing_id {
        let current = load_machine_identity_by_id(conn, &eid)?;
        audit_chain::upsert_machine_identity(
            conn,
            &UpsertMachineIdentityRequest {
                id: Some(current.id),
                owner_entity_id: Some(entity_id.to_string()),
                display_name: current.display_name,
                issuer: current.issuer,
                credential_kind: current.credential_kind,
                declared_scopes: current.declared_scopes,
                observed_scopes: current.observed_scopes,
                status: Some(current.status),
                expires_at: current.expires_at,
                last_observed_at: Some(now_ms),
            },
            now_ms,
        )?
    } else {
        audit_chain::upsert_machine_identity(
            conn,
            &UpsertMachineIdentityRequest {
                id: None,
                owner_entity_id: Some(entity_id.to_string()),
                display_name,
                issuer,
                credential_kind: "api_key".to_string(),
                declared_scopes: vec!["*".to_string()],
                observed_scopes: Vec::new(),
                status: Some("active".to_string()),
                expires_at: None,
                last_observed_at: Some(now_ms),
            },
            now_ms,
        )?
    };

    // 记录来源与接管配置引用（零明文，仅路径/变量名/指针字面量）
    let src_key = format!("{META_NHI_SOURCE_PREFIX}{}", dto.id);
    let _ = conn.execute(
        "INSERT INTO _meta (key, value) VALUES (?1, 'r5_3_takeover') \
         ON CONFLICT(key) DO NOTHING;",
        params![src_key],
    );

    let label = server_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("MCP 服务 {s}"))
        .unwrap_or_else(|| "本地编码工具配置".to_string());
    upsert_project_ref(
        conn,
        &dto.id,
        StoredProjectRef {
            source_kind: "coding_shield_takeover".to_string(),
            label,
            config_path: Some(config_path.to_string()),
            env_var_name: Some(key_name.to_string()),
            pointer_literal: Some(pointer_literal.to_string()),
        },
    )?;

    Ok(dto)
}

fn upsert_project_ref(
    conn: &Connection,
    identity_id: &str,
    new_ref: StoredProjectRef,
) -> Result<(), IpcError> {
    let meta_key = format!("{META_NHI_REF_PREFIX}{identity_id}");
    let mut refs = load_project_refs(conn, identity_id);
    let duplicate = refs.iter().any(|r| {
        r.source_kind == new_ref.source_kind
            && r.config_path == new_ref.config_path
            && r.env_var_name == new_ref.env_var_name
    });
    if !duplicate {
        refs.push(new_ref);
        let serialized = serde_json::to_string(&refs)
            .map_err(|e| IpcError::storage(format!("序列化 NHI 引用清单失败: {e}")))?;
        conn.execute(
            "INSERT INTO _meta (key, value) VALUES (?1, ?2) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
            params![meta_key, serialized],
        )
        .map_err(|e| IpcError::storage(format!("保存 NHI 引用清单失败: {e}")))?;
    }
    Ok(())
}

fn load_project_refs(conn: &Connection, identity_id: &str) -> Vec<StoredProjectRef> {
    let meta_key = format!("{META_NHI_REF_PREFIX}{identity_id}");
    let raw: Option<String> = conn
        .query_row(
            "SELECT value FROM _meta WHERE key = ?1;",
            params![meta_key],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();
    raw.and_then(|s| serde_json::from_str::<Vec<StoredProjectRef>>(&s).ok())
        .unwrap_or_default()
}

/// 日常无密调用（`inject_env` / `http_proxy` / `blind_exec`）写入真实观测（零明文）。
pub fn record_secretless_observation(
    conn: &Connection,
    entity_id: &str,
    channel: &str,
    actor: &str,
    observed_scope: Option<&str>,
    now_ms: i64,
) -> Result<(), IpcError> {
    let existing: Option<MachineIdentityDto> = conn
        .query_row(
            "SELECT id FROM machine_identities WHERE owner_entity_id = ?1 ORDER BY updated_at DESC LIMIT 1;",
            params![entity_id],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| IpcError::storage(format!("查询关联机器身份失败: {e}")))?
        .and_then(|id| load_machine_identity_by_id(conn, &id).ok());

    if let Some(mut mid) = existing {
        if let Some(scope) = observed_scope.map(str::trim).filter(|s| !s.is_empty()) {
            if !mid.observed_scopes.iter().any(|s| s == scope) {
                mid.observed_scopes.push(scope.to_string());
            }
        }
        let observed_json = serde_json::to_string(&mid.observed_scopes)
            .map_err(|e| IpcError::storage(format!("序列化 observed_scopes 失败: {e}")))?;
        conn.execute(
            "UPDATE machine_identities SET observed_scopes_json = ?1, last_observed_at = ?2, updated_at = ?2 WHERE id = ?3;",
            params![observed_json, now_ms, mid.id],
        )
        .map_err(|e| IpcError::storage(format!("更新机器身份观测失败: {e}")))?;

        let _ = audit_chain::append_audit_event(
            conn,
            "nhi_secretless_use",
            actor,
            Some(&mid.id),
            &json!({
                "owner_entity_id": entity_id,
                "channel": channel,
                "observed_scope": observed_scope,
            }),
            now_ms,
        );
    }
    Ok(())
}

fn load_machine_identity_by_id(
    conn: &Connection,
    identity_id: &str,
) -> Result<MachineIdentityDto, IpcError> {
    let row = conn
        .query_row(
            "SELECT id, owner_entity_id, display_name, issuer, credential_kind, \
                    declared_scopes_json, observed_scopes_json, status, expires_at, last_observed_at, created_at, updated_at \
             FROM machine_identities WHERE id = ?1;",
            params![identity_id],
            |r| {
                let declared_raw: String = r.get(5)?;
                let observed_raw: String = r.get(6)?;
                Ok(MachineIdentityDto {
                    id: r.get(0)?,
                    owner_entity_id: r.get(1)?,
                    display_name: r.get(2)?,
                    issuer: r.get(3)?,
                    credential_kind: r.get(4)?,
                    declared_scopes: serde_json::from_str(&declared_raw).unwrap_or_default(),
                    observed_scopes: serde_json::from_str(&observed_raw).unwrap_or_default(),
                    status: r.get(7)?,
                    expires_at: r.get(8)?,
                    last_observed_at: r.get(9)?,
                    created_at: r.get(10)?,
                    updated_at: r.get(11)?,
                })
            },
        )
        .optional()
        .map_err(|e| IpcError::storage(format!("读取机器身份失败: {e}")))?;

    row.ok_or_else(|| IpcError::not_found(format!("未找到机器身份记录: {identity_id}")))
}

fn load_owner_info(conn: &Connection, owner_entity_id: Option<&str>) -> Option<(String, bool)> {
    let eid = owner_entity_id?.trim();
    if eid.is_empty() {
        return None;
    }
    conn.query_row(
        "SELECT display_name, archived_at IS NOT NULL OR status = 'archived' FROM entities WHERE id = ?1;",
        params![eid],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0)),
    )
    .optional()
    .ok()
    .flatten()
}

fn load_identity_source(conn: &Connection, identity_id: &str, has_observed: bool) -> String {
    let key = format!("{META_NHI_SOURCE_PREFIX}{identity_id}");
    if let Ok(Some(src)) = conn
        .query_row("SELECT value FROM _meta WHERE key = ?1;", params![key], |r| {
            r.get::<_, String>(0)
        })
        .optional()
    {
        return src;
    }
    if has_observed {
        "mcp_observed".to_string()
    } else {
        "manual".to_string()
    }
}

fn compute_usage_30d(
    conn: &Connection,
    identity: &MachineIdentityDto,
    now_ms: i64,
) -> NhiUsageObservationDto {
    let since_ms = now_ms - OBSERVATION_WINDOW_DAYS * DAY_MS;
    let mut total_calls: u64 = 0;
    let mut last_call: Option<i64> = None;
    let mut last_actor: Option<String> = None;
    let mut channels: BTreeSet<String> = BTreeSet::new();

    // 1. 审计链中针对该机器身份的无密调用记录
    if let Ok(mut stmt) = conn.prepare(
        "SELECT actor, summary_json, occurred_at FROM audit_chain_events \
         WHERE occurred_at >= ?1 \
           AND action_kind IN ('nhi_secretless_use', 'coding_shield_resolve_env', 'mcp_http_proxy', 'mcp_blind_exec') \
           AND (target_id = ?2 OR (?3 IS NOT NULL AND target_id = ?3)) \
         ORDER BY occurred_at DESC LIMIT 200;",
    ) {
        if let Ok(rows) = stmt.query_map(
            params![since_ms, identity.id, identity.owner_entity_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            },
        ) {
            for row in rows.flatten() {
                total_calls += 1;
                if last_call.is_none_or(|prev| row.2 > prev) {
                    last_call = Some(row.2);
                    last_actor = Some(row.0.clone());
                }
                if let Ok(v) = serde_json::from_str::<Value>(&row.1) {
                    if let Some(ch) = v.get("channel").and_then(Value::as_str) {
                        channels.insert(ch.to_string());
                    }
                }
            }
        }
    }

    // 2. usage_events 表中针对 owner_entity_id 的真实调用记录
    if let Some(owner_id) = identity.owner_entity_id.as_deref() {
        if let Ok(mut stmt) = conn.prepare(
            "SELECT context, occurred_at FROM usage_events \
             WHERE target_entity_id = ?1 AND occurred_at >= ?2 \
             ORDER BY occurred_at DESC LIMIT 200;",
        ) {
            if let Ok(rows) = stmt.query_map(params![owner_id, since_ms], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            }) {
                for row in rows.flatten() {
                    total_calls += 1;
                    if last_call.is_none_or(|prev| row.1 > prev) {
                        last_call = Some(row.1);
                        if last_actor.is_none() {
                            last_actor = Some(row.0.clone());
                        }
                    }
                    channels.insert(row.0);
                }
            }
        }
    }

    NhiUsageObservationDto {
        total_calls_30d: total_calls,
        last_call_at_ms: last_call.or(identity.last_observed_at),
        last_actor,
        recent_channels: channels.into_iter().collect(),
    }
}

fn is_broad_scope(scope: &str) -> bool {
    let lower = scope.trim().to_ascii_lowercase();
    lower == "*"
        || lower == "all"
        || lower.contains("admin")
        || lower.contains("write")
        || lower.contains("full")
        || lower.contains("root")
}

fn compute_unused_declared_scopes(identity: &MachineIdentityDto) -> Vec<String> {
    if identity.declared_scopes.is_empty() {
        return Vec::new();
    }
    let observed_set: BTreeSet<&str> = identity
        .observed_scopes
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if observed_set.is_empty() {
        // 尚未观测到细粒度范围时，仅把通配/高危宽权标记为待收敛
        return identity
            .declared_scopes
            .iter()
            .filter(|s| is_broad_scope(s))
            .cloned()
            .collect();
    }
    identity
        .declared_scopes
        .iter()
        .filter(|s| !observed_set.contains(s.trim()))
        .cloned()
        .collect()
}

fn evaluate_risk_flags(
    identity: &MachineIdentityDto,
    owner_info: Option<&(String, bool)>,
    usage_30d: &NhiUsageObservationDto,
    now_ms: i64,
) -> Vec<NhiRiskKind> {
    if matches!(identity.status.as_str(), "revoked" | "archived") {
        return Vec::new();
    }
    let mut flags = Vec::new();

    // 1. 权限漂移：显式标记 drifted，或声明过宽/存在未使用的声明权限
    let unused = compute_unused_declared_scopes(identity);
    let has_broad_drift = identity.status == "drifted"
        || (!unused.is_empty()
            && (!identity.observed_scopes.is_empty()
                || identity.declared_scopes.iter().any(|s| is_broad_scope(s))));
    if has_broad_drift {
        flags.push(NhiRiskKind::ScopeDrift);
    }

    // 2. 已过期 / 临期（<= 14 天）
    if let Some(exp) = identity.expires_at {
        if exp <= now_ms {
            flags.push(NhiRiskKind::Expired);
        } else if exp - now_ms <= EXPIRING_SOON_DAYS * DAY_MS {
            flags.push(NhiRiskKind::ExpiringSoon);
        }
    }

    // 3. 60 天僵尸闲置
    let last_touch = usage_30d
        .last_call_at_ms
        .or(identity.last_observed_at)
        .unwrap_or(identity.created_at);
    if usage_30d.total_calls_30d == 0 && now_ms - last_touch > ZOMBIE_IDLE_DAYS * DAY_MS {
        flags.push(NhiRiskKind::Zombie60d);
    }

    // 4. 孤儿无归属（无 owner_entity_id 或指向不存在/已归档实体）
    let owner_missing_or_archived = match owner_info {
        None => true,
        Some((_, archived)) => *archived,
    };
    if owner_missing_or_archived {
        flags.push(NhiRiskKind::OrphanNoOwner);
    }

    flags
}

fn build_detail(
    conn: &Connection,
    identity: MachineIdentityDto,
    now_ms: i64,
) -> NhiIdentityDetailDto {
    let owner_info = load_owner_info(conn, identity.owner_entity_id.as_deref());
    let usage_30d = compute_usage_30d(conn, &identity, now_ms);
    let unused_declared_scopes = compute_unused_declared_scopes(&identity);
    let risk_flags = evaluate_risk_flags(&identity, owner_info.as_ref(), &usage_30d, now_ms);
    let av_pointer = canonical_av_pointer(
        identity.owner_entity_id.as_deref(),
        &identity.credential_kind,
    );
    let source = load_identity_source(conn, &identity.id, !identity.observed_scopes.is_empty());

    NhiIdentityDetailDto {
        id: identity.id,
        owner_entity_id: identity.owner_entity_id,
        owner_display_name: owner_info.map(|(name, _)| name),
        display_name: identity.display_name,
        issuer: identity.issuer,
        credential_kind: identity.credential_kind,
        status: identity.status,
        declared_scopes: identity.declared_scopes,
        observed_scopes: identity.observed_scopes,
        unused_declared_scopes,
        av_pointer,
        source,
        expires_at_ms: identity.expires_at,
        last_observed_at_ms: identity.last_observed_at,
        created_at_ms: identity.created_at,
        updated_at_ms: identity.updated_at,
        usage_30d,
        risk_flags,
    }
}

pub fn list_nhi_ledger(
    conn: &Connection,
    now_ms: i64,
) -> Result<Vec<NhiIdentityDetailDto>, IpcError> {
    list_nhi_ledger_scoped(conn, now_ms, None)
}

fn identity_visible_in_locked_profile(
    conn: &Connection,
    row: &MachineIdentityDto,
    locked_profile_id: &str,
) -> bool {
    let Some(entity_id) = row
        .owner_entity_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    conn.query_row(
        "SELECT 1 FROM entities WHERE id = ?1 AND archived_at IS NULL AND profile_id = ?2 LIMIT 1;",
        params![entity_id, locked_profile_id],
        |_| Ok(()),
    )
    .is_ok()
}

/// 会话档案边界内的 NHI 台账只读投影：绑定档案时仅返回该档案实体拥有的机器身份，
/// 无主身份与其他档案身份在进入 `build_detail` 前即被裁掉，避免泄露名称、权限或到期信息。
pub fn list_nhi_ledger_scoped(
    conn: &Connection,
    now_ms: i64,
    locked_profile_id: Option<&str>,
) -> Result<Vec<NhiIdentityDetailDto>, IpcError> {
    let mut rows = audit_chain::list_machine_identities(conn)?;
    if let Some(profile_id) = locked_profile_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        rows.retain(|row| identity_visible_in_locked_profile(conn, row, profile_id));
    }
    Ok(rows
        .into_iter()
        .map(|row| build_detail(conn, row, now_ms))
        .collect())
}

pub fn get_nhi_detail(
    conn: &Connection,
    identity_id: &str,
    now_ms: i64,
) -> Result<NhiIdentityDetailDto, IpcError> {
    let row = load_machine_identity_by_id(conn, identity_id.trim())?;
    Ok(build_detail(conn, row, now_ms))
}

/// 确定性安全体检第 7 维（机器凭据权限漂移与僵尸巡检）：纯离线确定性计算，2 秒内返回。
pub fn audit_nhi_governance(
    conn: &Connection,
    now_ms: i64,
) -> Result<NhiAuditReportDto, IpcError> {
    audit_nhi_governance_scoped(conn, now_ms, None)
}

/// 与 `audit_nhi_governance` 同源；绑定档案时在巡检前裁掉其他档案及无主机器身份，
/// `checked_count` / 风险计数 / findings 均只覆盖当前会话边界。
pub fn audit_nhi_governance_scoped(
    conn: &Connection,
    now_ms: i64,
    locked_profile_id: Option<&str>,
) -> Result<NhiAuditReportDto, IpcError> {
    let started = Instant::now();
    let mut rows = audit_chain::list_machine_identities(conn)?;
    if let Some(profile_id) = locked_profile_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        rows.retain(|row| identity_visible_in_locked_profile(conn, row, profile_id));
    }
    let checked_count = rows.len();
    let mut findings = Vec::new();
    let mut err_count = 0usize;
    let mut warn_count = 0usize;

    for row in rows {
        let owner_info = load_owner_info(conn, row.owner_entity_id.as_deref());
        let usage_30d = compute_usage_30d(conn, &row, now_ms);
        let unused = compute_unused_declared_scopes(&row);
        let flags = evaluate_risk_flags(&row, owner_info.as_ref(), &usage_30d, now_ms);
        let can_rotate = owner_info.as_ref().is_some_and(|(_, archived)| !*archived);

        for flag in flags {
            let (severity, title, detail, recommended_action) = match flag {
                NhiRiskKind::ScopeDrift => (
                    "Warn",
                    format!("机器凭据权限漂移：{}", row.display_name),
                    format!(
                        "{}（{}）声明权限 {:?} 宽于近 30 天实际观测 {:?}，多余范围 {:?}",
                        row.display_name, row.issuer, row.declared_scopes, row.observed_scopes, unused
                    ),
                    "启动零停机轮换，按观测到的最小权限重签密钥".to_string(),
                ),
                NhiRiskKind::Expired => (
                    "Err",
                    format!("机器凭据已过期：{}", row.display_name),
                    format!(
                        "{}（{}）已超过到期时间，可能触发下游任务中断或异常重试",
                        row.display_name, row.issuer
                    ),
                    "立即通过零停机轮换替换新密钥并更新到期时间".to_string(),
                ),
                NhiRiskKind::ExpiringSoon => {
                    let days_left = row
                        .expires_at
                        .map(|e| ((e - now_ms).max(0) / DAY_MS) + 1)
                        .unwrap_or(1);
                    (
                        "Warn",
                        format!("机器凭据即将到期：{}", row.display_name),
                        format!(
                            "{}（{}）预计在 {} 天内到期，建议提前完成零停机换钥",
                            row.display_name, row.issuer, days_left
                        ),
                        "提前执行零停机轮换，避免线上任务突然失效".to_string(),
                    )
                }
                NhiRiskKind::Zombie60d => (
                    "Warn",
                    format!("60 天僵尸机器凭据：{}", row.display_name),
                    format!(
                        "{}（{}）已超过 60 天未观测到任何无密调用，建议吊销或归档",
                        row.display_name, row.issuer
                    ),
                    "核实业务是否已下线；确认无用后在签发方吊销并标记 revoked/archived".to_string(),
                ),
                NhiRiskKind::OrphanNoOwner => (
                    "Err",
                    format!("孤儿机器凭据（无归属实体）：{}", row.display_name),
                    format!(
                        "{}（{}）未绑定有效金库实体或归属实体已归档，无法通过指针零停机轮换",
                        row.display_name, row.issuer
                    ),
                    "在台账中重新绑定有效归属实体，或吊销该孤儿凭据".to_string(),
                ),
            };
            if severity == "Err" {
                err_count += 1;
            } else {
                warn_count += 1;
            }
            let snapshot_hash = compute_finding_snapshot_hash(&row, flag);
            findings.push(NhiAuditFindingDto {
                identity_id: row.id.clone(),
                owner_entity_id: row.owner_entity_id.clone(),
                display_name: row.display_name.clone(),
                issuer: row.issuer.clone(),
                risk_kind: flag,
                severity: severity.to_string(),
                title,
                detail,
                recommended_action,
                can_zero_downtime_rotate: can_rotate,
                snapshot_hash,
            });
        }
    }

    Ok(NhiAuditReportDto {
        checked_count,
        err_count,
        warn_count,
        latency_ms: started.elapsed().as_millis() as u64,
        findings,
    })
}

fn find_active_secret_blob_id(
    conn: &Connection,
    entity_id: &str,
    credential_kind: &str,
) -> Result<Option<String>, IpcError> {
    let attr_raw: Option<String> = conn
        .query_row(
            "SELECT attributes_json FROM entities WHERE id = ?1;",
            params![entity_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| IpcError::storage(format!("读取实体属性失败: {e}")))?;
    let Some(raw) = attr_raw else {
        return Ok(None);
    };
    let val: Value = serde_json::from_str(&raw)
        .map_err(|e| IpcError::storage(format!("解析实体属性 JSON 失败: {e}")))?;

    let preferred_kinds: Vec<SecretKind> = match credential_kind {
        "ssh_deploy_key" => vec![SecretKind::PrivateKey, SecretKind::ApiKey, SecretKind::Password],
        "oauth_app" => vec![SecretKind::OauthToken, SecretKind::ApiKey, SecretKind::Password],
        _ => vec![SecretKind::ApiKey, SecretKind::Password, SecretKind::OauthToken],
    };

    for kind in &preferred_kinds {
        let mut found = None;
        find_secret_ref_blob(&val, Some(kind), &mut found);
        if found.is_some() {
            return Ok(found);
        }
    }
    let mut fallback = None;
    find_secret_ref_blob(&val, None, &mut fallback);
    Ok(fallback)
}

fn find_secret_ref_blob(
    node: &Value,
    target_kind: Option<&SecretKind>,
    out: &mut Option<String>,
) {
    if out.is_some() {
        return;
    }
    match node {
        Value::Object(map) => {
            if map.contains_key("kind") && map.contains_key("cold_blob_id") {
                if let Ok(sr) = serde_json::from_value::<SecretRef>(node.clone()) {
                    if target_kind.is_none_or(|k| &sr.kind == k) {
                        *out = Some(sr.cold_blob_id);
                        return;
                    }
                }
            }
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if lower.contains("mail_") || lower.contains("verification_code") || lower.contains("totp") {
                    continue;
                }
                find_secret_ref_blob(v, target_kind, out);
                if out.is_some() {
                    return;
                }
            }
        }
        Value::Array(arr) => {
            for v in arr {
                find_secret_ref_blob(v, target_kind, out);
                if out.is_some() {
                    return;
                }
            }
        }
        _ => {}
    }
}

fn replace_secret_ref_blob(
    node: &mut Value,
    target_kind: Option<&SecretKind>,
    new_blob_id: &str,
    new_sha256: &str,
    now_ms: i64,
) -> bool {
    match node {
        Value::Object(map) => {
            if map.contains_key("kind") && map.contains_key("cold_blob_id") {
                if let Ok(sr) = serde_json::from_value::<SecretRef>(Value::Object(map.clone())) {
                    if target_kind.is_none_or(|k| &sr.kind == k) {
                        map.insert(
                            "cold_blob_id".to_string(),
                            Value::String(new_blob_id.to_string()),
                        );
                        if map.contains_key("sha256") {
                            map.insert("sha256".to_string(), Value::String(new_sha256.to_string()));
                        }
                        if map.contains_key("updated_at") {
                            map.insert("updated_at".to_string(), Value::Number(now_ms.into()));
                        }
                        return true;
                    }
                }
            }
            for (k, v) in map.iter_mut() {
                let lower = k.to_ascii_lowercase();
                if lower.contains("mail_") || lower.contains("verification_code") || lower.contains("totp") {
                    continue;
                }
                if replace_secret_ref_blob(v, target_kind, new_blob_id, new_sha256, now_ms) {
                    return true;
                }
            }
            false
        }
        Value::Array(arr) => {
            for v in arr.iter_mut() {
                if replace_secret_ref_blob(v, target_kind, new_blob_id, new_sha256, now_ms) {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

fn collect_affected_projects(
    conn: &Connection,
    identity: &MachineIdentityDto,
) -> Vec<NhiAffectedProjectDto> {
    let mut out = Vec::new();
    let stored = load_project_refs(conn, &identity.id);
    for item in stored {
        let uses_pointer = match (&item.pointer_literal, &identity.owner_entity_id) {
            (Some(ptr), Some(eid)) => pointer_matches_entity(ptr, eid),
            (Some(ptr), None) => ptr.trim().starts_with("av://"),
            (None, _) => false,
        };
        out.push(NhiAffectedProjectDto {
            source_kind: item.source_kind,
            label: item.label,
            config_path: item.config_path,
            env_var_name: item.env_var_name,
            requires_config_change: !uses_pointer,
        });
    }

    // 补充检查近 30 天内观测到的 MCP 客户端渠道
    if let Ok(mut stmt) = conn.prepare(
        "SELECT DISTINCT actor FROM audit_chain_events \
         WHERE action_kind = 'nhi_secretless_use' AND target_id = ?1 LIMIT 16;",
    ) {
        if let Ok(rows) = stmt.query_map(params![identity.id], |r| r.get::<_, String>(0)) {
            let mut seen: BTreeSet<String> = out.iter().map(|p| p.label.clone()).collect();
            for actor in rows.flatten() {
                let label = format!("无密调用客户端：{actor}");
                if seen.insert(label.clone()) {
                    out.push(NhiAffectedProjectDto {
                        source_kind: "mcp_client".to_string(),
                        label,
                        config_path: None,
                        env_var_name: None,
                        requires_config_change: false,
                    });
                }
            }
        }
    }

    out
}

pub fn build_rotation_playbook(
    conn: &Connection,
    cold: &ColdStore,
    identity_id: &str,
    now_ms: i64,
) -> Result<NhiRotationPlaybookDto, IpcError> {
    let identity = load_machine_identity_by_id(conn, identity_id.trim())?;
    let current_fingerprint_prefix = if let Some(eid) = identity.owner_entity_id.as_deref() {
        if let Some(blob_id) = find_active_secret_blob_id(conn, eid, &identity.credential_kind)? {
            cold.get(&blob_id).ok().map(|bytes| {
                let z = Zeroizing::new(bytes);
                let mut h = Sha256::new();
                h.update(&*z);
                let digest = h.finalize();
                let mut hex = String::with_capacity(12);
                for b in &digest[..6] {
                    use std::fmt::Write as _;
                    let _ = write!(&mut hex, "{b:02x}");
                }
                hex
            })
        } else {
            None
        }
    } else {
        None
    };
    build_rotation_playbook_with_identity(conn, identity, current_fingerprint_prefix, now_ms)
}

/// MCP 只读入口：按归属实体选择最近更新的活跃机器身份，不读取冷块、不返回指纹或任何密料。
/// 复用与桌面端相同的 `build_rotation_playbook_with_identity` 构造器与双阶段重叠指引。
pub fn build_rotation_playbook_readonly(
    conn: &Connection,
    owner_entity_id: &str,
    now_ms: i64,
) -> Result<NhiRotationPlaybookDto, IpcError> {
    let entity_id = owner_entity_id.trim();
    if entity_id.is_empty() {
        return Err(IpcError::invalid_argument(
            "vault.compile(rotation_playbook) 缺少 entity_id",
        ));
    }
    let entity_visible = conn
        .query_row(
            "SELECT 1 FROM entities WHERE id = ?1 AND archived_at IS NULL LIMIT 1;",
            params![entity_id],
            |_| Ok(()),
        )
        .is_ok();
    if !entity_visible {
        return Err(IpcError::not_found(format!(
            "未找到可用实体: {entity_id}"
        )));
    }
    let identity = audit_chain::list_machine_identities(conn)?
        .into_iter()
        .filter(|row| {
            row.owner_entity_id.as_deref() == Some(entity_id)
                && !matches!(row.status.as_str(), "revoked" | "archived")
        })
        .max_by_key(|row| row.updated_at)
        .ok_or_else(|| IpcError::not_found(format!("未找到实体 {entity_id} 的可用机器身份")))?;
    build_rotation_playbook_with_identity(conn, identity, None, now_ms)
}

fn build_rotation_playbook_with_identity(
    conn: &Connection,
    identity: MachineIdentityDto,
    current_fingerprint_prefix: Option<String>,
    _now_ms: i64,
) -> Result<NhiRotationPlaybookDto, IpcError> {
    let av_pointer = canonical_av_pointer(
        identity.owner_entity_id.as_deref(),
        &identity.credential_kind,
    );

    let recommended_scopes = if !identity.observed_scopes.is_empty() {
        identity.observed_scopes.clone()
    } else {
        let narrowed: Vec<String> = identity
            .declared_scopes
            .iter()
            .filter(|s| !is_broad_scope(s))
            .cloned()
            .collect();
        if narrowed.is_empty() {
            vec!["read_only".to_string()]
        } else {
            narrowed
        }
    };

    let affected_projects = collect_affected_projects(conn, &identity);
    let zero_change_count = affected_projects
        .iter()
        .filter(|p| !p.requires_config_change)
        .count();

    let steps = vec![
        NhiRotationStepDto {
            step_no: 1,
            title: "按最小权限签发新密钥".to_string(),
            description: format!(
                "前往 {} 控制台创建新凭据，仅勾选推荐权限 {:?}，并设置明确到期周期。",
                identity.issuer, recommended_scopes
            ),
            automated: false,
        },
        NhiRotationStepDto {
            step_no: 2,
            title: "金库原地加密替换密料".to_string(),
            description: "双阶段重叠加注：先在签发端创建新密钥但保留旧密钥仍有效，再把新密钥粘贴到下方输入框，金库在内存中完成加密落盘并更新归属实体指针目标；仅在第 4 步验证成功后才吊销旧密钥，整个重叠窗口绝不自动改密或写明文日志。".to_string(),
            automated: true,
        },
        NhiRotationStepDto {
            step_no: 3,
            title: "指针侧零改配置无感切换".to_string(),
            description: format!(
                "共 {} 个已接入 av:// 安全指针的本地项目无需修改任何配置文件，下次调用将自动注入新密钥。",
                zero_change_count
            ),
            automated: true,
        },
        NhiRotationStepDto {
            step_no: 4,
            title: "吊销旧密钥并核验审计留痕".to_string(),
            description: format!(
                "确认新密钥工作正常后，在 {} 控制台吊销旧密钥；本次轮换已写入防篡改审计链并自动消除体检告警。",
                identity.issuer
            ),
            automated: false,
        },
    ];

    Ok(NhiRotationPlaybookDto {
        identity_id: identity.id,
        display_name: identity.display_name,
        issuer: identity.issuer,
        av_pointer,
        current_fingerprint_prefix,
        recommended_scopes,
        affected_projects,
        steps,
    })
}

/// 轮换期间持有的新冷块租约：任一写入或提交失败时回收本次新建的孤儿块，
/// 既避免 GC 在事务提交前误删活块，也确保回滚后不留下未引用冷块。
struct PendingNhiColdBlob<'a> {
    cold: &'a ColdStore,
    blob_id: Option<String>,
    created: bool,
    _lease: Option<InFlightColdGuard>,
}

impl<'a> PendingNhiColdBlob<'a> {
    fn new(cold: &'a ColdStore) -> Self {
        Self {
            cold,
            blob_id: None,
            created: false,
            _lease: None,
        }
    }

    fn track(&mut self, blob_id: String, created: bool, lease: InFlightColdGuard) {
        self.blob_id = Some(blob_id);
        self.created = created;
        self._lease = Some(lease);
    }

    fn disarm(&mut self) {
        self.blob_id = None;
        self.created = false;
        self._lease = None;
    }
}

impl Drop for PendingNhiColdBlob<'_> {
    fn drop(&mut self) {
        if self.created {
            if let Some(blob_id) = self.blob_id.take() {
                let _ = self.cold.delete_blob(&blob_id);
            }
        }
    }
}

/// 执行零停机换钥：原地更新金库加密密料（保持 `av://` 指针不变）、收紧声明范围、写入防篡改审计链并自动消警。
/// 冷块发布、实体密料替换、NHI 台账更新与审计链追加统一收敛在单个 `BEGIN IMMEDIATE` 事务内。
pub fn rotate_nhi_secret(
    conn: &Connection,
    cold: &ColdStore,
    req: &RotateNhiSecretRequest,
    now_ms: i64,
) -> Result<RotateNhiSecretResultDto, IpcError> {
    if req.reauth.is_none() {
        return Err(IpcError::new(
            crate::ipc::IpcErrorCode::Forbidden,
            "执行机器凭据零停机轮换前必须完成二次身份复验，请输入主口令",
        ));
    }
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)
        .map_err(|e| IpcError::storage(format!("开启 NHI 轮换事务失败: {e}")))?;
    let mut pending_cold = PendingNhiColdBlob::new(cold);
    match rotate_nhi_secret_in_tx(&tx, cold, req, now_ms, &mut pending_cold) {
        Ok(result) => {
            tx.commit()
                .map_err(|e| IpcError::storage(format!("提交 NHI 轮换事务失败: {e}")))?;
            pending_cold.disarm();
            Ok(result)
        }
        Err(err) => {
            // 先回滚 SQLCipher 写入，再在返回时由 pending_cold 回收本次新建冷块。
            drop(tx);
            Err(err)
        }
    }
}

/// 事务内版本：只接受调用方已开启的事务连接，自身不取锁、不开事务、不提前提交，
/// 避免与审计链 / 台账 helper 形成嵌套事务或半提交。
fn rotate_nhi_secret_in_tx(
    conn: &Connection,
    cold: &ColdStore,
    req: &RotateNhiSecretRequest,
    now_ms: i64,
    pending_cold: &mut PendingNhiColdBlob<'_>,
) -> Result<RotateNhiSecretResultDto, IpcError> {
    let new_secret = Zeroizing::new(req.new_secret.trim().to_string());
    if new_secret.is_empty() {
        return Err(IpcError::validation_failed("新密钥不能为空"));
    }

    let identity = load_machine_identity_by_id(conn, req.identity_id.trim())?;
    let owner_entity_id = identity.owner_entity_id.clone().ok_or_else(|| {
        IpcError::validation_failed("该机器凭据为孤儿记录（未绑定归属实体），请先绑定实体后再轮换")
    })?;

    let owner_info = load_owner_info(conn, Some(&owner_entity_id));
    if owner_info.as_ref().is_none_or(|(_, archived)| *archived) {
        return Err(IpcError::validation_failed(
            "归属实体不存在或已归档，禁止执行零停机轮换",
        ));
    }

    let usage_before = compute_usage_30d(conn, &identity, now_ms);
    let flags_before = evaluate_risk_flags(&identity, owner_info.as_ref(), &usage_before, now_ms);

    // 1. 将新密钥加密写入 ColdStore，并计算非敏 12-hex 指纹前缀；持租约到事务提交之后
    let expected_blob_id = crate::core::crypto::sha256_hex(new_secret.as_bytes());
    let blob_existed_before = cold.path_for(&expected_blob_id).is_file();
    let (new_blob_ref, cold_lease) = cold
        .put_leased(new_secret.as_bytes(), Some("text/plain"))
        .map_err(|e| IpcError::storage(format!("写入新密料冷块失败: {e}")))?;
    pending_cold.track(
        new_blob_ref.blob_id.clone(),
        !blob_existed_before && new_blob_ref.blob_id == expected_blob_id,
        cold_lease,
    );
    let new_blob_id = new_blob_ref.blob_id;
    let full_sha256 = compute_sha256_prefix(new_secret.as_str(), 64);
    let new_fingerprint_prefix = full_sha256[..12].to_string();

    // 2. 原地更新归属实体的 SecretRef（entity_id 不变 => 所有 av:// 指针自动生效）
    let attr_raw: String = conn
        .query_row(
            "SELECT attributes_json FROM entities WHERE id = ?1;",
            params![owner_entity_id],
            |r| r.get(0),
        )
        .map_err(|e| IpcError::storage(format!("读取归属实体属性失败: {e}")))?;
    let mut attr_val: Value = serde_json::from_str(&attr_raw)
        .map_err(|e| IpcError::storage(format!("解析归属实体属性失败: {e}")))?;

    let preferred_kinds: Vec<SecretKind> = match identity.credential_kind.as_str() {
        "ssh_deploy_key" => vec![SecretKind::PrivateKey, SecretKind::ApiKey, SecretKind::Password],
        "oauth_app" => vec![SecretKind::OauthToken, SecretKind::ApiKey, SecretKind::Password],
        _ => vec![SecretKind::ApiKey, SecretKind::Password, SecretKind::OauthToken],
    };
    let mut replaced = false;
    for kind in &preferred_kinds {
        if replace_secret_ref_blob(&mut attr_val, Some(kind), &new_blob_id, &full_sha256, now_ms) {
            replaced = true;
            break;
        }
    }
    if !replaced {
        replaced = replace_secret_ref_blob(&mut attr_val, None, &new_blob_id, &full_sha256, now_ms);
    }
    if !replaced {
        return Err(IpcError::validation_failed(
            "归属实体中未找到可原地替换的密料引用字段",
        ));
    }

    let updated_attr_raw = serde_json::to_string(&attr_val)
        .map_err(|e| IpcError::storage(format!("序列化实体属性失败: {e}")))?;
    conn.execute(
        "UPDATE entities SET attributes_json = ?1, updated_at = ?2 WHERE id = ?3;",
        params![updated_attr_raw, now_ms, owner_entity_id],
    )
    .map_err(|e| IpcError::storage(format!("更新归属实体密料引用失败: {e}")))?;

    // 3. 更新 machine_identities 台账（收敛权限、刷新到期与状态）
    let next_declared_scopes = req.new_declared_scopes.clone().unwrap_or_else(|| {
        if !identity.observed_scopes.is_empty() {
            identity.observed_scopes.clone()
        } else {
            identity.declared_scopes.clone()
        }
    });
    let next_expires_at = req.new_expires_at_ms.or(identity.expires_at);
    let updated_mid = audit_chain::upsert_machine_identity(
        conn,
        &UpsertMachineIdentityRequest {
            id: Some(identity.id.clone()),
            owner_entity_id: Some(owner_entity_id.clone()),
            display_name: identity.display_name.clone(),
            issuer: identity.issuer.clone(),
            credential_kind: identity.credential_kind.clone(),
            declared_scopes: next_declared_scopes,
            observed_scopes: identity.observed_scopes.clone(),
            status: Some("active".to_string()),
            expires_at: next_expires_at,
            last_observed_at: Some(now_ms),
        },
        now_ms,
    )?;

    let affected_projects = collect_affected_projects(conn, &updated_mid);
    let zero_config_change_count = affected_projects
        .iter()
        .filter(|p| !p.requires_config_change)
        .count();

    let av_pointer = canonical_av_pointer(Some(&owner_entity_id), &updated_mid.credential_kind)
        .unwrap_or_else(|| format!("av://entity/{owner_entity_id}/api_key"));

    // 4. 写入防篡改审计链（严禁包含任何明文密钥）
    let audit_receipt = audit_chain::append_audit_event(
        conn,
        "nhi_secret_rotated",
        "human",
        Some(&updated_mid.id),
        &json!({
            "owner_entity_id": owner_entity_id,
            "issuer": updated_mid.issuer,
            "av_pointer": av_pointer,
            "new_fingerprint_prefix": new_fingerprint_prefix,
            "zero_config_change_count": zero_config_change_count,
            "reason": req.reason.as_deref().unwrap_or("zero_downtime_rotation"),
        }),
        now_ms,
    )?;

    // 5. 计算已消除的风险项
    let usage_after = compute_usage_30d(conn, &updated_mid, now_ms);
    let flags_after = evaluate_risk_flags(&updated_mid, owner_info.as_ref(), &usage_after, now_ms);
    let after_set: BTreeSet<NhiRiskKind> = flags_after.into_iter().collect();
    let resolved_risk_flags: Vec<String> = flags_before
        .into_iter()
        .filter(|f| !after_set.contains(f))
        .map(|f| f.as_str().to_string())
        .collect();

    Ok(RotateNhiSecretResultDto {
        identity_id: updated_mid.id,
        owner_entity_id,
        av_pointer,
        new_fingerprint_prefix,
        zero_config_change_count,
        audit_seq: audit_receipt.seq,
        audit_entry_hash: audit_receipt.entry_hash,
        resolved_risk_flags,
        rotated_at_ms: now_ms,
    })
}

/// 供 `core::local_engine` 的 `/audit` 统一七维体检调用。
pub fn audit_nhi_for_local_engine(
    conn: &Connection,
    now_ms: i64,
) -> Result<Vec<(String, String, &'static str, Option<String>)>, IpcError> {
    let report = audit_nhi_governance(conn, now_ms)?;
    let mut out = Vec::new();
    for f in report.findings {
        let sev = if f.severity == "Err" { "Err" } else { "Warn" };
        out.push((
            f.title,
            format!("{}（建议：{}）", f.detail, f.recommended_action),
            sev,
            f.owner_entity_id,
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::coding_shield::takeover::{apply_config_takeover_rewrite, ApplyTakeoverItem};
    use crate::core::mcp_server::blind_exec::resolve_entity_secret_for_blind_exec;
    use crate::core::storage::sqlcipher::SqlCipherDb;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn test_rotate_reauth() -> VerifyReauthRequest {
        VerifyReauthRequest {
            method: "passphrase".to_string(),
            passphrase: Some("core-unit-test-only".to_string()),
            reason: None,
        }
    }

    fn seed_atomic_rotation_fixture(
        tv: &TestVault,
        entity_id: &str,
        identity_id: &str,
        old_secret: &str,
        now_ms: i64,
    ) -> MachineIdentityDto {
        tv.insert_api_entity(entity_id, "Atomic Rotation", old_secret, now_ms - DAY_MS);
        audit_chain::upsert_machine_identity(
            tv.db.conn(),
            &UpsertMachineIdentityRequest {
                id: Some(identity_id.to_string()),
                owner_entity_id: Some(entity_id.to_string()),
                display_name: "Atomic Rotation Key".to_string(),
                issuer: "OpenAI".to_string(),
                credential_kind: "api_key".to_string(),
                declared_scopes: vec!["read".to_string(), "write".to_string()],
                observed_scopes: vec!["read".to_string()],
                status: Some("active".to_string()),
                expires_at: Some(now_ms + 30 * DAY_MS),
                last_observed_at: Some(now_ms - DAY_MS),
            },
            now_ms - DAY_MS,
        )
        .expect("seed machine identity")
    }

    fn entity_attributes_json(conn: &Connection, entity_id: &str) -> String {
        conn.query_row(
            "SELECT attributes_json FROM entities WHERE id = ?1;",
            params![entity_id],
            |r| r.get(0),
        )
        .expect("read entity attributes")
    }

    struct TestVault {
        dir: PathBuf,
        db: SqlCipherDb,
        cold: ColdStore,
    }

    impl TestVault {
        fn new(tag: &str) -> Self {
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "anchor_vault_nhi_{tag}_{}_{n}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("mkdir");
            let mut db = SqlCipherDb::open(&dir.join("vault.db"), &[0x44u8; 32]).expect("open db");
            db.initialize().expect("migrate v10");
            let cold = ColdStore::new(&dir.join("cold"), [0x55u8; 32]).expect("open cold");
            Self { dir, db, cold }
        }

        fn insert_api_entity(&self, id: &str, name: &str, secret: &str, now_ms: i64) {
            let blob_ref = self
                .cold
                .put(secret.as_bytes(), Some("text/plain"))
                .expect("put cold");
            let attrs_json = json!({
                "kind": "platform_account",
                "platform_name": name,
                "service_type": "ai_compute",
                "login_url": "https://api.openai.com",
                "password_ref": {
                    "kind": "password",
                    "cold_blob_id": blob_ref.blob_id,
                    "hint": "sk-****"
                }
            })
            .to_string();
            self.db
                .conn()
                .execute(
                    "INSERT INTO entities (id, entity_type, display_name, status, attributes_json, created_at, updated_at) \
                     VALUES (?1, 'platform_account', ?2, 'normal', ?3, ?4, ?4);",
                    params![id, name, attrs_json, now_ms],
                )
                .expect("insert entity");
        }
    }

    impl Drop for TestVault {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn r5_4_full_chain_takeover_to_nhi_audit_zero_downtime_rotate_and_audit_chain() {
        let tv = TestVault::new("full_chain");
        let now_ms = 1_790_000_000_000i64;
        let old_secret = "sk-proj-OLDSECRET99999999999999999999";
        let new_secret = "sk-proj-NEWSECRET88888888888888888888";

        tv.insert_api_entity("ent_openai_prod", "OpenAI Prod Key", old_secret, now_ms - 10 * DAY_MS);

        // 1. 模拟 R5-3 配置接管改写（写入 av://ent_openai_prod/password 短形态指针）
        let mcp_cfg = tv.dir.join("claude_mcp.json");
        std::fs::write(
            &mcp_cfg,
            serde_json::to_string_pretty(&json!({
                "mcpServers": {
                    "openai-agent": {
                        "command": "node",
                        "args": ["server.js"],
                        "env": { "OPENAI_API_KEY": old_secret }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let apply_res = apply_config_takeover_rewrite(
            tv.db.conn(),
            &tv.cold,
            &tv.dir.join("anchor-mcp-bridge.exe"),
            &[ApplyTakeoverItem {
                config_path: mcp_cfg.to_string_lossy().to_string(),
                json_pointer: "/mcpServers/openai-agent/env/OPENAI_API_KEY".to_string(),
                server_name: Some("openai-agent".to_string()),
                key_name: "OPENAI_API_KEY".to_string(),
                entity_id: "ent_openai_prod".to_string(),
            }],
            now_ms,
        )
        .expect("takeover apply");
        assert_eq!(apply_res.replaced_keys_count, 1);

        // 2. 验证自动入账 S5 台账 + 记录一次近 30 天无密调用观测（仅用到 read:models）
        record_secretless_observation(
            tv.db.conn(),
            "ent_openai_prod",
            "inject_env",
            "claude_code",
            Some("read:models"),
            now_ms - DAY_MS,
        )
        .expect("record obs");

        let ledger = list_nhi_ledger(tv.db.conn(), now_ms).expect("ledger");
        assert_eq!(ledger.len(), 1);
        let mid = &ledger[0];
        assert_eq!(mid.owner_entity_id.as_deref(), Some("ent_openai_prod"));
        assert_eq!(mid.source, "r5_3_takeover");
        assert_eq!(mid.usage_30d.total_calls_30d, 1);
        assert!(mid.risk_flags.contains(&NhiRiskKind::ScopeDrift));

        // 3. 确定性体检第 7 维：检出权限漂移 + 稳定 snapshot_hash
        let audit1 = audit_nhi_governance(tv.db.conn(), now_ms).expect("audit1");
        assert_eq!(audit1.warn_count, 1);
        assert_eq!(audit1.findings[0].risk_kind, NhiRiskKind::ScopeDrift);
        assert_eq!(audit1.findings[0].snapshot_hash.len(), 16);
        assert!(audit1.findings[0].can_zero_downtime_rotate);

        // 4. 生成零停机轮换剧本：双形态兼容识别 R5-3 短形态指针 => requires_config_change = false
        let playbook =
            build_rotation_playbook(tv.db.conn(), &tv.cold, &mid.id, now_ms).expect("playbook");
        assert_eq!(playbook.steps.len(), 4);
        assert_eq!(playbook.recommended_scopes, vec!["read:models".to_string()]);
        assert_eq!(playbook.affected_projects.len(), 2); // takeover ref + mcp_client actor
        assert!(playbook.affected_projects.iter().all(|p| !p.requires_config_change));

        // 5. 执行零停机换钥：原地替换密料，不改配置文件，自动写入审计链并消警
        let rot = rotate_nhi_secret(
            tv.db.conn(),
            &tv.cold,
            &RotateNhiSecretRequest {
                identity_id: mid.id.clone(),
                new_secret: new_secret.to_string(),
                new_declared_scopes: Some(vec!["read:models".to_string()]),
                new_expires_at_ms: Some(now_ms + 90 * DAY_MS),
                reason: Some("shrink_scope_after_drift".to_string()),
                reauth: Some(test_rotate_reauth()),
            },
            now_ms,
        )
        .expect("rotate");
        assert!(rot.zero_config_change_count >= 1);
        assert!(rot.resolved_risk_flags.contains(&"scope_drift".to_string()));

        // 6. 验证指针侧零改配置直接拿到新密钥
        let resolved_pw = resolve_entity_secret_for_blind_exec(
            &tv.db,
            &tv.cold,
            "ent_openai_prod",
            &SecretKind::Password,
        )
        .expect("resolve new password");
        assert_eq!(resolved_pw.as_str(), new_secret);

        // 7. 验证第 7 维告警已清零 + 防篡改审计链完整且零明文
        let audit2 = audit_nhi_governance(tv.db.conn(), now_ms).expect("audit2");
        assert_eq!(audit2.err_count, 0);
        assert_eq!(audit2.warn_count, 0);
        assert!(audit2.findings.is_empty());

        let integrity = audit_chain::verify_audit_chain(tv.db.conn(), now_ms).expect("verify");
        assert_eq!(integrity.status, "ok");
        let events = audit_chain::list_audit_chain_events(tv.db.conn(), 20).expect("events");
        let dump = serde_json::to_string(&events).unwrap();
        assert!(!dump.contains(old_secret), "audit must not contain old secret");
        assert!(!dump.contains(new_secret), "audit must not contain new secret");
    }

    #[test]
    fn r5_4_dim7_detects_all_four_risk_classes_and_snapshot_hash_changes_on_mutation() {
        let tv = TestVault::new("four_risks");
        let now_ms = 1_790_000_000_000i64;
        tv.insert_api_entity("ent_ok", "Active Key", "sk-active-1234567890", now_ms - 90 * DAY_MS);

        // 1. 过期 + 60 天僵尸
        let zombie_exp = audit_chain::upsert_machine_identity(
            tv.db.conn(),
            &UpsertMachineIdentityRequest {
                id: Some("mid_zombie_exp".to_string()),
                owner_entity_id: Some("ent_ok".to_string()),
                display_name: "Legacy CI Token".to_string(),
                issuer: "GitHub".to_string(),
                credential_kind: "api_key".to_string(),
                declared_scopes: vec!["repo:read".to_string()],
                observed_scopes: vec!["repo:read".to_string()],
                status: Some("active".to_string()),
                expires_at: Some(now_ms - DAY_MS),
                last_observed_at: Some(now_ms - 75 * DAY_MS),
            },
            now_ms - 80 * DAY_MS,
        )
        .expect("zombie_exp");

        // 2. 临期 + 孤儿无归属
        let _orphan = audit_chain::upsert_machine_identity(
            tv.db.conn(),
            &UpsertMachineIdentityRequest {
                id: Some("mid_orphan_soon".to_string()),
                owner_entity_id: None,
                display_name: "Orphan Webhook".to_string(),
                issuer: "Stripe".to_string(),
                credential_kind: "webhook_secret".to_string(),
                declared_scopes: vec!["*".to_string()],
                observed_scopes: Vec::new(),
                status: Some("active".to_string()),
                expires_at: Some(now_ms + 5 * DAY_MS),
                last_observed_at: Some(now_ms - 2 * DAY_MS),
            },
            now_ms - 2 * DAY_MS,
        )
        .expect("orphan");

        let report = audit_nhi_governance(tv.db.conn(), now_ms).expect("report");
        let kinds: BTreeSet<NhiRiskKind> = report.findings.iter().map(|f| f.risk_kind).collect();
        assert!(kinds.contains(&NhiRiskKind::Expired));
        assert!(kinds.contains(&NhiRiskKind::Zombie60d));
        assert!(kinds.contains(&NhiRiskKind::ExpiringSoon));
        assert!(kinds.contains(&NhiRiskKind::OrphanNoOwner));
        assert!(kinds.contains(&NhiRiskKind::ScopeDrift));
        assert!(report.latency_ms < 2000);

        let hash_before = compute_finding_snapshot_hash(&zombie_exp, NhiRiskKind::Expired);
        let mut mutated = zombie_exp.clone();
        mutated.expires_at = Some(now_ms - 2 * DAY_MS);
        let hash_after = compute_finding_snapshot_hash(&mutated, NhiRiskKind::Expired);
        assert_ne!(hash_before, hash_after, "snapshot_hash must change on state mutation");
    }

    #[test]
    fn r5_4_rotate_rejects_missing_reauth_without_any_write() {
        let tv = TestVault::new("rotate_missing_reauth");
        let now_ms = 1_790_000_000_000i64;
        let old_secret = "sk-old-missing-reauth-11111111";
        let new_secret = "sk-new-missing-reauth-22222222";
        let mid =
            seed_atomic_rotation_fixture(&tv, "ent_missing", "mid_missing", old_secret, now_ms);
        let entity_before = entity_attributes_json(tv.db.conn(), "ent_missing");
        let mid_before = load_machine_identity_by_id(tv.db.conn(), &mid.id)
            .unwrap();
        let audit_before: i64 = tv
            .db
            .conn()
            .query_row("SELECT COUNT(*) FROM audit_chain_events;", [], |r| r.get(0))
            .unwrap();
        let new_blob_id = crate::core::crypto::sha256_hex(new_secret.as_bytes());

        let err = rotate_nhi_secret(
            tv.db.conn(),
            &tv.cold,
            &RotateNhiSecretRequest {
                identity_id: mid.id.clone(),
                new_secret: new_secret.to_string(),
                new_declared_scopes: Some(vec!["read".to_string()]),
                new_expires_at_ms: Some(now_ms + 90 * DAY_MS),
                reason: None,
                reauth: None,
            },
            now_ms,
        )
        .expect_err("missing reauth must be rejected");
        assert_eq!(err.code, crate::ipc::IpcErrorCode::Forbidden);
        assert!(err.message.contains("二次身份复验"), "err={err:?}");
        assert!(err.message.contains("主口令"), "err={err:?}");
        assert_eq!(
            entity_attributes_json(tv.db.conn(), "ent_missing"),
            entity_before
        );
        assert_eq!(
            load_machine_identity_by_id(tv.db.conn(), &mid.id).unwrap(),
            mid_before
        );
        let audit_after: i64 = tv
            .db
            .conn()
            .query_row("SELECT COUNT(*) FROM audit_chain_events;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(audit_after, audit_before);
        assert!(!tv.cold.path_for(&new_blob_id).is_file());
    }

    #[test]
    fn r5_4_rotate_rolls_back_entity_identity_audit_and_new_cold_blob_on_midstep_failure() {
        let tv = TestVault::new("rotate_rollback");
        let now_ms = 1_790_000_000_000i64;
        let old_secret = "sk-old-atomic-rollback-11111111";
        let new_secret = "sk-new-atomic-rollback-22222222";
        let mid =
            seed_atomic_rotation_fixture(&tv, "ent_rollback", "mid_rollback", old_secret, now_ms);
        let conn = tv.db.conn();
        let entity_before = entity_attributes_json(conn, "ent_rollback");
        let old_blob_id = serde_json::from_str::<Value>(&entity_before).unwrap()
            ["password_ref"]["cold_blob_id"]
            .as_str()
            .expect("seed password_ref blob id")
            .to_string();
        let mid_before = load_machine_identity_by_id(conn, &mid.id)
            .unwrap();
        let audit_before: i64 = conn
            .query_row("SELECT COUNT(*) FROM audit_chain_events;", [], |r| r.get(0))
            .unwrap();
        let new_blob_id = crate::core::crypto::sha256_hex(new_secret.as_bytes());
        assert!(!tv.cold.path_for(&new_blob_id).is_file());

        // 在最后一步审计链追加强制失败：验证冷块、实体、台账、审计全部无半成品。
        conn.execute_batch(
            "CREATE TRIGGER fail_nhi_rotate_audit \
             BEFORE INSERT ON audit_chain_events \
             WHEN NEW.action_kind = 'nhi_secret_rotated' \
             BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END;",
        )
        .expect("install failure trigger");

        let err = rotate_nhi_secret(
            tv.db.conn(),
            &tv.cold,
            &RotateNhiSecretRequest {
                identity_id: mid.id.clone(),
                new_secret: new_secret.to_string(),
                new_declared_scopes: Some(vec!["read".to_string()]),
                new_expires_at_ms: Some(now_ms + 90 * DAY_MS),
                reason: Some("injected_rollback".to_string()),
                reauth: Some(test_rotate_reauth()),
            },
            now_ms,
        )
        .expect_err("audit failure must abort rotation");
        assert!(
            err.message.contains("写入防篡改审计链失败"),
            "err={err:?}"
        );
        assert!(
            err.message.contains("injected audit failure"),
            "err={err:?}"
        );

        assert_eq!(entity_attributes_json(conn, "ent_rollback"), entity_before);
        assert_eq!(
            load_machine_identity_by_id(conn, &mid.id).unwrap(),
            mid_before
        );
        let audit_after: i64 = conn
            .query_row("SELECT COUNT(*) FROM audit_chain_events;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(audit_after, audit_before);
        let integrity = audit_chain::verify_audit_chain(conn, now_ms).unwrap();
        assert!(
            integrity.status == "ok" || integrity.status == "empty",
            "audit chain must remain intact: {integrity:?}"
        );
        assert_eq!(
            tv.cold.get(&old_blob_id).expect("old blob intact"),
            old_secret.as_bytes()
        );
        assert!(
            !tv.cold.path_for(&new_blob_id).is_file(),
            "rolled-back rotation must not leave the new cold blob"
        );
        let resolved = resolve_entity_secret_for_blind_exec(
            &tv.db,
            &tv.cold,
            "ent_rollback",
            &SecretKind::Password,
        )
        .expect("old secret must remain usable after rollback");
        assert_eq!(resolved.as_str(), old_secret);
        assert_eq!(
            audit_nhi_governance(conn, now_ms).unwrap().err_count,
            0
        );
    }

    #[test]
    fn r5_4_rotate_commits_all_writes_and_links_audit_chain() {
        let tv = TestVault::new("rotate_commit");
        let now_ms = 1_790_000_000_000i64;
        let old_secret = "sk-old-atomic-commit-11111111";
        let new_secret = "sk-new-atomic-commit-22222222";
        let mid =
            seed_atomic_rotation_fixture(&tv, "ent_commit", "mid_commit", old_secret, now_ms);
        let conn = tv.db.conn();
        let entity_before = entity_attributes_json(conn, "ent_commit");
        let old_blob_id = serde_json::from_str::<Value>(&entity_before).unwrap()
            ["password_ref"]["cold_blob_id"]
            .as_str()
            .expect("seed password_ref blob id")
            .to_string();
        let last_before: Option<(i64, String)> = conn
            .query_row(
                "SELECT seq, entry_hash FROM audit_chain_events ORDER BY seq DESC LIMIT 1;",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .unwrap();

        let rot = rotate_nhi_secret(
            tv.db.conn(),
            &tv.cold,
            &RotateNhiSecretRequest {
                identity_id: mid.id.clone(),
                new_secret: new_secret.to_string(),
                new_declared_scopes: Some(vec!["read".to_string()]),
                new_expires_at_ms: Some(now_ms + 90 * DAY_MS),
                reason: Some("scheduled_commit".to_string()),
                reauth: Some(test_rotate_reauth()),
            },
            now_ms,
        )
        .expect("rotate commit");
        let new_blob_id = crate::core::crypto::sha256_hex(new_secret.as_bytes());
        assert_eq!(rot.identity_id, mid.id);
        assert_eq!(rot.owner_entity_id, "ent_commit");
        assert_eq!(rot.new_fingerprint_prefix, new_blob_id[..12]);
        assert_eq!(rot.rotated_at_ms, now_ms);
        assert!(tv.cold.path_for(&new_blob_id).is_file());
        assert!(
            tv.cold.path_for(&old_blob_id).is_file(),
            "rotation replaces reference without deleting old cold blob eagerly"
        );
        let resolved = resolve_entity_secret_for_blind_exec(
            &tv.db,
            &tv.cold,
            "ent_commit",
            &SecretKind::Password,
        )
        .expect("new secret committed");
        assert_eq!(resolved.as_str(), new_secret);

        let updated = load_machine_identity_by_id(conn, &mid.id)
            .unwrap();
        assert_eq!(updated.declared_scopes, vec!["read".to_string()]);
        assert_eq!(updated.expires_at, Some(now_ms + 90 * DAY_MS));
        assert_eq!(updated.updated_at, now_ms);

        let events = audit_chain::list_audit_chain_events(conn, 20).unwrap();
        let appended = events
            .iter()
            .find(|entry| entry.seq == rot.audit_seq)
            .expect("rotation audit event committed");
        assert_eq!(appended.action_kind, "nhi_secret_rotated");
        assert_eq!(appended.entry_hash, rot.audit_entry_hash);
        assert_eq!(appended.occurred_at, now_ms);
        match last_before {
            Some((last_seq, last_hash)) => {
                assert_eq!(rot.audit_seq, last_seq as u64 + 1);
                assert_eq!(appended.prev_hash, last_hash);
            }
            None => {
                assert_eq!(rot.audit_seq, 1);
                assert_eq!(appended.prev_hash, audit_chain::GENESIS_PREV_HASH);
            }
        }
        assert_eq!(
            audit_chain::verify_audit_chain(conn, now_ms)
                .unwrap()
                .status,
            "ok"
        );

        // 连续第二次轮换：新审计项必须咬合首条轮换记录的 entry_hash，且序号单调递增。
        let third_secret = "sk-new-atomic-commit-33333333";
        let rot2 = rotate_nhi_secret(
            conn,
            &tv.cold,
            &RotateNhiSecretRequest {
                identity_id: mid.id.clone(),
                new_secret: third_secret.to_string(),
                new_declared_scopes: Some(vec!["read".to_string()]),
                new_expires_at_ms: Some(now_ms + 60 * DAY_MS),
                reason: Some("second_rotation".to_string()),
                reauth: Some(test_rotate_reauth()),
            },
            now_ms + 1_000,
        )
        .expect("second rotate commit");
        assert_eq!(rot2.audit_seq, rot.audit_seq + 1);
        let events2 = audit_chain::list_audit_chain_events(conn, 20).unwrap();
        let appended2 = events2
            .iter()
            .find(|entry| entry.seq == rot2.audit_seq)
            .expect("second rotation audit event committed");
        assert_eq!(appended2.prev_hash, rot.audit_entry_hash);
        assert_eq!(appended2.entry_hash, rot2.audit_entry_hash);
        assert_eq!(
            resolve_entity_secret_for_blind_exec(
                &tv.db,
                &tv.cold,
                "ent_commit",
                &SecretKind::Password,
            )
            .expect("second secret committed")
            .as_str(),
            third_secret
        );
        assert_eq!(
            audit_chain::verify_audit_chain(conn, now_ms + 1_000)
                .unwrap()
                .status,
            "ok"
        );
    }
}
